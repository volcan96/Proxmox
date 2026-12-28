#!/usr/bin/env python3
"""Melodious (Logitech Harmony) hub updates for the PorkMox web UI.

The web UI imports this module for status and settings. Updates run as a
separate transient systemd unit (``run-job``) so that restarting the web UI can
never interrupt a hub while its flash is being written.

Only official hub packages from RELEASE_REPO are used, and each one must match
the SHA-256 published with its release before it is unpacked.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

RELEASE_REPO = "schlambos/harmony-hub-control"
DEFAULT_CONFIG_FILE = Path("/etc/ultimate-updater/melodious.json")
DEFAULT_STATE_DIR = Path("/var/lib/ultimate-updater/melodious")
HUB_WEB_PORT = 8080
MAX_HUBS = 16
MAX_JOBS = 20
KEEP_BACKUPS = 10
MAX_PACKAGE_BYTES = 50 * 1024 * 1024
MAX_UNPACKED_BYTES = 200 * 1024 * 1024
RELEASE_TTL_SECONDS = 3600
JOB_ID_RE = re.compile(r"mel-\d{14}-[0-9a-f]{8}")
HUB_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
TAG_RE = re.compile(r"v\d+\.\d+\.\d+")
HOSTNAME_RE = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")

_release_lock = threading.Lock()
_release_cache: dict = {"at": 0.0, "value": None}


class MelodiousError(Exception):
    """An error whose text is safe to show in the web UI."""


# ------------------------------------------------------------------ settings

def key_path(config_file: Path) -> Path:
    return Path(config_file).parent / "melodious_ed25519"


def valid_host(value: str) -> bool:
    """Accept a private IPv4 address or a plain host name."""
    if re.fullmatch(r"[\d.]+", value):
        try:
            return ipaddress.IPv4Address(value).is_private
        except ValueError:
            return False
    return bool(HOSTNAME_RE.fullmatch(value))


def normalize_hubs(raw) -> list[dict]:
    if not isinstance(raw, list) or len(raw) > MAX_HUBS:
        raise MelodiousError(f"Provide a list of up to {MAX_HUBS} hubs.")
    hubs, ids, hosts = [], set(), set()
    for item in raw:
        if not isinstance(item, dict):
            raise MelodiousError("Each hub needs a name and an address.")
        name = str(item.get("name") or "").strip()
        host = str(item.get("host") or "").strip().lower()
        if not 1 <= len(name) <= 60 or not name.isprintable():
            raise MelodiousError("Hub names must be 1 to 60 characters.")
        if not valid_host(host):
            raise MelodiousError(f"{name}: enter a local IP address or host name.")
        base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:36] or "hub"
        hub_id, number = base, 2
        while hub_id in ids:
            hub_id, number = f"{base}-{number}", number + 1
        if host in hosts:
            raise MelodiousError(f"{host} is listed twice.")
        ids.add(hub_id)
        hosts.add(host)
        hubs.append({"id": hub_id, "name": name, "host": host})
    return hubs


def load_hubs(config_file: Path) -> list[dict]:
    try:
        data = json.loads(Path(config_file).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as error:
        raise MelodiousError("melodious.json could not be read.") from error
    return normalize_hubs(data.get("hubs", []) if isinstance(data, dict) else None)


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def save_hubs(config_file: Path, raw) -> list[dict]:
    hubs = normalize_hubs(raw)
    _write_private(Path(config_file), (json.dumps({"hubs": hubs}, indent=2) + "\n").encode())
    return hubs


_PUBKEY_RE = re.compile(
    r"^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com) "
    r"[A-Za-z0-9+/=]{20,4096}(?: [A-Za-z0-9._@+-]{1,128})?$"
)


def key_present(config_file: Path) -> bool:
    """Return True when the private SSH key file exists and is non-empty."""
    path = key_path(config_file)
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def public_key(config_file: Path) -> str | None:
    path = key_path(config_file)
    try:
        text = path.with_suffix(".pub").read_text(encoding="utf-8").strip()
        if text:
            return text
    except OSError:
        pass
    if not key_present(config_file):
        return None
    try:
        result = subprocess.run(
            ["ssh-keygen", "-y", "-P", "", "-f", str(path)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, check=False)
        derived = (result.stdout or "").strip()
        if result.returncode == 0 and _PUBKEY_RE.fullmatch(derived):
            return derived
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def create_key(config_file: Path) -> str:
    """Create the updater's own SSH key. An existing key is never replaced."""
    path = key_path(config_file)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        result = subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "porkmox-melodious", "-f", str(path)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False)
        if result.returncode:
            raise MelodiousError("The SSH key could not be created.")
    value = public_key(config_file)
    if not value:
        raise MelodiousError("The SSH public key is missing.")
    return value


def sanitize_server_host(raw: str | None) -> str:
    """Extract a safe hostname or IPv4 address from a Host header or server name."""
    text = str(raw or "").strip()
    if not text:
        return ""
    if text.startswith("["):
        return ""
    host = text.split(":", 1)[0].strip().lower()
    if not host:
        return ""
    if re.fullmatch(r"[\d.]+", host):
        try:
            ipaddress.IPv4Address(host)
            return host
        except ValueError:
            return ""
    return host if HOSTNAME_RE.fullmatch(host) else ""


def build_ssh_setup_script(config_file: Path, server_host: str | None = None) -> str:
    """Build a downloadable shell script for macOS/Linux to set up Melodious SSH access.

    Supports two modes when run on the machine that already has SSH access to the hubs:
      1. Copy an existing SSH private key from this Mac/computer onto the PorkMox server
         at ``/etc/ultimate-updater/melodious_ed25519`` (mode 0600, root-only).
      2. Authorize PorkMox's own generated public key on each configured Melodious hub
         so the Mac's private key never leaves the Mac.
    """
    hubs = load_hubs(config_file)
    safe_hosts = [h["host"] for h in hubs if valid_host(h["host"])]
    safe_server = sanitize_server_host(server_host) or "YOUR_PORKMOX_IP"
    target_key = str(key_path(config_file))
    target_key_dir = str(key_path(config_file).parent)
    pub = public_key(config_file)
    safe_pub = pub if (pub and _PUBKEY_RE.fullmatch(pub)) else ""

    hosts_literal = " ".join(shlex.quote(h) for h in safe_hosts)
    return "\n".join([
        "#!/usr/bin/env bash",
        "# PorkMox Updater — Melodious Hub SSH Setup Helper (run on your Mac/workstation)",
        "# Transfers an existing SSH key to PorkMox OR authorizes PorkMox's own key on your hubs.",
        "set -euo pipefail",
        "",
        f"PORKMOX_HOST={shlex.quote(safe_server)}",
        f"PORKMOX_KEY_DIR={shlex.quote(target_key_dir)}",
        f"PORKMOX_KEY_PATH={shlex.quote(target_key)}",
        f"HUB_HOSTS=({hosts_literal})",
        f"PORKMOX_PUBKEY={shlex.quote(safe_pub)}",
        'SSH_USER="root"',
        'LOCAL_KEY=""',
        'MODE=""',
        "",
        "usage() {",
        "  cat <<'EOF'",
        "Usage: bash porkmox-melodious-ssh-setup.sh [options]",
        "",
        "Options:",
        "  --copy-key              Copy an existing SSH key from this computer to the PorkMox server",
        "  --authorize-hubs        Authorize PorkMox's own public key on your Melodious hubs",
        "  --key PATH              Path to your existing SSH private key (e.g. ~/.ssh/harmony_owner_ed25519)",
        "  --porkmox HOST          PorkMox server IP or hostname (default: prefilled from Web UI)",
        "  --user USER             SSH user on the PorkMox server (default: root)",
        "  -h, --help              Show this help message",
        "EOF",
        "}",
        "",
        "while [[ $# -gt 0 ]]; do",
        '  case "$1" in',
        '    --copy-key) MODE="copy"; shift ;;',
        '    --authorize-hubs) MODE="authorize"; shift ;;',
        '    --key) LOCAL_KEY="${2:-}"; shift 2 ;;',
        '    --porkmox) PORKMOX_HOST="${2:-}"; shift 2 ;;',
        '    --user) SSH_USER="${2:-}"; shift 2 ;;',
        '    -h|--help) usage; exit 0 ;;',
        '    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;',
        "  esac",
        "done",
        "",
        'echo "=== PorkMox Melodious SSH Setup ==="',
        'if [[ ${#HUB_HOSTS[@]} -gt 0 ]]; then',
        '  echo "Configured hubs: ${HUB_HOSTS[*]}"',
        "else",
        '  echo "Configured hubs: (none saved yet in PorkMox)"',
        "fi",
        'echo ""',
        "",
        'if [[ -z "$MODE" ]]; then',
        '  echo "Choose how you want PorkMox to connect to your Melodious hubs:"',
        '  echo "  1) Copy an existing SSH key from this Mac to the PorkMox server"',
        '  if [[ -n "$PORKMOX_PUBKEY" ]]; then',
        '    echo "  2) Keep this Mac\'s key private & authorize PorkMox\'s dedicated key on your hubs"',
        "  fi",
        '  read -r -p "Selection [1]: " choice',
        '  if [[ "${choice:-1}" == "2" && -n "$PORKMOX_PUBKEY" ]]; then',
        '    MODE="authorize"',
        "  else",
        '    MODE="copy"',
        "  fi",
        "fi",
        "",
        'if [[ -z "$LOCAL_KEY" ]]; then',
        '  echo ""',
        '  echo "Available SSH keys in ~/.ssh:"',
        '  find "$HOME/.ssh" -maxdepth 1 -type f ! -name ".*" ! -name "*.pub" ! -name "known_hosts*" ! -name "config" ! -name "authorized_keys" 2>/dev/null | sort || true',
        '  echo ""',
        '  DEFAULT_KEY="$HOME/.ssh/harmony_owner_ed25519"',
        '  if [[ ! -f "$DEFAULT_KEY" && -f "$HOME/.ssh/id_ed25519" ]]; then',
        '    DEFAULT_KEY="$HOME/.ssh/id_ed25519"',
        "  fi",
        '  read -r -p "Path to your existing hub SSH private key [$DEFAULT_KEY]: " input_key',
        '  LOCAL_KEY="${input_key:-$DEFAULT_KEY}"',
        "fi",
        'LOCAL_KEY="${LOCAL_KEY/#\\~/$HOME}"',
        'if [[ ! -f "$LOCAL_KEY" ]]; then',
        '  echo "Error: SSH private key not found at: $LOCAL_KEY" >&2',
        "  exit 1",
        "fi",
        "",
        'if [[ "$MODE" == "authorize" ]]; then',
        '  if [[ -z "$PORKMOX_PUBKEY" ]]; then',
        '    echo "Error: PorkMox has not generated a Melodious public key yet. Click \'Create SSH key\' in PorkMox first, or re-run with --copy-key." >&2',
        "    exit 1",
        "  fi",
        '  if [[ ${#HUB_HOSTS[@]} -eq 0 ]]; then',
        '    read -r -p "Enter space-separated hub IP addresses: " raw_hubs',
        '    read -r -a HUB_HOSTS <<< "$raw_hubs"',
        "  fi",
        '  for hub in "${HUB_HOSTS[@]}"; do',
        '    echo "Authorizing PorkMox key on root@$hub ..."',
        '    ssh -i "$LOCAL_KEY" -o IdentitiesOnly=yes "root@$hub" "mkdir -p /home/root/.ssh && chmod 700 /home/root/.ssh && touch /home/root/.ssh/authorized_keys && chmod 600 /home/root/.ssh/authorized_keys && grep -qxF \'$PORKMOX_PUBKEY\' /home/root/.ssh/authorized_keys || printf \'\\n%s\\n\' \'$PORKMOX_PUBKEY\' >> /home/root/.ssh/authorized_keys"',
        "  done",
        '  echo "Done! Return to PorkMox -> Melodious hubs and click \'Check now\'."',
        "  exit 0",
        "fi",
        "",
        "# Mode: copy existing SSH private key from this computer to the PorkMox server",
        'if ! ssh-keygen -y -P "" -f "$LOCAL_KEY" >/dev/null 2>&1; then',
        '  echo ""',
        '  echo "Note: $LOCAL_KEY is protected by a passphrase."',
        '  echo "PorkMox runs unattended updates with BatchMode=yes, so the copy on PorkMox cannot require a passphrase."',
        '  echo "Tip: You can either (a) use --authorize-hubs so PorkMox uses its own passphrase-less key, or"',
        '  echo "     (b) create a passphrase-less copy just for PorkMox right now (your original key stays untouched)."',
        '  read -r -p "Create a temporary passphrase-less copy to upload to PorkMox? [y/N]: " strip_ans',
        '  if [[ "${strip_ans:-n}" =~ ^[Yy]$ ]]; then',
        '    TMP_KEY="$(mktemp)"',
        '    trap \'rm -f "$TMP_KEY"\' EXIT',
        '    cp "$LOCAL_KEY" "$TMP_KEY"',
        '    chmod 600 "$TMP_KEY"',
        '    ssh-keygen -p -N "" -f "$TMP_KEY"',
        '    LOCAL_KEY="$TMP_KEY"',
        "  else",
        '    echo "Aborted. Re-run with --authorize-hubs or choose an unencrypted key." >&2',
        "    exit 1",
        "  fi",
        "fi",
        "",
        'if [[ "$PORKMOX_HOST" == "YOUR_PORKMOX_IP" || -z "$PORKMOX_HOST" ]]; then',
        '  read -r -p "PorkMox server IP or hostname: " PORKMOX_HOST',
        "else",
        '  read -r -p "PorkMox server IP or hostname [$PORKMOX_HOST]: " input_host',
        '  PORKMOX_HOST="${input_host:-$PORKMOX_HOST}"',
        "fi",
        'if [[ -z "$PORKMOX_HOST" ]]; then',
        '  echo "Error: PorkMox host is required." >&2',
        "  exit 1",
        "fi",
        "",
        'echo "Installing SSH key onto ${SSH_USER}@${PORKMOX_HOST}:${PORKMOX_KEY_PATH} (mode 0600)..."',
        'ssh "${SSH_USER}@${PORKMOX_HOST}" "umask 077 && mkdir -p \'$PORKMOX_KEY_DIR\' && cat > \'$PORKMOX_KEY_PATH\' && chmod 600 \'$PORKMOX_KEY_PATH\' && ssh-keygen -y -P \'\' -f \'$PORKMOX_KEY_PATH\' </dev/null > \'${PORKMOX_KEY_PATH}.pub\' && chmod 644 \'${PORKMOX_KEY_PATH}.pub\'" < "$LOCAL_KEY"',
        'echo "Key installed on ${PORKMOX_HOST}."',
        "",
        'if [[ ${#HUB_HOSTS[@]} -gt 0 ]]; then',
        '  echo "Testing SSH from ${PORKMOX_HOST} to each hub..."',
        '  for hub in "${HUB_HOSTS[@]}"; do',
        '    if ssh "${SSH_USER}@${PORKMOX_HOST}" "ssh -i \'$PORKMOX_KEY_PATH\' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=6 \'root@${hub}\' true"; then',
        '      echo "  [OK] ${PORKMOX_HOST} -> root@${hub}"',
        "    else",
        '      echo "  [WARN] ${PORKMOX_HOST} could not connect to root@${hub} with this key"',
        "    fi",
        "  done",
        "fi",
        'echo ""',
        'echo "All set! Return to PorkMox -> Melodious hubs and click \'Check now\'."',
        "",
    ])


# ------------------------------------------------------------------ versions

def version_tuple(value) -> tuple[int, ...] | None:
    """2.6.0-rc6 sorts before 2.6.0."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?", str(value or ""))
    if not match:
        return None
    return (*map(int, match.group(1, 2, 3)), int(match.group(4)) if match.group(4) else 10_000)


def _read_url(url: str, limit: int, timeout: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "porkmox-updater"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed schemes
        data = response.read(limit + 1)
    if len(data) > limit:
        raise MelodiousError("The download was larger than expected.")
    return data


def latest_release(force: bool = False) -> dict:
    with _release_lock:
        if not force and _release_cache["value"] and time.time() - _release_cache["at"] < RELEASE_TTL_SECONDS:
            return _release_cache["value"]
        try:
            data = json.loads(_read_url(
                f"https://api.github.com/repos/{RELEASE_REPO}/releases/latest", 2 * 1024 * 1024, 12))
            tag = str(data["tag_name"])
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise MelodiousError("The latest Melodious release could not be read from GitHub.") from error
        if not TAG_RE.fullmatch(tag):
            raise MelodiousError("The latest Melodious release has an unexpected version.")
        value = {"version": tag[1:], "published_at": data.get("published_at"),
                 "url": f"https://github.com/{RELEASE_REPO}/releases/tag/{tag}"}
        _release_cache.update(at=time.time(), value=value)
        return value


def _hub_json(host: str, path: str, timeout: int = 6) -> dict:
    data = json.loads(_read_url(f"http://{host}:{HUB_WEB_PORT}{path}", 4 * 1024 * 1024, timeout))
    if not isinstance(data, dict):
        raise ValueError("unexpected reply")
    return data


def hub_status(hub: dict) -> dict:
    """Read a hub's version and whether an activity is running."""
    result = {**hub, "online": False, "version": None, "in_use": None}
    try:
        data = _hub_json(hub["host"], "/api/version")
        if data.get("product") == "melodious" and version_tuple(data.get("version")):
            result.update(online=True, version=data["version"])
    except (OSError, ValueError, MelodiousError):
        return result
    try:
        reply = json.loads(_hub_json(hub["host"], "/api/state")["reply"])
        result["in_use"] = str(reply["data"]["activityId"]) != "-1"
    except (OSError, ValueError, KeyError, TypeError, MelodiousError):
        pass
    return result


def test_ssh(config_file: Path, host: str) -> bool:
    path = key_path(config_file)
    if not path.exists():
        return False
    try:
        return subprocess.run(
            ["ssh", "-i", str(path), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
             "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=6", f"root@{host}", "true"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def summary(config_file: Path, force: bool = False) -> dict:
    hubs = load_hubs(config_file)
    release, release_error = None, None
    try:
        release = latest_release(force)
    except MelodiousError as error:
        release_error = str(error)

    def describe(hub):
        item = hub_status(hub)
        item["ssh_ready"] = test_ssh(config_file, hub["host"])
        current = version_tuple(item["version"])
        target = version_tuple(release["version"]) if release else None
        item["update_available"] = current < target if current and target else None
        return item

    with ThreadPoolExecutor(max_workers=8) as pool:
        items = list(pool.map(describe, hubs))
    return {"hubs": items, "latest": release, "release_error": release_error,
            "public_key": public_key(config_file),
            "key_present": key_present(config_file),
            "key_path": str(key_path(config_file))}


# ---------------------------------------------------------------------- jobs

def _job_file(state_dir: Path, job_id: str, suffix: str) -> Path:
    if not JOB_ID_RE.fullmatch(job_id):
        raise MelodiousError("Unknown job.")
    return Path(state_dir) / "jobs" / f"{job_id}.{suffix}"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _unit_active(job_id: str) -> bool:
    try:
        result = subprocess.run(["systemctl", "is-active", f"porkmox-{job_id}.service"],
                                capture_output=True, text=True, timeout=10, check=False)
        return result.stdout.strip() in {"active", "activating", "deactivating", "reloading"}
    except (OSError, subprocess.TimeoutExpired):
        return True  # Unknown: never report a live flash write as stopped.


def list_jobs(state_dir: Path) -> list[dict]:
    jobs = []
    for path in sorted((Path(state_dir) / "jobs").glob("mel-*.json"), reverse=True)[:MAX_JOBS]:
        try:
            job = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if job.get("state") == "running" and not _unit_active(job["id"]):
            try:  # It may have finished between the two reads.
                job = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if job.get("state") == "running":
                job["state"] = "interrupted"
        jobs.append(job)
    return jobs


def job_log(state_dir: Path, job_id: str) -> str:
    path = _job_file(state_dir, job_id, "log")
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - 256 * 1024))
            return handle.read().decode("utf-8", "replace")
    except FileNotFoundError:
        return ""


def start_job(config_file: Path, state_dir: Path, hub_ids, allow_in_use: bool = False, force: bool = False) -> dict:
    hubs = {hub["id"]: hub for hub in load_hubs(config_file)}
    if (not isinstance(hub_ids, list) or not hub_ids or len(hub_ids) > MAX_HUBS
            or not all(isinstance(item, str) and item in hubs for item in hub_ids)):
        raise MelodiousError("Choose at least one saved hub.")
    selected = [hubs[item] for item in dict.fromkeys(hub_ids)]
    if any(job.get("state") == "running" for job in list_jobs(state_dir)):
        raise MelodiousError("A Melodious update is already running.")
    effective_allow_in_use = bool(allow_in_use or force)
    if not effective_allow_in_use:
        busy = [hub["name"] for hub in selected if hub_status(hub)["in_use"]]
        if busy:
            raise MelodiousError(f"In use right now: {', '.join(busy)}. Use Force update or confirm to update anyway.")
    release = latest_release()
    job_id = f"mel-{datetime.now(timezone.utc):%Y%m%d%H%M%S}-{secrets.token_hex(4)}"
    job = {"id": job_id, "state": "running", "version": release["version"], "started_at": _now(),
           "finished_at": None, "allow_in_use": effective_allow_in_use, "force": bool(force),
           "hubs": [{**hub, "state": "waiting", "message": ""} for hub in selected]}
    meta = _job_file(state_dir, job_id, "json")
    meta.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    _write_private(meta, json.dumps(job).encode())
    result = subprocess.run(
        ["systemd-run", "--quiet", "--collect", f"--unit=porkmox-{job_id}",
         "--description=PorkMox Melodious hub update", "--setenv=HOME=/root",
         sys.executable, str(Path(__file__).resolve()), "run-job",
         "--config", str(config_file), "--state-dir", str(state_dir), "--job", job_id],
        capture_output=True, text=True, timeout=20, check=False)
    if result.returncode:
        meta.unlink(missing_ok=True)
        raise MelodiousError("The update job could not be started.")
    return job


def _package(version: str, state_dir: Path, log) -> Path:
    """Download, verify and unpack the official hub package."""
    tag, name = f"v{version}", f"melodious-hub-{version}.zip"
    base = f"https://github.com/{RELEASE_REPO}/releases/download/{tag}"
    sums = _read_url(f"{base}/SHA256SUMS.txt", 64 * 1024, 30).decode("utf-8", "replace")
    expected = next((line.split()[0].lower() for line in sums.splitlines()
                     if len(line.split()) == 2 and line.split()[1].lstrip("*") == name), "")
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise MelodiousError("The release has no checksum for its hub package.")
    data = _read_url(f"{base}/{name}", MAX_PACKAGE_BYTES, 120)
    if hashlib.sha256(data).hexdigest() != expected:
        raise MelodiousError("The hub package did not match its published checksum.")
    log(f"Downloaded {name}; checksum OK.")
    root = Path(state_dir) / "package"
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    archive = root / name
    archive.write_bytes(data)
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if sum(item.file_size for item in members) > MAX_UNPACKED_BYTES:
            raise MelodiousError("The hub package is larger than expected.")
        for item in members:
            target = (root / item.filename).resolve()
            if not target.is_relative_to(root.resolve()):
                raise MelodiousError("The hub package contains an unsafe path.")
        bundle.extractall(root)
    installers = list(root.glob("*/install_webui.py"))
    if len(installers) != 1:
        raise MelodiousError("The hub package has no installer.")
    return installers[0]


def _backup(hub: dict, version: str, state_dir: Path, log) -> None:
    data = _read_url(f"http://{hub['host']}:{HUB_WEB_PORT}/export/bundle", 64 * 1024 * 1024, 90)
    try:
        files = json.loads(data)["files"]
    except (ValueError, KeyError, TypeError) as error:
        raise MelodiousError("The hub's backup was not valid, so nothing was changed.") from error
    if not files:
        raise MelodiousError("The hub's backup was empty, so nothing was changed.")
    folder = Path(state_dir) / "backups" / hub["id"]
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{datetime.now(timezone.utc):%Y%m%d%H%M%S}-v{version}.json"
    _write_private(path, data)
    for old in sorted(folder.glob("*.json"))[:-KEEP_BACKUPS]:
        old.unlink(missing_ok=True)
    log(f"Backup saved to {path}")


def _installer(script: Path, host: str, key: Path, log, *extra: str) -> tuple[int, str]:
    """Run the official installer. There is deliberately no timeout: stopping it
    part-way through a flash write is worse than waiting."""
    process = subprocess.Popen(
        [sys.executable, "-u", str(script), "--hub-host", host, "--key-path", str(key), "--no-prompt", *extra],
        cwd=script.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors="replace")
    output = []
    for line in process.stdout:
        output.append(line)
        if not line.lstrip().startswith("candidate"):  # Hundreds of per-file lines.
            log("  " + line.rstrip())
    return process.wait(), "".join(output)


def _update_hub(hub: dict, job: dict, script: Path, key: Path, state_dir: Path, log) -> tuple[str, str]:
    target = job["version"]
    force = bool(job.get("force"))
    allow_in_use = bool(job.get("allow_in_use") or force)
    before = hub_status(hub)
    if not before["online"]:
        raise MelodiousError("The hub did not answer.")
    if version_tuple(before["version"]) >= version_tuple(target) and not force:
        return "skipped", f"Already on {before['version']}"
    if before["in_use"] and not allow_in_use:
        raise MelodiousError("The hub is in use, so it was left alone.")
    if before["in_use"]:
        log("Hub reports in use; proceeding because force/allow-in-use was requested.")
    if version_tuple(before["version"]) >= version_tuple(target) and force:
        log(f"Force update requested; reinstalling {target} (hub currently reports {before['version']}).")
    _backup(hub, before["version"], state_dir, log)
    log("Checking the hub. Nothing is changed yet.")
    code, output = _installer(script, hub["host"], key, log, "--preflight-only")
    if code or "verdict=ALLOWED" not in output:
        raise MelodiousError("The installer's safety check did not pass, so nothing was changed.")
    log(f"Installing {target}. Do not unplug the hub.")
    code, _ = _installer(script, hub["host"], key, log)
    if code:
        raise MelodiousError("The installer reported an error. See the log.")
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        after = hub_status(hub)
        if after["version"] == target:
            label = f"Reinstalled {target} (forced)" if before["version"] == target else f"{before['version']} to {target}"
            return "completed", label
        time.sleep(5)
    raise MelodiousError(f"The hub did not report {target} after the install.")


def run_job(config_file: Path, state_dir: Path, job_id: str) -> int:
    os.umask(0o077)
    meta, log_path = _job_file(state_dir, job_id, "json"), _job_file(state_dir, job_id, "log")
    job = json.loads(meta.read_text(encoding="utf-8"))

    def save():
        _write_private(meta, json.dumps(job).encode())

    with (Path(state_dir) / "update.lock").open("w") as lock, log_path.open("a", encoding="utf-8") as handle:
        def log(message):
            handle.write(f"[{datetime.now():%H:%M:%S}] {message}\n")
            handle.flush()

        failed = False
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            script = _package(job["version"], Path(state_dir), log)
        except (OSError, ValueError, zipfile.BadZipFile, MelodiousError) as error:
            message = str(error) if isinstance(error, MelodiousError) else "The hub package could not be prepared."
            log(message)
            for hub in job["hubs"]:
                hub.update(state="failed", message=message)
            failed = True
        else:
            for hub in job["hubs"]:
                log(f"== {hub['name']} ({hub['host']}) ==")
                hub.update(state="running")
                save()
                try:
                    state, message = _update_hub(hub, job, script, key_path(config_file), Path(state_dir), log)
                except (OSError, ValueError, MelodiousError) as error:
                    message = str(error) if isinstance(error, MelodiousError) else "The hub could not be reached."
                    state, failed = "failed", True
                log(f"{hub['name']}: {message}")
                hub.update(state=state, message=message)
                save()
        job.update(state="failed" if failed else "completed", finished_at=_now())
        save()
    for old in sorted((Path(state_dir) / "jobs").glob("mel-*.json"), reverse=True)[MAX_JOBS:]:
        old.unlink(missing_ok=True)
        old.with_suffix(".log").unlink(missing_ok=True)
    return int(failed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run-job", "status"):
        command = commands.add_parser(name)
        command.add_argument("--config", type=Path, default=DEFAULT_CONFIG_FILE)
        command.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR)
        if name == "run-job":
            command.add_argument("--job", required=True)
    args = parser.parse_args()
    if args.command == "status":
        print(json.dumps(summary(args.config), indent=2))
        return 0
    return run_job(args.config, args.state_dir, args.job)


if __name__ == "__main__":
    raise SystemExit(main())
