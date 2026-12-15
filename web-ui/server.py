#!/usr/bin/env python3
"""Small standard-library web UI for status and session-independent actions."""

import argparse
import base64
from collections import deque
import fcntl
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import logging
import os
import re
import secrets
import select
import shlex
import shutil
import socket
import stat
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, parse_qsl, urlencode, unquote, urlsplit
from urllib.request import Request, build_opener, ProxyHandler


PROXMOX_AUTH_LOGGER = logging.getLogger("ultimate-updater-web.proxmox-auth")


def log_proxmox_auth_diagnostic(operation, classification, **metadata):
    """Write safe, structured diagnostics for failed Proxmox auth operations."""
    fields = [f"operation={operation}", f"class={classification}"]
    for key in ("http_status", "returncode", "exception"):
        value = metadata.get(key)
        if value is not None:
            fields.append(f"{key}={value}")
    PROXMOX_AUTH_LOGGER.warning("Proxmox authentication diagnostic: %s", " ".join(fields))

try:
    from pam_auth import authenticate as pam_authenticate
except ImportError:  # pragma: no cover - direct installed-script fallback
    pam_authenticate = None

try:
    from api_tokens import (
        TokenConfigError,
        authenticate as authenticate_api_token,
        create_token as create_api_token,
        load_config as load_api_token_config,
        revoke_token as revoke_api_token,
    )
except ImportError:  # pragma: no cover - direct module-loading fallback for tests
    _api_tokens_spec = importlib.util.spec_from_file_location(
        "ultimate_updater_api_tokens", Path(__file__).with_name("api_tokens.py")
    )
    _api_tokens_module = importlib.util.module_from_spec(_api_tokens_spec)
    _api_tokens_spec.loader.exec_module(_api_tokens_module)
    TokenConfigError = _api_tokens_module.TokenConfigError
    authenticate_api_token = _api_tokens_module.authenticate
    create_api_token = _api_tokens_module.create_token
    load_api_token_config = _api_tokens_module.load_config
    revoke_api_token = _api_tokens_module.revoke_token

try:
    import arcane_client as arcane_mod
except ImportError:  # pragma: no cover - direct module-loading fallback for tests
    _arcane_spec = importlib.util.spec_from_file_location(
        "ultimate_updater_arcane_client", Path(__file__).with_name("arcane_client.py")
    )
    arcane_mod = importlib.util.module_from_spec(_arcane_spec)
    _arcane_spec.loader.exec_module(arcane_mod)


DEFAULT_STATUS_FILE = Path("/etc/ultimate-updater/status.json")

ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")


def strip_ansi(text):
    return ANSI_ESCAPE_RE.sub("", text)


PROXMOX_AUTH_LOGGER = logging.getLogger("ultimate-updater.proxmox-auth")


def log_proxmox_auth_failure(error):
    """Log only a bounded classification of a Proxmox auth failure."""
    if getattr(error, "_diagnostic_logged", False):
        return
    error._diagnostic_logged = True
    fields = [
        f"operation={getattr(error, 'operation', 'unknown')}",
        f"class={getattr(error, 'failure_class', 'unknown')}",
    ]
    status = getattr(error, "http_status", None)
    if isinstance(status, int):
        fields.append(f"http_status={status}")
    returncode = getattr(error, "returncode", None)
    if isinstance(returncode, int):
        fields.append(f"returncode={returncode}")
    exception_type = getattr(error, "exception_type", None)
    if isinstance(exception_type, str) and exception_type:
        fields.append(f"exception={exception_type}")
    PROXMOX_AUTH_LOGGER.warning("Proxmox authentication diagnostic: %s", " ".join(fields))


def normalize_os_display(os_name, os_version=None):
    """Return the compact OS label used by the overview without losing raw data."""
    raw = " ".join(str(os_name or "").split()).strip()
    version = " ".join(str(os_version or "").split()).strip()
    raw = re.sub(r"^(?:operating system|system|name)\s*:\s*", "", raw, flags=re.I)
    source = " ".join(value for value in (raw, version) if value)
    lower = source.lower()

    def numbers(pattern):
        match = re.search(pattern, source, flags=re.I)
        return match.groups() if match else None

    if "freebsd" in lower or "pfsense" in lower:
        found = numbers(r"\b(\d+)(?:\.(\d+))?")
        if not found:
            return "FreeBSD"
        major, minor = found
        return f"FreeBSD {major}" if not minor or minor == "0" else f"FreeBSD {major}.{minor}"
    if "ubuntu" in lower:
        found = numbers(r"\b(\d+)(?:\.(\d+))?")
        return f"Ubuntu {found[0]}.{found[1]}" if found and found[1] else "Ubuntu"
    if "debian" in lower:
        found = numbers(r"\b(\d+)")
        return f"Debian {found[0]}" if found else "Debian"
    if raw.lower() in {"", "unknown", "none", "null"}:
        return "Unknown"
    if "windows" in lower:
        return raw
    return raw or "Unknown"


def normalize_os_detail(os_name, os_version=None):
    """Return a useful detail label without exposing kernel build metadata."""
    raw = " ".join(str(os_name or "").split()).strip()
    version = " ".join(str(os_version or "").split()).strip()
    source = " ".join(value for value in (raw, version) if value)
    lower = source.lower()
    if "freebsd" not in lower and "pfsense" not in lower:
        return raw or "Unknown"

    version_match = re.search(
        r"\b(?:freebsd\s+)?(\d+(?:\.\d+)?)(?:-(current|release)(?:-p\d+)?)?",
        source,
        flags=re.I,
    )
    if version_match:
        freebsd = f"FreeBSD {version_match.group(1)}"
        if version_match.group(2):
            freebsd += f"-{version_match.group(2).upper()}"
    else:
        return "pfSense" if "pfsense" in lower else "FreeBSD"
    return f"pfSense / {freebsd}" if "pfsense" in lower else freebsd
DEFAULT_CONFIG_FILE = Path("/etc/ultimate-updater/update.conf")
DEFAULT_INVENTORY_FILE = Path("/etc/ultimate-updater/targets.conf")
DEFAULT_INVENTORY_SCRIPT = Path("/etc/ultimate-updater/target-inventory.sh")
DEFAULT_TAG_FILTER = Path("/etc/ultimate-updater/tag-filter.sh")
DEFAULT_TARGET_SELECTION = Path("/etc/ultimate-updater/target-selection.json")
DEFAULT_EXTERNAL_SCRIPT = Path("/etc/ultimate-updater/external-apt.sh")
DEFAULT_CLUSTER_TARGET_SCRIPT = Path("/etc/ultimate-updater/cluster-target.sh")
DEFAULT_EXTERNAL_SETTINGS_SCRIPT = Path("/etc/ultimate-updater/external-settings.sh")
DEFAULT_ASSET_DIR = Path("/etc/ultimate-updater/web-ui/assets")
DEFAULT_CLI = Path("/usr/local/sbin/ultimate-updater")
DEFAULT_UPDATE_SCRIPT = Path("/etc/ultimate-updater/update.sh")
DEFAULT_JOB_RUNNER = Path("/etc/ultimate-updater/job-runner.sh")
DEFAULT_JOBS_DIR = Path("/var/lib/ultimate-updater/jobs")
DEFAULT_INTERACTIVE_RUNTIME_DIR = Path("/run/ultimate-updater/jobs")
VISIBLE_JOB_LIMIT = 20
DEFAULT_BACKUP_STATE_FILE = Path("/var/lib/ultimate-updater/external-backup-verification.json")
DEFAULT_AUTH_FILE = Path("/etc/ultimate-updater/web-auth.json")
DEFAULT_API_TOKEN_FILE = Path("/etc/ultimate-updater/api-tokens.json")
DEFAULT_ARCANE_CONFIG_FILE = Path("/etc/ultimate-updater/arcane.conf")
DEFAULT_INTERNAL_SSH_FILE = Path("/etc/ultimate-updater/internal-ssh.conf")
DEFAULT_SCHEDULER_FILE = Path("/etc/ultimate-updater/schedules.json")
DEFAULT_SCHEDULER_UNIT_DIR = Path("/etc/systemd/system")
DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_PROXMOX_CERT = Path("/etc/pve/local/pve-ssl.pem")
DEFAULT_PROXMOX_KEY = Path("/etc/pve/local/pve-ssl.key")
DEFAULT_PROXMOX_CUSTOM_CERT = Path("/etc/pve/local/pveproxy-ssl.pem")
DEFAULT_PROXMOX_CUSTOM_KEY = Path("/etc/pve/local/pveproxy-ssl.key")
WEB_UI_PUBLIC_ORIGIN_ENV = "WEB_UI_PUBLIC_ORIGIN"
WEB_UI_TRUSTED_PROXY_CIDRS_ENV = "WEB_UI_TRUSTED_PROXY_CIDRS"
WEB_UI_TRUSTED_AUTH_ENABLED_ENV = "WEB_UI_TRUSTED_AUTH_ENABLED"
WEB_UI_TRUSTED_AUTH_IDENTITY_HEADER_ENV = "WEB_UI_TRUSTED_AUTH_IDENTITY_HEADER"
WEB_UI_TRUSTED_AUTH_IDENTITIES_ENV = "WEB_UI_TRUSTED_AUTH_IDENTITIES"
WEB_UI_TRUSTED_AUTH_ASSERTION_FILE_ENV = "WEB_UI_TRUSTED_AUTH_ASSERTION_FILE"
WEB_UI_TRUSTED_AUTH_DEFAULT_IDENTITY_HEADER = "Remote-User"
WEB_UI_TRUSTED_AUTH_ASSERTION_HEADER = "X-UU-Gateway-Assertion"
TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
JOB_RE = re.compile(r"^ultimate-updater-(?:update|check|reboot|repair|arcane-update)-[A-Za-z0-9_.-]+$")
API_JOB_RE = JOB_RE
REPAIR_ACTIONS = {
    "full-repair": "Full APT/dpkg repair",
    "dpkg-configure": "Finish interrupted dpkg (dpkg --configure -a)",
    "apt-fix-broken": "Fix broken dependencies (apt-get -f install)",
    "clear-apt-locks": "Clear stale APT/dpkg locks (safe check)",
    "apt-refresh-clock": "Refresh APT lists (clock-skew safe)",
    "apt-clean": "Clean APT cache & autoremove",
}
HOST_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
REALM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
INTERNAL_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
SCHEDULER_ID_RE = re.compile(r"^[a-f0-9]{12}$")
SCHEDULER_NAME_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,80}$")
SCHEDULER_TIME_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
SCHEDULER_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
SCHEDULER_DAY_LABELS = dict(zip(SCHEDULER_DAYS, ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")))
SCHEDULER_TYPES = {"check-all", "check-selected", "update-all", "update-selected"}
SCHEDULER_LIFECYCLE_MODES = {"read_only", "normal"}
SCHEDULER_SCHEMA_VERSION = 2
SCHEDULER_TARGET_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,160}$")
SCHEDULER_LEGACY_DAYS = dict(zip(("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"), SCHEDULER_DAYS))
API_SCHEMA_VERSION = 1
API_STATUS_MAX_BYTES = 8 * 1024 * 1024
API_LOG_MAX_BYTES = 64 * 1024
API_ACTION_PERMISSIONS = frozenset({"check", "update", "reboot", "cancel"})
API_TARGET_ID_RE = re.compile(r"^(?:(?:host|guest):)?[A-Za-z0-9][A-Za-z0-9_.-]*$")


class ProxyConfigurationError(ValueError):
    """Raised when the opt-in reverse-proxy origin configuration is unsafe."""


class TrustedProxyAuthError(ProxyConfigurationError):
    """Raised when the opt-in trusted-proxy authentication is unsafe."""


PROXY_IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$")
PROXY_HEADER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
PROXY_ASSERTION_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{43,512}$")
PROXY_RESERVED_HEADERS = frozenset({
    "authorization", "cookie", "host", "origin", "forwarded", "x-forwarded-for",
    "x-forwarded-host", "x-forwarded-proto", "x-csrf-token",
})


def _valid_origin_hostname(hostname):
    if not isinstance(hostname, str) or not hostname or len(hostname) > 253:
        return False
    if ":" in hostname:
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            return False
        return True
    return bool(re.fullmatch(
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*",
        hostname,
    ))


def _parse_host_authority(value):
    if (not isinstance(value, str) or not value or value != value.strip() or len(value) > 255
            or any(ord(character) < 0x21 or ord(character) == 0x7f for character in value)
            or any(character in value for character in "/\\@?#,")):
        raise ProxyConfigurationError("proxy host is invalid")
    parsed = urlsplit(f"//{value}")
    if (parsed.netloc != value or parsed.username is not None or parsed.password is not None
            or parsed.path or parsed.query or parsed.fragment or not parsed.hostname):
        raise ProxyConfigurationError("proxy host is invalid")
    try:
        port = parsed.port
    except ValueError as error:
        raise ProxyConfigurationError("proxy host port is invalid") from error
    if port is not None and not 1 <= port <= 65535:
        raise ProxyConfigurationError("proxy host port is invalid")
    hostname = parsed.hostname.lower()
    if not _valid_origin_hostname(hostname):
        raise ProxyConfigurationError("proxy host is invalid")
    if ":" in hostname:
        authority = f"[{hostname}]"
    else:
        authority = hostname
    if port is not None:
        authority += f":{port}"
    return authority, hostname, port


def _origin_descriptor(value):
    if (not isinstance(value, str) or not value or value != value.strip() or len(value) > 255
            or any(ord(character) < 0x21 or ord(character) == 0x7f for character in value)):
        raise ProxyConfigurationError("public origin is invalid")
    parsed = urlsplit(value)
    scheme = parsed.scheme.lower()
    if (scheme not in {"http", "https"} or not parsed.netloc or parsed.path
            or parsed.query or parsed.fragment):
        raise ProxyConfigurationError("public origin must be an http(s) origin without a path")
    authority, hostname, port = _parse_host_authority(parsed.netloc)
    default_port = 443 if scheme == "https" else 80
    canonical_port = "" if port in (None, default_port) else f":{port}"
    canonical_host = f"[{hostname}]" if ":" in hostname else hostname
    return {
        "scheme": scheme,
        "authority": authority,
        "key": (scheme, hostname, port or default_port),
        "canonical": f"{scheme}://{canonical_host}{canonical_port}",
    }


def parse_public_origin(value):
    """Validate the explicit public browser origin, if configured."""
    if value is None or not str(value).strip():
        return None
    return _origin_descriptor(str(value).strip())["canonical"]


def parse_trusted_proxy_cidrs(value):
    """Parse explicit proxy source networks; hostnames are never accepted."""
    raw = "" if value is None else str(value).strip()
    if not raw:
        return ()
    if len(raw) > 4096:
        raise ProxyConfigurationError("trusted proxy configuration is too long")
    networks = []
    seen = set()
    for item in raw.split(","):
        item = item.strip()
        if not item:
            raise ProxyConfigurationError("trusted proxy configuration contains an empty entry")
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError as error:
            raise ProxyConfigurationError("trusted proxy entries must be IP addresses or CIDRs") from error
        if network.prefixlen == 0:
            raise ProxyConfigurationError("a wildcard trusted proxy network is not allowed")
        key = network.with_prefixlen
        if key in seen:
            raise ProxyConfigurationError("trusted proxy configuration contains a duplicate entry")
        seen.add(key)
        networks.append(network)
    return tuple(networks)


def load_proxy_configuration():
    public_origin = parse_public_origin(os.environ.get(WEB_UI_PUBLIC_ORIGIN_ENV, ""))
    trusted_proxies = parse_trusted_proxy_cidrs(os.environ.get(WEB_UI_TRUSTED_PROXY_CIDRS_ENV, ""))
    if public_origin and not trusted_proxies:
        raise ProxyConfigurationError(
            f"{WEB_UI_PUBLIC_ORIGIN_ENV} requires {WEB_UI_TRUSTED_PROXY_CIDRS_ENV}"
        )
    return public_origin, trusted_proxies


def _parse_strict_bool(value, name):
    normalized = "" if value is None else str(value).strip().lower()
    if normalized in {"", "false", "no", "off", "0"}:
        return False
    if normalized in {"true", "yes", "on", "1"}:
        return True
    raise TrustedProxyAuthError(f"{name} must be true or false")


def _read_gateway_assertion(path):
    """Read one protected gateway assertion without following a symlink."""
    if not isinstance(path, Path) or not path.is_absolute():
        raise TrustedProxyAuthError("trusted proxy assertion path must be absolute")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            metadata = os.fstat(descriptor)
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                    or stat.S_IMODE(metadata.st_mode) != 0o600
                    or metadata.st_size > 513):
                raise TrustedProxyAuthError("trusted proxy assertion file is not protected")
            raw = os.read(descriptor, 1024)
        finally:
            os.close(descriptor)
    except (OSError, TrustedProxyAuthError) as error:
        if isinstance(error, TrustedProxyAuthError):
            raise
        raise TrustedProxyAuthError("trusted proxy assertion file is unavailable") from error
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    try:
        value = raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise TrustedProxyAuthError("trusted proxy assertion is invalid") from error
    if (not PROXY_ASSERTION_RE.fullmatch(value) or len(set(value)) < 16):
        raise TrustedProxyAuthError("trusted proxy assertion is invalid")
    return value


def load_trusted_proxy_auth_configuration(trusted_proxies):
    """Load disabled-by-default gateway authentication configuration."""
    enabled = _parse_strict_bool(os.environ.get(WEB_UI_TRUSTED_AUTH_ENABLED_ENV),
                                 WEB_UI_TRUSTED_AUTH_ENABLED_ENV)
    if not enabled:
        return {"enabled": False}
    if not trusted_proxies:
        raise TrustedProxyAuthError(
            f"{WEB_UI_TRUSTED_AUTH_ENABLED_ENV} requires {WEB_UI_TRUSTED_PROXY_CIDRS_ENV}"
        )
    identity_header = os.environ.get(
        WEB_UI_TRUSTED_AUTH_IDENTITY_HEADER_ENV,
        WEB_UI_TRUSTED_AUTH_DEFAULT_IDENTITY_HEADER,
    ).strip()
    if (not PROXY_HEADER_RE.fullmatch(identity_header)
            or identity_header.lower() in PROXY_RESERVED_HEADERS):
        raise TrustedProxyAuthError("trusted proxy identity header is invalid")
    raw_identities = os.environ.get(WEB_UI_TRUSTED_AUTH_IDENTITIES_ENV, "")
    identities = raw_identities.split(",") if raw_identities else []
    if (not identities or any(not PROXY_IDENTITY_RE.fullmatch(item) for item in identities)
            or len(set(identities)) != len(identities)):
        raise TrustedProxyAuthError("trusted proxy identity allowlist is invalid")
    assertion_value = os.environ.get(WEB_UI_TRUSTED_AUTH_ASSERTION_FILE_ENV, "").strip()
    assertion_file = Path(assertion_value)
    if not assertion_value or not assertion_file.is_absolute() or assertion_file.is_symlink():
        raise TrustedProxyAuthError("trusted proxy assertion path is invalid")
    _read_gateway_assertion(assertion_file)
    return {
        "enabled": True,
        "identity_header": identity_header,
        "identities": frozenset(identities),
        "assertion_file": assertion_file,
        "assertion_header": WEB_UI_TRUSTED_AUTH_ASSERTION_HEADER,
    }


def scheduler_unit_name(schedule_id):
    if not SCHEDULER_ID_RE.fullmatch(schedule_id):
        raise ValueError("Invalid schedule ID")
    return f"ultimate-updater-schedule-{schedule_id}"


def scheduler_validate(payload, schedule_id=None):
    if not isinstance(payload, dict):
        raise ValueError("Schedule must be an object")
    name = payload.get("name")
    schedule_type = payload.get("type")
    requested_lifecycle_mode = payload.get("check_lifecycle_mode", "read_only")
    days = payload.get("days")
    month_days = payload.get("month_days", [])
    time_value = payload.get("time")
    legacy_frequency = payload.get("frequency")
    legacy_day = payload.get("day", "")
    enabled = payload.get("enabled", True)
    if not isinstance(name, str) or not SCHEDULER_NAME_RE.fullmatch(name) or name.strip() != name:
        raise ValueError("Name must be 1-80 characters without control characters")
    if schedule_type not in SCHEDULER_TYPES:
        raise ValueError("Unknown scheduler action")
    if requested_lifecycle_mode not in SCHEDULER_LIFECYCLE_MODES:
        raise ValueError("Unknown check lifecycle mode")
    if days is None:
        if legacy_frequency == "daily":
            days = list(SCHEDULER_DAYS)
        elif legacy_frequency == "weekly":
            day = SCHEDULER_LEGACY_DAYS.get(legacy_day, SCHEDULER_LEGACY_DAYS.get(str(legacy_day).title()))
            if day is None:
                raise ValueError("A valid legacy weekday is required")
            days = [day]
        else:
            raise ValueError("Days of week are required")
    if not isinstance(month_days, list):
        raise ValueError("Days of month must be a list")
    if any(isinstance(day, bool) or not isinstance(day, int) or not 1 <= day <= 31 for day in month_days):
        raise ValueError("Days of month must be whole numbers from 1 to 31")
    month_days = sorted(set(month_days))
    if not isinstance(days, list) or (not days and not month_days):
        raise ValueError("Select at least one day")
    if any(day not in SCHEDULER_DAYS for day in days) or len(set(days)) != len(days):
        raise ValueError("Days of week are invalid")
    days = [day for day in SCHEDULER_DAYS if day in days]
    if not isinstance(time_value, str) or not SCHEDULER_TIME_RE.fullmatch(time_value):
        raise ValueError("Time must use HH:MM")
    if not isinstance(enabled, bool):
        raise ValueError("Enabled must be boolean")
    targets = payload.get("targets", [])
    if not isinstance(targets, list) or any(not isinstance(target, str) for target in targets):
        raise ValueError("Targets must be a list without duplicates")
    if len(set(targets)) != len(targets):
        raise ValueError("Targets must be a list without duplicates")
    if any(not isinstance(target, str) or not SCHEDULER_TARGET_RE.fullmatch(target) for target in targets):
        raise ValueError("Target identifiers are invalid")
    if schedule_type.endswith("-selected") and not targets:
        raise ValueError("Select at least one target")
    normalized = {"name": name, "type": schedule_type, "days": days,
                  "month_days": month_days,
                  "time": time_value, "enabled": enabled, "targets": targets}
    if schedule_type.startswith("check-"):
        normalized["check_lifecycle_mode"] = requested_lifecycle_mode
    if schedule_id is not None:
        if not SCHEDULER_ID_RE.fullmatch(schedule_id):
            raise ValueError("Invalid schedule ID")
        normalized["id"] = schedule_id
    return normalized


def scheduler_calendar(schedule):
    hour, minute = schedule["time"].split(":")
    month_days = schedule.get("month_days") or []
    if month_days:
        day_expression = ",".join(f"{day:02d}" for day in month_days)
        return f"*-*-{day_expression} {hour}:{minute}:00"
    days = schedule["days"]
    day_expression = "*-*-*" if set(days) == set(SCHEDULER_DAYS) else ",".join(days) + " *-*-*"
    return f"{day_expression} {hour}:{minute}:00"


def scheduler_next_run_value(raw):
    """Convert systemd's realtime timer value into a local ISO timestamp.

    systemd versions differ here: some return the realtime value as
    microseconds since the epoch, while current systemd returns a localized
    human-readable timestamp even with ``--value``.  The API should expose
    one stable representation to the browser in both cases.
    """
    value = str(raw or "").strip()
    if not value or value.lower() in {"n/a", "-", "0"}:
        return None
    try:
        if value.isdigit():
            timestamp = int(value)
            if timestamp <= 0:
                return None
            return datetime.fromtimestamp(timestamp / 1_000_000).astimezone().isoformat()
    except (ValueError, OSError, OverflowError):
        return None

    # Example from systemd 255: ``Tue 2026-08-25 04:00:00 CEST``.
    match = re.search(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", value)
    if not match:
        return None
    try:
        parsed = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
        # Let the system timezone database resolve DST for the parsed date,
        # rather than attaching the offset that happens to be active now.
        return datetime.fromtimestamp(time.mktime(parsed.timetuple())).astimezone().isoformat()
    except (ValueError, OSError, OverflowError):
        return None


def scheduler_load(path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as source:
        data = json.load(source)
    if not isinstance(data, dict) or not isinstance(data.get("schedules"), list):
        raise ValueError("Scheduler data is invalid")
    if data.get("schema_version", 1) not in {1, SCHEDULER_SCHEMA_VERSION}:
        raise ValueError("Unsupported scheduler schema")
    schedules = []
    for item in data["schedules"]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError("Scheduler entry has no valid ID")
        schedule_id = item["id"]
        schedules.append(scheduler_validate(item, schedule_id))
    if len({item["id"] for item in schedules}) != len(schedules):
        raise ValueError("Duplicate scheduler ID")
    return schedules


def scheduler_save(path, schedules):
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = Path(f"{path}.bak")
    if path.exists():
        shutil.copy2(path, backup)
        os.chmod(backup, 0o600)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent), text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as target:
            json.dump({"schema_version": SCHEDULER_SCHEMA_VERSION, "schedules": schedules}, target, indent=2)
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def scheduler_execution_env(schedule):
    """Build the same execution context for timers and ``Run now``.

    Missing modes are deliberately read-only for backward compatibility.  A
    normal scheduled check must therefore be explicitly represented in the
    persisted schedule rather than inferred from an old unit file.
    """
    env = {"UU_NONINTERACTIVE": "true"}
    if schedule["type"].startswith("check-"):
        env["UU_SCHEDULED_CHECK"] = "true"
        if schedule.get("check_lifecycle_mode", "read_only") == "normal":
            env["UU_JOB_SOURCE"] = "scheduler"
        else:
            env["UU_JOB_SOURCE"] = "initial-inventory"
    else:
        env["UU_JOB_SOURCE"] = "scheduler"
    return env


def scheduler_unit_files(schedule, unit_dir, cli):
    unit = scheduler_unit_name(schedule["id"])
    service = unit_dir / f"{unit}.service"
    timer = unit_dir / f"{unit}.timer"
    action = schedule["type"]
    commands = scheduler_commands(schedule, cli)
    service_lines = ["[Unit]", f"Description=Ultimate Updater scheduled {action}", "", "[Service]",
                     "Type=oneshot"]
    service_lines.extend(f"Environment={key}={value}" for key, value in scheduler_execution_env(schedule).items())
    service_lines.extend(f"ExecStart={shlex.join(command)}" for command in commands)
    service_lines.append("")
    service_text = "\n".join(service_lines)
    unit_name = schedule["name"].replace("%", "%%")
    timer_text = "\n".join(("[Unit]", f"Description=Ultimate Updater schedule {unit_name}", "", "[Timer]",
                              f"OnCalendar={scheduler_calendar(schedule)}", "Persistent=false",
                              f"Unit={unit}.service", "", "[Install]", "WantedBy=timers.target", ""))
    return unit, service, timer, service_text, timer_text


def scheduler_cli_target(target):
    """Map the stable status identifier to the existing CLI target syntax."""
    if target.startswith("host:"):
        return target.removeprefix("host:")
    return target


def scheduler_commands(schedule, cli):
    """Build existing CLI invocations; selected schedules never become all."""
    if schedule["type"] == "check-all":
        return [[str(cli), "check"]]
    if schedule["type"] == "update-all":
        return [[str(cli), "update-all"]]
    command = "check" if schedule["type"] == "check-selected" else "update"
    return [[str(cli), command, scheduler_cli_target(target)] for target in schedule["targets"]]


def _atomic_scheduler_unit_write(path, content):
    """Replace one generated unit without changing its activation state."""
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent), text=True)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as target:
            target.write(content)
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def scheduler_migrate_units(scheduler_file, unit_dir, cli, reload_systemd=False):
    """Bring existing generated units in line with persisted schedule modes.

    Only units that already exist are rewritten.  This makes upgrades
    idempotent and avoids creating or enabling schedules as a side effect.
    ``reload_systemd`` is reserved for the installer; it reloads unit metadata
    but never starts, stops, enables, or disables a timer.
    """
    if not scheduler_file.exists():
        return []
    schedules = scheduler_load(scheduler_file)
    changed = []
    for schedule in schedules:
        _, service, timer, service_text, timer_text = scheduler_unit_files(schedule, unit_dir, cli)
        for path, content in ((service, service_text), (timer, timer_text)):
            if not path.exists():
                continue
            if path.read_text(encoding="utf-8") == content:
                continue
            _atomic_scheduler_unit_write(path, content)
            changed.append(path)
    if changed and reload_systemd:
        result = subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True, timeout=30, check=False)
        if result.returncode:
            raise RuntimeError("systemd daemon-reload failed")
    return changed


class TLSConfigurationError(RuntimeError):
    """Raised when explicitly requested WebUI TLS cannot be initialized."""


def _tls_mode():
    mode = os.environ.get("WEB_UI_HTTPS", "auto").strip().lower()
    if mode in {"1", "yes", "on", "true"}:
        return "required"
    if mode in {"0", "no", "off", "false"}:
        return "disabled"
    if mode == "auto":
        return mode
    raise TLSConfigurationError(
        "WEB_UI_HTTPS must be auto, true, or false (received: %s)" % mode
    )


def build_tls_context():
    """Return (SSL context, source, certificate path, fallback reason).

    Certificate files are referenced in place.  No private key is copied or
    permission-adjusted; the service already runs as root for the updater CLI.
    """
    mode = _tls_mode()
    if mode == "disabled":
        return None, "disabled", None, "HTTPS disabled by configuration"

    configured_cert = os.environ.get("WEB_UI_CERT_FILE", "").strip()
    configured_key = os.environ.get("WEB_UI_KEY_FILE", "").strip()
    custom_configured = bool(configured_cert or configured_key)
    if custom_configured:
        if not configured_cert or not configured_key:
            message = "WEB_UI_CERT_FILE and WEB_UI_KEY_FILE must be configured together"
            if mode == "required":
                raise TLSConfigurationError(message)
            raise TLSConfigurationError(message)
        candidates = [(Path(configured_cert), Path(configured_key), "custom")]
    else:
        # pveproxy prefers the custom pair when present and otherwise uses the
        # node certificate pair.  Use the same priority without copying files.
        candidates = [
            (DEFAULT_PROXMOX_CUSTOM_CERT, DEFAULT_PROXMOX_CUSTOM_KEY, "Proxmox custom"),
            (DEFAULT_PROXMOX_CERT, DEFAULT_PROXMOX_KEY, "Proxmox"),
        ]

    failures = []
    for cert_file, key_file, source in candidates:
        if not cert_file.is_file() or not key_file.is_file():
            failures.append(f"missing certificate/key pair: {cert_file} / {key_file}")
            continue
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        except (OSError, ssl.SSLError) as error:
            failures.append(f"could not load {cert_file}: {error}")
            continue
        return context, source, cert_file, ""

    reason = "; ".join(failures) or "no certificate/key pair configured"
    if mode == "required":
        raise TLSConfigurationError(f"HTTPS requested but unavailable: {reason}")
    if custom_configured:
        raise TLSConfigurationError(f"Configured WebUI HTTPS certificate is invalid: {reason}")
    return None, "HTTP fallback", None, reason

CONFIG_BOOLEAN_KEYS = {
    "CHECK_WITH_HOST", "CHECK_WITH_LXC", "CHECK_WITH_VM",
    "CHECK_RUNNING_CONTAINER", "CHECK_STOPPED_CONTAINER",
    "CHECK_RUNNING_VM", "CHECK_STOPPED_VM", "CHECK_PAUSED_VM",
    "WITH_HOST", "WITH_LXC", "WITH_VM", "RUNNING_CONTAINER",
    "STOPPED_CONTAINER", "RUNNING_VM", "STOPPED_VM",
    "REBOOT_IF_NEEDED", "WINDOWS_UPDATE_ENABLED", "EXIT_ON_ERROR", "DEBUG", "SNAPSHOT", "BACKUP",
    "BACKUP_LXC_MP", "EMAIL_DAILY_CHECK", "EMAIL_SINGLE_RUNS", "EMAIL_NO_UPDATES",
    "USE_INTERNAL_TARGET_SELECTION",
    "EMAIL_ONLY_SECURITY", "EMAIL_ONLY_ERROR", "VERSION_CHECK",
    "FREEBSD_UPDATES", "INCLUDE_PHASED_UPDATES", "VM_DIST_UPGRADE", "INCLUDE_FSTRIM", "APT_AUTO_REPAIR_DPKG",
    "FSTRIM_WITH_MOUNTPOINT", "INCLUDE_HELPER_SCRIPTS", "EXTRA_GLOBAL",
    "IN_HEADLESS_MODE", "PIHOLE", "IOBROKER", "PTERODACTYL", "OCTOPRINT",
    "DOCKER_COMPOSE", "UNIFI",
}
CONFIG_INTEGER_KEYS = {"SSH_PORT", "LXC_START_DELAY", "VM_START_DELAY", "KEEP_SNAPSHOTS"}
CONFIG_STRING_KEYS = {
    "ONLY_UPDATE_CHECK", "EXCLUDE_UPDATE_CHECK", "ONLY", "EXCLUDE",
    "BACKUP_MODE", "BACKUP_STORAGE",
    "EMAIL_USER", "EMAIL_SENDER", "EXE_FOR_INTERNET_CHECK",
    "URL_FOR_INTERNET_CHECK", "PACMAN_ENVIRONMENT", "COMPOSE_PATH",
}
CONFIG_ENUMS = {"BACKUP_MODE": {"stop", "suspend", "snapshot"}}
CONFIG_KEYS = CONFIG_BOOLEAN_KEYS | CONFIG_INTEGER_KEYS | CONFIG_STRING_KEYS

# Every schema key has an explicit audit classification.  Internal and
# deprecated keys are intentionally not part of CONFIG_KEYS and therefore
# cannot be written through the Web UI.
CONFIG_KEY_CATEGORIES = {
    "VERSION": "internal", "USED_BRANCH": "internal", "DEBUG": "visible",
    "LOG_FILE": "internal", "ERROR_LOG_FILE": "internal",
    "VERSION_CHECK": "advanced", "SSH_PORT": "advanced",
    "EXE_FOR_INTERNET_CHECK": "advanced", "URL_FOR_INTERNET_CHECK": "advanced",
    "LXC_START_DELAY": "advanced", "VM_START_DELAY": "advanced",
    "EMAIL_USER": "visible", "EMAIL_SENDER": "visible",
    "EMAIL_DAILY_CHECK": "visible", "EMAIL_SINGLE_RUNS": "visible", "EMAIL_NO_UPDATES": "visible",
    "USE_INTERNAL_TARGET_SELECTION": "visible",
    "EMAIL_ONLY_SECURITY": "visible", "EMAIL_ONLY_ERROR": "visible",
    "CHECK_WITH_HOST": "visible", "CHECK_WITH_LXC": "visible", "CHECK_WITH_VM": "visible",
    "CHECK_STOPPED_CONTAINER": "visible", "CHECK_RUNNING_CONTAINER": "visible",
    "CHECK_STOPPED_VM": "visible", "CHECK_PAUSED_VM": "visible", "CHECK_RUNNING_VM": "visible",
    "ONLY_UPDATE_CHECK": "visible", "EXCLUDE_UPDATE_CHECK": "visible",
    "WITH_HOST": "visible", "WITH_LXC": "visible", "WITH_VM": "visible",
    "STOPPED_CONTAINER": "visible", "RUNNING_CONTAINER": "visible",
    "STOPPED_VM": "visible", "RUNNING_VM": "visible",
    "ONLY": "visible", "EXCLUDE": "visible", "EXIT_ON_ERROR": "visible",
    "REBOOT_IF_NEEDED": "visible", "WINDOWS_UPDATE_ENABLED": "visible", "APT_AUTO_REPAIR_DPKG": "visible", "SNAPSHOT": "visible", "KEEP_SNAPSHOTS": "visible",
    "BACKUP": "visible", "BACKUP_LXC_MP": "visible", "BACKUP_MODE": "visible",
    "BACKUP_STORAGE": "visible",
    "FREEBSD_UPDATES": "advanced", "INCLUDE_PHASED_UPDATES": "advanced", "VM_DIST_UPGRADE": "advanced",
    "INCLUDE_FSTRIM": "advanced", "FSTRIM_WITH_MOUNTPOINT": "advanced",
    "PACMAN_ENVIRONMENT": "advanced", "INCLUDE_HELPER_SCRIPTS": "advanced",
    "EXTRA_GLOBAL": "advanced", "IN_HEADLESS_MODE": "advanced",
    "PIHOLE": "advanced", "IOBROKER": "advanced", "PTERODACTYL": "advanced",
    "OCTOPRINT": "advanced", "DOCKER_COMPOSE": "advanced", "UNIFI": "advanced",
    "COMPOSE_PATH": "advanced",
    "INCLUDE_KERNEL": "deprecated",
}
UI_ASSETS = {
    "/assets/ultimate-updater-header.png": ("ultimate-updater-header.png", "image/png"),
    "/assets/ultimate-updater-icon.png": ("ultimate-updater-icon.png", "image/png"),
    "/assets/favicon.png": ("favicon.png", "image/png"),
    "/assets/vendor/xterm/xterm.js": ("vendor/xterm/xterm.js", "text/javascript; charset=utf-8"),
    "/assets/vendor/xterm/xterm.css": ("vendor/xterm/xterm.css", "text/css; charset=utf-8"),
    "/assets/vendor/xterm/addon-fit.js": ("vendor/xterm/addon-fit.js", "text/javascript; charset=utf-8"),
}


PAGE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light"><link rel="icon" href="/assets/favicon.png" type="image/png"><script>(function(){try{var value=localStorage.getItem('ultimate-updater-theme');var theme=(value==='classic'||value==='modern'||value==='porkmox-light'||value==='porkmox')?value:'porkmox';document.documentElement.dataset.theme=theme;document.documentElement.style.colorScheme=theme==='porkmox-light'?'light':'dark'}catch(_error){document.documentElement.dataset.theme='porkmox';document.documentElement.style.colorScheme='dark'}})();</script><link rel="stylesheet" href="/assets/vendor/xterm/xterm.css"><script src="/assets/vendor/xterm/xterm.js"></script><script src="/assets/vendor/xterm/addon-fit.js"></script><title>PorkMox Updater</title>
  <style>
    :root { color-scheme:dark; --bg:#0b1020; --panel:#151d34e8; --strong:#19233f; --text:#edf3ff; --muted:#91a0bd; --line:#94a3b82e; --accent:#73a7ff; --good:#55d39a; --warn:#f7c66b; --security:#f0a83a; --bad:#ff7e8b; font-family:Inter,ui-sans-serif,system-ui,sans-serif; }
    * { box-sizing:border-box } .visually-hidden { position:absolute; width:1px; height:1px; padding:0; margin:-1px; overflow:hidden; clip:rect(0,0,0,0); white-space:nowrap; border:0 } body { margin:0; min-height:100vh; color:var(--text); background:radial-gradient(circle at top right,#1e3567 0,var(--bg) 42rem) }
    main { width:min(1180px,calc(100% - 32px)); margin:auto; padding:36px 0 54px } header { display:flex; justify-content:space-between; gap:20px; align-items:end; margin-bottom:26px }
    .eyebrow { color:var(--accent); font-size:.75rem; font-weight:750; letter-spacing:.16em; text-transform:uppercase } h1 { margin:6px 0 0; font-size:clamp(2rem,5vw,3.4rem); letter-spacing:-.05em; line-height:1 }
    .subtitle,.hint,.meta,footer { color:var(--muted) } .subtitle { margin:12px 0 0; max-width:650px } .meta { font-size:.82rem; text-align:right }
    .summary { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:26px } .metric,.notice,.details,.target-card,.jobs { border:1px solid var(--line); background:var(--panel); box-shadow:0 18px 50px #00000029 }
    .metric { border-radius:16px; padding:18px } .metric strong { display:block; font-size:1.8rem; letter-spacing:-.04em } .metric span { color:var(--muted); font-size:.82rem }
    .dashboard-kpis { grid-template-columns:repeat(6,minmax(0,1fr)); gap:8px; margin:16px 0 0; padding:9px; border:1px solid var(--line); border-radius:16px; background:#151d34aa; box-shadow:0 18px 50px #00000029 } .dashboard-kpis .metric { border-color:#94a3b82e; border-radius:10px; padding:13px 12px; background:#0b122433; box-shadow:none } .dashboard-kpis .metric strong { font-size:1.55rem }
    @media (max-width:1100px) { .dashboard-kpis { grid-template-columns:repeat(3,minmax(0,1fr)) } }
    .notice { border-radius:14px; padding:15px 18px; color:var(--warn); margin:12px 0 18px } .notice.error { color:var(--bad) }
    .section-title { display:flex; justify-content:space-between; align-items:baseline; margin:0 0 12px } h2 { font-size:1rem; margin:0 }
    .targets { display:grid; grid-template-columns:repeat(auto-fit,minmax(270px,1fr)); gap:14px } .target-card { border-radius:18px; padding:18px; transition:transform .16s,border-color .16s,background .16s }
    .target-card:hover,.target-card:focus-within { transform:translateY(-2px); border-color:var(--accent); background:var(--strong) } .target-top { display:flex; justify-content:space-between; gap:12px; align-items:start }
    .target-name { font-size:1.05rem; font-weight:720; overflow-wrap:anywhere } .target-id { color:var(--muted); font:.76rem ui-monospace,monospace; margin-top:4px; overflow-wrap:anywhere }
    .pill { border-radius:999px; padding:5px 9px; font-size:.7rem; font-weight:750; white-space:nowrap } .pill.good { color:var(--good); background:#55d39a1f } .pill.warn { color:var(--warn); background:#f7c66b1f } .pill.security-warn { color:var(--security); background:#d783222b; border-color:#d7832266 } .pill.bad { color:var(--bad); background:#ff7e8b1f } .pill.neutral { color:var(--muted); background:#aab7cf1f }
    .target-info,.detail-grid { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-top:20px } .target-info span,.detail-grid span { display:block; color:var(--muted); font-size:.72rem; margin-bottom:4px } strong { overflow-wrap:anywhere }
    .actions { display:flex; flex-wrap:wrap; gap:8px; margin-top:18px } button { border:1px solid var(--line); border-radius:9px; padding:9px 12px; color:var(--text); background:#ffffff0d; cursor:pointer; font:inherit; font-size:.82rem } button:hover:not(:disabled),button:focus-visible { border-color:var(--accent); outline:2px solid #73a7ff55 } button.primary { background:#73a7ff24; border-color:#73a7ff88 } button:disabled { cursor:not-allowed; opacity:.45 }
    .details,.jobs { border-radius:16px; padding:20px; margin-top:18px } .details h3 { margin:0 0 15px } .details-heading { display:flex; align-items:center; gap:12px; justify-content:space-between; padding:6px 2px 10px } .details-heading h3 { margin:0 } .details-close { padding:7px 10px; font-size:.72rem; color:var(--muted) } .detail-sections { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:16px } .detail-sections section { min-width:0; padding-top:12px; border-top:1px solid #94a3b815 } .detail-sections h4 { margin:0; font-size:.78rem; color:var(--accent) } .detail-sections .detail-grid { grid-template-columns:1fr; gap:10px; margin-top:10px } .reboot-detail-action { margin-top:8px } .reboot-detail-action .danger { border-color:#ed6b7a99; color:#ff9aaa; background:#ed6b7a14 } .reboot-detail-action .danger:hover,.reboot-detail-action .danger:focus-visible { color:#fff; border-color:#ff8798; background:#ed6b7a2b } .error-text { color:var(--bad); white-space:pre-wrap; overflow-wrap:anywhere } .error-text.good { color:var(--good) } .error-text.neutral { color:var(--muted) }
    .job { display:grid; grid-template-columns:1.6fr 1fr .9fr auto auto; gap:10px; align-items:center; padding:11px 0; border-bottom:1px solid var(--line); font-size:.82rem } .job:last-child { border-bottom:0 } .job code { overflow-wrap:anywhere } .job small,.job-meta { color:var(--muted) } .job-meta { grid-column:1 / -1; font-size:.7rem } .job-download { display:inline-flex; align-items:center; border:1px solid var(--line); border-radius:9px; padding:5px 9px; color:var(--muted); background:#ffffff0d; font-size:.7rem; text-decoration:none; white-space:nowrap } .job-download:hover,.job-download:focus-visible { border-color:var(--accent); color:var(--text); outline:2px solid #73a7ff55 } .log { max-height:220px; overflow:auto; white-space:pre-wrap; background:#00000045; border-radius:8px; padding:12px; margin-top:12px; color:#cbd5e1; font: .75rem ui-monospace,monospace } .log-actions { display:flex; justify-content:flex-end; align-items:center; gap:8px; margin:10px 0 0; flex-wrap:wrap } .log-actions + .log { margin-top:8px } .log-latest { padding:5px 9px; font-size:.7rem }
    .interactive-terminal-panel { position:fixed; inset:0; z-index:30; display:grid; place-items:center; min-width:0; min-height:0; padding:clamp(12px,3vw,34px); overflow:hidden; background:#030712cc; } .interactive-terminal-panel[hidden] { display:none } .interactive-terminal-dialog { width:min(1180px,100%); height:min(90vh,900px); max-height:100%; min-width:0; min-height:0; display:flex; flex-direction:column; padding:20px; border:1px solid #159cf055; border-radius:16px; background:linear-gradient(145deg,#07182bf5,#061323f5); box-shadow:0 24px 90px #000c; } .interactive-terminal-dialog .section-title { min-width:0; } .interactive-terminal-dialog .section-title > div:first-child { min-width:0; overflow:hidden; } .interactive-terminal-dialog h2,.interactive-terminal-title { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; } .interactive-terminal { flex:1 1 auto; min-width:0; min-height:0; overflow:hidden; padding:10px; border:1px solid #159cf055; border-radius:9px; background:#050914; } .interactive-terminal .xterm { width:100%; height:100%; min-width:0; } .interactive-terminal-actions { display:flex; align-items:center; justify-content:flex-end; gap:8px; flex-wrap:wrap; margin-top:12px } .interactive-terminal .xterm-viewport { overflow-y:auto !important; }
    .empty { border:1px dashed var(--line); border-radius:16px; padding:30px; text-align:center; color:var(--muted) } .node-scope-help { margin:8px 0 0; color:var(--muted); font-size:.74rem } footer { font-size:.75rem; margin-top:28px }
    @media (max-width:720px) { main { width:calc(100% - 22px); padding-top:25px } header { display:block } .meta { text-align:left; margin-top:15px } .summary { grid-template-columns:repeat(2,1fr) } .dashboard-kpis { gap:6px; padding:7px } .dashboard-kpis .metric { padding:11px 9px } .job { grid-template-columns:1fr 1fr } .job > button { grid-column:span 2; width:100%; text-align:center } }
    .app-main { width:min(1600px,100%); margin:0 auto; padding:34px clamp(18px,4vw,52px) 54px } .app-header { display:flex; justify-content:space-between; gap:20px; align-items:end; margin-bottom:26px } .systems-panel { padding:22px; border:1px solid var(--line); border-radius:18px; background:#151d34aa; box-shadow:0 18px 50px #00000029 } .view-note { color:var(--muted); font-size:.75rem } .node-group,.external-group { margin-top:18px; border:1px solid var(--line); border-radius:14px; overflow:hidden; background:#0e162b99 } .node-group:not(.open) { min-height:98px } .group-header { display:flex; align-items:center; justify-content:space-between; gap:12px; min-height:96px; padding:15px 16px; cursor:pointer } .group-header:hover { background:#73a7ff0d } .group-toggle { display:grid; place-items:center; flex:0 0 auto; width:38px; height:38px; padding:0; border:1px solid var(--line); border-radius:10px; color:var(--accent); background:#73a7ff0d } .group-toggle:hover { background:#73a7ff22 } .group-title { display:flex; align-items:center; gap:10px; flex:1; min-width:0 } .group-title strong { display:block; font-size:1rem; overflow-wrap:anywhere } .group-title small { display:block; color:var(--muted); font-size:.72rem; margin-top:4px } .group-summary { display:flex; align-items:center; gap:12px; color:var(--muted); font-size:.75rem; white-space:nowrap } .chevron { display:block; color:var(--accent); font-size:1.35rem; line-height:1; transition:transform .16s ease } .node-group.open .chevron,.external-group.open .chevron { transform:rotate(90deg) } .group-body { display:none; padding:0 12px 12px } .node-group.open .group-body,.external-group.open .group-body { display:block } .guest-list { display:grid; gap:6px } .target-row { display:grid; grid-template-columns:minmax(150px,1.5fr) .7fr .65fr .65fr .7fr .9fr auto; align-items:center; gap:10px; padding:10px 12px; border-top:1px solid #94a3a815; font-size:.78rem } .target-row:hover { background:#73a7ff0b } .target-row .target-name { font-size:.82rem } .target-row .target-id { margin-top:2px } .row-muted { color:var(--muted); font-size:.72rem } .row-actions { display:flex; justify-content:flex-end; gap:6px } .row-actions button { padding:7px 9px; font-size:.72rem } .target-card { min-height:205px; display:flex; flex-direction:column } .target-card .actions { margin-top:auto } .target-card .target-info { margin-top:15px } .external-group { grid-column:1 / -1; margin-top:20px } .external-group .group-body { padding-top:2px } .job-toggle { display:flex; align-items:center; gap:10px; border:0; padding:0; background:transparent; color:var(--text); font-weight:700; font-size:1rem } .job-count { color:var(--muted); font-size:.74rem; font-weight:500 } .jobs.collapsed .job-list { display:none } .job-list { margin-top:12px } .job-summary { color:var(--muted); font-size:.75rem } .detail-grid { grid-template-columns:repeat(3,1fr) } .windows-history-table-wrap { overflow-x:auto; margin-top:10px } .windows-history { width:100%; min-width:620px; border-collapse:collapse; font-size:.72rem } .windows-history th,.windows-history td { padding:8px; text-align:left; vertical-align:top; border-top:1px solid #94a3b815 } .windows-history th { color:var(--muted); font-weight:600 } .windows-history-empty { color:var(--muted); font-size:.75rem }
    @media (max-width:900px) { .target-row { grid-template-columns:minmax(140px,1.4fr) .8fr .8fr auto; } .target-row .row-os { display:none } }
    @media (max-width:620px) { .app-main { padding:24px 11px 38px } .app-header { display:block } .meta { text-align:left; margin-top:13px } .systems-panel { padding:13px } .section-title { align-items:flex-start } .view-note { display:none } .group-summary { gap:6px; font-size:.68rem } .target-row { grid-template-columns:1fr auto; gap:5px 8px; padding:11px 8px } .target-row > :nth-child(2),.target-row > :nth-child(3),.target-row > :nth-child(4) { display:none } .row-actions { grid-column:2; grid-row:1 / span 2 } .row-actions button { min-height:38px } .detail-grid { grid-template-columns:1fr 1fr } }
    .brand-lockup { display:flex; align-items:flex-start; gap:16px; min-width:0 } .brand-logo { display:none } .brand-header-art { display:block; width:min(300px,70vw); height:auto; flex:0 0 auto; filter:drop-shadow(0 6px 14px #0005) } .brand-copy { min-width:0; padding-top:7px } .management-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:18px; margin-top:18px } .management-panel { border:1px solid var(--line); border-radius:16px; padding:20px; background:var(--panel); box-shadow:0 18px 50px #00000029 } .management-panel h2 { margin:0 } .management-panel .section-title { margin-bottom:16px } .management-form { display:none; gap:14px; grid-template-columns:1fr; margin-top:14px } .management-form.open { display:grid } .management-form label { color:var(--muted); font-size:.75rem } .management-form input,.management-form select { display:block; width:100%; margin-top:5px; border:1px solid var(--line); border-radius:8px; padding:9px 10px; color:var(--text); background:#0b1224; font:inherit } .management-form .form-wide { grid-column:1/-1 } .management-form .form-actions { display:flex; gap:8px; grid-column:1/-1 } .managed-target { display:flex; justify-content:space-between; align-items:center; gap:10px; padding:10px 0; border-top:1px solid #94a3b815; font-size:.8rem } .managed-target:first-child { border-top:0 } .managed-target small { color:var(--muted); display:block; margin-top:3px } .managed-actions { display:flex; flex-wrap:wrap; gap:6px; justify-content:flex-end } .managed-actions button { padding:7px 9px; font-size:.72rem } .settings-group { border-top:1px solid var(--line); padding-top:15px; margin-top:15px } .settings-group:first-child { border-top:0; padding-top:0; margin-top:0 } .settings-group h3 { margin:0; font-size:.88rem } .settings-group p { color:var(--muted); font-size:.72rem; margin:5px 0 11px } .config-fields { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:8px 18px } .config-field { display:grid; grid-template-columns:auto 1fr; align-items:center; gap:8px; min-width:0; color:var(--muted); font-size:.78rem } .config-field input[type=checkbox] { grid-column:1; accent-color:var(--accent); width:17px; height:17px } .config-field input[type=text],.config-field input[type=number] { grid-column:2; min-width:0; border:1px solid var(--line); border-radius:8px; padding:8px; color:var(--text); background:#0b1224; font:inherit } .config-field input[type=text] { width:100% } .config-field .field-label { grid-column:1 / -1; grid-row:1; padding-left:25px } .config-field input[type=checkbox] + .field-label { grid-column:2; padding-left:0 } .config-field .field-unit { grid-column:2; color:var(--muted); font-size:.7rem; margin-top:-5px } .config-actions { display:flex; gap:8px; margin-top:18px; padding-top:14px; border-top:1px solid var(--line) } .management-message { color:var(--muted); font-size:.76rem; min-height:1.2em; margin-top:10px } .management-message.error { color:var(--bad) } .modal-backdrop { position:fixed; inset:0; z-index:5; display:none; place-items:center; padding:18px; background:#030712aa } .modal-backdrop.open { display:grid } .modal { width:min(520px,100%); border:1px solid var(--line); border-radius:16px; padding:20px; background:#151d34; box-shadow:0 24px 80px #0008 } .modal h3 { margin:0 0 15px } .modal .form-actions { display:flex; gap:8px; margin-top:14px } .modal-close { margin-left:auto } .login-branding { display:block; width:min(250px,100%); height:auto; margin:0 auto 16px; filter:drop-shadow(0 6px 14px #0005) } .login-account-hint { color:var(--muted); font-size:.76rem; margin:9px 0 0 }
    @media (max-width:760px) { .management-grid { grid-template-columns:1fr } .config-fields,.management-form { grid-template-columns:1fr } .management-form .form-wide { grid-column:auto } .management-form .form-actions { grid-column:auto } .managed-target { align-items:flex-start; flex-direction:column } .managed-actions { justify-content:flex-start } .login-branding { width:min(220px,100%) } }
    .auth-loading { text-align:center; color:var(--muted) } .auth-loading .login-branding { margin-bottom:8px } .management-message.success { color:var(--good) } .login-progress { display:flex; align-items:center; justify-content:center; gap:8px; min-height:1.2em; margin-top:10px; color:var(--muted); font-size:.76rem; visibility:hidden } .login-form.is-loading .login-progress { visibility:visible } .login-spinner { width:13px; height:13px; border:2px solid #91a0bd55; border-top-color:var(--accent); border-radius:50%; animation:login-spin .8s linear infinite } @keyframes login-spin { to { transform:rotate(360deg) } } .login-form.is-loading input { cursor:wait }
    .modal label { display:block; margin-top:12px; color:var(--muted); font-size:.78rem } .modal label input,.modal label select { display:block; width:100%; height:40px; margin-top:5px; border:1px solid var(--line); border-radius:8px; padding:9px 10px; color:var(--text); background-color:#0b1224; font:inherit; color-scheme:dark } .modal label select { appearance:none; -webkit-appearance:none; padding-right:36px; background-image:linear-gradient(45deg,transparent 50%,var(--muted) 50%),linear-gradient(135deg,var(--muted) 50%,transparent 50%); background-position:calc(100% - 16px) 17px,calc(100% - 11px) 17px; background-size:5px 5px,5px 5px; background-repeat:no-repeat } .modal label input:focus,.modal label select:focus { outline:2px solid #8bb9ff; outline-offset:1px; border-color:var(--accent); box-shadow:0 0 0 3px #73a7ff22 }
    .config-fields { grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px 18px } .config-field { grid-template-columns:minmax(0,1fr) auto; gap:7px 8px } .config-field input[type=checkbox] { grid-column:1; grid-row:1; justify-self:start } .config-field input[type=text],.config-field input[type=number] { grid-column:1 / -1; grid-row:2; width:100% } .config-field .field-label { grid-column:1 / -1; grid-row:1; min-width:0; padding-left:0 } .config-field input[type=checkbox] + .field-label { grid-column:2; justify-self:start } .config-field .field-unit { grid-column:1 / -1; grid-row:3; margin-top:-3px } .settings-group .settings-subtitle { color:var(--muted); font-size:.7rem; margin:13px 0 7px; letter-spacing:.04em; text-transform:uppercase }
    .node-grid { display:grid; grid-column:1/-1; width:100%; min-width:0; grid-template-columns:repeat(3,minmax(0,1fr)); gap:14px; justify-content:stretch } .node-grid > .node-group { width:100%; min-width:0 } .node-group { margin-top:0; min-height:0 !important } .node-group .group-header,.external-group .group-header { display:grid; grid-template-columns:42px minmax(0,1fr) auto; min-height:98px } .node-group .group-title small,.external-group .group-title small { white-space:nowrap } .node-group .group-summary { display:grid; grid-template-columns:auto auto; grid-template-rows:auto auto; gap:4px 8px; align-items:center } .node-group .group-summary .node-details { grid-column:1/-1; justify-self:end } .guest-panel { grid-column:1/-1; width:100%; min-width:0; margin-top:0; border:1px solid var(--line); border-radius:14px; overflow:hidden; background:#0e162b99 } .guest-panel-title { padding:13px 16px; color:var(--text); font-size:.78rem; font-weight:750; border-bottom:1px solid var(--line); background:#151d34aa } .guest-panel .guest-list { padding:0 12px 12px }
    @media (max-width:1180px) { .node-grid { grid-template-columns:repeat(2,minmax(280px,1fr)) } }
    .node-group .group-toggle,.external-group .group-toggle { border-color:transparent; background:transparent; border-radius:50%; width:32px; height:32px; color:var(--muted); transform:scale(1); outline:none; user-select:none; caret-color:transparent; -webkit-tap-highlight-color:transparent; transition:transform .17s cubic-bezier(.2,.8,.2,1),background-color .17s ease,color .17s ease,box-shadow .17s ease } .node-group .group-toggle:hover,.external-group .group-toggle:hover { background:#73a7ff18; color:var(--text); transform:scale(1.04); box-shadow:0 0 0 4px #73a7ff0d,0 4px 12px #0003 } .node-group .group-toggle:focus-visible,.external-group .group-toggle:focus-visible { outline:2px solid #8bb9ff; outline-offset:3px; box-shadow:0 0 0 4px #73a7ff22 } .chevron { width:10px; height:10px; border-right:2px solid currentColor; border-bottom:2px solid currentColor; transform:rotate(-45deg); transition:transform .17s cubic-bezier(.2,.8,.2,1),color .17s ease } .node-group.open .chevron,.external-group.open .chevron { transform:rotate(45deg); color:var(--accent) } .node-group .group-summary .node-details { background:transparent; color:var(--muted); padding:7px 10px; font-size:.72rem } .node-group .group-summary .node-action { padding:7px 9px; font-size:.7rem } .node-group .group-summary .node-update { background:#73a7ff1c; border-color:#73a7ff66 }
    .target-row { grid-template-columns:minmax(200px,1.4fr) .8fr .75fr .75fr minmax(180px,1.1fr) auto; min-width:720px } .guest-panel .guest-list { overflow-x:auto } .target-row > div { min-width:0 } .target-row .row-os strong,.target-row .row-muted { overflow-wrap:anywhere }
    .target-field { display:flex; flex-direction:column; gap:3px; min-width:0 } .target-label { color:var(--muted); font-size:.68rem; line-height:1.15; font-weight:650 } .target-field strong { font-size:.78rem; font-weight:400 } .target-status { justify-content:center } .target-status .pill { align-self:flex-start } .reboot-required { color:var(--warn) } .reboot-required-badge { display:inline-flex; align-items:center; border:1px solid #f7c66b66; border-radius:999px; padding:3px 7px; color:var(--warn); background:#f7c66b14; font-size:.68rem; font-weight:700; white-space:nowrap } .row-last-check strong { white-space:normal } .management-grid.config-open { grid-template-columns:1fr } #managed-targets > .empty { padding:18px; border-radius:10px; font-size:.78rem }
    .node-group .group-title strong { white-space:nowrap; overflow-wrap:normal }
    @media (max-width:620px) { .brand-lockup { gap:11px } .brand-header-art { width:min(260px,82vw) } .brand-copy { padding-top:0 } .subtitle { margin-top:9px; font-size:.82rem } .node-grid { grid-template-columns:1fr } .node-group .group-header { display:grid; grid-template-columns:42px minmax(0,1fr); gap:8px 10px; min-height:98px } .node-group .group-toggle { grid-column:1; grid-row:1 / span 2 } .node-group .group-title { grid-column:2; grid-row:1 } .node-group .group-summary { grid-column:2; grid-row:2; width:100%; justify-content:space-between; white-space:normal } .node-group .group-summary .node-details { margin-left:auto } .guest-panel { margin-top:0 } .guest-panel .guest-list { padding:0 8px 8px } .target-row { min-width:0; grid-template-columns:1fr auto; } .target-row .target-status { grid-column:1/-1; display:block } .target-row .target-field { display:grid; grid-template-columns:minmax(80px,.65fr) minmax(0,1.35fr); align-items:baseline; gap:8px; } .target-row .target-field .target-label { margin:0 } .target-row .row-os,.target-row .row-last-check { grid-column:1/-1; display:grid; grid-template-columns:minmax(80px,.65fr) minmax(0,1.35fr); align-items:baseline; gap:8px; } .target-row .row-actions { grid-column:1/-1; justify-content:flex-start; } .detail-sections { grid-template-columns:1fr; gap:12px } .details { padding:14px } }
    .settings-group { padding-top:10px; margin-top:10px } .settings-group h3 { font-size:.82rem } .settings-group p { margin:3px 0 7px; font-size:.68rem } .config-fields { gap:4px 16px } .settings-columns { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1fr); gap:18px; align-items:start } .settings-column { display:grid; gap:4px; align-content:start } .config-field.boolean-field { display:flex; align-items:center; gap:8px; min-height:28px; padding:2px 0; border:0; border-radius:0; background:transparent } .config-field.boolean-field input[type=checkbox] { flex:0 0 auto; width:16px; height:16px; margin:0; accent-color:var(--accent) } .config-field.boolean-field .field-label { padding:0; min-width:0; cursor:pointer } .config-field:not(.boolean-field):not(.numeric-field) { display:grid; grid-template-columns:minmax(120px,.8fr) minmax(0,1.2fr); align-items:center; gap:5px 10px } .config-field:not(.boolean-field):not(.numeric-field) .field-label { grid-column:1; grid-row:1; padding:0 } .config-field:not(.boolean-field):not(.numeric-field) input[type=text],.config-field:not(.boolean-field):not(.numeric-field) input[type=number] { grid-column:2; grid-row:1; min-width:0; width:100%; padding:6px 8px } .config-field:not(.boolean-field):not(.numeric-field) .field-unit { grid-column:2; grid-row:2; margin:-3px 0 0; font-size:.66rem } .config-field:not(.boolean-field).numeric-field { display:grid; grid-template-columns:minmax(120px,.8fr) auto auto; align-items:center; gap:5px 8px } .config-field:not(.boolean-field).numeric-field .field-label { grid-column:1; grid-row:1; padding:0 } .config-field:not(.boolean-field).numeric-field input[type=number] { grid-column:2; grid-row:1; width:76px; min-width:0; padding:6px 8px } .config-field:not(.boolean-field).numeric-field .field-unit { grid-column:3; grid-row:1; margin:0; white-space:nowrap; font-size:.66rem } .settings-group .settings-subtitle { display:none } .config-actions { position:sticky; bottom:0; z-index:1; margin-top:13px; padding:10px 0 2px; background:linear-gradient(var(--panel),var(--panel)); }
    #settings-page:not([hidden]) { display:flex; flex-direction:column } #settings-page .settings-config-intro { order:1; margin:0 } #settings-page .settings-management-title,#settings-page .connection-management-grid { order:2 } #settings-page .settings-grid { order:3; grid-template-columns:1fr } #settings-page .settings-config-area { min-width:0; margin-top:0 } #settings-page #config-form.management-form.open { grid-template-columns:repeat(2,minmax(0,1fr)); align-items:start } #settings-page #config-form .settings-group { min-width:0; margin:0; padding:15px; border:1px solid #94a3b82e; border-radius:12px; background:#0e162b66 } #settings-page #config-form .settings-group-wide,#settings-page #config-form .config-actions { grid-column:1 / -1 } #settings-page .connection-management-grid { grid-template-columns:repeat(2,minmax(0,1fr)); margin-top:0 } #settings-page .connection-management-grid > .internal-ssh-view { grid-column:1 / -1; margin-top:0 } #settings-page .internal-ssh-view .settings-group { margin-top:10px; padding:12px; border:1px solid #94a3b82e; border-radius:10px; background:#0e162b66 } #settings-page .internal-ssh-view .managed-target { padding:7px 0 }
    @media (max-width:760px) { .config-fields,.settings-columns { grid-template-columns:1fr } #settings-page #config-form.management-form.open { grid-template-columns:1fr } #settings-page #config-form .settings-group-wide,#settings-page #config-form .config-actions { grid-column:auto } #settings-page .connection-management-grid { grid-template-columns:1fr } #settings-page .connection-management-grid > .internal-ssh-view { grid-column:auto } .config-field:not(.boolean-field):not(.numeric-field) { grid-template-columns:minmax(105px,.75fr) minmax(0,1.25fr) } .config-field:not(.boolean-field).numeric-field { grid-template-columns:minmax(105px,.75fr) auto auto } .config-actions { position:static } }
    .filter-preview { margin-top:12px; padding:12px 14px; border:1px solid #73a7ff45; border-radius:12px; background:#73a7ff0b } .filter-preview-toggle { display:flex; align-items:center; gap:9px; width:100%; padding:0; border:0; background:transparent; color:var(--text); font-size:.84rem; font-weight:700; text-align:left; user-select:none; caret-color:transparent; outline:none } .filter-preview-toggle:hover { color:var(--accent) } .filter-preview-toggle:focus-visible { outline:2px solid #8bb9ff; outline-offset:3px } .filter-preview-chevron { display:grid; place-items:center; flex:0 0 28px; width:28px; height:28px; border-radius:8px; color:var(--muted); background:transparent; transform:scale(1); transition:transform .17s cubic-bezier(.2,.8,.2,1),background-color .17s ease,color .17s ease,box-shadow .17s ease } .filter-preview-chevron::after { content:""; width:8px; height:8px; border-right:2px solid currentColor; border-bottom:2px solid currentColor; transform:rotate(-45deg); transition:transform .17s cubic-bezier(.2,.8,.2,1) } .filter-preview-toggle:hover .filter-preview-chevron { color:var(--text); background:#73a7ff18; transform:scale(1.04); box-shadow:0 0 0 4px #73a7ff0d } .filter-preview.open .filter-preview-chevron { color:var(--accent) } .filter-preview.open .filter-preview-chevron::after { transform:rotate(45deg) } .filter-preview-details { display:none; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px 24px; padding:12px 0 2px; border-top:1px solid #94a3b815; margin-top:10px } .filter-preview.open .filter-preview-details { display:grid } .filter-preview-details h4 { margin:0 0 5px; color:var(--muted); font-size:.68rem; font-weight:700; text-transform:uppercase; letter-spacing:.04em } .filter-preview-list { display:grid; gap:4px; color:var(--text); font-size:.75rem } .filter-preview-list div { overflow-wrap:anywhere } .filter-preview-list .excluded { color:var(--muted) } .filter-preview-list .unknown { color:var(--warn) } .filter-preview-note { color:var(--muted); font-size:.68rem; margin-top:6px }
    .config-actions { position:static; background:transparent; } .section-title h2 .help-control { margin-left:6px; vertical-align:middle; } .config-field .field-label { display:inline-flex; align-items:center; gap:6px; }
    .heading-with-help { display:inline-flex; align-items:center; gap:8px; min-width:0 } .help-control { position:relative; display:inline-flex; flex:0 0 auto } .help-trigger { display:grid; place-items:center; width:22px; height:22px; padding:0; border:1px solid #73a7ff66; border-radius:50%; color:var(--accent); background:#73a7ff0b; font:700 .72rem/1 inherit; user-select:none; caret-color:transparent; outline:none; cursor:help; transition:background-color .16s ease,color .16s ease,box-shadow .16s ease,transform .16s ease } .help-trigger:hover,.help-control.open .help-trigger { color:var(--text); background:#73a7ff22; box-shadow:0 0 0 4px #73a7ff0d; transform:scale(1.04) } .help-trigger:focus-visible { outline:2px solid #8bb9ff; outline-offset:3px } .help-popover { position:absolute; z-index:4; top:calc(100% + 8px); left:0; display:none; width:min(360px,calc(100vw - 42px)); padding:12px 14px; border:1px solid var(--line); border-radius:11px; color:var(--text); background:#151d34; box-shadow:0 16px 40px #0007; font-size:.74rem; font-weight:400; line-height:1.45; text-align:left } .help-control:hover .help-popover,.help-control.open .help-popover { display:block } .help-popover p { margin:0 } .help-popover p + p { margin-top:8px } .help-control.open .help-popover { animation:help-popover-in .14s ease-out } @keyframes help-popover-in { from { opacity:0; transform:translateY(-3px) } to { opacity:1; transform:translateY(0) } } .settings-heading { display:flex; align-items:center; gap:8px } .settings-heading h3 { margin:0 } .config-field select { grid-column:2; min-width:0; width:100%; border:1px solid var(--line); border-radius:8px; padding:6px 8px; color:var(--text); background:#0b1224; font:inherit }
    .filter-scopes { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:14px 18px } .filter-scope { min-width:0; padding:10px 12px; border:1px solid #94a3b81f; border-radius:10px; background:#0b122433 } .filter-scope h4 { margin:0 0 8px; color:var(--accent); font-size:.72rem; letter-spacing:.04em; text-transform:uppercase } .filter-scope .config-fields { grid-template-columns:1fr; gap:8px } .filter-scope .config-field:not(.boolean-field) { grid-template-columns:minmax(105px,.75fr) minmax(0,1.25fr) } .filter-scope .filter-preview { margin-top:10px }
    .check-update-matrix { display:grid; grid-template-columns:minmax(0,1fr) 58px 58px; border:1px solid #94a3b81f; border-radius:10px; overflow:hidden; background:#0b122433 } .matrix-row { display:contents } .matrix-label,.matrix-cell { min-width:0; padding:7px 8px; border-bottom:1px solid #94a3b815 } .matrix-label { color:var(--text); font-size:.76rem; overflow-wrap:anywhere } .matrix-cell { display:grid; place-items:center; justify-items:center } .matrix-head { color:var(--muted); font-size:.68rem; font-weight:700; text-align:center; justify-items:center } .matrix-row:last-child > * { border-bottom:0 } .matrix-control { width:fit-content; margin:0; justify-self:center; color:var(--muted) } .matrix-control .field-label { position:absolute; width:1px; height:1px; overflow:hidden; clip:rect(0,0,0,0); white-space:nowrap } .matrix-control input[type=checkbox] { margin:0 } .matrix-empty { justify-self:center; color:var(--muted); font-size:.8rem } .matrix-extras { display:grid; grid-template-columns:minmax(0,1fr) auto; align-items:center; gap:8px 24px; margin-top:10px } .matrix-extra-row { display:flex; justify-self:start; align-items:center; gap:8px; min-width:0; color:var(--muted); font-size:.78rem } .delay-label { flex:0 0 auto; white-space:nowrap } .delay-control { display:inline-flex; flex:0 0 auto; align-items:center; gap:5px } .delay-control input[type=number] { width:76px; min-width:0; padding:6px 8px; border:1px solid var(--line); border-radius:8px; color:var(--text); background:#0b1224; font:inherit } .delay-control .field-unit { white-space:nowrap; color:var(--muted); font-size:.7rem } .matrix-extras > .boolean-field { width:fit-content; justify-self:end; max-width:100% }
    @media (max-width:760px) { .check-update-matrix { grid-template-columns:minmax(0,1fr) 54px 54px } .matrix-extras { grid-template-columns:1fr; gap:6px } .matrix-extras > .boolean-field { justify-self:start } .matrix-extra-row { flex-wrap:wrap } }
    .node-group .group-header { display:grid; grid-template-columns:32px minmax(0,1fr); grid-template-rows:auto auto; align-items:center; gap:7px 10px; min-height:0 } .node-group .group-toggle { grid-column:1; grid-row:1 / span 2 } .node-group .group-title { grid-column:2; grid-row:1; min-width:0; align-self:end } .node-group .group-title strong { white-space:normal; overflow-wrap:anywhere } .node-group .group-title small { white-space:normal; overflow-wrap:anywhere } .node-group .group-summary { grid-column:2; grid-row:2; display:flex; flex-wrap:wrap; justify-content:flex-start; gap:6px; min-width:0; white-space:normal } .node-group .group-summary .node-details { margin-left:0; justify-self:auto } .node-group .group-summary .node-action { min-width:0 } .config-field.boolean-field { width:fit-content; max-width:100%; justify-self:start; cursor:pointer } .config-field.boolean-field:hover { color:var(--text) } .check-update-matrix .config-field.boolean-field { justify-self:center } .matrix-extras > .config-field.boolean-field { justify-self:end }
    @media (max-width:760px) { .matrix-extras > .config-field.boolean-field { justify-self:start } }
    .node-group .group-header { grid-template-columns:32px minmax(0,1fr) auto; grid-template-rows:auto auto auto; gap:5px 10px; padding:13px 14px } .node-group .group-toggle { grid-column:1; grid-row:1 / span 3 } .node-group .group-title { grid-column:2; grid-row:1 / span 2; align-self:center } .node-group .group-status { grid-column:3; grid-row:1; justify-self:end } .node-group .group-updates { grid-column:3; grid-row:2; justify-self:end; color:var(--muted); font-size:.72rem; white-space:nowrap } .node-group .group-actions { grid-column:2 / -1; grid-row:3; display:flex; flex-wrap:wrap; justify-content:flex-start; gap:6px; min-width:0; padding-top:3px } .node-group .group-actions button { min-width:0; padding:6px 8px; font-size:.69rem } .node-group .group-actions .node-update { background:#73a7ff1c; border-color:#73a7ff66 } .node-group .group-title strong { overflow-wrap:anywhere } .node-group .group-title small { display:block; margin-top:4px; line-height:1.25 }
    @media (max-width:1250px) and (min-width:621px) { .node-grid { grid-template-columns:repeat(2,minmax(280px,1fr)) } }
    @media (max-width:620px) { .node-group .group-header { grid-template-columns:32px minmax(0,1fr) auto; grid-template-rows:auto auto auto; min-height:0; } .node-group .group-toggle { grid-column:1; grid-row:1 / span 3 } .node-group .group-title { grid-column:2; grid-row:1 / span 2 } .node-group .group-status { grid-column:3; grid-row:1; } .node-group .group-updates { grid-column:3; grid-row:2; } .node-group .group-actions { grid-column:2 / -1; grid-row:3; } }
    .node-group { display:flex; flex-direction:column; min-height:0 } .node-group .group-header { display:grid; grid-template-columns:32px minmax(0,1fr) auto; align-items:start; gap:8px 10px; min-height:0; padding:13px 14px 8px } .node-group .group-toggle { grid-column:1; grid-row:1; } .node-group .group-title { grid-column:2; grid-row:1; min-width:0; align-self:start } .node-group .group-title strong { display:block; white-space:normal; overflow-wrap:anywhere; line-height:1.2 } .node-group .group-title small { display:block; margin-top:5px; white-space:normal; overflow-wrap:anywhere; line-height:1.25 } .node-group .group-status { display:flex; grid-column:3; grid-row:1; justify-self:end; align-items:center; justify-content:flex-end; flex-wrap:wrap; gap:6px; min-width:0; max-width:100% } .node-group .group-status .pill,.node-group .group-status .reboot-required-badge { flex:0 0 auto } .node-group .group-info { display:flex; align-items:center; min-width:0; padding:0 14px 10px 56px; color:var(--muted); font-size:.74rem; line-height:1.25 } .node-group .group-updates { white-space:normal; overflow-wrap:anywhere } .node-group .group-actions { display:flex; flex-wrap:wrap; align-items:center; justify-content:flex-start; gap:6px; min-width:0; padding:10px 14px 13px 56px; border-top:1px solid #94a3b815; margin-top:auto } .node-group .group-actions button { min-width:0; padding:6px 9px; font-size:.7rem; white-space:nowrap } .node-group .group-actions .node-update { background:#73a7ff1c; border-color:#73a7ff66 }
    @media (max-width:620px) { .node-group .group-header { grid-template-columns:32px minmax(0,1fr) auto; } .node-group .group-status { max-width:calc(100vw - 104px); } .node-group .group-info { padding-left:56px; } .node-group .group-actions { padding-left:56px; } }
    /* Keep the node identity on its own full row; only the status group wraps. */
    .node-group .group-header { grid-template-columns:32px minmax(0,1fr); grid-template-rows:auto auto; align-items:start; min-width:0; }
    .node-group .group-toggle { grid-column:1; grid-row:1 / span 2; }
    .node-group .group-title { grid-column:2; grid-row:1; min-width:0; align-self:start; }
    .node-group .group-title strong,.node-group .group-title small { white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
    .node-group .group-status { grid-column:2; grid-row:2; justify-self:start; justify-content:flex-start; width:100%; max-width:none; }
    @media (max-width:760px) { .filter-preview-details,.filter-scopes { grid-template-columns:1fr } }
    .internal-ssh-add { margin-top:9px; padding:6px 9px; font-size:.72rem; color:var(--muted) } .internal-ssh-add:hover { color:var(--text) } .internal-ssh-view { max-width:900px; margin:18px auto 0 } .internal-ssh-retry { margin-left:7px; padding:5px 8px; font-size:.72rem } .internal-ssh-target-picker[hidden],.internal-ssh-target-summary[hidden] { display:none !important } .internal-ssh-target-summary { display:grid; gap:4px; padding:8px 10px; border:1px solid var(--line); border-radius:8px; background:#0b122433 } .internal-ssh-target-summary strong { font-size:.7rem; color:var(--muted); font-weight:600 } .internal-ssh-target-picker select { width:100%; min-height:40px; margin-top:5px; padding:9px 10px; border:1px solid var(--line); border-radius:8px; color:var(--text); background:#0b1224; font:inherit } .ssh-enabled-field { display:flex; align-items:center; gap:8px; min-height:28px } .ssh-enabled-field input[type=checkbox] { flex:0 0 auto; width:16px; height:16px; margin:0; accent-color:var(--accent) } .ssh-state { display:block; margin-top:3px; color:var(--muted); font-size:.72rem } .ssh-state.disabled { opacity:.72 } .ssh-test-feedback { display:block; margin-top:5px; color:var(--muted); font-size:.72rem } .ssh-test-feedback.success { color:var(--good) } .ssh-test-feedback.error { color:var(--bad) }
    .app-header { display:grid; grid-template-columns:minmax(0,1fr) auto; column-gap:24px; align-items:start; margin-bottom:10px } .brand-header-art { width:min(260px,70vw) } .brand-copy { padding-top:0 } .subtitle { margin-top:5px } .app-header .meta { max-width:360px; padding-top:10px; align-self:start }
    .page-nav { display:flex; flex-wrap:wrap; gap:7px; width:max-content; max-width:100%; margin:16px 0 18px; padding:7px; border:1px solid var(--line); border-radius:14px; background:#151d34e8; box-shadow:0 12px 32px #00000024 } .page-nav a { flex:1 1 auto; min-width:112px; color:var(--muted); border:1px solid transparent; border-radius:9px; padding:9px 16px; text-align:center; font-size:.78rem; text-decoration:none } .page-nav a:hover,.page-nav a:focus-visible { color:var(--text); border-color:var(--line); outline:2px solid #73a7ff55 } .page-nav a.active { color:var(--text); background:#73a7ff2e; border-color:#73a7ff99; box-shadow:inset 0 0 0 1px #73a7ff22; font-weight:700 } .button { display:inline-flex; align-items:center; justify-content:center; border:1px solid var(--line); border-radius:9px; padding:9px 12px; color:var(--text); background:#ffffff0d; cursor:pointer; font:inherit; font-size:.82rem; text-decoration:none } .button.primary { background:#73a7ff24; border-color:#73a7ff88 }
    .page-section[hidden] { display:none } .scheduler-placeholder { max-width:760px; padding:24px } .scheduler-placeholder h2 { margin-top:0 } .scheduler-placeholder p { color:var(--muted); line-height:1.6 } .scheduler-placeholder ul { color:var(--muted); line-height:1.8; padding-left:20px }
    @media (max-width:760px) { .app-header { display:block; margin-bottom:10px } .app-header .meta { max-width:none; padding-top:0 } }
    @media (max-width:620px) { .brand-header-art { width:min(250px,82vw) } .subtitle { margin-top:5px } .app-header .meta { margin-top:8px } }
    .dashboard-header { display:block; margin-bottom:18px; padding:0; background:transparent } .dashboard-header-top { display:grid; grid-template-columns:minmax(0,1fr) auto; align-items:start; gap:20px; padding:20px 22px 18px; border:1px solid var(--line); border-radius:18px; background:#151d34aa; box-shadow:0 18px 50px #00000029 } .dashboard-brand { min-width:0 } .dashboard-brand .brand-lockup { gap:16px } .dashboard-brand .brand-header-art { width:min(370px,70vw) } .dashboard-brand .subtitle { margin:5px 0 0; max-width:650px } .dashboard-meta { align-self:start; max-width:360px; padding-top:10px; color:var(--muted); font-size:.82rem; text-align:right } .dashboard-meta button { margin-left:10px; padding:5px 8px; font-size:.7rem } .dashboard-kpis { margin:16px 0 0; }
    .dashboard-meta > button { box-sizing:border-box; display:inline-flex; align-items:center; justify-content:center; height:32px; min-height:32px; margin:0 0 0 10px; padding:0 9px; vertical-align:middle } .job-running-indicator { gap:7px; border-color:#55d39a55; color:var(--good); background:#55d39a12; font-size:.72rem; font-weight:750 } .job-running-indicator[hidden] { display:none } .job-running-dot { width:7px; height:7px; border-radius:50%; background:var(--good); box-shadow:0 0 0 3px #55d39a18; animation:job-pulse 1.8s ease-in-out infinite } @keyframes job-pulse { 0%,100% { opacity:.55; transform:scale(.92) } 50% { opacity:1; transform:scale(1.05) } } .updater-update-indicator { color:var(--warn); border-color:#f7c66b66; background:#f7c66b12; font-size:.72rem; font-weight:750; animation:updater-blink 2.2s ease-in-out infinite } .updater-update-indicator[hidden] { display:none } @keyframes updater-blink { 0%,100% { opacity:.62 } 50% { opacity:1 } } .version-footer { padding:0; border:0; background:transparent; color:inherit; font-size:inherit } .version-footer:hover { color:var(--text) } .version-components { width:100%; border-collapse:collapse; margin-top:12px; font-size:.78rem } .version-components th,.version-components td { padding:7px 5px; border-bottom:1px solid var(--line); text-align:left } .version-components th { color:var(--muted); font-weight:500 } @media (prefers-reduced-motion:reduce) { .job-running-dot,.updater-update-indicator { animation:none } }
    .overview-actions-card { margin-bottom:18px; padding:18px; border:1px solid var(--line); border-radius:18px; background:#151d34aa; box-shadow:0 18px 50px #00000029 } .overview-actions-card h2 { margin:0; font-size:1rem } .overview-actions-card .dashboard-kpis { margin:14px 0 0 } .global-actions { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:14px; margin:14px 0 0; padding:14px 0 0; border:0; border-top:1px solid var(--line); border-radius:0; background:transparent; box-shadow:none } .global-actions-copy { min-width:0 } .global-actions-copy strong { display:block; font-size:.92rem } .global-actions-copy span { display:block; margin-top:4px; color:var(--muted); font-size:.74rem } .global-actions-buttons { display:flex; flex:1 1 420px; flex-wrap:wrap; justify-content:center; gap:12px } .global-action-group { display:flex; flex:1 1 190px; min-width:190px; flex-direction:column; align-items:stretch; gap:7px } .global-selection-summary { display:flex; min-height:42px; flex-direction:column; align-items:center; justify-content:center; gap:2px; padding:6px 10px; border:1px solid var(--line); border-radius:10px; background:#0b1224aa; color:var(--text); font-size:.72rem; line-height:1.25; text-align:center; overflow-wrap:anywhere } .global-selection-summary-label { color:var(--muted); font-size:.62rem; font-weight:700; letter-spacing:.04em; text-transform:uppercase } .global-selection-summary strong { font-size:.76rem; font-weight:750 } .global-selection-summary[data-state="unavailable"] { color:var(--muted) } .global-action { min-height:42px; padding:10px 16px; font-weight:750; font-size:.84rem } .global-action.update-all { background:#73a7ff36; border-color:#73a7ffb8 } .global-action.check-all { background:#55d39a18; border-color:#55d39a77 }
    @media (max-width:760px) { .dashboard-header { margin-bottom:14px } .dashboard-header-top { display:block; padding:16px 14px 15px } .dashboard-brand .brand-header-art { width:min(270px,82vw) } .dashboard-meta { max-width:none; padding-top:0; margin-top:8px; text-align:left; font-size:.76rem } .page-nav { width:100%; margin:12px 0 14px } .page-nav a { min-width:0; padding:9px 8px } .dashboard-kpis { margin-top:14px } }
    @media (max-width:620px) { .global-actions { display:block; padding:14px } .global-actions-buttons { display:grid; grid-template-columns:1fr; margin-top:12px } .global-action-group { width:100%; min-width:0 } .global-selection-summary { text-align:center } .global-action { width:100% } }
    /* Keep guest status separate from the update metrics.  The row can stay
       compact on wide screens, but never compress the badge into the metric
       columns when the available width gets smaller. */
    .target-row { grid-template-columns:minmax(170px,1.35fr) minmax(190px,1.25fr) repeat(3,minmax(72px,.7fr)) minmax(150px,1fr) auto; }
    .target-row.split-row { grid-template-columns:minmax(180px,1.5fr) minmax(120px,.9fr) repeat(2,minmax(72px,.7fr)) minmax(80px,.75fr) minmax(140px,1.2fr) minmax(150px,1fr) minmax(132px,max-content); }
    .target-row.total-only-row { grid-template-columns:minmax(180px,1.5fr) minmax(120px,.9fr) repeat(2,minmax(72px,.7fr)) minmax(80px,.75fr) minmax(140px,1.2fr) minmax(150px,1fr) minmax(132px,max-content); }
    .target-row.total-only-row:not(.lxc-row) > :nth-child(3) { grid-column:span 2; }
    .target-row .target-status { min-width:0; justify-content:flex-start; }
    .target-row .target-status .pill { max-width:100%; overflow-wrap:anywhere; text-align:left; }
    .target-row .target-field { min-width:0; }
    .target-row .row-os { min-width:130px; }
    .target-row .row-last-check { min-width:150px; }
    .target-row .row-actions { min-width:max-content; white-space:nowrap; }
    .target-row .target-field strong,.target-row .target-label { min-width:0; overflow-wrap:anywhere; }
    @media (max-width:1080px) and (min-width:761px) {
      .target-row { grid-template-columns:minmax(150px,1.25fr) minmax(175px,1.15fr) repeat(3,minmax(68px,.7fr)) minmax(130px,.9fr) auto; gap:8px; }
      .target-row.split-row { grid-template-columns:minmax(160px,1.35fr) minmax(110px,.85fr) repeat(2,minmax(68px,.7fr)) minmax(76px,.7fr) minmax(130px,1fr) minmax(145px,1fr) minmax(132px,max-content); }
      .target-row.total-only-row { grid-template-columns:minmax(160px,1.35fr) minmax(110px,.85fr) repeat(2,minmax(68px,.7fr)) minmax(76px,.7fr) minmax(130px,1fr) minmax(145px,1fr) minmax(132px,max-content); }
      .target-row.total-only-row:not(.lxc-row) > :nth-child(3) { grid-column:span 2; }
    }
    @media (max-width:760px) {
      .target-row { grid-template-columns:repeat(3,minmax(0,1fr)); align-items:start; gap:8px; padding:12px 10px; }
      .target-row.split-row,.target-row.total-only-row { grid-template-columns:repeat(3,minmax(0,1fr)); }
      .target-row > :first-child,.target-row .target-status,.target-row .row-os,.target-row .row-last-check,.target-row .row-actions { grid-column:1 / -1; }
      .target-row .target-status { display:flex; }
      .target-row .target-field { display:flex; }
      .target-row .row-actions { justify-content:flex-start; }
      .target-row .row-actions button { min-height:38px; }
    }
    @media (max-width:430px) {
      .target-row { grid-template-columns:repeat(2,minmax(0,1fr)); }
      .target-row.split-row,.target-row.total-only-row { grid-template-columns:repeat(2,minmax(0,1fr)); }
    }
    .target-row.lxc-row { grid-template-columns:minmax(170px,1.35fr) minmax(190px,1.25fr) repeat(2,minmax(72px,.7fr)) minmax(150px,1fr) auto; }
    .target-row.lxc-row.split-row { grid-template-columns:minmax(180px,1.5fr) minmax(120px,.9fr) repeat(2,minmax(72px,.7fr)) minmax(140px,1.2fr) minmax(150px,1fr) minmax(132px,max-content); }
    @media (max-width:1080px) and (min-width:761px) {
      .target-row.lxc-row { grid-template-columns:minmax(150px,1.25fr) minmax(175px,1.15fr) repeat(2,minmax(68px,.7fr)) minmax(130px,.9fr) auto; }
      .target-row.lxc-row.split-row { grid-template-columns:minmax(160px,1.35fr) minmax(110px,.85fr) repeat(2,minmax(68px,.7fr)) minmax(130px,1fr) minmax(145px,1fr) minmax(132px,max-content); }
    }
    @media (max-width:760px) {
      .target-row.lxc-row { grid-template-columns:repeat(3,minmax(0,1fr)); }
      .target-row.lxc-row.split-row,.target-row.lxc-row.total-only-row { grid-template-columns:repeat(3,minmax(0,1fr)); }
    }
    @media (max-width:430px) {
      .target-row.lxc-row { grid-template-columns:repeat(2,minmax(0,1fr)); }
      .target-row.lxc-row.split-row,.target-row.lxc-row.total-only-row { grid-template-columns:repeat(2,minmax(0,1fr)); }
    }
    /* At narrow desktop widths, keep the metric row readable and move the
       descriptive fields and actions to a second, stable row.  This avoids
       shrinking the status/metric tracks until they collide with actions. */
    @media (max-width:1100px) and (min-width:761px) {
      .guest-panel .guest-list { overflow-x:visible; }
      .target-row,.target-row.split-row,.target-row.total-only-row,
      .target-row.lxc-row,.target-row.lxc-row.split-row,.target-row.lxc-row.total-only-row {
        min-width:0;
        grid-template-columns:repeat(5,minmax(0,1fr));
        grid-template-rows:auto auto;
        align-items:start;
      }
      .target-row .row-os { grid-column:1 / span 2; grid-row:2; min-width:0; }
      .target-row .row-last-check { grid-column:3 / span 2; grid-row:2; min-width:0; }
      .target-row .row-actions { grid-column:5; grid-row:2; min-width:0; justify-content:flex-end; }
    }
    @media (max-width:760px) {
      .guest-panel .guest-list { overflow-x:visible; }
      .target-row { min-width:0; }
    }
    /* Keep the desktop axes identical even when a row has no reboot field.
       LXC rows intentionally omit that value, so the descriptive fields
       must occupy the same final tracks as VM rows instead of auto-flowing
       one column to the left. */
    @media (min-width:1101px) {
      .target-row.split-row,.target-row.total-only-row,
      .target-row.lxc-row.split-row,.target-row.lxc-row.total-only-row {
        grid-template-columns:minmax(180px,1.5fr) minmax(190px,1.15fr) repeat(2,minmax(72px,.7fr)) minmax(80px,.75fr) minmax(140px,1.2fr) minmax(150px,1fr) minmax(132px,max-content);
      }
      .target-row.total-only-row:not(.lxc-row) > :nth-child(3) { grid-column:3 / span 2; }
      .target-row .row-os { grid-column:6; }
      .target-row .row-last-check { grid-column:7; }
      .target-row .row-actions { grid-column:8; }
      .target-row .target-status .pill { overflow-wrap:normal; }
    }
    /* Job log actions share one compact button treatment. The download link
       is intentionally secondary, but must align with Show/Hide log. */
    .job > button[data-job], .job .job-download, .job .log-latest { display:inline-flex; align-items:center; justify-content:center; min-height:34px; padding:8px 11px; border:1px solid var(--line); border-radius:9px; font:inherit; font-size:.72rem; line-height:1.15; white-space:nowrap }
    .job > button[data-job] { min-width:92px }
    .job .job-download { color:var(--muted); background:#ffffff0d; text-decoration:none }
    .job .job-download:hover,.job .job-download:focus-visible { border-color:var(--accent); color:var(--text); outline:2px solid #73a7ff55 }
    .job .log-actions { grid-column:5; margin:0; justify-content:flex-start; min-width:0 }
    .job .log { grid-column:1 / -1; width:100%; min-width:0 }
    @media (max-width:720px) {
      .job { grid-template-columns:minmax(0,1fr) minmax(0,1fr); align-items:start }
      .job > code, .job > span:not(.pill), .job > .pill, .job > button[data-job] { min-width:0 }
      .job > code { grid-column:1 / -1 }
      .job > span:not(.pill) { grid-column:1 / -1 }
      .job > .pill { grid-column:1 }
      .job > button[data-job] { grid-column:2; grid-row:3; width:auto }
      .job .log-actions { grid-column:1 / -1; grid-row:4; justify-content:flex-start }
      .job .log { grid-column:1 / -1; grid-row:5 }
    }
    .login-version { color:var(--muted); font-size:.72rem; margin:8px 0 0; overflow-wrap:anywhere } .login-version-footer { border-top:1px solid var(--line); margin-top:16px; padding-top:12px; text-align:center }
    /* RC dashboard visual language: deep navy surfaces, electric-blue
       hierarchy and compact status tiles.  This is presentation-only; the
       existing DOM, API calls and action handlers remain unchanged. */
    :root { --bg:#020817; --panel:#071426ee; --strong:#0b2340; --text:#f4f8ff; --muted:#91a9c8; --line:#168fe766; --accent:#1aa7ff; --good:#18d895; --warn:#ffc44d; --security:#ff9e45; --bad:#ff5e6c; }
    body { background:radial-gradient(circle at 8% 0,#07366a 0,transparent 28rem),radial-gradient(circle at 100% 18%,#102d5d 0,transparent 34rem),linear-gradient(145deg,#020817 0%,#030b19 52%,#06162a 100%); }
    .app-main { width:min(1540px,100%); padding:28px clamp(18px,4vw,54px) 54px; }
    .dashboard-header { margin-bottom:18px; }
    .dashboard-header-top { padding:14px 18px 13px; border-color:#159cf0aa; background:linear-gradient(135deg,#061426e8,#071a32cc 55%,#061023e8); box-shadow:0 0 0 1px #0b5c9c33,0 18px 52px #0009,inset 0 1px #ffffff12; }
    .dashboard-brand .brand-header-art { width:min(330px,58vw); filter:drop-shadow(0 8px 20px #008cff44); }
    .dashboard-brand .subtitle { margin-top:1px; color:#73c5ff; font-size:.82rem; letter-spacing:.01em; }
    .dashboard-meta { color:#a8bfdc; }
    .page-nav { margin:14px 0 18px; border-color:#159cf088; background:linear-gradient(180deg,#0a2440ee,#07182be8); box-shadow:0 12px 38px #0008,0 0 22px #008cff18; }
    .page-nav a { color:#9eb7d6; border-radius:8px; }
    .page-nav a.active { color:#fff; background:linear-gradient(180deg,#0b85d9,#075aa2); border-color:#41baff; box-shadow:0 0 18px #008cff45,inset 0 1px #ffffff35; }
    .overview-actions-card { padding:20px; border-color:#159cf088; background:linear-gradient(135deg,#07182be8,#061426e8); box-shadow:0 18px 60px #0008,0 0 28px #008cff12; }
    .overview-actions-card h2 { color:#dceeff; font-size:1.02rem; letter-spacing:.02em; }
    .dashboard-kpis { padding:10px; border-color:#159cf055; background:#020a16aa; }
    .dashboard-kpis .metric { min-height:72px; padding:12px 13px; border-color:#1a4268aa; background:linear-gradient(145deg,#0a1d32cc,#061323cc); }
    .dashboard-kpis .metric strong { color:#f7fbff; font-size:1.65rem; }
    .dashboard-kpis .metric span { color:#8fb1d4; text-transform:uppercase; letter-spacing:.06em; font-size:.66rem; }
    .dashboard-kpis .metric:nth-child(2) strong { color:var(--good); }
    .dashboard-kpis .metric:nth-child(3) strong { color:var(--warn); }
    .dashboard-kpis .metric:nth-child(4) strong { color:var(--security); }
    .dashboard-kpis .metric:nth-child(6) strong { color:var(--bad); }
    .global-actions { border-top-color:#1b5c8d88; }
    .global-actions-copy strong { color:#e9f4ff; }
    .global-action { border-radius:8px; box-shadow:0 5px 18px #0005; }
    .global-action.check-all { color:#b8ffe8; background:#18d8951c; border-color:#18d89588; }
    .global-action.update-all { color:#d9f1ff; background:#168fe733; border-color:#2eafffbb; }
    .systems-panel,.jobs,.details { border-color:#159cf055; background:linear-gradient(145deg,#07182be8,#061323e8); box-shadow:0 18px 60px #0008; }
    .systems-panel > .section-title h2,.jobs h2 { color:#e8f5ff; letter-spacing:.02em; }
    .node-group,.external-group,.guest-panel { border-color:#164a75aa; background:#031020aa; }
    .node-group .group-header,.external-group .group-header { background:linear-gradient(90deg,#0a2038aa,transparent); }
    .node-group .group-header:hover,.external-group .group-header:hover,.target-row:hover { background:#0b6aa91c; }
    .guest-panel-title { color:#bfe3ff; background:#0a2038cc; }
    .target-row { border-top-color:#16466e88; }
    .target-row .target-name { color:#f0f7ff; }
    .target-row .target-label { color:#7fa5c8; }
    .row-actions button,.node-group .group-actions button { border-color:#1d5d8eaa; background:#071c31; }
    .row-actions button.primary,.node-group .group-actions .node-update { background:#0878c933; border-color:#2bafff99; }
    .pill.good { color:#53f0b5; background:#18d89520; border-color:#18d89555; }
    .pill.warn { color:#ffd36c; background:#ffc44d20; border-color:#ffc44d55; }
    .pill.bad { color:#ff8490; background:#ff5e6c20; border-color:#ff5e6c55; }
    .pill.neutral { color:#9bb1ca; background:#7891ae20; border-color:#7891ae44; }
    .management-panel,.scheduler-placeholder { border-color:#159cf055; background:linear-gradient(145deg,#07182be8,#061323e8); box-shadow:0 18px 60px #0008; }
    footer { color:#6e91b4; }
    @media (max-width:760px) {
      .dashboard-header-top { padding:17px 15px; }
      .dashboard-brand .brand-header-art { width:min(310px,82vw); }
      .dashboard-kpis .metric { min-height:65px; }
    }
    /* Desktop navigation mirrors the dashboard reference: a compact,
       persistent vertical rail beside the content.  It collapses back to
       the existing horizontal tabs on narrow screens. */
    @media (min-width:901px) {
      .app-main { display:grid; grid-template-columns:56px minmax(0,1fr); column-gap:18px; align-items:start; }
      .dashboard-header { display:contents; }
      .dashboard-header-top { grid-column:2; grid-row:1; }
      .page-nav { grid-column:1; grid-row:1 / span 20; position:sticky; top:22px; z-index:3; width:56px; min-height:156px; margin:0; padding:8px; display:flex; flex-direction:column; align-items:stretch; gap:5px; overflow:hidden; border-color:#159cf088; background:linear-gradient(180deg,#071a30f2,#040e1de8); box-shadow:0 18px 50px #0008,0 0 24px #008cff12; transition:width .18s ease,box-shadow .18s ease; }
      .page-nav:hover,.page-nav:focus-within { width:190px; overflow:visible; box-shadow:0 18px 50px #0009,0 0 28px #008cff25; }
      .page-nav::before { content:"UU"; display:block; width:38px; padding:5px 0 12px; color:#72c8ff; font-size:.72rem; font-weight:850; letter-spacing:.08em; text-align:center; }
      .page-nav:hover::before,.page-nav:focus-within::before { content:"Ultimate Updater"; width:auto; padding-left:5px; text-align:left; font-size:.68rem; letter-spacing:.1em; }
      .page-nav a { display:flex; align-items:center; min-width:0; min-height:42px; padding:10px 8px; text-align:left; font-size:0; white-space:nowrap; }
      .page-nav:hover a,.page-nav:focus-within a { font-size:.78rem; }
      .page-nav a::before { display:grid; place-items:center; flex:0 0 38px; width:38px; height:30px; margin:0; border:0; border-radius:8px; color:currentColor; font-size:1.05rem; opacity:.8; }
      .page-nav a:nth-child(1)::before { content:"⌂"; }
      .page-nav a:nth-child(2)::before { content:"⚙"; }
      .page-nav a:nth-child(3)::before { content:"↻"; }
      .page-nav a.active::before { color:#fff; background:#0878c933; box-shadow:inset 0 0 0 1px #41baff66,0 0 12px #008cff22; opacity:1; }
      #notice,#overview-page,#settings-page,#scheduler-page,footer { grid-column:2; }
      #notice { grid-row:2; }
      #overview-page,#settings-page,#scheduler-page { grid-row:3; }
      footer { grid-row:4; }
    }
    @media (min-width:901px) and (max-width:1120px) {
      .app-main { grid-template-columns:52px minmax(0,1fr); column-gap:14px; }
      .page-nav { width:52px; }
    }
    @media (max-width:900px) {
      .app-main { display:block; }
      .dashboard-header { display:block; }
    }
    /* Final compact navigation/login correction. */
    #auth-loading,#login-screen { background:#020817; backdrop-filter:none; }
    #login-screen .modal,#auth-loading .modal { background:#071426; border-color:#1b74b0aa; box-shadow:0 24px 90px #000d,0 0 0 1px #0b5c9c44; opacity:1; }
    @media (min-width:901px) {
      .app-main { grid-template-columns:50px minmax(0,1fr); column-gap:18px; }
      .page-nav { width:50px; min-height:0; padding:7px; border-radius:12px; }
      .page-nav.expanded { width:158px; overflow:visible; box-shadow:0 18px 50px #0009,0 0 28px #008cff25; }
      .page-nav::before,.page-nav:hover::before,.page-nav:focus-within::before { display:none; }
      .nav-toggle { display:grid; place-items:center; flex:0 0 36px; width:36px; height:32px; padding:0; border:0; color:#65bfff; background:transparent; font-size:1.1rem; line-height:1; }
      .nav-toggle:hover,.nav-toggle:focus-visible { color:#fff; background:#0878c933; outline:2px solid #41baff66; }
      .page-nav a { min-height:40px; padding:5px 6px; border-radius:8px; }
      .page-nav a::before { flex-basis:36px; width:36px; height:30px; margin:0; color:#91b3d4; background:transparent; font-size:1rem; }
      .page-nav a.active { background:linear-gradient(180deg,#087ecb,#075694); border-color:#35b4ff; box-shadow:0 0 16px #008cff38,inset 0 1px #ffffff25; }
      .page-nav a.active::before { color:#fff; background:transparent; box-shadow:none; }
      .page-nav.expanded a { padding-right:10px; }
    }
    @media (max-width:900px) {
      #auth-loading,#login-screen { background:#020817; }
      #login-screen .modal { background:#071426; }
      .nav-toggle { display:none; }
    }
/* Mockup layout: full-width hero with a compact overlay drawer. */
body:has(#login-screen.open) .page-nav,
body:has(#login-screen.open) .nav-scrim { display:none !important; }
.nav-scrim { position:fixed; inset:0; z-index:19; border:0; border-radius:0; background:#00000066; cursor:default; }
    .nav-scrim[hidden] { display:none; }
    .nav-open { overflow:hidden; }
    @media (min-width:761px) {
      .app-main { display:block; width:min(1540px,100%); padding:28px clamp(18px,4vw,54px) 54px; }
      .dashboard-header { display:block; }
      .dashboard-header-top { padding-left:64px; }
      .page-nav { position:fixed; top:24px; left:24px; z-index:20; display:flex; flex-direction:column; align-items:stretch; gap:3px; width:54px; height:54px; min-height:0; margin:0; padding:9px; overflow:hidden; border-radius:16px; background:linear-gradient(180deg,#0a2745f5,#06172bf2); border-color:#159cf0aa; box-shadow:0 18px 55px #0009,0 0 28px #008cff20; transition:width .18s ease,height .18s ease,box-shadow .18s ease; }
      .page-nav.expanded { width:216px; height:auto; min-height:0; overflow:hidden; box-shadow:0 22px 70px #000b,0 0 34px #008cff32; }
      .page-nav::before,.page-nav:hover::before,.page-nav:focus-within::before { display:none; }
      .page-nav:not(.expanded) a { display:none; }
      .page-nav.expanded a { display:flex; min-height:36px; padding:4px 8px; font-size:.78rem; }
      .page-nav a::before { flex-basis:34px; width:34px; height:28px; margin:0 5px 0 0; background:transparent; box-shadow:none; }
      .page-nav a:nth-child(2)::before { content:"⌂"; }
      .page-nav a:nth-child(3)::before { content:"▦"; }
      .page-nav a:nth-child(4)::before { content:"↓"; }
      .page-nav a:nth-child(5)::before { content:"✦"; }
      .page-nav a:nth-child(6)::before { content:"▤"; }
      .page-nav a:nth-child(7)::before { content:"⚙"; }
      .page-nav a:nth-child(8)::before { content:"↻"; }
      .page-nav a.active { background:linear-gradient(90deg,#087ecb,#075694cc); border-color:#35b4ff99; box-shadow:0 0 14px #008cff30,inset 0 1px #ffffff20; }
      .page-nav a.active::before { color:#fff; background:transparent; box-shadow:none; }
      .nav-toggle { display:grid; place-items:center; flex:0 0 34px; width:34px; height:30px; margin:0 auto 5px 0; padding:0; border:0; border-radius:8px; color:#65bfff; background:transparent; font-size:1.1rem; line-height:1; }
      .nav-toggle:hover,.nav-toggle:focus-visible { color:#fff; background:#0878c933; outline:2px solid #41baff66; }
    }
    @media (max-width:760px) {
      .app-main { display:block; padding:20px 11px 38px; }
      .dashboard-header { display:block; }
      .dashboard-header-top { padding-left:56px; }
      .page-nav { position:fixed; top:12px; left:12px; z-index:20; display:flex; flex-direction:column; align-items:stretch; gap:3px; width:48px; height:48px; min-height:0; margin:0; padding:7px; overflow:hidden; border-radius:13px; background:linear-gradient(180deg,#0a2745f5,#06172bf2); border-color:#159cf0aa; box-shadow:0 16px 45px #000a,0 0 24px #008cff20; }
      .page-nav.expanded { width:min(216px,calc(100vw - 24px)); height:auto; min-height:0; overflow:hidden; }
      .page-nav::before { display:none; }
      .page-nav:not(.expanded) a { display:none; }
      .page-nav.expanded a { display:flex; min-height:36px; padding:4px 7px; font-size:.78rem; }
      .nav-toggle { display:grid; place-items:center; flex:0 0 30px; width:30px; height:28px; margin:0 auto 5px 0; padding:0; border:0; border-radius:7px; color:#65bfff; background:transparent; font-size:1rem; }
      .page-nav a::before { flex-basis:32px; width:32px; height:28px; margin-right:4px; background:transparent; box-shadow:none; }
    }
    /* Final sidebar structure: the header spans the app, the navigation
       starts below it, and only narrow screens use an overlay drawer. */
    @media (min-width:761px) {
      .app-main { display:grid; grid-template-columns:54px minmax(0,1fr); grid-auto-flow:row; column-gap:18px; align-items:start; width:min(1540px,100%); padding:28px clamp(18px,4vw,54px) 54px; }
      .app-main:has(.page-nav.expanded) { grid-template-columns:216px minmax(0,1fr); }
      .dashboard-header { grid-column:1 / -1; grid-row:1; display:block; margin-bottom:0; }
      .dashboard-header-top { padding-left:22px; }
      .page-nav { grid-column:1; grid-row:2; position:sticky; top:24px; display:flex; flex-direction:column; align-items:stretch; gap:3px; width:54px; height:auto; min-height:0; margin:0; padding:8px; overflow:hidden; border-radius:14px; background:linear-gradient(180deg,#0a2745f5,#06172bf2); border-color:#159cf0aa; box-shadow:0 18px 55px #0009,0 0 28px #008cff20; transition:width .18s ease,box-shadow .18s ease; }
      .page-nav.expanded { width:216px; height:auto; min-height:0; }
      .page-nav:not(.expanded) a { display:flex; min-height:34px; padding:3px 4px; font-size:0; }
      .page-nav.expanded a { display:flex; min-height:36px; padding:4px 8px; font-size:.78rem; }
      .page-nav a::before { flex-basis:34px; width:34px; height:28px; margin:0 4px 0 0; background:transparent; box-shadow:none; }
      .page-nav a.active { background:linear-gradient(90deg,#087ecb,#075694cc); border-color:#35b4ff99; box-shadow:0 0 14px #008cff30,inset 0 1px #ffffff20; }
      .page-nav a.active::before { color:#fff; background:transparent; box-shadow:none; }
      .nav-toggle { display:grid; place-items:center; flex:0 0 30px; width:30px; height:28px; margin:0 auto 5px 0; padding:0; border:0; border-radius:8px; color:#65bfff; background:transparent; font-size:1.05rem; line-height:1; }
      .nav-toggle:hover,.nav-toggle:focus-visible { color:#fff; background:#0878c933; outline:2px solid #41baff66; }
      #notice,#overview-page,#settings-page,#scheduler-page,footer { grid-column:2; }
    }
    @media (max-width:760px) {
      .page-nav:not(.expanded) a { display:flex; min-height:32px; padding:2px 3px; font-size:0; }
      .page-nav.expanded a { display:flex; }
      .page-nav { height:auto; }
      .page-nav.expanded { height:auto; min-height:0; }
    }
    /* The rail is integrated into the main body instead of reserving a grid
       column.  Its expanded state overlays the unchanged content position. */
    @media (min-width:761px) {
      .app-main { display:block; position:relative; grid-template-columns:none; width:min(1540px,100%); padding:28px clamp(18px,4vw,54px) 54px; }
      .dashboard-header { display:block; }
      .main-body { position:relative; min-width:0; padding-left:70px; }
      .page-nav { position:absolute; top:0; left:0; z-index:20; width:54px; height:auto; min-height:0; margin:0; }
      .page-nav.expanded { width:216px; height:auto; min-height:0; }
    }
    @media (max-width:760px) {
      .main-body { position:static; padding-left:0; }
    }
    /* Collapsed means toggle-only: no rail, no phantom width, no hidden
       pointer-blocking surface.  The full navigation exists only expanded. */
    @media (min-width:761px) {
      .main-body { padding-left:0; }
      .page-nav { width:44px; height:44px; padding:5px; background:transparent; border-color:transparent; box-shadow:none; pointer-events:none; overflow:visible; }
      .page-nav:not(.expanded) a { display:none !important; }
      .page-nav:not(.expanded) .nav-toggle { pointer-events:auto; }
      .page-nav.expanded { width:216px; height:auto; padding:8px; background:linear-gradient(180deg,#0a2745f5,#06172bf2); border-color:#159cf0aa; box-shadow:0 22px 70px #000b,0 0 34px #008cff32; pointer-events:auto; overflow:hidden; }
      .page-nav.expanded a { display:flex; }
    }
    @media (max-width:760px) {
      .page-nav { width:44px; height:44px; padding:5px; background:transparent; border-color:transparent; box-shadow:none; pointer-events:none; overflow:visible; }
      .page-nav:not(.expanded) a { display:none !important; }
      .page-nav:not(.expanded) .nav-toggle { pointer-events:auto; }
      .page-nav.expanded { width:min(216px,calc(100vw - 24px)); height:auto; padding:7px; background:linear-gradient(180deg,#0a2745f5,#06172bf2); border-color:#159cf0aa; box-shadow:0 18px 55px #000a,0 0 28px #008cff28; pointer-events:auto; overflow:hidden; }
      .page-nav.expanded a { display:flex; }
    }
    .pill,.reboot-required-badge { display:inline-flex; align-items:center; gap:5px; }
    .status-icon { display:inline-block; flex:0 0 auto; width:14px; height:14px; color:currentColor; }
    .reboot-required-badge .status-icon { width:13px; height:13px; }
  </style>
</head>
<body>
  <section id="auth-loading" class="modal-backdrop open" aria-live="polite"><div class="modal auth-loading"><img class="login-branding" src="/assets/ultimate-updater-header.png" alt="PorkMox Updater"><p id="auth-loading-message">Loading…</p><button id="auth-loading-retry" type="button" hidden>Retry</button></div></section>
  <section id="login-screen" class="modal-backdrop" aria-label="Sign in"><form id="login-form" class="modal"><img class="login-branding" src="/assets/ultimate-updater-header.png" alt="PorkMox Updater"><h2>Ultimate Updater</h2><p class="hint">Sign in to access system status and actions.</p><p id="login-version" class="login-version" aria-live="polite">Ultimate Updater · checking local version…</p><p class="login-account-hint">Sign in with your Proxmox administrator account.</p><label data-login-factor="first">Username<input name="username" autocomplete="username" required></label><label data-login-factor="first">Password<input name="password" type="password" autocomplete="current-password" required></label><label data-login-factor="first">Domain<select name="realm" id="login-realm" autocomplete="off" required><option value="">Loading authentication domains…</option></select></label><div id="login-tfa" hidden><p id="login-tfa-message" class="hint">Two-factor authentication is required.</p><label>Method<select id="login-tfa-type" autocomplete="off"></select></label><label id="login-tfa-response-label">Response<input id="login-tfa-response" autocomplete="one-time-code" inputmode="text"></label><button id="login-tfa-webauthn" type="button" hidden>Use WebAuthn</button><div class="form-actions"><button id="login-tfa-cancel" type="button">Cancel</button></div></div><div class="form-actions"><button class="primary" type="submit">Sign in</button></div><div id="login-progress" class="login-progress" role="status" aria-live="polite"><span class="login-spinner" aria-hidden="true"></span><span>Signing in…</span></div><div id="login-message" class="management-message" role="alert"></div></form></section>
  <main class="app-main" id="dashboard" hidden>
    <header class="dashboard-header"><div class="dashboard-header-top"><div class="dashboard-brand"><div class="brand-lockup"><div class="brand-copy"><img class="brand-header-art" src="/assets/ultimate-updater-header.png" alt="PorkMox Updater"><h1 class="visually-hidden">PorkMox Updater</h1></div></div><p id="page-subtitle" class="subtitle">PorkMox Updater · A clear overview of updates across your systems.</p></div><div class="dashboard-meta"><span id="generated">Loading status…</span><button id="job-running-indicator" class="job-running-indicator" type="button" hidden aria-controls="jobs"><span class="job-running-dot" aria-hidden="true"></span><span id="job-running-label">Job running</span></button><button id="updater-version-indicator" class="updater-update-indicator" type="button" hidden>Updater update available</button><button id="theme-quick-toggle" class="theme-quick-toggle" type="button" aria-label="Switch to light theme" title="Toggle light or dark theme" aria-pressed="false"><span class="theme-toggle-icon" aria-hidden="true"></span><span class="theme-toggle-label">Light</span></button><button id="logout" type="button">Log out</button></div></div><nav class="page-nav" aria-label="Primary"><a href="/" data-page="overview">Overview</a><a href="/settings" data-page="settings">Settings</a><a href="/scheduler" data-page="scheduler">Scheduler</a></nav><section class="summary dashboard-kpis" hidden><div class="metric"><strong id="total">–</strong><span>known systems</span></div><div class="metric"><strong id="online">–</strong><span>reachable</span></div><div class="metric"><strong id="normal-updates">–</strong><span>normal updates</span></div><div class="metric"><strong id="security-updates">–</strong><span>security updates</span></div><div class="metric"><strong id="other-updates">–</strong><span>other updates</span></div><div class="metric"><strong id="attention">–</strong><span>needs attention</span></div></section></header>
    <div id="notice" hidden></div>
    <section id="overview-page" class="page-section">
    <section class="global-actions" aria-labelledby="global-actions-title"><div class="global-actions-copy"><strong id="global-actions-title">Run the configured updater</strong><span>Configured include/exclude and safety rules are respected.</span></div><div class="global-actions-buttons"><div class="global-action-group"><button id="check-all" class="global-action check-all" type="button">Check all systems</button><span class="global-selection-summary" role="status" aria-live="polite"><span class="global-selection-summary-label">Targets in scope</span><strong id="check-all-selection-summary">Target selection loading…</strong></span></div><div class="global-action-group"><button id="update-all" class="global-action update-all" type="button">Update all systems</button><span class="global-selection-summary" role="status" aria-live="polite"><span class="global-selection-summary-label">Targets in scope</span><strong id="update-all-selection-summary">Target selection loading…</strong></span></div></div></section>
    <section id="dashboard-job-status" class="dashboard-job-status" aria-live="polite" hidden></section>
    <section id="dashboard-work-needed" class="dashboard-work-needed" aria-live="polite" hidden></section>
    <section id="systems" class="systems-panel"><div class="section-title"><div class="heading-with-help"><div><h2>Systems</h2><span class="hint">Organized by Proxmox node and external target</span></div><span class="help-control"><button class="help-trigger" type="button" aria-label="About Systems" aria-expanded="false" aria-controls="systems-help-popover">?</button><span id="systems-help-popover" class="help-popover" role="tooltip"><p>Systems shows the complete active inventory grouped by Proxmox node and external target. Status and update information comes from the latest available check data.</p><p>Guests without current update information remain part of the inventory; status data is only an enrichment of the inventory.</p></span></span></div><div class="systems-header-actions"><button type="button" id="clear-errors-btn" class="danger clear-errors-btn" hidden>Clear errors</button><span class="view-note">Checks and updates use the existing CLI</span></div></div><p class="node-scope-help">Check/Update node: Only this node. LXCs and VMs are not checked or updated.</p><div id="system-data-loading" class="system-data-loading" role="status" aria-live="polite" hidden><span class="system-data-loading-spinner" aria-hidden="true"></span><span>Loading system inventory and status…</span></div><div id="targets" class="targets"></div><section id="details" class="details" hidden></section></section>
    <section id="jobs" class="jobs" hidden></section>
    <section id="interactive-terminal-panel" class="interactive-terminal-panel" hidden aria-live="polite"><div class="interactive-terminal-dialog" role="dialog" aria-modal="true" aria-labelledby="interactive-terminal-heading"><div class="section-title"><div><h2 id="interactive-terminal-heading">Live terminal</h2><span id="interactive-terminal-title" class="hint"></span></div><div class="interactive-terminal-header-actions"><span id="interactive-terminal-status" class="pill warn">Disconnected</span><button id="interactive-terminal-stop" class="danger" type="button" hidden>Stop job</button><button id="interactive-terminal-detach" type="button" aria-label="Close window">Close window</button></div></div><div id="interactive-terminal" class="interactive-terminal" aria-label="Interactive job terminal"></div><div id="interactive-terminal-keybar" class="interactive-terminal-keybar" aria-label="Terminal keys" hidden><button type="button" data-interactive-key="Escape" disabled>Esc</button><button type="button" data-interactive-key="Tab" disabled>Tab</button><button type="button" data-interactive-key="ArrowLeft" aria-label="Left" disabled>←</button><button type="button" data-interactive-key="ArrowUp" aria-label="Up" disabled>↑</button><button type="button" data-interactive-key="ArrowDown" aria-label="Down" disabled>↓</button><button type="button" data-interactive-key="ArrowRight" aria-label="Right" disabled>→</button><button type="button" data-interactive-key="Enter" disabled>Enter</button></div><p id="interactive-terminal-help" class="interactive-terminal-help">Ctrl-C detaches from the terminal; the job keeps running.</p><div id="interactive-terminal-message" class="management-message" hidden></div><div class="interactive-terminal-actions"><div class="interactive-terminal-font-controls" aria-label="Terminal font size"><button id="interactive-terminal-font-decrease" type="button" aria-label="Decrease terminal font size">A−</button><span id="interactive-terminal-font-size">11px</span><button id="interactive-terminal-font-increase" type="button" aria-label="Increase terminal font size">A+</button></div><div class="interactive-terminal-log-buttons"><button id="interactive-terminal-copy" type="button" class="job-copy">Copy log</button><a id="interactive-terminal-download" class="job-download" href="#" download>Download full log</a></div></div></div></section>
    </section>
    <section id="settings-page" class="page-section" hidden><div class="section-title"><div><h2>Settings</h2><span class="hint">Configure the existing Ultimate Updater behavior.</span></div></div><section class="management-grid settings-grid"><section class="settings-config-area" id="config-panel"><div class="section-title"><div><h2>Configuration</h2><span class="hint">Known settings only · update.conf remains the source of truth</span></div></div><form id="config-form" class="management-form open"></form><div id="config-message" class="management-message"></div></section></section><h2 class="settings-management-title">Connection management</h2><section class="management-grid connection-management-grid"><section class="management-panel" id="internal-ssh-card"><div class="section-title"><div><h2>Internal SSH Connections <span class="help-control"><button class="help-trigger" type="button" aria-label="About Internal SSH Connections" aria-expanded="false" aria-controls="internal-ssh-help">?</button><span id="internal-ssh-help" class="help-popover" role="tooltip"><p>Cluster nodes are detected automatically. Add an SSH connection only when a VM or LXC requires direct SSH access.</p><p>External systems are managed separately under External Targets.</p></span></span></h2><span class="hint">Manage SSH access for nodes and internal guests.</span></div><button id="internal-ssh-open" type="button">Open SSH settings</button></div></section><section class="management-panel" id="external-panel"><div class="section-title"><div><h2>External systems</h2><span class="hint">SSH targets from targets.conf</span></div><button id="target-add">+ Add system</button></div><div id="managed-targets"></div><form id="target-form" class="management-form"></form><div id="target-message" class="management-message"></div></section><section class="management-panel internal-ssh-view" id="internal-ssh-view" hidden><div class="section-title"><div><h2>Internal SSH Connections</h2><span class="hint">Nodes are detected automatically; add guest SSH access only when needed.</span></div><button id="internal-ssh-back" type="button">Back to settings</button></div><div class="settings-group"><h3>Proxmox Nodes</h3><div id="internal-ssh-nodes"><div class="empty">Loading…</div></div></div><div class="settings-group"><h3>Virtual Machines</h3><div id="internal-ssh-vms"><div class="empty">Loading…</div></div><button type="button" class="internal-ssh-add" data-ssh-add="vm">+ Add VM SSH connection</button></div><div class="settings-group"><h3>LXC Containers</h3><div id="internal-ssh-lxcs"><div class="empty">Loading…</div></div><button type="button" class="internal-ssh-add" data-ssh-add="lxc">+ Add LXC SSH connection</button></div><div id="internal-ssh-message" class="management-message"></div></section></section></section>
    <section id="scheduler-page" class="page-section" hidden><section class="management-panel scheduler-placeholder"><h2>Scheduler</h2><p>Scheduled checks and updates are planned for a future release.</p><p>Planned functionality:</p><ul><li>Check all systems</li><li>Update all systems</li><li>Check or update a single system</li><li>Enable or disable schedules</li><li>Individual schedules per job</li><li>Existing safety and include/exclude rules will continue to apply</li></ul><p>Coming in a future release.</p></section></section>
    <footer><button id="updater-version-footer" class="version-footer" type="button">PorkMox Updater <span id="updater-version-label">version unavailable</span></button></footer>
  </main>
  <div id="external-settings-modal" class="modal-backdrop" role="dialog" aria-modal="true"><form id="external-settings-form" class="modal"><div style="display:flex;align-items:center;gap:10px"><h3>External settings</h3><button type="button" class="modal-close" id="external-settings-close">Close</button></div><p class="hint">These settings are stored on this external system.</p><input type="hidden" name="target"><label>Only check filter<input name="ONLY_UPDATE_CHECK"></label><label>Exclude check filter<input name="EXCLUDE_UPDATE_CHECK"></label><label>Only update filter<input name="ONLY"></label><label>Exclude update filter<input name="EXCLUDE"></label><div class="form-actions"><button type="submit" class="primary">Save external settings</button></div><div id="external-settings-message" class="management-message" role="status"></div></form></div>
  <div id="internal-ssh-modal" class="modal-backdrop" role="dialog" aria-modal="true"><form id="internal-ssh-form" class="modal"><div style="display:flex;align-items:center;gap:10px"><h3 id="internal-ssh-title">Internal SSH settings</h3><button type="button" class="modal-close" id="internal-ssh-close">Close</button></div><p class="hint">Use custom SSH settings for this system. Without an override, Ultimate Updater uses the existing connection settings.</p><input type="hidden" name="kind"><input type="hidden" name="id"><label id="internal-ssh-target-picker">Select target<select name="target_choice"></select></label><div id="internal-ssh-target-summary" class="internal-ssh-target-summary" hidden><strong>Target</strong><span></span></div><label>Host / Address<input name="host" required></label><label>User<input name="user" value="root" required></label><label>Port<input name="port" type="number" min="1" max="65535" value="22" required></label><label>Identity file (optional)<input name="identity_file" placeholder="/root/.ssh/key"></label><label class="ssh-enabled-field"><input name="enabled" type="checkbox" checked><span>Use custom SSH settings</span></label><div class="form-actions"><button type="submit" class="primary" id="internal-ssh-save">Save SSH settings</button><button type="button" id="internal-ssh-remove">Remove override</button></div><div id="internal-ssh-form-message" class="management-message" role="status"></div></form></div>
  <div id="updater-version-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="updater-version-title"><section class="modal version-dialog"><div class="version-dialog-header"><div class="version-dialog-brand"><img src="/assets/ultimate-updater-icon.png" alt="" aria-hidden="true"><h3 id="updater-version-title">PorkMox Updater version</h3></div><button type="button" class="modal-close" id="updater-version-close">Close</button></div><div id="updater-version-content"><p class="hint">Loading version information…</p></div><div class="form-actions"><button type="button" id="updater-version-check">Check again</button><button type="button" class="primary" id="updater-version-update">Update now</button></div><div id="updater-version-message" class="management-message" role="status"></div><footer class="version-dialog-footer"><a href="https://github.com/volcan96/Proxmox" target="_blank" rel="noopener noreferrer">GitHub · volcan96/Proxmox</a></footer></section></div>
  <div id="repair-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="repair-modal-title"><form id="repair-form" class="modal repair-dialog"><div class="repair-dialog-header"><div><h3 id="repair-modal-title">Repair &amp; CLI fixes</h3><p id="repair-modal-target" class="hint"></p></div><button type="button" class="modal-close" id="repair-modal-close">Close</button></div><div id="repair-modal-error" class="repair-error-callout" hidden></div><div id="repair-options-list" class="repair-options-list" role="radiogroup" aria-label="Select a repair action"></div><div class="form-actions"><button type="submit" class="primary" id="repair-run-btn">Run repair</button><button type="button" id="repair-cancel-btn">Cancel</button></div><div id="repair-modal-message" class="management-message" role="status"></div></form></div>
  <script>
    const labels={ok:['Healthy','good'],updates_available:['Updates available','warn'],offline:['Offline','bad'],unsupported:['Unsupported','neutral'],not_checked:['Not checked','neutral'],skipped:['Skipped','neutral'],stopped:['Stopped','neutral'],error:['Error','bad']};
    const text=(v,f='Unknown')=>v===null||v===undefined||v===''?f:String(v); const esc=v=>text(v,'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const date=v=>{if(!v)return'Unknown';const d=new Date(v);return Number.isNaN(d.getTime())?String(v):d.toLocaleString()}; const statusLabel=v=>labels[v]||['Unknown','neutral']; const set=(id,v)=>document.getElementById(id).textContent=v;
    const LOG_BOTTOM_TOLERANCE=10;
    let currentStatus={targets:[]}, jobs=[], pollTimer=null, openJobLogId=null, logAutoFollow=true, logScrollTop=0, suppressLogScroll=false, finalLogLoaded=new Set(), logLoading=new Set(), csrfToken=null, pendingTfa=null, authGeneration=0, versionRetryTimer=null, versionStartupTimer=null, versionRetryUsed=false, updaterVersion=null, loginVersionTimer=null, logoutInProgress=false, jobsLoadError=false, initialSystemDataLoad={generation:0,inventory:false,status:false};
    let authRealmsReady=false, authRealmsLoadGeneration=0;
    function stopAuthenticatedBackgroundWork(){clearTimeout(pollTimer);pollTimer=null;clearTimeout(versionStartupTimer);versionStartupTimer=null;clearTimeout(versionRetryTimer);versionRetryTimer=null;clearTimeout(loginVersionTimer);loginVersionTimer=null}
    function startAuthenticatedBackgroundWork(generation=authGeneration){if(!window.__uu_authenticated||generation!==authGeneration)return;clearTimeout(pollTimer);pollTimer=setTimeout(()=>loadJobs(generation),0);scheduleUpdaterVersionCheck()}
    function setLogoutLoading(loading){document.querySelectorAll('#logout,#logout-menu').forEach(button=>{button.disabled=loading;button.setAttribute('aria-busy',String(loading))})}
    function beginAuthenticatedSession(){authGeneration+=1;window.__uu_authenticated=true;return authGeneration}
    function setLoginLoading(loading){const form=document.getElementById('login-form'),button=form.querySelector('button[type="submit"]');form.classList.toggle('is-loading',loading);form.dataset.submitting=loading?'true':'false';button.disabled=loading||!authRealmsReady;button.textContent=loading?'Signing in…':'Sign in';form.querySelectorAll('input,select').forEach(input=>{input.disabled=loading||(!loading&&input.id==='login-realm'&&!authRealmsReady)})}
    async function loadAuthRealms(){const select=document.getElementById('login-realm');if(!select)return;const request=++authRealmsLoadGeneration;authRealmsReady=false;setLoginLoading(false);try{const response=await fetch('/api/auth/realms',{cache:'no-store'}),data=await response.json();if(request!==authRealmsLoadGeneration)return;if(!response.ok||!Array.isArray(data.realms)||!data.realms.length)throw new Error('Proxmox authentication realms are unavailable.');select.replaceChildren(...data.realms.map(item=>{const option=document.createElement('option');option.value=item.realm;option.textContent=item.comment?`${item.comment} (${item.realm})`:item.realm;return option}));select.value=data.default_realm||data.realms[0].realm;authRealmsReady=true;setLoginLoading(false)}catch(error){if(request!==authRealmsLoadGeneration)return;select.replaceChildren(new Option('Authentication domains unavailable',''));select.value='';setLoginLoading(false);const status=document.getElementById('login-message');status.className='management-message error';status.textContent='Proxmox authentication realms are unavailable.'}}
    function resetTfaFormState(){pendingTfa=null;const box=document.getElementById('login-tfa'),select=document.getElementById('login-tfa-type'),response=document.getElementById('login-tfa-response'),responseLabel=document.getElementById('login-tfa-response-label'),webauthnButton=document.getElementById('login-tfa-webauthn');box.hidden=true;select.replaceChildren();select.onchange=null;response.value='';response.required=false;responseLabel.hidden=false;webauthnButton.hidden=true}
    function updateInitialSystemDataLoading(){const indicator=document.getElementById('system-data-loading');if(!indicator)return;const state=initialSystemDataLoad;indicator.hidden=state.generation!==authGeneration||!(state.inventory||state.status)}
    function beginInitialSystemDataLoad(generation=authGeneration){initialSystemDataLoad={generation,inventory:true,status:true};updateInitialSystemDataLoading()}
    function completeInitialSystemDataPart(part,generation=authGeneration){if(generation!==authGeneration||initialSystemDataLoad.generation!==generation)return;if(part==='inventory'||part==='status')initialSystemDataLoad[part]=false;updateInitialSystemDataLoading()}
    function resetInitialSystemDataLoading(){initialSystemDataLoad={generation:authGeneration,inventory:false,status:false};updateInitialSystemDataLoading()}
    function showLogin(message=''){stopAuthenticatedBackgroundWork();authGeneration+=1;window.__uu_authenticated=false;resetInitialSystemDataLoading();resetTfaFormState();authRealmsReady=false;setLoginLoading(false);document.querySelectorAll('[data-login-factor="first"]').forEach(item=>item.hidden=false);document.getElementById('auth-loading').classList.remove('open');document.getElementById('dashboard').hidden=true;document.getElementById('login-screen').classList.add('open');const status=document.getElementById('login-message');status.className='management-message';status.textContent=message;csrfToken=null;loadAuthRealms()}
    function showTfaChallenge(challenge){resetTfaFormState();pendingTfa=challenge;document.querySelectorAll('[data-login-factor="first"]').forEach(item=>item.hidden=true);const box=document.getElementById('login-tfa'),select=document.getElementById('login-tfa-type'),response=document.getElementById('login-tfa-response'),responseLabel=document.getElementById('login-tfa-response-label'),webauthnButton=document.getElementById('login-tfa-webauthn');const labels={totp:'Authenticator code',recovery:'Recovery key',yubico:'YubiKey OTP',webauthn:'WebAuthn'};select.replaceChildren(...(challenge.methods||[]).map(type=>new Option(labels[type]||type,type)));if(!select.options.length){throw new Error('This Proxmox two-factor method is not supported by this Web UI.')}box.hidden=false;response.value='';document.getElementById('login-message').textContent='';document.getElementById('login-tfa-message').textContent='Two-factor authentication is required. Enter the requested response.';const updateFactor=()=>{const webauthn=select.value==='webauthn';responseLabel.hidden=webauthn;response.required=!webauthn;webauthnButton.hidden=!webauthn;if(webauthn)beginWebauthn();else response.focus()};select.onchange=updateFactor;updateFactor()}
    function base64urlBytes(value){let encoded=value.replace(/-/g,'+').replace(/_/g,'/');while(encoded.length%4)encoded+='=';const binary=atob(encoded);return Uint8Array.from(binary,char=>char.charCodeAt(0))}
    function base64urlBytesString(value){return btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
    async function submitTfaResponse(type,response){const form=document.getElementById('login-form'),message=document.getElementById('login-message');setLoginLoading(true);try{const r=await fetch('/api/login/tfa',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge_id:pendingTfa.challenge_id,type,response})}),d=await r.json();if(!r.ok){const error=new Error(d.error?.message||'Two-factor authentication failed.');error.code=d.error?.code;throw error}csrfToken=d.csrf;pendingTfa=null;form.reset();message.className='management-message success';message.textContent='Login successful';showDashboard();startDashboardLoad()}catch(error){setLoginLoading(false);message.className='management-message error';message.textContent=error.message||'Two-factor authentication failed.'}}
    async function beginWebauthn(){if(!pendingTfa)return;if(!window.isSecureContext||!navigator.credentials?.get){document.getElementById('login-tfa-message').textContent='WebAuthn requires a trusted HTTPS browser context.';return}const challenge=pendingTfa.public_challenge?.webauthn;if(!challenge?.publicKey){document.getElementById('login-tfa-message').textContent='WebAuthn is unavailable for this login challenge.';return}const originalChallenge=challenge.publicKey.challenge;const publicKey=JSON.parse(JSON.stringify(challenge.publicKey));publicKey.challenge=base64urlBytes(publicKey.challenge);publicKey.allowCredentials=(publicKey.allowCredentials||[]).map(item=>({...item,id:base64urlBytes(item.id)}));try{const credential=await navigator.credentials.get({publicKey});const response={id:credential.id,type:credential.type,challenge:originalChallenge,rawId:base64urlBytesString(credential.rawId),response:{authenticatorData:base64urlBytesString(credential.response.authenticatorData),clientDataJSON:base64urlBytesString(credential.response.clientDataJSON),signature:base64urlBytesString(credential.response.signature)}};await submitTfaResponse('webauthn',JSON.stringify(response))}catch(error){setLoginLoading(false);document.getElementById('login-tfa-message').textContent=error.name==='NotAllowedError'?'WebAuthn was cancelled or is unavailable for this origin.':'WebAuthn could not complete on this browser.'}}
    async function cancelTfa(){const challenge=pendingTfa;resetTfaFormState();setLoginLoading(false);document.querySelectorAll('[data-login-factor="first"]').forEach(item=>item.hidden=false);if(challenge?.challenge_id){await fetch('/api/login/tfa/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge_id:challenge.challenge_id})}).catch(()=>{})}document.getElementById('login-message').textContent='Login cancelled.'}
    function showDashboard(){beginAuthenticatedSession();document.getElementById('auth-loading').classList.remove('open');document.getElementById('login-screen').classList.remove('open');document.getElementById('dashboard').hidden=false;window.dispatchEvent(new Event('uu-auth-ready'))}
    function startDashboardLoad(generation=authGeneration){beginInitialSystemDataLoad(generation);loadStatus(generation);loadJobs(generation);loadTargets(generation);loadTargetSelection(generation);loadGlobalActionSelectionPreviews();scheduleUpdaterVersionCheck()}
    function applyPageRoute(push=false,requestedPage=null){let page=requestedPage||(location.pathname==='/settings'?'settings':location.pathname==='/api'?'api':location.pathname==='/scheduler'?'scheduler':location.pathname==='/arcane'?'arcane':'overview');if(push)history.pushState({},'',page==='overview'?'/':`/${page}`);const subtitles={overview:'PorkMox Updater · A clear overview of updates across your systems.',settings:'Manage configuration without leaving your authenticated session.',api:'Manage API access and token metadata securely.',scheduler:'',arcane:'Connect Arcane Manager for Docker visibility, coordinated updates, and Trivy CVE gating.'};document.querySelectorAll('.page-nav a').forEach(link=>{const active=link.dataset.page===page;link.classList.toggle('active',active);link.setAttribute('aria-current',active?'page':'false')});document.getElementById('page-subtitle').textContent=subtitles[page];document.querySelector('.dashboard-kpis').hidden=page!=='overview';document.getElementById('overview-page').hidden=page!=='overview';document.getElementById('settings-page').hidden=page!=='settings';document.getElementById('api-page').hidden=page!=='api';document.getElementById('scheduler-page').hidden=page!=='scheduler';const arcanePage=document.getElementById('arcane-page');if(arcanePage)arcanePage.hidden=page!=='arcane';if(page==='settings')loadConfig();if(page==='api'&&window.loadApiManagement)window.loadApiManagement()}
    document.getElementById('theme-select')?.addEventListener('change',event=>applyTheme(event.target.value,true));
    document.getElementById('theme-quick-toggle')?.addEventListener('click',()=>toggleLightDarkTheme());
    document.getElementById('clear-errors-btn')?.addEventListener('click',event=>clearTargetErrors(null,event.currentTarget));
    const nav=document.querySelector('.page-nav'),navToggle=document.querySelector('.nav-toggle');
    const navScrim=document.createElement('button');navScrim.type='button';navScrim.className='nav-scrim';navScrim.setAttribute('aria-label','Close navigation');navScrim.hidden=true;document.body.append(navScrim);
    const setNavOpen=open=>{nav.classList.toggle('expanded',open);navScrim.hidden=!open;document.body.classList.toggle('nav-open',open);if(navToggle){navToggle.setAttribute('aria-expanded',String(open));navToggle.setAttribute('aria-label',open?'Close navigation':'Open navigation')}};
    navToggle?.addEventListener('click',event=>{event.stopPropagation();setNavOpen(!nav.classList.contains('expanded'))});navScrim.addEventListener('click',()=>setNavOpen(false));document.addEventListener('keydown',event=>{if(event.key==='Escape')setNavOpen(false)});
    document.addEventListener('click',event=>{const link=event.target.closest('.page-nav a');if(!link)return;if(link.dataset.page){event.preventDefault();applyPageRoute(true,link.dataset.page);setNavOpen(false);return}if(link.dataset.anchor){event.preventDefault();applyPageRoute(false,'overview');document.getElementById(link.dataset.anchor)?.scrollIntoView({behavior:'smooth',block:'start'});document.querySelectorAll('.page-nav a').forEach(item=>item.classList.toggle('active',item===link));setNavOpen(false)}});window.addEventListener('popstate',()=>applyPageRoute());
    async function ensureSession(){const r=await fetch('/api/session',{cache:'no-store'});const raw=await r.text();let d=null;try{d=raw?JSON.parse(raw):{}}catch(_err){d=null}if(d===null){const error=new Error(`Session check returned non-JSON response (HTTP ${r.status}).`);error.code='NON_JSON_RESPONSE';error.status=r.status;throw error}if(!r.ok){const error=new Error(d.error?.message||'Authentication required.');error.code=d.error?.code;error.status=r.status;if(r.status===401)showLogin(error.message);throw error}csrfToken=d.csrf;return d}
    async function api(path,options={}){const requestGeneration=authGeneration;if(!csrfToken)await ensureSession();const headers={'Content-Type':'application/json',...(options.headers||{})};if(csrfToken)headers['X-CSRF-Token']=csrfToken;const r=await fetch(path,{...options,headers});const raw=await r.text();let d=null;try{d=raw?JSON.parse(raw):{}}catch(_err){d=null}if(d===null){if(r.status===401&&!logoutInProgress&&requestGeneration===authGeneration&&window.__uu_authenticated){showLogin('Session expired.')}const error=new Error(`Server returned a non-JSON response (HTTP ${r.status}). If PorkMox runs behind a reverse proxy, check that the backend is reachable.`);error.code='NON_JSON_RESPONSE';error.status=r.status;throw error}if(r.status===401&&!logoutInProgress&&requestGeneration===authGeneration&&window.__uu_authenticated){showLogin(d.error?.message||'Session expired.')}if(!r.ok){const error=new Error(d.error?.message||'Request failed');error.code=d.error?.code;error.diagnostics=d.diagnostics;throw error}return d}
    let noticeJobUnit=null;
    function notice(message,error=false,jobUnit=null){const n=document.getElementById('notice');n.hidden=false;noticeJobUnit=jobUnit||null;n.className=`notice${error?' error':''}${noticeJobUnit?' has-job-link':''}`;if(noticeJobUnit){n.replaceChildren();const textSpan=document.createElement('span');textSpan.textContent=message;const btn=document.createElement('button');btn.type='button';btn.className='notice-job-btn';btn.textContent='View log';btn.onclick=event=>{event.stopPropagation();openJobLogInPanel(noticeJobUnit)};n.append(textSpan,btn);n.onclick=()=>openJobLogInPanel(noticeJobUnit)}else{n.onclick=null;n.textContent=message}}
    function running(target){return jobs.some(j=>j.target===target&&['running','pending','starting'].includes(j.state))}
    const detailError=t=>{const error=t?.error;if(error===null||error===undefined||error===''||(typeof error==='object'&&!error.code&&!error.message))return['None','good'];const code=typeof error==='object'?text(error.code,''):'';const message=typeof error==='object'?text(error.message,''):String(error);const value=code&&message?`${code}: ${message}`:code||message||'Unknown';return [code,message,value].some(item=>item.trim().toLowerCase()==='unknown')?['Unknown','neutral']:[value,'bad']};
    function renderDetails(t){const rebootDetail=t.type==='lxc'?'':`<div><span>Reboot required</span><strong>${t.reboot_required===null?'Unknown':t.reboot_required?'Yes':'No'}</strong></div>`;const n=document.getElementById('details'),[label,tone]=statusLabel(t.check_status),[errorText,errorTone]=detailError(t);n.hidden=false;n.innerHTML=`<h3>${esc(t.id)}</h3><div class="detail-grid"><div><span>Type</span><strong>${esc(t.type)}</strong></div><div><span>Transport</span><strong>${esc(t.transport)}</strong></div><div><span>Operating system</span><strong>${esc(t.os_detail_display||t.os||'Unknown')}</strong></div><div><span>Updater</span><strong>${esc(t.updater)}</strong></div><div><span>Check status</span><strong class="pill ${tone}">${label}</strong></div><div><span>Last check</span><strong>${esc(date(t.last_check))}</strong></div>${rebootDetail}<div><span>Last update</span><strong>${esc(t.last_update&&t.last_update.status)}</strong></div><div><span>Error</span><strong class="error-text ${errorTone}">${esc(errorText)}</strong></div></div>`;n.scrollIntoView({behavior:'smooth',block:'nearest'})}
    async function action(path,update=false,options={}){if(update&&!options.confirmed){const prompt=options.warning?`${options.warning}\n\nContinue with the update anyway?`:`Start update for "${path.split('/').pop()}"?`;if(!confirm(prompt))return}try{const d=await api(path,{method:'POST',body:options.override?JSON.stringify({allow_without_backup:true}):'{}'});notice(d.message||'Action accepted.');jobsUserCollapsed=false;jobsExpanded=true;await loadStatus();await loadJobs();document.getElementById('jobs')?.scrollIntoView({behavior:'smooth',block:'nearest'})}catch(e){if(update&&e.code==='EXTERNAL_BACKUP_REQUIRED'&&!options.override){if(confirm('No recent backup is verified for this external system.\n\nProceed without verified backup for this update only?'))return action(path,true,{...options,confirmed:true,override:true})}else notice(e.message,true)}}
    function render(data){currentStatus=data;const ts=Array.isArray(data.targets)?data.targets:[];set('total',ts.length);set('online',ts.filter(t=>t.reachable===true).length);set('attention',ts.filter(t=>healthState(t)==='attention'||t.check_status==='updates_available').length);set('generated',`Schema ${text(data.schema_version)} · generated ${date(data.generated_at)}`);const list=document.getElementById('targets');list.replaceChildren();if(!ts.length){list.innerHTML='<div class="empty">No target status is available yet. Run a check to populate the view.</div>';return}for(const t of ts){const [label,tone]=statusLabel(t.check_status),u=t.updates&&Number.isInteger(t.updates.available)?t.updates.available:'Unknown';const card=document.createElement('article');card.className='target-card';card.innerHTML=`<div class="target-top"><div><div class="target-name">${esc(t.id)}</div><div class="target-id">${esc(t.os)} · ${esc(t.transport)}</div></div><span class="pill ${tone}">${label}</span></div><div class="target-info"><div><span>Updates</span><strong>${u}</strong></div><div><span>Reachability</span><strong>${t.reachable===true?'Online':t.reachable===false?'Offline':'Unknown'}</strong></div><div><span>Type</span><strong>${esc(t.type)}</strong></div><div><span>Last check</span><strong>${esc(date(t.last_check))}</strong></div></div><div class="actions"><button class="check">Check</button><button class="primary update">${running(t.id)?'Update running':'Start update'}</button></div>`;card.addEventListener('click',e=>{if(!e.target.closest('button'))renderDetails(t)});card.querySelector('.check').addEventListener('click',e=>{e.stopPropagation();action(`/api/check/${encodeURIComponent(t.id)}`)});const b=card.querySelector('.update'),gate=updateGate(t);b.disabled=!gate.enabled;b.addEventListener('click',e=>{e.stopPropagation();action(`/api/update/${encodeURIComponent(t.id)}`,true,{warning:gate.warning})});list.appendChild(card)}}
    function updateGate(t){const status=t?.check_status;if(running(t?.id))return{enabled:false,warning:null,reason:'An update or check job is already running for this target.'};if(t?.reachable===false||status==='offline')return{enabled:false,warning:null,reason:'This target is not reachable.'};if(status==='unsupported'||t?.updateable===false)return{enabled:false,warning:null,reason:'This target is not supported for updates.'};if(status==='error')return{enabled:true,warning:'The last check for this target failed.\nReview the job log before continuing.\n\nUpdating anyway may proceed despite unresolved problems.'};if(status==='stale'||t?.check_stale===true)return{enabled:true,warning:'The last successful check may be outdated.\nRun a new check first, or continue at your own risk.'};if(!['ok','updates_available'].includes(status))return{enabled:true,warning:'No successful check is available for this target.\nIt is recommended to run a check before updating.'};return{enabled:true,warning:null}}
    function TARGET_UPDATEABLE(t){return updateGate(t).enabled}
    function rememberLogScroll(node){if(suppressLogScroll||!node.isConnected||node.id!==`log-${openJobLogId}`)return;const distance=node.scrollHeight-node.scrollTop-node.clientHeight;logAutoFollow=distance<=LOG_BOTTOM_TOLERANCE;logScrollTop=node.scrollTop;const latest=node.parentElement?.querySelector('.log-latest');if(latest)latest.hidden=logAutoFollow}
    function attachLogScroll(node){if(node.dataset.scrollAttached==='true')return;node.dataset.scrollAttached='true';node.addEventListener('scroll',()=>rememberLogScroll(node));}
    async function copyTextToClipboard(value){const textValue=String(value??'');if(navigator.clipboard&&typeof navigator.clipboard.writeText==='function'&&window.isSecureContext){try{await navigator.clipboard.writeText(textValue);return true}catch(_err){}}const area=document.createElement('textarea');area.value=textValue;area.setAttribute('readonly','');area.style.position='fixed';area.style.top='-9999px';area.style.left='-9999px';area.style.opacity='0';document.body.appendChild(area);area.focus();area.select();let ok=false;try{ok=document.execCommand('copy')}catch(_err){ok=false}finally{area.remove()}return ok}
    async function copyJobLog(unit,button=null,fallbackNode=null){if(!unit)return false;const originalLabel=button?.textContent||'Copy log';if(button){button.disabled=true;button.textContent='Copying…'}try{let logText='';try{const res=await fetch(`/api/jobs/${encodeURIComponent(unit)}/download`,{cache:'no-store'});if(res.ok)logText=await res.text()}catch(_err){}if(!logText&&fallbackNode&&fallbackNode.textContent&&fallbackNode.textContent!=='(no journal output)'){logText=fallbackNode.textContent}if(!logText){try{const d=await api(`/api/jobs/${encodeURIComponent(unit)}/log`);if(typeof d.log==='string')logText=d.log}catch(_err){}}if(!logText){notice('No job log output is available to copy.',true);return false}const copied=await copyTextToClipboard(logText);if(!copied){notice('Could not copy log output to the clipboard.',true);return false}if(button&&button.isConnected){button.textContent='Copied!';button.classList.add('copied');setTimeout(()=>{if(button.isConnected){button.textContent=originalLabel;button.classList.remove('copied')}},2000)}return true}finally{if(button&&button.isConnected)button.disabled=false}}
    function createLogActions(node,unit){let actions=node.parentElement?.querySelector('.log-actions');if(!actions){actions=document.createElement('div');actions.className='log-actions';node.insertAdjacentElement('beforebegin',actions)}let download=actions.querySelector('.job-download');if(!download){download=document.createElement('a');download.className='job-download';download.dataset.downloadJob=unit;download.href=`/api/jobs/${encodeURIComponent(unit)}/download`;download.textContent='Download full log';actions.prepend(download)}let copyBtn=actions.querySelector('.job-copy');if(!copyBtn){copyBtn=document.createElement('button');copyBtn.type='button';copyBtn.className='job-copy';copyBtn.dataset.copyJob=unit;copyBtn.textContent='Copy log';copyBtn.addEventListener('click',()=>copyJobLog(unit,copyBtn,node));download.insertAdjacentElement('afterend',copyBtn)}return actions}
    function createLogLatest(node,unit){const actions=createLogActions(node,unit);let latest=actions.querySelector('.log-latest');if(latest)return latest;latest=document.createElement('button');latest.type='button';latest.className='log-latest';latest.textContent='Jump to latest';latest.hidden=true;latest.addEventListener('click',()=>{logAutoFollow=true;node.scrollTop=node.scrollHeight;logScrollTop=node.scrollTop;latest.hidden=true});actions.append(latest);return latest}
    async function loadJobLog(unit,node){const job=jobs.find(j=>j.unit===unit),final=job&&job.state!=='running';if(final&&finalLogLoaded.has(unit)||logLoading.has(unit))return;if(!final)finalLogLoaded.delete(unit);logLoading.add(unit);try{const d=await api(`/api/jobs/${encodeURIComponent(unit)}/log`);node.hidden=false;const logText=typeof d.log==='string'?d.log:'';node.textContent=logText||'(no journal output)';if(logAutoFollow){node.scrollTop=node.scrollHeight}else{node.scrollTop=logScrollTop}logScrollTop=node.scrollTop;const latest=node.parentElement?.querySelector('.log-latest');if(latest)latest.hidden=logAutoFollow;if(final&&logText)finalLogLoaded.add(unit)}catch(e){notice(e.message,true)}finally{logLoading.delete(unit)}}
    function renderJobs(){const n=document.getElementById('jobs');if(!jobs.length){n.hidden=true;openJobLogId=null;return}if(openJobLogId&&!jobs.some(j=>j.unit===openJobLogId))openJobLogId=null;n.hidden=false;suppressLogScroll=true;n.innerHTML='<div class="section-title"><h2>Jobs</h2><span class="hint">Server-side state · safe across browser/device changes</span></div>'+jobs.map(j=>{const open=j.unit===openJobLogId;return `<div class="job"><code>${esc(j.unit)}</code><span>${esc(friendlyJobTarget(j.target))}</span><span class="pill ${j.state==='completed'?'good':j.state==='failed'||j.state==='interrupted'?'bad':'warn'}">${esc(j.state==='completed_with_warnings'?'Please check':j.state)}</span><button data-job="${esc(j.unit)}">${open?'Hide log':'Show log'}</button><div class="log" id="log-${esc(j.unit)}"${open?'':' hidden'}></div></div>`}).join('');suppressLogScroll=false;n.querySelectorAll('button[data-job]').forEach(b=>b.addEventListener('click',async()=>{const unit=b.dataset.job;const node=document.getElementById(`log-${unit}`);if(openJobLogId===unit){openJobLogId=null;node.hidden=true;b.textContent='Show log';return}openJobLogId=unit;logAutoFollow=true;logScrollTop=0;node.hidden=false;b.textContent='Hide log';await loadJobLog(unit,node);attachLogScroll(node)}));if(openJobLogId){const node=document.getElementById(`log-${openJobLogId}`);if(node){node.scrollTop=logAutoFollow?node.scrollHeight:logScrollTop;loadJobLog(openJobLogId,node).then(()=>{if(openJobLogId===node.id.slice(4))attachLogScroll(node)})}}}
    async function loadStatus(generation=authGeneration){try{const d=await api('/api/status',{cache:'no-store'});if(generation!==authGeneration||!window.__uu_authenticated)return;try{render(d)}catch(e){console.error('Status render failed',e);if(!csrfToken)return;notice('The status view could not be rendered.',true);set('generated','Status render error');document.getElementById('targets').innerHTML='<div class="empty error">The status view could not be rendered.</div>'}}catch(e){if(generation!==authGeneration||!window.__uu_authenticated)return;if(!csrfToken)return;notice(e.message,true);set('generated','Status unavailable');document.getElementById('targets').innerHTML='<div class="empty">The status file is missing or invalid.</div>'}finally{completeInitialSystemDataPart('inventory',generation);completeInitialSystemDataPart('status',generation)}}
    function isStatusRefreshJob(job){return ['check','update','repair','reboot'].includes(job?.type)}
    let jobsRequestSeq=0, lastVisibilityRefreshAt=0, lastFinishedJobUnit=null, lastStartedJobUnit=null, workNeededCollapsed=false, workNeededShowAllClear=false, workNeededLastJobUnit=null;
    const dismissedFinishedJobs=new Set();
    function formatJobDuration(startedAt,finishedAt){if(!startedAt)return '';const start=Date.parse(startedAt),end=finishedAt?Date.parse(finishedAt):Date.now();if(!Number.isFinite(start)||!Number.isFinite(end))return '';const sec=Math.max(0,Math.round((end-start)/1000));if(sec<60)return `${sec}s`;const min=Math.floor(sec/60),rem=sec%60;return rem?`${min}m ${rem}s`:`${min}m`}
    function jobFinishedValue(job){const finished=Date.parse(job?.finished_at||'');if(Number.isFinite(finished))return finished;return jobSortValue(job||{})}
    function selectPrimaryTerminalJob(candidates){if(!Array.isArray(candidates)||!candidates.length)return null;const sorted=[...candidates].sort((a,b)=>{const diff=jobFinishedValue(b)-jobFinishedValue(a);if(Math.abs(diff)<=15000){const aGlobal=a?.target==='all-systems'?1:0,bGlobal=b?.target==='all-systems'?1:0;if(aGlobal!==bGlobal)return bGlobal-aGlobal;const aRemote=a?.remote?1:0,bRemote=b?.remote?1:0;if(aRemote!==bRemote)return aRemote-bRemote}if(diff!==0)return diff;return String(b?.unit||'').localeCompare(String(a?.unit||''))});return sorted[0]}
    function jobOutcomeMessage(job){const targetLabel=job?.target==='all-systems'?'all systems':friendlyJobTarget(job?.target),verb=job?.type==='check'?'Check':job?.type==='repair'?'Repair':job?.type==='reboot'?'Reboot':job?.type==='selfupdate'?'Self-update':'Update';if(job?.state==='completed')return [`${verb} for ${targetLabel} completed.`,false];if(job?.state==='skipped')return [`${verb} for ${targetLabel}: no updates were needed.`,false];if(job?.state==='completed_with_warnings'){const diagSummary=job?.diagnostic?.summary;if(diagSummary)return [`${verb} for ${targetLabel} finished with warnings: ${diagSummary}`,false];const errCount=(currentStatus.targets||[]).filter(t=>t&&(t.check_status==='error'||Boolean(t.error))).length;const suffix=job?.type==='check'&&errCount>0?` (${errCount} target${errCount===1?'':'s'} need attention)`:'';return [`${verb} for ${targetLabel} finished with warnings${suffix}.`,false]}if(job?.state==='cancelled')return [`${verb} for ${targetLabel} was cancelled.`,false];if(job?.state==='interrupted')return [`${verb} for ${targetLabel} was interrupted.`,true];const exitPart=Number.isInteger(job?.exit_code)?` (exit ${job.exit_code})`:'';const diagSummary=job?.diagnostic?.summary;return [diagSummary?`${verb} for ${targetLabel} failed${exitPart}: ${diagSummary}`:`${verb} for ${targetLabel} failed${exitPart}.`,true]}
    async function loadJobs(generation=authGeneration){const reqSeq=++jobsRequestSeq;try{const d=await api('/api/jobs',{cache:'no-store'});if(reqSeq!==jobsRequestSeq||generation!==authGeneration||!window.__uu_authenticated)return;const previous=new Map(jobs.map(job=>[job.unit,job.state]));jobs=sortJobs(Array.isArray(d.jobs)?d.jobs:[]);const terminalStates=['completed','completed_with_warnings','skipped','failed','interrupted','cancelled'];const activeStates=['running','pending','starting','unresolved'];const newlyFinished=jobs.filter(job=>terminalStates.includes(job.state)&&(activeStates.includes(previous.get(job.unit))||(lastStartedJobUnit&&job.unit===lastStartedJobUnit)));const primaryFinished=selectPrimaryTerminalJob(newlyFinished);const statusRefreshJobFinished=newlyFinished.some(isStatusRefreshJob);if(primaryFinished){lastFinishedJobUnit=primaryFinished.unit;dismissedFinishedJobs.delete(lastFinishedJobUnit);if(statusRefreshJobFinished){workNeededCollapsed=false;workNeededShowAllClear=true;workNeededLastJobUnit=primaryFinished.unit}if(newlyFinished.some(job=>job.unit===lastStartedJobUnit))lastStartedJobUnit=null}renderJobs();reorderJobDom();if(jobsLoadError){jobsLoadError=false;notice('Job list refreshed.')}if(statusRefreshJobFinished){await loadStatus(generation);if(openDetailId){const refreshed=(currentStatus.targets||[]).find(item=>item&&item.id===openDetailId);if(refreshed){openDetailId=null;renderDetails(refreshed)}}}if(reqSeq!==jobsRequestSeq||generation!==authGeneration||!window.__uu_authenticated)return;if(primaryFinished){const [msg,isErr]=jobOutcomeMessage(primaryFinished);notice(msg,isErr,primaryFinished.unit);renderDashboardJobStatus()}clearTimeout(pollTimer);pollTimer=setTimeout(()=>loadJobs(generation),jobs.some(isActiveJob)?2000:10000);render(currentStatus)}catch(e){if(reqSeq!==jobsRequestSeq||generation!==authGeneration||!window.__uu_authenticated)return;if(!jobsLoadError){jobsLoadError=true;notice('Job list could not be refreshed. Existing job data is retained; retrying shortly.',true)}clearTimeout(pollTimer);pollTimer=setTimeout(()=>loadJobs(generation),10000)}}
    updaterVersion=null;
    function versionDisplay(data,value,commitValue,betaValue){if(!value)return 'Unavailable';let display=value;if(data?.branch==='beta'&&Number.isInteger(betaValue))display+=` Beta ${betaValue}`;else if(data?.branch==='develop')display+=' develop';if((data?.branch==='beta'||data?.branch==='develop')&&/^[0-9a-f]{40}$/.test(commitValue||''))display+=` · ${commitValue.slice(0,7)}`;return display}
    const shortCommit=value=>value&&/^[0-9a-f]{40}$/.test(value)?value.slice(0,7):(value||'Unknown');
    const versionFooterDisplay=data=>data?.state==='ok'?versionDisplay(data,data.installed,data.commit,data.beta):'version unavailable';
    function versionDialogRows(data){const rows=[`<div><span>Installed version</span><strong>${esc(data.installed||'Unavailable')}</strong></div>`,`<div><span>Available version</span><strong>${esc(data.available||'Unavailable')}</strong></div>`];if(data.branch)rows.push(`<div><span>Branch</span><strong>${esc(data.branch)}</strong></div>`);if(Number.isInteger(data.beta))rows.push(`<div><span>${data.branch==='develop'?'Target Beta':'Beta'}</span><strong>${esc(data.beta)}</strong></div>`);const installedCommit=/^[0-9a-f]{40}$/.test(data.commit||''),availableCommit=/^[0-9a-f]{40}$/.test(data.available_commit||'');if(installedCommit&&availableCommit&&data.commit!==data.available_commit){rows.push(`<div><span>Installed commit</span><strong>${esc(shortCommit(data.commit))}</strong></div>`,`<div><span>Available commit</span><strong>${esc(shortCommit(data.available_commit))}</strong></div>`)}else if(installedCommit){rows.push(`<div><span>Commit</span><strong>${esc(shortCommit(data.commit))}</strong></div>`)}if(data.tag)rows.push(`<div><span>Tag</span><strong>${esc(data.tag)}</strong></div>`);return rows.join('')}
    function renderUpdaterVersion(data){updaterVersion=data;const label=document.getElementById('updater-version-label'),indicator=document.getElementById('updater-version-indicator'),updateButton=document.getElementById('updater-version-update');label.textContent=versionFooterDisplay(data);indicator.hidden=!(data.state==='ok'&&data.update_available===true);updateButton.disabled=!(data.state==='ok'&&data.update_available===true&&data.branch);updateButton.textContent=data.state==='ok'&&data.update_available===true?'Update now':'Up to date';const content=document.getElementById('updater-version-content');if(data.state!=='ok'){content.innerHTML='<p class="hint">Version check unavailable. Try again later.</p>';return}let rows=(data.components||[]).map(c=>`<tr><th>${esc(c.name)}</th><td>${esc(c.installed??c.local??'Unknown')}</td><td>${esc(c.available??c.server??'Unknown')}</td></tr>`).join('');content.innerHTML=`<div class="detail-grid">${versionDialogRows(data)}</div><table class="version-components"><thead><tr><th>Component</th><th>Installed</th><th>Available</th></tr></thead><tbody>${rows||'<tr><td colspan="3">No component details available.</td></tr>'}</tbody></table>`}
    async function loadUpdaterVersion(force=false){try{const data=await api(`/api/updater-version${force?'?force=1':''}`,{cache:'no-store'});renderUpdaterVersion(data);return data}catch(_error){const data={state:'unavailable',update_available:false,components:[]};renderUpdaterVersion(data);return data}}
    function scheduleUpdaterVersionCheck(){clearTimeout(versionStartupTimer);clearTimeout(versionRetryTimer);versionRetryUsed=false;versionStartupTimer=setTimeout(async()=>{const data=await loadUpdaterVersion();if(data.state==='unavailable'&&!versionRetryUsed){versionRetryUsed=true;versionRetryTimer=setTimeout(()=>loadUpdaterVersion(),7000)}},2500)}
    function openUpdaterVersion(){document.getElementById('updater-version-modal').classList.add('open')}
    document.getElementById('updater-version-indicator').onclick=openUpdaterVersion;document.getElementById('updater-version-footer').onclick=openUpdaterVersion;document.getElementById('updater-version-close').onclick=()=>document.getElementById('updater-version-modal').classList.remove('open');document.getElementById('updater-version-check').onclick=()=>loadUpdaterVersion(true);document.getElementById('updater-version-update').onclick=async()=>{if(!updaterVersion?.branch||updaterVersion.update_available!==true)return;const button=document.getElementById('updater-version-update');button.disabled=true;try{const data=await api('/api/updater-update',{method:'POST',body:JSON.stringify({branch:updaterVersion.branch})});document.getElementById('updater-version-message').textContent=data.message||'Updater self-update job started.';await loadJobs()}catch(error){document.getElementById('updater-version-message').textContent=error.message;document.getElementById('updater-version-message').className='management-message error';button.disabled=false}};
    document.getElementById('login-tfa-cancel').onclick=cancelTfa;document.getElementById('login-tfa-webauthn').onclick=beginWebauthn;
    document.getElementById('login-form').onsubmit=async event=>{event.preventDefault();const form=event.currentTarget;if(form.dataset.submitting==='true'||(!pendingTfa&&!authRealmsReady))return;const message=document.getElementById('login-message');message.className='management-message';message.textContent='';setLoginLoading(true);try{let request,endpoint;if(pendingTfa){request={challenge_id:pendingTfa.challenge_id,type:document.getElementById('login-tfa-type').value,response:document.getElementById('login-tfa-response').value};endpoint='/api/login/tfa'}else{request={username:form.elements.username.value,password:form.elements.password.value,realm:form.elements.realm.value};endpoint='/api/login'}const r=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(request)});const d=await r.json();if(d.code==='TFA_REQUIRED'&&d.challenge_id){setLoginLoading(false);showTfaChallenge(d);return}if(!r.ok){const error=new Error(d.error?.message||d.message||'Login failed');error.code=d.error?.code||d.code;throw error}csrfToken=d.csrf;pendingTfa=null;form.reset();message.className='management-message success';message.textContent='Login successful';showDashboard();startDashboardLoad()}catch(error){setLoginLoading(false);message.className='management-message error';message.textContent=error.message||'Login failed'}};
    const logout=async()=>{if(logoutInProgress)return;logoutInProgress=true;const token=csrfToken,generation=authGeneration;stopAuthenticatedBackgroundWork();setLogoutLoading(true);try{const headers={'Content-Type':'application/json'};if(token)headers['X-CSRF-Token']=token;const response=await fetch('/api/logout',{method:'POST',headers,body:'{}'});const data=await response.json().catch(()=>null);if(!response.ok||!data||data.authenticated!==false)throw new Error(data?.error?.message||'Logout failed. Your session may still be active.');showLogin('You have been signed out.')}catch(error){if(window.__uu_authenticated&&generation===authGeneration)startAuthenticatedBackgroundWork(generation);notice(error.message||'Logout failed. Your session may still be active.',true)}finally{logoutInProgress=false;setLogoutLoading(false)}};document.getElementById('logout').onclick=logout;document.getElementById('logout-menu')?.addEventListener('click',logout);
  </script>
  <div id="target-modal" class="modal-backdrop" role="dialog" aria-modal="true"><form id="target-modal-form" class="modal"><div style="display:flex;align-items:center;gap:10px"><h3 id="target-modal-title">External system</h3><button type="button" class="modal-close" id="target-modal-cancel">Close</button></div><div class="management-form open"><label>Name<input name="id" required pattern="[A-Za-z0-9][A-Za-z0-9_.-]*"></label><label>Host / IP<input name="host" required pattern="[A-Za-z0-9_.:-]+"></label><label>SSH user<input name="user" required pattern="[A-Za-z_][A-Za-z0-9_.-]*"></label><label>SSH port<input name="port" type="number" min="1" max="65535" value="22" required></label><label>Identity file (optional)<input name="identity_file" placeholder="/root/.ssh/key"></label><div class="form-actions"><button type="submit" class="primary">Save</button><button type="button" id="target-modal-test">Test connection</button></div><div id="target-modal-message" class="management-message form-wide" role="status"></div></div></form></div>
  <script>
    let openNodes=new Set(), jobsExpanded=false, jobsUserCollapsed=false, openDetailId=null;
    const isActiveJob=j=>['running','pending','starting','unresolved'].includes(j?.state);
    function jobSortValue(job){const parsed=Date.parse(job.started_at||job.finished_at||'');if(Number.isFinite(parsed))return parsed;const match=String(job.unit||'').match(/-(\d{8})-(\d{6})(?:-|$)/);if(match){const value=Date.parse(`${match[1].slice(0,4)}-${match[1].slice(4,6)}-${match[1].slice(6,8)}T${match[2].slice(0,2)}:${match[2].slice(2,4)}:${match[2].slice(4,6)}Z`);if(Number.isFinite(value))return value}return 0}
    function sortJobs(items){return [...items].sort((a,b)=>jobSortValue(b)-jobSortValue(a)||String(b.unit||'').localeCompare(String(a.unit||'')))}
    function reorderJobDom(){const list=document.querySelector('#jobs .job-list');if(!list)return;jobs.forEach(job=>{const item=[...list.children].find(candidate=>candidate.dataset.unit===job.unit);if(item)list.appendChild(item)})}
    const nodeLabel=t=>String(t.id||'').replace(/^host:/,'');
    const friendlyType=t=>({host:'Proxmox node',lxc:'LXC container',vm:'Virtual machine',external:'External system'}[String(t?.type||'').toLowerCase()]||String(t?.type||'Unknown'));
    const friendlyTarget=t=>{if(!t)return '';const type=String(t.type||'').toLowerCase();if(type==='host')return nodeLabel(t);if((type==='lxc'||type==='vm')&&t.name)return `${t.id} · ${t.name}`;return String(t.name||t.id||'').replace(/^host:/,'')};
    const friendlyJobTarget=target=>{const direct=target&&typeof target==='object'?target:null,id=direct?direct.id||direct.target:target,item=direct?.name||direct?.type?direct:(currentStatus.targets||[]).find(candidate=>candidate&&String(candidate.id||'')===String(id||''));return item?friendlyTarget(item):String(id||'').replace(/^host:/,'')};
    const jobTitle=job=>`${String(job?.type||'update').toUpperCase()} · ${friendlyJobTarget(job?.target)}`;
    const isProxmoxNode=t=>t&&t.type==='host'&&String(t.id||'').startsWith('host:');
    const nodeNameOrder=new Intl.Collator(undefined,{numeric:true,sensitivity:'base'});
    const sortNodes=items=>[...items].sort((a,b)=>nodeNameOrder.compare(nodeLabel(a),nodeLabel(b)));
    const targetNode=(t,nodes)=>t.node|| (nodes.length===1?nodeLabel(nodes[0]):null);
    const knownUpdates=t=>t.updates&&Number.isInteger(t.updates.available)?t.updates.available:null;
    const securitySplitSupported=t=>t?.security_split_supported===true||(!Object.prototype.hasOwnProperty.call(t||{},'security_split_supported')&&(t?.updater==='apt'||Object.prototype.hasOwnProperty.call(t||{},'normal_updates')||Object.prototype.hasOwnProperty.call(t||{},'security_updates')));
    const knownNormalUpdates=t=>securitySplitSupported(t)&&Number.isInteger(t?.normal_updates)?t.normal_updates:null;
    const knownSecurityUpdates=t=>securitySplitSupported(t)&&Number.isInteger(t?.security_updates)?t.security_updates:null;
    const knownTotalOnlyUpdates=t=>!securitySplitSupported(t)&&Number.isInteger(t?.updates?.available)?t.updates.available:null;
    const updateValue=value=>Number.isInteger(value)?String(value):'Unknown';
    const isTargetExcludedBySelection=t=>{if(!t||typeof targetSelection==='undefined'||!targetSelection?.enabled||typeof selectionKey!=='function')return false;const id=selectionKey(t);return targetSelection.check?.[id]==='exclude'&&targetSelection.update?.[id]==='exclude'};
    const isSkippedTarget=t=>Boolean(t&&(t.skipped===true||t.check_status==='skipped'||(t.excluded_from_check===true&&t.excluded_from_update===true)||isTargetExcludedBySelection(t)));
    const visibleTargets=data=>(Array.isArray(data?.targets)?data.targets:[]).filter(t=>!isSkippedTarget(t));
    const updateSummary=targets=>{const items=targets.filter(t=>t&&!isSkippedTarget(t)),normal=items.map(knownNormalUpdates),security=items.map(knownSecurityUpdates),other=items.map(knownTotalOnlyUpdates),knownNormal=normal.filter(Number.isInteger),knownSecurity=security.filter(Number.isInteger),knownOther=other.filter(Number.isInteger),parts=[];if(knownNormal.length)parts.push(`${knownNormal.reduce((a,v)=>a+v,0)} normal`);if(knownSecurity.length)parts.push(`${knownSecurity.reduce((a,v)=>a+v,0)} security`);if(knownOther.length)parts.push(`${knownOther.reduce((a,v)=>a+v,0)} other`);return items.length?(parts.length?parts.join(' · '):'Updates unknown'):'0 normal · 0 security'};
    const osOverviewName=t=>text(t.os_display,'Unknown');
    const osDetailName=t=>text(t.os_detail_display,t.os||'Unknown');
    const healthState=t=>{if(isSkippedTarget(t))return'unknown';if(t?.health_state)return t.health_state;const status=t?.check_status;if(status==='error'||status==='offline')return'attention';if(!['ok','updates_available'].includes(status))return['not_checked','skipped','stopped','unknown',undefined,null,''].includes(status)?'unknown':'known';if(t?.reachable!==true||!t?.last_check||!Number.isInteger(t?.updates?.available))return'unknown';const split=securitySplitSupported(t);return split&&(!Number.isInteger(t?.normal_updates)||!Number.isInteger(t?.security_updates))?'unknown':'known'};
    const statusTone=t=>{const skipped=isSkippedTarget(t),[fallbackLabel,fallbackTone]=skipped?['Skipped','neutral']:statusLabel(t.check_status),normal=knownNormalUpdates(t),security=knownSecurityUpdates(t),totalOnly=knownTotalOnlyUpdates(t),health=healthState(t),hasError=!skipped&&['bad'].includes(fallbackTone),securityClass=!skipped&&security!==null&&security>0&&!hasError?' security-warn':'';let label=fallbackLabel,tone=fallbackTone;if(!skipped&&!hasError){if(['ok','updates_available'].includes(t.check_status)&&health==='unknown'){label='Unknown';tone='neutral'}else if(security!==null&&security>0){label='Security updates';tone='warn'}else if((normal!==null&&normal>0)||(totalOnly!==null&&totalOnly>0)){label='Updates available';tone='warn'}else if((securitySplitSupported(t)&&normal===0&&security===0)||(!securitySplitSupported(t)&&totalOnly===0)){label='Healthy';tone='good'}else if(securitySplitSupported(t)&&normal===0&&security===null){label='Unknown';tone='neutral'}}return `<span class="pill ${tone}${securityClass}">${label}</span>`};
    const updateFields=t=>securitySplitSupported(t)?`<div><span>Normal updates</span><strong>${updateValue(knownNormalUpdates(t))}</strong></div><div><span>Security updates</span><strong>${updateValue(knownSecurityUpdates(t))}</strong></div>`:`<div><span>Updates</span><strong>${updateValue(knownTotalOnlyUpdates(t))}</strong></div>`;
    const pendingPackages=t=>Array.isArray(t?.packages)?t.packages.filter(p=>p&&typeof p.name==='string'&&p.name):[];
    const pendingPackagePreview=t=>{const pkgs=pendingPackages(t);if(!pkgs.length)return'';const names=pkgs.slice(0,3).map(p=>p.name);return pkgs.length>3?`${names.join(', ')} +${pkgs.length-3} more`:names.join(', ')};
    const pendingPackageTooltip=t=>pendingPackages(t).map(p=>p.old_version&&p.new_version?`${p.name}: ${p.old_version} → ${p.new_version}`:p.name).join('\n');
    const pendingPackagesSection=t=>{const pkgs=pendingPackages(t);if(!pkgs.length)return'';const items=pkgs.map(p=>`<li><code>${esc(p.name)}</code>${p.old_version&&p.new_version?`<span>${esc(p.old_version)} → ${esc(p.new_version)}</span>`:''}</li>`).join('');return`<div class="pending-packages"><span>Pending packages (${pkgs.length})</span><ul>${items}</ul></div>`};
    const isWindowsTarget=t=>/windows/i.test([t?.os,t?.os_version,t?.os_detail_display,t?.os_display,t?.updater,t?.windows_update?.source].filter(Boolean).join(' '));
    const windowsInstallationLabel=t=>{const status=String(t?.last_update?.status||'').toLowerCase();if(status==='success'||status==='completed')return'Installation successful';if(status==='failed'||status==='interrupted')return'Installation failed';return'Unknown';};
    const windowsLastCheck=t=>['ok','updates_available'].includes(t?.check_status)&&t?.last_check?date(t.last_check):'Unknown';
    const windowsVerificationLabel=t=>{const history=t?.windows_update;if(history?.post_reboot_verified===true)return'Post-reboot check successful';if(history?.post_reboot_verified===false)return'Post-reboot check pending';return'Unknown';};
    const windowsWuaResult=value=>{const number=Number(value),labels={0:'Not started',1:'In progress',2:'Succeeded',3:'Succeeded with errors',4:'Failed',5:'Aborted'};return Number.isInteger(number)&&Object.prototype.hasOwnProperty.call(labels,number)?labels[number]:`Unknown (${value===null||value===undefined?'—':value})`};
    const windowsHresult=value=>{if(value===null||value===undefined||value==='')return'—';const number=Number(value);if(!Number.isInteger(number))return String(value);return`0x${(number>>>0).toString(16).padStart(8,'0').toUpperCase()}`};
    const windowsHistoryMeta=t=>{const metadata=t?.windows_update;if(!metadata||!Array.isArray(metadata.history))return'History unavailable';if(!metadata.queried_at)return'Cached history';const queried=Date.parse(metadata.queried_at);const stale=!Number.isFinite(queried)||Date.now()-queried>300000;return`${stale?'Cached history · stale':'History last updated'}: ${esc(date(metadata.queried_at))}`;};
    const windowsHistoryTable=history=>{if(!Array.isArray(history))return'<p class="windows-history-empty">History unavailable.</p>';if(!history.length)return'<p class="windows-history-empty">No Windows Update Agent history entries were returned.</p>';const rows=history.map(entry=>{const kb=Array.isArray(entry?.kb)?entry.kb.filter(item=>typeof item==='string'&&item).join(', '):'Unknown';return`<tr><td>${esc(date(entry?.date))}</td><td>${esc(kb)}</td><td>${esc(entry?.title||'Unknown')}</td><td>${esc(entry?.operation||'Unknown')}</td><td>${esc(windowsWuaResult(entry?.result_code))}</td><td>${esc(windowsHresult(entry?.hresult))}</td></tr>`}).join('');return`<div class="windows-history-table-wrap"><table class="windows-history"><thead><tr><th>Date</th><th>KB</th><th>Update title</th><th>Operation</th><th>Result</th><th>HRESULT</th></tr></thead><tbody>${rows}</tbody></table></div>`};
    const windowsUpdateSection=t=>{if(!isWindowsTarget(t))return'';const last=t?.last_update&&typeof t.last_update==='object'?t.last_update:{};const available=Number.isInteger(t?.updates?.available)?String(t.updates.available):'Unknown';const reboot=t?.reboot_required===true?'Yes':t?.reboot_required===false?'No':'Unknown';const history=t?.windows_update?.history;const resultCode=last.result_code===null||last.result_code===undefined?'Unknown':String(last.result_code);return`<section class="windows-update-status"><h4>Windows Update</h4><p class="windows-update-note">Updates are installed through the Windows Update Agent. Windows Settings may temporarily display outdated update information. The current update status is determined by the latest Windows Update Agent check.</p><div class="detail-grid"><div><span>Update source</span><strong>Windows Update Agent</strong></div><div><span>Last successful check</span><strong>${esc(windowsLastCheck(t))}</strong></div><div><span>Available updates</span><strong>${esc(available)}</strong></div><div><span>Last known installation</span><strong>${esc(date(last.timestamp))}</strong></div><div><span>Installation result</span><strong>${esc(windowsInstallationLabel(t))}</strong></div><div><span>Agent result code</span><strong>${esc(resultCode)}</strong></div><div><span>Reboot required</span><strong>${esc(reboot)}</strong></div><div><span>Verification</span><strong>${esc(windowsVerificationLabel(t))}</strong></div></div><h5>Windows Update Agent history</h5><p class="windows-history-meta">${windowsHistoryMeta(t)}</p>${windowsHistoryTable(history)}</section>`;};
    function closeDetails(){const n=document.getElementById('details');openDetailId=null;n.hidden=true;n.replaceChildren()}
    function rebootTargetSupported(t){return ['host','lxc','vm','external'].includes(t.type)&&t.reboot_required===true&&!isWindowsTarget(t)}
    function rebootTargetBlocked(t){return running(t.id)||running(t.node||'')||t.reachable!==true||t.check_status==='offline'}
    const REPAIR_OPTIONS=[{id:'full-repair',label:'Full APT / dpkg repair',desc:'Safely clears stale unheld locks, finishes interrupted dpkg, fixes broken dependencies, and refreshes APT lists.',cmd:'safe lock check → dpkg --configure -a → apt-get -f install -y → apt-get update'},{id:'dpkg-configure',label:'Finish interrupted dpkg',desc:'Completes packages left half-configured after an interrupted update or reboot.',cmd:'dpkg --configure -a --force-confdef --force-confold'},{id:'apt-fix-broken',label:'Fix broken dependencies',desc:'Resolves unmet package dependencies and repairs half-installed packages.',cmd:'apt-get -o DPkg::Lock::Timeout=60 -f install -y'},{id:'clear-apt-locks',label:'Clear stale APT / dpkg locks',desc:'Checks lock files with fuser/lsof/flock; aborts if held by an active process, removes stale locks only, then runs dpkg --configure -a.',cmd:'safe check & remove unheld /var/lib/{dpkg,apt}/*lock → dpkg --configure -a'},{id:'apt-refresh-clock',label:'Refresh APT lists (clock-skew safe)',desc:'Updates package indexes with lock wait and 15-minute clock-skew tolerance.',cmd:'apt-get update -y -o DPkg::Lock::Timeout=60 -o Acquire::Max-FutureTime=900'},{id:'apt-clean',label:'Clean APT cache & autoremove',desc:'Clears cached .deb archives to free disk space and removes orphaned packages.',cmd:'apt-get clean && apt-get --purge autoremove -y && apt-get autoclean -y'}];
    function repairTargetSupported(t){return Boolean(t&&['host','lxc','vm','external'].includes(t.type)&&!isWindowsTarget(t))}
    function repairTargetBlocked(t){return !t||running(t.id)||((t.type==='host'||t.type==='external')&&t.check_status==='offline')}
    let activeRepairTarget=null;
    function closeRepairModal(){const modal=document.getElementById('repair-modal');if(modal)modal.classList.remove('open');activeRepairTarget=null}
    function openRepairModal(t){if(!repairTargetSupported(t))return;const modal=document.getElementById('repair-modal'),targetLabel=document.getElementById('repair-modal-target'),errorBox=document.getElementById('repair-modal-error'),list=document.getElementById('repair-options-list'),msg=document.getElementById('repair-modal-message'),runBtn=document.getElementById('repair-run-btn');if(!modal||!list)return;activeRepairTarget=t;if(targetLabel)targetLabel.textContent=`${friendlyType(t)} · ${friendlyTarget(t)}${t.node&&t.type!=='host'?` (on ${t.node})`:''}`;const [errText]=detailError(t),hasErr=t.check_status==='error'||Boolean(t.error);if(errorBox){if(hasErr&&errText&&errText!=='No recorded error'){errorBox.hidden=false;errorBox.innerHTML=`<strong>Current recorded error</strong><span>${esc(errText)}</span>`}else{errorBox.hidden=true;errorBox.replaceChildren()}}const defaultAction=/lock|frontend/i.test(errText||'')?'clear-apt-locks':/not valid yet|clock/i.test(errText||'')?'apt-refresh-clock':/dpkg|configure|audit/i.test(errText||'')?'dpkg-configure':'full-repair';list.replaceChildren();REPAIR_OPTIONS.forEach(opt=>{const label=document.createElement('label');label.className='repair-option';label.innerHTML=`<input type="radio" name="repair_action" value="${esc(opt.id)}"${opt.id===defaultAction?' checked':''}><span class="repair-option-body"><strong>${esc(opt.label)}</strong><span class="repair-option-desc">${esc(opt.desc)}</span><code class="repair-option-cmd">${esc(opt.cmd)}</code></span>`;list.appendChild(label)});if(msg){msg.className='management-message';const guestAutoStart=(t.type==='lxc'||t.type==='vm')&&(t.check_status==='stopped'||t.check_status==='offline'||t.reachable===false);msg.textContent=repairTargetBlocked(t)?((t.type==='host'||t.type==='external')&&t.check_status==='offline'?'This target is currently offline.':'A job is already running for this target.'):(guestAutoStart?'This guest is currently stopped; the repair job will start it automatically and shut it back down when finished.':'')}if(runBtn)runBtn.disabled=repairTargetBlocked(t);modal.classList.add('open')}
    async function runTargetRepair(t,actionId,triggerBtn=null){if(!repairTargetSupported(t)||repairTargetBlocked(t))return false;const opt=REPAIR_OPTIONS.find(item=>item.id===actionId);if(!opt)return false;const label=t.type==='host'?`node ${friendlyTarget(t)}`:friendlyTarget(t);if(!confirm(`Run "${opt.label}" on ${label}?\n\nCommand: ${opt.cmd}\n\nLive output will appear in the Jobs section.`))return false;if(triggerBtn)triggerBtn.disabled=true;try{const result=await api(`/api/targets/${encodeURIComponent(t.id)}/repair`,{method:'POST',body:JSON.stringify({action:actionId})});notice(result.message||`${opt.label} started.`);closeRepairModal();jobsUserCollapsed=false;jobsExpanded=true;await loadJobs();await loadStatus();document.getElementById('jobs')?.scrollIntoView({behavior:'smooth',block:'nearest'});return true}catch(error){const modal=document.getElementById('repair-modal'),msg=document.getElementById('repair-modal-message');if(modal?.classList.contains('open')&&msg){msg.className='management-message error';msg.textContent=error.message||'Repair job could not be started.'}notice(error.message||'Repair job could not be started.',true);return false}finally{if(triggerBtn&&triggerBtn.isConnected)triggerBtn.disabled=false}}
    document.getElementById('repair-modal-close')?.addEventListener('click',closeRepairModal);
    document.getElementById('repair-cancel-btn')?.addEventListener('click',closeRepairModal);
    document.getElementById('repair-modal')?.addEventListener('click',event=>{if(event.target.id==='repair-modal')closeRepairModal()});
    document.getElementById('repair-form')?.addEventListener('submit',async event=>{event.preventDefault();if(!activeRepairTarget)return;const selected=event.currentTarget.querySelector('input[name="repair_action"]:checked')?.value||'full-repair';await runTargetRepair(activeRepairTarget,selected,document.getElementById('repair-run-btn'))});
    async function rebootTarget(t){if(!rebootTargetSupported(t)||rebootTargetBlocked(t))return;const label=t.type==='host'?`node ${friendlyTarget(t)}`:t.type==='external'?`external system ${friendlyTarget(t)}`:`${t.type==='lxc'?'CT':'VM'} ${t.id} · ${friendlyTarget(t)}`;if(t.type==='host'){if(!confirm(`Reboot ${label}?\n\nRunning guests on this node may be affected.`))return;if(!confirm('Confirm node reboot\n\nThis will reboot the entire Proxmox node.'))return}else if(!confirm(`Reboot ${label} now?\n\nThe system will be restarted.`))return;const button=document.querySelector('[data-reboot-target]');if(button)button.disabled=true;try{const result=await api(`/api/targets/${encodeURIComponent(t.id)}/reboot`,{method:'POST',body:'{}'});if(result?.job)lastStartedJobUnit=result.job;notice(result.message||'Reboot initiated.');await loadJobs();await loadStatus()}catch(error){notice(error.message||'Reboot could not be started.',true)}finally{if(button&&document.body.contains(button))button.disabled=false}}
    async function refreshWindowsHistory(t){if(!isWindowsTarget(t)||!t.id)return;const metadata=t.windows_update;if(metadata&&Array.isArray(metadata.history)&&metadata.queried_at){const age=Date.now()-Date.parse(metadata.queried_at);if(Number.isFinite(age)&&age<300000)return}try{await api(`/api/windows-history/${encodeURIComponent(t.id)}/refresh`,{method:'POST',body:'{}'});notice('Windows Update history refresh started.');setTimeout(()=>loadStatus(),1500)}catch(error){if(error?.code!=='JOB_ALREADY_RUNNING')notice(error.message||'Windows Update history is currently unavailable.',true)}}
    function renderDetails(t){const n=document.getElementById('details');if(openDetailId===t.id){closeDetails();return}const skipped=isSkippedTarget(t),[rawErrorText,rawErrorTone]=detailError(t),errorText=skipped?'None':rawErrorText,errorTone=skipped?'good':rawErrorTone,hasError=!skipped&&(t.check_status==='error'||Boolean(t.error)),clearErrorAction=hasError?`<div class="error-detail-action"><button type="button" class="danger clear-errors-btn" data-clear-target-error="${esc(t.id)}">Clear error</button></div>`:'',skipDetail=(skipped||t.skip_reason?.message)?`<div><span>Skip reason</span><strong>${esc(t.skip_reason?.message||'Excluded from check and update in settings.')}</strong></div>`:'',rebootAction=rebootTargetSupported(t)?`<button type="button" class="danger" data-reboot-target="${esc(t.id)}" ${rebootTargetBlocked(t)?'disabled':''}>Reboot now</button>`:'',rebootDetail=['host','lxc','vm','external'].includes(t.type)?`<div><span>Reboot required</span><strong class="${t.reboot_required===true?'reboot-required':''}">${t.reboot_required===null?'Unknown':t.reboot_required?'Yes':'No'}</strong>${rebootAction?`<div class="reboot-detail-action">${rebootAction}</div>`:''}</div>`:'',backup=t.type==='external'&&t.backup_status?text(t.backup_status.status,'Unknown'):'Not applicable',repairSection=repairTargetSupported(t)?`<section class="repair-detail-section"><h4>System repair &amp; CLI fixes</h4><p class="hint">Run safe APT/dpkg repair commands directly on ${esc(friendlyTarget(t))} to recover from broken packages, interrupted installs, stale locks, or clock skew.</p><div class="repair-quick-grid">${REPAIR_OPTIONS.map(opt=>`<button type="button" class="repair-quick-btn${opt.id==='full-repair'?' primary':''}" data-repair-action="${esc(opt.id)}" title="${esc(opt.cmd)}" ${repairTargetBlocked(t)?'disabled':''}>${esc(opt.label)}</button>`).join('')}</div></section>`:'';openDetailId=t.id;n.hidden=false;n.innerHTML=`<div class="details-heading"><h3>${esc(friendlyTarget(t))}</h3><button type="button" class="details-close">Close details</button></div><div class="detail-sections"><section><h4>System</h4><div class="detail-grid"><div><span>Type</span><strong>${esc(friendlyType(t))}</strong></div><div><span>Node</span><strong>${esc(t.node||'Not assigned')}</strong></div><div><span>Transport</span><strong>${esc(t.transport)}</strong></div><div><span>Operating system</span><strong>${esc(osDetailName(t))}</strong></div></div></section><section><h4>Updates</h4><div class="detail-grid"><div><span>Updater</span><strong>${esc(t.updater)}</strong></div>${updateFields(t)}${rebootDetail}</div>${pendingPackagesSection(t)}</section>${windowsUpdateSection(t)}<section><h4>Status</h4><div class="detail-grid"><div><span>Check status</span><strong>${statusTone(t)}</strong></div>${skipDetail}<div><span>Last check</span><strong>${esc(date(t.last_check))}</strong></div><div><span>Last update</span><strong>${esc(t.last_update&&t.last_update.status)}</strong></div><div><span>Backup safety</span><strong>${esc(backup)}</strong></div><div><span>Error</span><strong class="error-text ${errorTone}">${esc(errorText)}</strong>${clearErrorAction}</div></div></section>${repairSection}</div>`;n.querySelector('.details-close').onclick=closeDetails;if(rebootAction)n.querySelector('[data-reboot-target]').onclick=()=>rebootTarget(t);if(clearErrorAction)n.querySelector('[data-clear-target-error]').onclick=event=>clearTargetErrors(t.id,event.currentTarget);n.querySelectorAll('[data-repair-action]').forEach(btn=>btn.addEventListener('click',event=>runTargetRepair(t,btn.dataset.repairAction,event.currentTarget)));n.scrollIntoView({behavior:'smooth',block:'nearest'});refreshWindowsHistory(t)}
    function guestIdentity(t){return esc(friendlyTarget(t))}
    function toggleGroup(key){if(openNodes.has(key))openNodes.clear();else{openNodes.clear();openNodes.add(key)}render(currentStatus)}
    async function nodeAction(node,update=false,target=null){const key=`${update?'update':'check'}:${node}`,button=document.querySelector(`[data-node-action="${CSS.escape(key)}"]`);if(button?.disabled)return;const gate=update&&target?updateGate(target):{enabled:true,warning:null};if(update&&!gate.enabled)return;if(update&&!confirm(`${gate.warning?`${gate.warning}\n\n`:''}Update ${node.replace(/^host:/,'')}?\n\nOnly this Proxmox node will be updated. LXCs and VMs are not updated.`))return;document.querySelectorAll(`[data-node="${CSS.escape(node)}"]`).forEach(item=>{item.disabled=true});try{const d=await api(`/api/${update?'update-node':'check-node'}/${encodeURIComponent(node)}`,{method:'POST',body:'{}'});notice(d.message||'Action accepted.');jobsUserCollapsed=false;jobsExpanded=true;await loadStatus();await loadJobs();document.getElementById('jobs')?.scrollIntoView({behavior:'smooth',block:'nearest'})}catch(error){notice(error.message,true)}finally{document.querySelectorAll(`[data-node="${CSS.escape(node)}"]`).forEach(item=>{item.disabled=false})}}
    async function refreshStatusSoon(attempt=0){if(attempt>=12||!window.__uu_authenticated)return;await new Promise(resolve=>setTimeout(resolve,2500));if(!window.__uu_authenticated)return;try{await loadStatus()}finally{refreshStatusSoon(attempt+1)}}
    function globalAction(update=false){const button=document.getElementById(update?'update-all':'check-all');if(button?.disabled)return;if(update){const ts=visibleTargets(currentStatus),updates=ts.map(knownUpdates).filter(Number.isInteger).reduce((a,v)=>a+v,0),offline=ts.filter(t=>t.reachable===false).length;if(!confirm(`Update all systems?\n\n${updates} available updates are currently reported across the visible status. ${offline} system${offline===1?' is':'s are'} offline.\n\nConfigured update rules and safety checks will be respected.`))return}document.querySelectorAll('.global-action').forEach(item=>{item.disabled=true;item.dataset.submitting='true'});button.textContent=update?'Starting updates…':'Starting check…';api(`/api/${update?'update-all':'check-all'}`,{method:'POST',body:'{}'}).then(async d=>{if(d?.unit)lastStartedJobUnit=d.unit;notice(d.message||'Action accepted.');jobsUserCollapsed=false;jobsExpanded=true;await loadStatus();await loadJobs();const dashStatus=document.getElementById('dashboard-job-status');if(dashStatus&&!dashStatus.hidden)dashStatus.scrollIntoView({behavior:'smooth',block:'nearest'});else document.getElementById('jobs')?.scrollIntoView({behavior:'smooth',block:'nearest'});refreshStatusSoon()}).catch(error=>notice(error.message,true)).finally(()=>{document.querySelectorAll('.global-action').forEach(item=>{delete item.dataset.submitting;item.disabled=false});button.textContent=update?'Update all systems':'Check all systems';syncGlobalActionButtons()})}
    function nodeGroup(node,guests,host){const actionNode=host?.id||node,open=openNodes.has(node),guestLabel=`${guests.length} guest${guests.length===1?'':'s'}`,rebootBadge=host?.reboot_required===true?'<span class="reboot-required-badge">Reboot required</span>':'',statusBadges=host?`${statusTone(host)}${rebootBadge}`:'',card=document.createElement('article');card.className=`node-group${open?' open':''}`;card.innerHTML=`<div class="group-header"><button class="group-toggle" type="button" aria-expanded="${open}" aria-label="${open?'Collapse':'Expand'} ${esc(node)}"><span class="chevron" aria-hidden="true"></span></button><div class="group-title"><strong>${esc(node)}</strong><small>Proxmox node</small></div>${host?`<div class="group-status">${statusBadges}</div>`:''}</div><div class="group-info"><span class="group-updates">${updateSummary((host?[host]:guests).filter(Boolean))} · ${guestLabel}</span></div><div class="group-actions"><button class="node-action node-check" data-node-action="check:${esc(actionNode)}" data-node="${esc(actionNode)}" type="button">Check node</button><button class="node-action node-update" data-node-action="update:${esc(actionNode)}" data-node="${esc(actionNode)}" type="button">Update node</button><button class="node-details">Details</button></div>`;const nodeGate=host?updateGate(host):{enabled:true,warning:null};card.querySelector('.node-update').disabled=!nodeGate.enabled;card.querySelector('.group-header').addEventListener('click',e=>{if(e.target.closest('.group-toggle'))return;toggleGroup(node)});card.querySelector('.group-toggle').addEventListener('click',e=>{e.stopPropagation();toggleGroup(node)});card.querySelector('.node-details').addEventListener('click',e=>{e.stopPropagation();if(host)renderDetails(host)});card.querySelector('.node-check').addEventListener('click',e=>{e.stopPropagation();nodeAction(actionNode)});card.querySelector('.node-update').addEventListener('click',e=>{e.stopPropagation();nodeAction(actionNode,true,host)});const groupActions=card.querySelector('.group-actions'),groupActionsLabel=document.createElement('span');groupActionsLabel.className='group-actions-label';groupActionsLabel.textContent='Node actions';groupActions.prepend(groupActionsLabel,selectionControls(host||{id:actionNode,type:'host'},true));let panel=null;if(open){panel=document.createElement('section');panel.className='guest-panel';panel.innerHTML=`<div class="guest-panel-title">Guests on ${esc(node)}</div>${selectionHeader()}<div class="guest-list"></div>`;guests.forEach(t=>panel.querySelector('.guest-list').appendChild(targetRow(t)))}return{card,panel}}
    function externalGroup(targets){const group=document.createElement('section');const open=openNodes.has('__external__');group.className=`external-group${open?' open':''}`;group.innerHTML=`<div class="group-header"><button class="group-toggle" type="button" aria-expanded="${open}" aria-label="${open?'Collapse':'Expand'} external systems"><span class="chevron" aria-hidden="true"></span></button><div class="group-title"><div><strong>External systems</strong><small>${targets.length} target${targets.length===1?'':'s'}</small></div></div><div class="group-summary"><span>${updateSummary(targets)}</span></div></div><div class="group-body">${selectionHeader()}<div class="guest-list"></div></div>`;group.querySelector('.group-header').addEventListener('click',()=>toggleGroup('__external__'));group.querySelector('.group-toggle').addEventListener('click',e=>{e.stopPropagation();toggleGroup('__external__')});targets.forEach(t=>group.querySelector('.guest-list').appendChild(targetRow(t)));return group}
    function targetNeedsAttention(t){if(!t||isSkippedTarget(t))return false;if(healthState(t)==='attention')return true;if(t.check_status==='error'||t.check_status==='offline'||Boolean(t.error))return true;if(t.reboot_required===true)return true;const normal=knownNormalUpdates(t),security=knownSecurityUpdates(t),other=knownTotalOnlyUpdates(t),avail=knownUpdates(t),hasKnownZeroUpdates=(avail===0)||(securitySplitSupported(t)&&normal===0&&security===0);if((security!==null&&security>0)||(normal!==null&&normal>0)||(other!==null&&other>0)||(avail!==null&&avail>0))return true;return t.check_status==='updates_available'&&!hasKnownZeroUpdates}
    function describeTargetWork(t){const reasons=[],hasError=t.check_status==='error'||Boolean(t.error),offline=t.check_status==='offline'||(t.reachable===false&&!['not_checked','skipped','stopped'].includes(t.check_status)),normal=knownNormalUpdates(t),security=knownSecurityUpdates(t),totalOnly=knownTotalOnlyUpdates(t),avail=knownUpdates(t),reboot=t.reboot_required===true,lastFailed=['failed','interrupted'].includes(String(t?.last_update?.status||'').toLowerCase()),hasKnownZeroUpdates=(avail===0)||(securitySplitSupported(t)&&normal===0&&security===0),pkgPreview=pendingPackagePreview(t),pkgTip=pendingPackageTooltip(t);let severity=3,tone='warn';if(hasError){severity=0;tone='bad';const [errText]=detailError(t);const cleaned=errText&&errText!=='None'&&errText!=='Unknown'?errText:'Check or update error';reasons.push({kind:'error',label:`Error: ${cleaned.length>140?`${cleaned.slice(0,137)}…`:cleaned}`,title:cleaned})}if(offline){if(severity>1){severity=1;tone='bad'}reasons.push({kind:'offline',label:'Offline / unreachable',title:'Target could not be reached during the last check.'})}const hasSecurity=security!==null&&security>0,hasNormal=normal!==null&&normal>0,hasOther=totalOnly!==null&&totalOnly>0,hasUnknownCountUpdates=t.check_status==='updates_available'&&!hasKnownZeroUpdates;if(hasSecurity||hasNormal){if(severity>2&&hasSecurity)severity=2;const parts=[];if(hasSecurity)parts.push(`${security} security`);if(hasNormal)parts.push(`${normal} normal`);const baseLabel=`${parts.join(' · ')} update${((security||0)+(normal||0))===1?'':'s'}`;reasons.push({kind:hasSecurity?'security':'updates',label:pkgPreview?`${baseLabel}: ${pkgPreview}`:baseLabel,title:pkgTip||`${parts.join(', ')} pending`})}else if(hasOther){const baseLabel=`${totalOnly} update${totalOnly===1?'':'s'} available`;reasons.push({kind:'updates',label:pkgPreview?`${baseLabel}: ${pkgPreview}`:baseLabel,title:pkgTip||`${totalOnly} updates pending`})}else if(avail!==null&&avail>0){const baseLabel=`${avail} update${avail===1?'':'s'} available`;reasons.push({kind:'updates',label:pkgPreview?`${baseLabel}: ${pkgPreview}`:baseLabel,title:pkgTip||`${avail} updates pending`})}else if(hasUnknownCountUpdates){reasons.push({kind:'updates',label:pkgPreview?`Updates available: ${pkgPreview}`:'Updates available',title:pkgTip||'Updates available'})}if(reboot){reasons.push({kind:'reboot',label:'Reboot required',title:'A reboot is required to finish applying installed updates.'})}if(lastFailed&&!hasError){if(severity>1){severity=1;tone='bad'}const rc=Number.isInteger(t?.last_update?.exit_code)?` (exit ${t.last_update.exit_code})`:'';reasons.push({kind:'error',label:`Last update failed${rc}`,title:`Last update finished with status ${t.last_update.status}${rc}`})}if(!reasons.length)reasons.push({kind:'attention',label:'Needs attention',title:'Target requires review'});return{severity,tone,reasons,hasError,offline,hasUpdates:hasSecurity||hasNormal||hasOther||(avail!==null&&avail>0)||hasUnknownCountUpdates,reboot}}
    function workTargetTypeTag(t){const type=String(t?.type||'').toLowerCase();return type==='host'?'HOST':type==='lxc'?'LXC':type==='vm'?'VM':'EXT'}
    function renderWorkNeeded(data=currentStatus){const container=document.getElementById('dashboard-work-needed');if(!container)return;const ts=visibleTargets(data),nodes=sortNodes(ts.filter(isProxmoxNode)),attentionTargets=ts.filter(targetNeedsAttention);const metricCard=document.getElementById('attention')?.closest('.metric');if(metricCard){metricCard.classList.toggle('metric-interactive',attentionTargets.length>0||workNeededShowAllClear);metricCard.setAttribute('role','button');metricCard.setAttribute('tabindex','0');metricCard.setAttribute('aria-controls','dashboard-work-needed');metricCard.setAttribute('aria-expanded',String(!container.hidden&&!workNeededCollapsed));metricCard.title=attentionTargets.length>0?`View ${attentionTargets.length} system${attentionTargets.length===1?'':'s'} needing attention`:'All systems healthy'}const recentTerminalCheckOrUpdate=jobs.some(j=>!isActiveJob(j)&&isStatusRefreshJob(j)&&!dismissedFinishedJobs.has(j.unit)&&(j.unit===lastFinishedJobUnit||j.unit===workNeededLastJobUnit||(j.finished_at&&Number.isFinite(Date.parse(j.finished_at))&&(Date.now()-Date.parse(j.finished_at))<=600000)));if(!attentionTargets.length){if(!workNeededShowAllClear&&!recentTerminalCheckOrUpdate){container.hidden=true;container.replaceChildren();return}if(!ts.length){container.hidden=true;container.replaceChildren();return}container.hidden=false;const card=document.createElement('article');card.className='work-needed-panel tone-good';card.innerHTML=`<div class="work-needed-head"><div class="work-needed-title"><strong>Work needed</strong><span class="work-needed-count good">0 systems</span><span class="work-needed-summary">All ${ts.length} active system${ts.length===1?'':'s'} are up to date — no action required.</span></div><div class="work-needed-controls"><button type="button" data-work-dismiss>Dismiss</button></div></div>`;card.querySelector('[data-work-dismiss]').onclick=()=>{workNeededShowAllClear=false;workNeededLastJobUnit=null;container.hidden=true;container.replaceChildren()};container.replaceChildren(card);return}container.hidden=false;const described=attentionTargets.map(t=>({target:t,info:describeTargetWork(t)}));const errTotal=described.filter(x=>x.info.hasError).length,offlineTotal=described.filter(x=>x.info.offline).length,updTotal=described.filter(x=>x.info.hasUpdates).length,rebootTotal=described.filter(x=>x.info.reboot).length;const summaryParts=[];if(errTotal)summaryParts.push(`${errTotal} error${errTotal===1?'':'s'}`);if(offlineTotal)summaryParts.push(`${offlineTotal} offline`);if(updTotal)summaryParts.push(`${updTotal} with updates`);if(rebootTotal)summaryParts.push(`${rebootTotal} reboot${rebootTotal===1?'':'s'} needed`);const groups=[];const nodeOrder=nodes.map(nodeLabel);const byNode=new Map();const externalItems=[],unassignedItems=[];described.forEach(entry=>{const t=entry.target;if(isProxmoxNode(t)){const n=nodeLabel(t);if(!byNode.has(n))byNode.set(n,[]);byNode.get(n).push(entry)}else if(t.type==='lxc'||t.type==='vm'){const n=targetNode(t,nodes);if(n){if(!byNode.has(n))byNode.set(n,[]);byNode.get(n).push(entry)}else unassignedItems.push(entry)}else externalItems.push(entry)});const allNodeNames=[...new Set([...nodeOrder,...byNode.keys()])].sort((a,b)=>nodeNameOrder.compare(a,b));allNodeNames.forEach(name=>{const items=byNode.get(name);if(!items||!items.length)return;items.sort((a,b)=>{const aHost=a.target.type==='host'?0:1,bHost=b.target.type==='host'?0:1;if(aHost!==bHost)return aHost-bHost;if(a.info.severity!==b.info.severity)return a.info.severity-b.info.severity;return nodeNameOrder.compare(String(a.target.id||''),String(b.target.id||''))});groups.push({key:name,title:name,subtitle:'Proxmox node',items})});if(unassignedItems.length){unassignedItems.sort((a,b)=>a.info.severity-b.info.severity||nodeNameOrder.compare(String(a.target.id||''),String(b.target.id||'')));groups.push({key:'__unassigned__',title:'Unassigned guests',subtitle:'Proxmox guests',items:unassignedItems})}if(externalItems.length){externalItems.sort((a,b)=>a.info.severity-b.info.severity||nodeNameOrder.compare(String(a.target.id||''),String(b.target.id||'')));groups.push({key:'__external__',title:'External systems',subtitle:'SSH targets',items:externalItems})}const panel=document.createElement('article');panel.className=`work-needed-panel${errTotal||offlineTotal?' tone-bad':' tone-warn'}${workNeededCollapsed?' collapsed':''}`;panel.innerHTML=`<div class="work-needed-head"><div class="work-needed-title"><strong>Work needed</strong><span class="work-needed-count ${errTotal||offlineTotal?'bad':'warn'}">${attentionTargets.length} system${attentionTargets.length===1?'':'s'}</span><span class="work-needed-summary">${esc(summaryParts.join(' · '))}</span></div><div class="work-needed-controls"><button type="button" data-work-toggle aria-expanded="${!workNeededCollapsed}">${workNeededCollapsed?'Show details':'Hide details'}</button></div></div><div class="work-needed-body"${workNeededCollapsed?' hidden':''}></div>`;panel.querySelector('[data-work-toggle]').onclick=()=>{workNeededCollapsed=!workNeededCollapsed;renderWorkNeeded(currentStatus)};const body=panel.querySelector('.work-needed-body');groups.forEach(group=>{const grpEl=document.createElement('section');grpEl.className='work-needed-group';grpEl.dataset.workNode=group.key;const grpUpdates=updateSummary(group.items.map(x=>x.target)),grpErrors=group.items.filter(x=>x.info.hasError).length,grpReboots=group.items.filter(x=>x.info.reboot).length;const grpMetaParts=[`${group.items.length} item${group.items.length===1?'':'s'}`];if(grpErrors)grpMetaParts.push(`${grpErrors} error${grpErrors===1?'':'s'}`);if(grpUpdates&&grpUpdates!=='Updates unknown')grpMetaParts.push(grpUpdates);if(grpReboots)grpMetaParts.push(`${grpReboots} reboot`);grpEl.innerHTML=`<div class="work-needed-group-head"><div class="work-needed-group-title"><strong>${esc(group.title)}</strong><small>${esc(group.subtitle)}</small></div><span class="work-needed-group-meta">${esc(grpMetaParts.join(' · '))}</span></div><div class="work-needed-list"></div>`;const listEl=grpEl.querySelector('.work-needed-list');group.items.forEach(({target:t,info})=>{const row=document.createElement('div');row.className=`work-needed-row tone-${info.tone}`;row.dataset.targetId=t.id;const reasonHtml=info.reasons.map(r=>`<span class="work-reason kind-${esc(r.kind)}" title="${esc(r.title||r.label)}">${esc(r.label)}</span>`).join('');const gate=updateGate(t),canUpdate=info.hasUpdates&&gate.enabled,canRepair=info.hasError&&repairTargetSupported(t)&&!repairTargetBlocked(t),canReboot=info.reboot&&rebootTargetSupported(t)&&!rebootTargetBlocked(t),canCheck=(info.hasError||info.offline)&&!running(t.id);row.innerHTML=`<div class="work-target"><span class="work-target-type">${esc(workTargetTypeTag(t))}</span><button type="button" class="work-target-name" data-work-details>${esc(friendlyTarget(t))}</button></div><div class="work-reasons">${reasonHtml}</div><div class="work-actions">${canRepair?'<button type="button" data-work-repair>Repair</button>':''}${canUpdate?`<button type="button" class="primary" data-work-update>${running(t.id)?'Running':'Update'}</button>`:''}${canReboot?'<button type="button" class="danger" data-work-reboot>Reboot</button>':''}${canCheck?'<button type="button" data-work-check>Check</button>':''}<button type="button" data-work-details>Details</button></div>`;row.querySelectorAll('[data-work-details]').forEach(btn=>btn.addEventListener('click',()=>renderDetails(t)));row.querySelector('[data-work-repair]')?.addEventListener('click',()=>openRepairModal(t));row.querySelector('[data-work-reboot]')?.addEventListener('click',()=>rebootTarget(t));row.querySelector('[data-work-check]')?.addEventListener('click',()=>{if(t.type==='host')nodeAction(t.id,false,t);else action(`/api/check/${encodeURIComponent(t.id)}`)});row.querySelector('[data-work-update]')?.addEventListener('click',()=>{if(t.type==='host')nodeAction(t.id,true,t);else action(`/api/update/${encodeURIComponent(t.id)}`,true,{warning:gate.warning})});listEl.appendChild(row)});body.appendChild(grpEl)});container.replaceChildren(panel)}
    function focusWorkNeeded(){const container=document.getElementById('dashboard-work-needed');if(!container)return;const attentionCount=visibleTargets(currentStatus).filter(targetNeedsAttention).length;if(!attentionCount){workNeededShowAllClear=true}workNeededCollapsed=false;renderWorkNeeded(currentStatus);if(!container.hidden)container.scrollIntoView({behavior:'smooth',block:'nearest'})}
    document.addEventListener('click',event=>{const metric=event.target.closest('.dashboard-kpis .metric');if(metric&&metric.querySelector('#attention')){focusWorkNeeded()}});
    document.addEventListener('keydown',event=>{if(event.key!=='Enter'&&event.key!==' ')return;const metric=event.target.closest?.('.dashboard-kpis .metric');if(metric&&metric.querySelector('#attention')){event.preventDefault();focusWorkNeeded()}});
    function render(data){currentStatus=data;const ts=visibleTargets(data),nodes=sortNodes(ts.filter(isProxmoxNode)),guests=ts.filter(t=>t.type==='lxc'||t.type==='vm'),external=ts.filter(t=>!isProxmoxNode(t)&&t.type!=='lxc'&&t.type!=='vm'),errorCount=ts.filter(t=>t&&(t.check_status==='error'||Boolean(t.error))).length,clearErrorsBtn=document.getElementById('clear-errors-btn');if(clearErrorsBtn){clearErrorsBtn.hidden=errorCount===0;clearErrorsBtn.disabled=errorCount===0;clearErrorsBtn.textContent=errorCount>0?`Clear errors (${errorCount})`:'Clear errors'}set('total',ts.length);set('online',ts.filter(t=>t.reachable===true).length);set('attention',ts.filter(targetNeedsAttention).length);set('generated',`Schema ${text(data.schema_version)} · generated ${date(data.generated_at)}`);renderWorkNeeded(data);const list=document.getElementById('targets');list.replaceChildren();if(!ts.length){list.innerHTML='<div class="empty">No active target status is available yet. Run a check to populate the view.</div>';return}const hostByNode=new Map(nodes.map(host=>[nodeLabel(host),host]));const guestNodeNames=[...new Set(guests.map(t=>targetNode(t,nodes)).filter(Boolean))];const allNodeNames=[...new Set([...hostByNode.keys(),...guestNodeNames])].sort((a,b)=>nodeNameOrder.compare(a,b));if(allNodeNames.length){const grid=document.createElement('div');grid.className='node-grid';let openPanel=null,assigned=new Set();allNodeNames.forEach(node=>{const host=hostByNode.get(node)||null,members=guests.filter(t=>targetNode(t,nodes)===node);members.forEach(t=>assigned.add(t.id));const parts=nodeGroup(node,members,host);grid.appendChild(parts.card);if(parts.panel)openPanel=parts.panel});const unassigned=guests.filter(t=>!assigned.has(t.id));if(unassigned.length){const parts=nodeGroup('Guests without node assignment',unassigned,null);grid.appendChild(parts.card);if(parts.panel)openPanel=parts.panel}list.appendChild(grid);if(openPanel)list.appendChild(openPanel)}else if(guests.length){const grid=document.createElement('div');grid.className='node-grid';const parts=nodeGroup('Guests without node assignment',guests,null);grid.appendChild(parts.card);list.appendChild(grid);if(parts.panel)list.appendChild(parts.panel)}if(external.length)list.appendChild(externalGroup(external))}
    function renderJobs(){const n=document.getElementById('jobs');if(!jobs.length){n.hidden=true;openJobLogId=null;return}if(openJobLogId&&!jobs.some(j=>j.unit===openJobLogId))openJobLogId=null;const runningCount=jobs.filter(isActiveJob).length,finished=jobs.length-runningCount;n.hidden=false;suppressLogScroll=true;n.innerHTML=`<div class="section-title"><button class="job-toggle"><span class="chevron" aria-hidden="true"></span><span>Jobs <span class="job-count">(${runningCount} running, ${finished} finished)</span></span></button><span class="job-summary">Server-side state · safe across browser/device changes</span></div><div class="job-list"></div>`;suppressLogScroll=false;n.classList.toggle('collapsed',!jobsExpanded);n.querySelector('.job-toggle').addEventListener('click',()=>{jobsExpanded=!jobsExpanded;jobsUserCollapsed=!jobsExpanded;n.classList.toggle('collapsed',!jobsExpanded)});const list=n.querySelector('.job-list');jobs.forEach(j=>{const item=document.createElement('div');item.className='job';const open=j.unit===openJobLogId;item.innerHTML=`<code>${esc(j.unit)}</code><span>${esc(j.target)}</span><span class="pill ${j.state==='completed'?'good':j.state==='failed'||j.state==='interrupted'?'bad':'warn'}">${esc(j.state==='completed_with_warnings'?'Please check':j.state)}</span><button data-job="${esc(j.unit)}">${open?'Hide log':'Show log'}</button><div class="log" id="log-${esc(j.unit)}"${open?'':' hidden'}></div>`;list.appendChild(item)});n.querySelectorAll('button[data-job]').forEach(b=>b.addEventListener('click',async()=>{const unit=b.dataset.job,node=document.getElementById(`log-${unit}`);jobsUserCollapsed=false;jobsExpanded=true;n.classList.remove('collapsed');if(openJobLogId===unit){openJobLogId=null;node.hidden=true;b.textContent='Show log';return}openJobLogId=unit;logAutoFollow=true;logScrollTop=0;node.hidden=false;b.textContent='Hide log';await loadJobLog(unit,node);attachLogScroll(node)}));if(openJobLogId){const node=document.getElementById(`log-${openJobLogId}`);if(node){node.scrollTop=logAutoFollow?node.scrollHeight:logScrollTop;loadJobLog(openJobLogId,node).then(()=>{if(openJobLogId===node.id.slice(4))attachLogScroll(node)})}}}
    document.getElementById('jobs').addEventListener('click',e=>{const button=e.target.closest('button[data-job]');if(button&&button.textContent==='Show log')finalLogLoaded.delete(button.dataset.job)},true);
    async function stopJobByUnit(unit,button=null){const job=jobs.find(item=>item.unit===unit);if(!job||!isActiveJob(job))return;const targetLabel=friendlyJobTarget(job.target)||unit,kind=String(job.type||'update');const prompt=kind==='check'?`Stop running check job for ${targetLabel}?\n\nThe check will be stopped gracefully.`:`Stop running ${kind} job for ${targetLabel}?\n\nInterrupting package management or an update process may leave the target in an incomplete state.`;if(!confirm(prompt))return;if(button){button.disabled=true;button.textContent='Stopping…'}try{const data=await api(`/api/jobs/${encodeURIComponent(unit)}/cancel`,{method:'POST',body:'{}'});notice(data.already_requested?'Job stop was already requested.':'Stopping job gracefully…');await loadJobs();await loadStatus()}catch(error){notice(error.message||'The job could not be stopped.',true);if(button&&button.isConnected){button.disabled=false;button.textContent='Stop job'}}}
    async function clearJobQueue(includeRunning=false,button=null){const prompt=includeRunning?'Stop all running jobs and clear the entire job queue?\n\nActive checks or updates will be stopped gracefully before removing all job history.':'Clear all finished jobs from the queue?';if(!confirm(prompt))return;if(button){button.disabled=true;button.textContent=includeRunning?'Stopping & clearing…':'Clearing…'}try{const data=await api('/api/jobs/clear',{method:'POST',body:JSON.stringify({include_running:includeRunning})});if(includeRunning&&interactiveTerminal)await disposeInteractiveTerminal(true);notice(data.message||'Job queue cleared.');await loadJobs();await loadStatus()}catch(error){notice(error.message||'Job queue could not be cleared.',true)}finally{if(button&&button.isConnected){button.disabled=false;button.textContent=includeRunning?'Stop & clear all':'Clear finished'}}}
    async function clearTargetErrors(targetId=null,button=null){const prompt=targetId?`Clear the recorded error for ${friendlyJobTarget(targetId)}?\n\nThe target will be reset to "Not checked" until the next check runs.`:'Clear all recorded system errors?\n\nTargets with errors will be reset to "Not checked" until the next check runs.';if(!confirm(prompt))return;if(button){button.disabled=true;button.textContent='Clearing…'}try{const body=targetId?{target_id:targetId}:{all:true};const data=await api('/api/status/clear-errors',{method:'POST',body:JSON.stringify(body)});notice(data.message||'Errors cleared.');const wasDetail=openDetailId;await loadStatus();if(wasDetail){const refreshed=(currentStatus.targets||[]).find(item=>item&&item.id===wasDetail);if(refreshed){openDetailId=null;renderDetails(refreshed)}else closeDetails()}}catch(error){notice(error.message||'Errors could not be cleared.',true);if(button&&button.isConnected){button.disabled=false;button.textContent=targetId?'Clear error':'Clear errors'}}}
    const jobProgressSummary=job=>{const p=job&&typeof job.progress==='object'?job.progress:null;if(!p)return null;const pct=Number.isFinite(Number(p.percent))?Math.max(0,Math.min(100,Math.round(Number(p.percent)))):null,total=Number.isInteger(p.total)?p.total:0,completed=Number.isInteger(p.completed)?p.completed:0,label=typeof p.label==='string'?p.label.trim():'';return {percent:pct,total,completed,label,indeterminate:total<=0&&(!pct||pct<=0)}};
    function openJobLogInPanel(unit){const section=document.getElementById('jobs');if(!section||!unit)return;applyPageRoute(false,'overview');jobsUserCollapsed=false;jobsExpanded=true;finalLogLoaded.delete(unit);renderJobs();section.classList.remove('collapsed');const row=[...section.querySelectorAll('.job')].find(item=>item.dataset.unit===unit);if(row){const btn=row.querySelector('button[data-job]'),logNode=row.querySelector('.log');if(openJobLogId!==unit&&btn){btn.click()}else if(logNode){logNode.hidden=false;createLogActions(logNode,unit);createLogLatest(logNode,unit);loadJobLog(unit,logNode).then(()=>attachLogScroll(logNode))}row.scrollIntoView({behavior:'smooth',block:'nearest'})}else{section.scrollIntoView({behavior:'smooth',block:'start'})}}
    function syncGlobalActionButtons(){const checkBtn=document.getElementById('check-all'),updateBtn=document.getElementById('update-all');const activeFullCheck=jobs.find(j=>isActiveJob(j)&&j.type==='check'&&j.target==='all-systems');const activeFullUpdate=jobs.find(j=>isActiveJob(j)&&j.type==='update'&&j.target==='all-systems');if(checkBtn&&checkBtn.dataset.submitting!=='true'){const p=activeFullCheck?jobProgressSummary(activeFullCheck):null;const pct=p&&!p.indeterminate&&p.percent!==null?` · ${p.percent}%`:'';checkBtn.disabled=Boolean(activeFullCheck);checkBtn.textContent=activeFullCheck?`Full check running${pct}`:'Check all systems'}if(updateBtn&&updateBtn.dataset.submitting!=='true'){const p=activeFullUpdate?jobProgressSummary(activeFullUpdate):null;const pct=p&&!p.indeterminate&&p.percent!==null?` · ${p.percent}%`:'';updateBtn.disabled=Boolean(activeFullUpdate);updateBtn.textContent=activeFullUpdate?`Full update running${pct}`:'Update all systems'}}
    function renderDashboardJobStatus(){const host=document.getElementById('dashboard-job-status');if(!host)return;const runningJobs=jobs.filter(isActiveJob);if(runningJobs.length){host.hidden=false;host.replaceChildren(...runningJobs.map(job=>{const card=document.createElement('article');card.className='dashboard-job-card tone-running';card.dataset.unit=job.unit;const kindLabel=job.source==='initial-inventory'?'INITIAL INVENTORY':job.type==='arcane'?'DOCKER (ARCANE)':String(job.type||'update').toUpperCase();const targetLabel=job.target==='all-systems'?'All systems':(job.owner_node?`${friendlyJobTarget(job.target)} · ${job.owner_node}`:friendlyJobTarget(job.target));const defaultStep=job.type==='check'?'Running check…':job.type==='repair'?'Running repair…':job.type==='reboot'?'Rebooting target…':job.type==='arcane'?'Running Arcane Docker update…':'Running update…';const progress=jobProgressSummary(job)||{percent:0,total:0,completed:0,label:defaultStep,indeterminate:true};const duration=formatJobDuration(job.started_at,null);const pctText=progress.indeterminate?'In progress…':`${progress.percent}%${progress.total>1&&progress.total!==100?` (${progress.completed}/${progress.total})`:''}`;const liveAvailable=job.state==='running';const liveLabel=job.interactive?'Live terminal':'Live output';card.innerHTML=`<div class="dashboard-job-head"><div class="dashboard-job-title"><span class="dashboard-job-dot" aria-hidden="true"></span><span class="dashboard-job-kind">${esc(kindLabel)}</span><strong>${esc(targetLabel)}</strong><span class="pill warn">${esc(jobStateLabel(job.state))}</span></div><div class="dashboard-job-actions">${liveAvailable?`<button type="button" data-dash-live>${esc(liveLabel)}</button>`:''}<button type="button" data-dash-log>View log</button><button type="button" class="danger" data-dash-stop>Stop</button></div></div><div class="dashboard-job-progress"><div class="dashboard-job-progress-meta"><span class="dashboard-job-step">${esc(progress.label||defaultStep)}</span><strong class="dashboard-job-pct">${esc(pctText)}${duration?` · ${esc(duration)}`:''}</strong></div><div class="job-progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100"${progress.indeterminate?'':` aria-valuenow="${progress.percent}"`}><div class="job-progress-fill${progress.indeterminate?' indeterminate':''}" style="width:${progress.indeterminate?'35':Math.max(4,progress.percent)}%"></div></div></div>`;const liveBtn=card.querySelector('[data-dash-live]');if(liveBtn)liveBtn.onclick=()=>job.interactive?openInteractiveTerminal(job.unit):openLiveOutput(job.unit);card.querySelector('[data-dash-log]').onclick=()=>openJobLogInPanel(job.unit);card.querySelector('[data-dash-stop]').onclick=event=>stopJobByUnit(job.unit,event.currentTarget);return card}));return}const recentTerminalCandidates=jobs.filter(j=>!isActiveJob(j)&&!dismissedFinishedJobs.has(j.unit)&&(j.unit===lastFinishedJobUnit||(j.finished_at&&Number.isFinite(Date.parse(j.finished_at))&&(Date.now()-Date.parse(j.finished_at))<=600000)));const explicitFinished=lastFinishedJobUnit?recentTerminalCandidates.find(j=>j.unit===lastFinishedJobUnit):null;const latestTerminal=explicitFinished||selectPrimaryTerminalJob(recentTerminalCandidates);if(!latestTerminal){host.hidden=true;host.replaceChildren();return}host.hidden=false;const tone=jobStateTone(latestTerminal.state);const [summaryText]=jobOutcomeMessage(latestTerminal);const kindLabel=latestTerminal.source==='initial-inventory'?'INITIAL INVENTORY':latestTerminal.type==='arcane'?'DOCKER (ARCANE)':String(latestTerminal.type||'update').toUpperCase();const targetLabel=latestTerminal.target==='all-systems'?'All systems':(latestTerminal.owner_node?`${friendlyJobTarget(latestTerminal.target)} · ${latestTerminal.owner_node}`:friendlyJobTarget(latestTerminal.target));const duration=formatJobDuration(latestTerminal.started_at,latestTerminal.finished_at);const finishedLabel=latestTerminal.finished_at?date(latestTerminal.finished_at):'';const diagFix=latestTerminal.diagnostic?.fix_hint?`<div class="dashboard-job-fix"><strong>What to do:</strong> ${esc(latestTerminal.diagnostic.fix_hint)}</div>`:'';const card=document.createElement('article');card.className=`dashboard-job-card tone-${tone} is-clickable`;card.dataset.unit=latestTerminal.unit;card.innerHTML=`<div class="dashboard-job-head"><div class="dashboard-job-title"><span class="dashboard-job-kind">${esc(kindLabel)}</span><strong>${esc(targetLabel)}</strong><span class="pill ${tone}">${esc(jobStateLabel(latestTerminal.state))}</span></div><div class="dashboard-job-actions"><button type="button" data-dash-log>View log</button><button type="button" data-dash-dismiss aria-label="Dismiss latest job status">Dismiss</button></div></div><div class="dashboard-job-meta"><span>${esc(summaryText)}</span><small>${finishedLabel?`Finished ${esc(finishedLabel)}`:''}${duration?` · ${esc(duration)}`:''}${latestTerminal.exit_code!==null&&latestTerminal.exit_code!==undefined?` · Exit ${esc(latestTerminal.exit_code)}`:''}</small></div>${diagFix}`;card.addEventListener('click',event=>{if(!event.target.closest('button'))openJobLogInPanel(latestTerminal.unit)});card.querySelector('[data-dash-log]').onclick=()=>openJobLogInPanel(latestTerminal.unit);card.querySelector('[data-dash-dismiss]').onclick=()=>{dismissedFinishedJobs.add(latestTerminal.unit);if(lastFinishedJobUnit===latestTerminal.unit)lastFinishedJobUnit=null;renderDashboardJobStatus()};host.replaceChildren(card)}
    function renderRunningIndicator(){const indicator=document.getElementById('job-running-indicator'),label=document.getElementById('job-running-label'),runningJobs=jobs.filter(isActiveJob);if(!indicator||!label)return;indicator.hidden=runningJobs.length===0;if(!runningJobs.length)return;const pcts=runningJobs.map(j=>jobProgressSummary(j)).filter(p=>p&&!p.indeterminate&&p.percent!==null).map(p=>p.percent);const pctSuffix=pcts.length?` · ${Math.round(pcts.reduce((a,b)=>a+b,0)/pcts.length)}%`:'';if(runningJobs.length===1){const j=runningJobs[0],verb=j.type==='check'?'Checking':j.type==='repair'?'Repairing':j.type==='reboot'?'Rebooting':j.type==='arcane'?'Updating Docker on':'Updating',target=j.target==='all-systems'?'all systems':friendlyJobTarget(j.target);label.textContent=`${verb} ${target}${pctSuffix}`}else{label.textContent=`${runningJobs.length} jobs running${pctSuffix}`}}
    document.getElementById('job-running-indicator').addEventListener('click',()=>{applyPageRoute(false,'overview');const section=document.getElementById('jobs');if(!section)return;jobsUserCollapsed=false;jobsExpanded=true;renderJobs();section.classList.remove('collapsed');section.scrollIntoView({behavior:'smooth',block:'start'});const first=section.querySelector('.job[data-running="true"]');first?.scrollIntoView({behavior:'smooth',block:'nearest'})});
    const refreshOnTabVisible=()=>{if(document.hidden||!window.__uu_authenticated)return;const nowMs=Date.now();if(nowMs-lastVisibilityRefreshAt<1500)return;lastVisibilityRefreshAt=nowMs;loadJobs(authGeneration)};
    document.addEventListener('visibilitychange',refreshOnTabVisible);
    window.addEventListener('focus',refreshOnTabVisible);
    function renderJobsStable(){const n=document.getElementById('jobs');if(!jobs.length){n.hidden=true;openJobLogId=null;return}if(openJobLogId&&!jobs.some(j=>j.unit===openJobLogId))openJobLogId=null;n.hidden=false;const runningCount=jobs.filter(isActiveJob).length,finishedCount=jobs.length-runningCount;if(runningCount>0&&!jobsUserCollapsed)jobsExpanded=true;let list=n.querySelector('.job-list');if(!list||!n.querySelector('.job-toggle')){n.innerHTML='<div class="section-title"><button class="job-toggle"><span class="chevron" aria-hidden="true"></span><span>Jobs <span class="job-count"></span></span></button><div class="job-header-actions"><span class="job-summary">Server-side state · safe across browser/device changes</span><button type="button" id="jobs-clear-finished" class="job-clear-btn">Clear finished</button><button type="button" id="jobs-clear-all" class="danger job-clear-btn" hidden>Stop &amp; clear all</button></div></div><div class="job-list"></div>';n.querySelector('.job-toggle').addEventListener('click',()=>{jobsExpanded=!jobsExpanded;jobsUserCollapsed=!jobsExpanded;n.classList.toggle('collapsed',!jobsExpanded)});n.querySelector('#jobs-clear-finished').addEventListener('click',event=>clearJobQueue(false,event.currentTarget));n.querySelector('#jobs-clear-all').addEventListener('click',event=>clearJobQueue(true,event.currentTarget));list=n.querySelector('.job-list')}n.classList.toggle('collapsed',!jobsExpanded);n.querySelector('.job-count').textContent=`(${runningCount} running, ${finishedCount} finished)`;const clearFinishedBtn=n.querySelector('#jobs-clear-finished'),clearAllBtn=n.querySelector('#jobs-clear-all');if(clearFinishedBtn)clearFinishedBtn.disabled=finishedCount===0;if(clearAllBtn){clearAllBtn.hidden=runningCount===0;clearAllBtn.disabled=jobs.length===0}const existing=new Map([...list.querySelectorAll('.job')].map(item=>[item.dataset.unit,item]));const seen=new Set();for(const j of jobs){let item=existing.get(j.unit);if(!item){item=document.createElement('div');item.className='job';item.dataset.unit=j.unit;item.innerHTML=`<code></code><span></span><span class="pill"></span><button data-job="${esc(j.unit)}">Show log</button><div class="log" id="log-${esc(j.unit)}" hidden></div>`;const button=item.querySelector('button[data-job]');button.addEventListener('click',async()=>{const unit=button.dataset.job,node=document.getElementById(`log-${unit}`);if(openJobLogId===unit){openJobLogId=null;finalLogLoaded.delete(unit);node.hidden=true;item.querySelector('.log-actions')?.remove();button.textContent='Show log';return}if(openJobLogId&&openJobLogId!==unit){const previous=[...document.querySelectorAll('.job')].find(candidate=>candidate.dataset.unit===openJobLogId);previous?.querySelector('.log-actions')?.remove();const previousLog=previous?.querySelector('.log');if(previousLog)previousLog.hidden=true;const previousButton=previous?.querySelector('button[data-job]');if(previousButton)previousButton.textContent='Show log'}openJobLogId=unit;finalLogLoaded.delete(unit);logAutoFollow=true;logScrollTop=0;node.hidden=false;button.textContent='Hide log';createLogActions(node,unit);const latest=createLogLatest(node,unit);latest.hidden=true;await loadJobLog(unit,node);attachLogScroll(node)});list.appendChild(item)}seen.add(j.unit);item.querySelector('code').textContent=j.unit;item.querySelector('code').title=j.unit;item.querySelector('span').textContent=j.owner_node?`${friendlyJobTarget(j.target)} · ${j.owner_node}`:friendlyJobTarget(j.target);const state=item.querySelector('.pill');state.textContent=j.state==='completed_with_warnings'?'Please check':j.state;state.className=`pill ${j.state==='completed'?'good':j.state==='failed'||j.state==='interrupted'?'bad':'warn'}`;const button=item.querySelector('button[data-job]'),node=item.querySelector('.log'),open=j.unit===openJobLogId;button.textContent=open?'Hide log':'Show log';node.hidden=!open}for(const [unit,item] of existing){if(!seen.has(unit))item.remove()}if(openJobLogId){const job=jobs.find(j=>j.unit===openJobLogId),node=document.getElementById(`log-${openJobLogId}`);if(job&&node){node.hidden=false;loadJobLog(openJobLogId,node).then(()=>{if(openJobLogId===node.id.slice(4))attachLogScroll(node)})}}}
    renderJobs=renderJobsStable;window.renderJobs=renderJobsStable;
    function normalizeJobsHeading(){const toggle=document.querySelector('#jobs .job-toggle'),label=toggle?.querySelector('span:not(.chevron)');if(!label)return;const count=label.querySelector('.job-count');label.textContent='Jobs ';if(count)label.appendChild(count)}
    function resolveJobRepairTarget(job){if(!job||!Array.isArray(currentStatus?.targets))return null;const raw=String(job.diagnostic?.repair_target_id||job.target||'');if(!raw||raw==='all-systems')return null;const candidates=raw.startsWith('node-')?[raw,`host:${raw.slice(5)}`]:(raw==='host'||raw==='local-host'?[raw]:[raw,`host:${raw}`]);return currentStatus.targets.find(t=>t&&candidates.includes(String(t.id||'')))||null}
    function decorateJobRows(){normalizeJobsHeading();const list=document.querySelector('#jobs .job-list');if(!list)return;for(const item of list.querySelectorAll('.job')){const job=jobs.find(candidate=>candidate.unit===item.dataset.unit);if(!job)continue;const active=isActiveJob(job);item.dataset.running=String(active);const target=item.querySelector('span');if(target){const label=job.source==='initial-inventory'?'INITIAL INVENTORY':job.type==='arcane'?'DOCKER (ARCANE)':String(job.type||'update').toUpperCase();target.textContent=`${label} · ${job.owner_node?`${friendlyJobTarget(job.target)} · ${job.owner_node}`:friendlyJobTarget(job.target)}`}let progressWrap=item.querySelector('.job-progress');if(active){const defaultProgressLabel=job.type==='check'?'Running check…':job.type==='repair'?'Running repair…':job.type==='reboot'?'Rebooting target…':job.type==='arcane'?'Running Arcane Docker update…':'Running update…';const progress=jobProgressSummary(job)||{percent:0,total:0,completed:0,label:defaultProgressLabel,indeterminate:true};if(!progressWrap){progressWrap=document.createElement('div');progressWrap.className='job-progress';progressWrap.innerHTML='<div class="job-progress-head"><span class="job-progress-label"></span><strong class="job-progress-pct"></strong></div><div class="job-progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><div class="job-progress-fill"></div></div>';const logNode=item.querySelector('.log');if(logNode)item.insertBefore(progressWrap,logNode);else item.appendChild(progressWrap)}const pLabel=progressWrap.querySelector('.job-progress-label'),pPct=progressWrap.querySelector('.job-progress-pct'),pTrack=progressWrap.querySelector('.job-progress-track'),pFill=progressWrap.querySelector('.job-progress-fill');pLabel.textContent=progress.label||defaultProgressLabel;if(progress.indeterminate){pPct.textContent='In progress…';pTrack.removeAttribute('aria-valuenow');pFill.classList.add('indeterminate');pFill.style.width='35%'}else{const countText=(progress.total>1&&progress.total!==100)?` · ${progress.completed}/${progress.total}`:'';pPct.textContent=`${progress.percent}%${countText}`;pTrack.setAttribute('aria-valuenow',String(progress.percent));pFill.classList.remove('indeterminate');pFill.style.width=`${Math.max(4,progress.percent)}%`}}else if(progressWrap){progressWrap.remove()}let diagBox=item.querySelector('.job-diagnostic');const diag=!active&&job.diagnostic&&typeof job.diagnostic==='object'&&job.diagnostic.summary?job.diagnostic:null;if(diag){const sev=diag.severity||(job.state==='failed'||job.state==='interrupted'?'bad':job.state==='completed_with_warnings'?'warn':'info');if(!diagBox){diagBox=document.createElement('div');diagBox.className='job-diagnostic';const anchor=item.querySelector('.log-actions')||item.querySelector('.log');if(anchor)item.insertBefore(diagBox,anchor);else item.appendChild(diagBox)}diagBox.className=`job-diagnostic tone-${sev}`;const details=Array.isArray(diag.details)?diag.details.filter(line=>line&&line!==diag.summary).slice(0,3):[];const repairTarget=diag.repair_action?resolveJobRepairTarget(job):null;const canRepair=repairTarget&&repairTargetSupported(repairTarget)&&!repairTargetBlocked(repairTarget);const headingLabel=sev==='bad'?'Error':sev==='warn'?'Warning':'Status';diagBox.innerHTML=`<div class="job-diagnostic-summary"><strong>${esc(headingLabel)}:</strong> <span>${esc(diag.summary)}</span></div>${details.length?`<div class="job-diagnostic-lines">${details.map(line=>`<code>${esc(line)}</code>`).join('')}</div>`:''}${diag.fix_hint?`<div class="job-diagnostic-fix"><strong>How to fix:</strong> <span>${esc(diag.fix_hint)}</span>${canRepair?'<button type="button" class="job-diag-repair">Open Repair</button>':''}</div>`:''}`;const repairBtn=diagBox.querySelector('.job-diag-repair');if(repairBtn&&repairTarget){repairBtn.addEventListener('click',event=>{event.stopPropagation();openRepairModal(repairTarget)})}}else if(diagBox){diagBox.remove()}let meta=item.querySelector('.job-meta');if(!meta){meta=document.createElement('small');meta.className='job-meta';item.appendChild(meta)}const started=job.started_at?date(job.started_at):'Unknown';let duration='';if(job.started_at){const end=job.finished_at?Date.parse(job.finished_at):Date.now(),start=Date.parse(job.started_at);if(Number.isFinite(start)&&Number.isFinite(end))duration=` · ${Math.max(0,Math.round((end-start)/1000))}s`};meta.textContent=`Started ${started}${duration} · Exit ${job.exit_code===null||job.exit_code===undefined?'—':job.exit_code}`}}
    const interactiveAttached=new Set(),interactiveAttachments=new Map(),interactiveQueues=new Map(),finalOutputLoaded=new Set(),finalOutputLoading=new Set();let interactiveTerminal=null,userClosedTerminal=false,reconnectTimer=null,terminalGeneration=0;
    const INPUT_BATCH_DELAY=15,INPUT_CHUNK_BYTES=2048,RESIZE_DEBOUNCE=150,TERMINAL_FONT_MIN=8,TERMINAL_FONT_MAX=16,TERMINAL_FONT_KEY='ultimate-updater-terminal-font-size';
    const interactiveKeyData={Escape:'\x1b',Tab:'\t',ArrowLeft:'\x1b[D',ArrowUp:'\x1b[A',ArrowDown:'\x1b[B',ArrowRight:'\x1b[C',Enter:'\r'};
    const interactiveEncodeBytes=bytes=>{let binary='';bytes.forEach(byte=>binary+=String.fromCharCode(byte));return btoa(binary)};
    const sendInteractiveChunk=async(unit,attachment_id,bytes)=>{const previous=interactiveQueues.get(unit)||Promise.resolve(),next=previous.catch(()=>{}).then(()=>api(`/api/jobs/${encodeURIComponent(unit)}/input`,{method:'POST',body:JSON.stringify({attachment_id,data:interactiveEncodeBytes(bytes)})}));interactiveQueues.set(unit,next);try{await next}catch(error){interactiveAttached.delete(unit);interactiveAttachments.delete(unit);if(interactiveTerminal?.unit===unit){interactiveTerminal.inputClosed=true;terminalMessage(error.message||'Terminal input failed.',true)}decorateInteractiveJobs()}};
    const flushInteractiveInput=async state=>{state.inputTimer=null;while(state.inputBuffer.length&&!state.inputClosed){const bytes=Uint8Array.from(state.inputBuffer.splice(0,INPUT_CHUNK_BYTES));await sendInteractiveChunk(state.unit,state.attachment_id,bytes)}};
    const queueInteractiveInput=value=>{const state=interactiveTerminal;if(!state||state.inputClosed)return;state.inputBuffer.push(...new TextEncoder().encode(value));if(!state.inputTimer)state.inputTimer=setTimeout(()=>flushInteractiveInput(state),INPUT_BATCH_DELAY)};
    const sendInteractiveResize=async force=>{const state=interactiveTerminal;if(!state||state.inputClosed)return;state.fitAddon.fit();const rows=state.terminal.rows,cols=state.terminal.cols;if(!force&&state.lastSize&&state.lastSize.rows===rows&&state.lastSize.cols===cols)return;if(state.resizeInFlight){state.resizeAgain=true;return}state.lastSize={rows,cols};state.resizeInFlight=true;try{await api(`/api/jobs/${encodeURIComponent(state.unit)}/resize`,{method:'POST',body:JSON.stringify({attachment_id:state.attachment_id,rows,cols})})}catch(error){if(interactiveTerminal===state)terminalMessage(error.message||'Terminal resize failed.',true)}finally{state.resizeInFlight=false;if(state.resizeAgain){state.resizeAgain=false;sendInteractiveResize(true)}}};
    const scheduleInteractiveResize=()=>{const state=interactiveTerminal;if(!state)return;state.fitAddon.fit();if(state.mode!=='interactive')return;clearTimeout(state.resizeTimer);state.resizeTimer=setTimeout(()=>{if(interactiveTerminal===state)sendInteractiveResize(false)},RESIZE_DEBOUNCE)};
    const readInteractiveFontSize=()=>{try{const stored=localStorage.getItem(TERMINAL_FONT_KEY);if(stored!==null){const size=Number(stored);if(Number.isInteger(size)&&size>=TERMINAL_FONT_MIN&&size<=TERMINAL_FONT_MAX)return size;localStorage.removeItem(TERMINAL_FONT_KEY)}}catch(_error){}return window.matchMedia?.('(max-width:720px)').matches?11:15};
    const updateInteractiveFontLabel=size=>{const label=document.getElementById('interactive-terminal-font-size');if(label)label.textContent=`${size}px`};
    const applyInteractiveFontSize=size=>{const state=interactiveTerminal;if(!state)return;const next=Math.max(TERMINAL_FONT_MIN,Math.min(TERMINAL_FONT_MAX,Math.round(size)));state.terminal.options.fontSize=next;state.fontSize=next;updateInteractiveFontLabel(next);try{localStorage.setItem(TERMINAL_FONT_KEY,String(next))}catch(_error){}scheduleInteractiveResize()};
    const terminalBytes=value=>{const binary=atob(value),bytes=new Uint8Array(binary.length);for(let i=0;i<binary.length;i++)bytes[i]=binary.charCodeAt(i);return bytes};
    const terminalStatus=(value,error=false)=>{const node=document.getElementById('interactive-terminal-status');if(!node)return;node.textContent=value;node.className=`pill ${error?'bad':value==='Connected'?'good':'warn'}`};
    const interactiveKeybarState=disabled=>{document.querySelectorAll('[data-interactive-key]').forEach(button=>{button.disabled=disabled});if(!disabled){interactiveKeybarVisibility(true);const heading=document.getElementById('interactive-terminal-heading'),help=document.getElementById('interactive-terminal-help');if(heading)heading.textContent='Live terminal';if(help)help.hidden=false}};
    const interactiveKeybarVisibility=visible=>{const keybar=document.getElementById('interactive-terminal-keybar');if(keybar)keybar.hidden=!visible};
    document.querySelectorAll('[data-interactive-key]').forEach(button=>button.addEventListener('click',()=>{const state=interactiveTerminal;if(!state||state.inputClosed)return;queueInteractiveInput(interactiveKeyData[button.dataset.interactiveKey]||'');state.terminal.focus()}));
    document.getElementById('interactive-terminal-font-decrease').onclick=()=>{const state=interactiveTerminal;if(state)applyInteractiveFontSize((state.fontSize||15)-1)};
    document.getElementById('interactive-terminal-font-increase').onclick=()=>{const state=interactiveTerminal;if(state)applyInteractiveFontSize((state.fontSize||15)+1)};
    const terminalMessage=(value,visible=true)=>{const node=document.getElementById('interactive-terminal-message');if(!node)return;node.textContent=value;node.hidden=!visible};
    const disposeInteractiveTerminal=async detach=>{const current=interactiveTerminal;if(!current)return;interactiveTerminal=null;current.inputClosed=true;if(current.inputTimer)clearTimeout(current.inputTimer);if(current.resizeTimer)clearTimeout(current.resizeTimer);current.resizeObserver?.disconnect();if(current.viewportHandler){window.visualViewport?.removeEventListener('resize',current.viewportHandler);window.removeEventListener('orientationchange',current.viewportHandler)}if(current.eventSource)current.eventSource.close();if(current.fitAddon)current.fitAddon.dispose();if(current.terminal)current.terminal.dispose();document.getElementById('interactive-terminal').replaceChildren();document.getElementById('interactive-terminal-panel').hidden=true;interactiveKeybarState(true);if(detach&&current.attachment_id){try{await api(`/api/jobs/${encodeURIComponent(current.unit)}/detach`,{method:'POST',body:JSON.stringify({attachment_id:current.attachment_id})})}catch(_error){}}interactiveAttached.delete(current.unit);interactiveAttachments.delete(current.unit);interactiveQueues.delete(current.unit);decorateInteractiveJobs()};
    const closeInteractiveTerminal=async()=>{userClosedTerminal=true;terminalGeneration++;if(reconnectTimer){clearTimeout(reconnectTimer);reconnectTimer=null}document.getElementById('interactive-terminal-panel').hidden=true;interactiveKeybarState(true);await disposeInteractiveTerminal(true)};
    const finalJobState=job=>job?.state&&job.state!=='running';
    const finalJobStatus=job=>job?.state==='cancelled'?['Job cancelled',false]:job?.state==='skipped'?['No updates needed',false]:job?.state==='completed_with_warnings'?['Finished with warnings',false]:job?.state==='failed'||(Number.isInteger(job?.exit_code)&&job.exit_code!==0&&job.exit_code!==10)?['Job failed',true]:job?.state==='interrupted'?['Job interrupted',true]:['Job finished',false];
    const showFinalOutput=async(state,job)=>{if(interactiveTerminal!==state||!finalJobState(job)||state.finalizing)return;state.finalizing=true;state.mode='final';state.inputClosed=true;state.attachment_id=null;interactiveAttached.delete(state.unit);interactiveAttachments.delete(state.unit);interactiveQueues.delete(state.unit);if(state.inputTimer)clearTimeout(state.inputTimer);if(state.resizeTimer)clearTimeout(state.resizeTimer);state.resizeObserver?.disconnect();if(state.viewportHandler){window.visualViewport?.removeEventListener('resize',state.viewportHandler);window.removeEventListener('orientationchange',state.viewportHandler)}if(state.eventSource){state.eventSource.close();state.eventSource=null}interactiveKeybarVisibility(false);interactiveKeybarState(true);const heading=document.getElementById('interactive-terminal-heading'),help=document.getElementById('interactive-terminal-help');if(heading)heading.textContent='Final output';if(help)help.hidden=true;const [status,error]=finalJobStatus(job);terminalStatus(status,error);terminalMessage(error?(job?.diagnostic?.summary||'Update failed. See the terminal output and full job log for the detailed cause.'):(job?.diagnostic?.summary||''),error||Boolean(job?.diagnostic?.summary));if(finalOutputLoaded.has(state.unit)||finalOutputLoading.has(state.unit))return;finalOutputLoading.add(state.unit);try{const result=await api(`/api/jobs/${encodeURIComponent(state.unit)}/log`);if(interactiveTerminal!==state)return;state.terminal.reset();state.terminal.write(String(result.log||'(no journal output)').replace(/\r?\n/g,'\r\n'));finalOutputLoaded.add(state.unit)}catch(loadError){if(interactiveTerminal===state)terminalMessage(loadError.message||'The final job output could not be loaded.',true)}finally{finalOutputLoading.delete(state.unit)}};
    const openInteractiveTerminal=async(unit,reconnect=false,generation=terminalGeneration)=>{if(!reconnect){userClosedTerminal=false;generation=++terminalGeneration}if(userClosedTerminal||generation!==terminalGeneration)return;const job=jobs.find(item=>item.unit===unit);if(finalJobState(job))return;if(typeof Terminal!=='function'||typeof FitAddon==='undefined'||typeof FitAddon.FitAddon!=='function'){notice('The interactive terminal assets are unavailable.',true);return}if(interactiveTerminal?.unit===unit){interactiveTerminal.terminal.focus();return}if(interactiveTerminal)await disposeInteractiveTerminal(true);let attachment_id=interactiveAttachments.get(unit),createdAttachment=false,panel=null;try{if(!attachment_id){const result=await api(`/api/jobs/${encodeURIComponent(unit)}/attach`,{method:'POST',body:'{}'});attachment_id=result.attachment_id;if(!attachment_id)throw new Error('The interactive attachment is unavailable.');createdAttachment=true;interactiveAttachments.set(unit,attachment_id);interactiveAttached.add(unit)}if(userClosedTerminal||generation!==terminalGeneration||jobs.find(item=>item.unit===unit)?.state!=='running'){if(createdAttachment)await api(`/api/jobs/${encodeURIComponent(unit)}/detach`,{method:'POST',body:JSON.stringify({attachment_id})});return}const container=document.getElementById('interactive-terminal'),currentJob=jobs.find(item=>item.unit===unit);panel=document.getElementById('interactive-terminal-panel');panel.hidden=false;const title=document.getElementById('interactive-terminal-title'),download=document.getElementById('interactive-terminal-download');if(title)title.textContent=currentJob?jobTitle(currentJob):unit;if(download)download.href=`/api/jobs/${encodeURIComponent(unit)}/download`;terminalMessage('');interactiveKeybarState(false);const fontSize=readInteractiveFontSize(),terminal=new Terminal({scrollback:2000,convertEol:false,fontSize});const fitAddon=new FitAddon.FitAddon();terminal.loadAddon(fitAddon);terminal.open(container);interactiveTerminal={unit,attachment_id,terminal,fitAddon,fontSize,eventSource:null,inputBuffer:[],inputTimer:null,inputClosed:false,resizeObserver:null,resizeTimer:null,viewportHandler:null,resizeInFlight:false,resizeAgain:false,lastSize:null,generation};const state=interactiveTerminal;updateInteractiveFontLabel(fontSize);terminal.attachCustomKeyEventHandler(event=>{if(event.type!=='keydown')return true;if(event.ctrlKey&&event.key.toLowerCase()==='c'){event.preventDefault();disposeInteractiveTerminal(true);return false}if(event.ctrlKey&&(event.key.toLowerCase()==='d'||event.key.toLowerCase()==='z')){event.preventDefault();terminalMessage('This control key is disabled for the interactive job.',true);return false}return true});terminal.onData(queueInteractiveInput);fitAddon.fit();await sendInteractiveResize(true);if(userClosedTerminal||generation!==terminalGeneration||interactiveTerminal!==state){if(interactiveTerminal===state)await disposeInteractiveTerminal(true);return}const refit=()=>{if(interactiveTerminal!==state)return;scheduleInteractiveResize()};state.viewportHandler=refit;if(typeof ResizeObserver==='function'){state.resizeObserver=new ResizeObserver(refit);state.resizeObserver.observe(container)}window.addEventListener('orientationchange',refit);window.visualViewport?.addEventListener('resize',refit);terminal.focus();const source=new EventSource(`/api/jobs/${encodeURIComponent(unit)}/stream?attachment_id=${encodeURIComponent(attachment_id)}&from=0`);state.eventSource=source;terminalStatus('Connecting…');source.onopen=()=>{if(interactiveTerminal===state&&!userClosedTerminal)terminalStatus('Connected')};source.addEventListener('attached',()=>{if(interactiveTerminal===state&&!userClosedTerminal)terminalStatus('Connected')});source.addEventListener('output',event=>{if(interactiveTerminal!==state||userClosedTerminal)return;try{terminal.write(terminalBytes(event.data))}catch(error){terminalMessage('Terminal output could not be rendered.',true);terminalStatus('Stream error',true)}});source.addEventListener('truncated',()=>{if(interactiveTerminal===state&&!userClosedTerminal)terminalMessage('Earlier terminal output is no longer available. Use “Download full log” for the complete journal.',true)});source.addEventListener('heartbeat',()=>{});source.addEventListener('closed',()=>{source.close();if(interactiveTerminal===state&&!userClosedTerminal){state.inputClosed=true;interactiveKeybarState(true);terminalStatus('Job finished')}});source.onerror=()=>{if(interactiveTerminal!==state||userClosedTerminal||state.finalizing)return;if(source.readyState===EventSource.CLOSED){terminalStatus('Stream unavailable',true);terminalMessage('The live terminal stream ended. The existing job log remains available.',true)}else terminalStatus('Reconnecting…')};decorateInteractiveJobs()}catch(error){const message=error.message||'The interactive terminal could not be opened.',state=interactiveTerminal;if(state?.unit===unit){state.inputClosed=true;if(state.inputTimer)clearTimeout(state.inputTimer);if(state.resizeTimer)clearTimeout(state.resizeTimer);state.resizeObserver?.disconnect();if(state.viewportHandler){window.visualViewport?.removeEventListener('resize',state.viewportHandler);window.removeEventListener('orientationchange',state.viewportHandler)}state.eventSource?.close();terminalStatus('Stream unavailable',true)}else if(attachment_id&&createdAttachment){try{await api(`/api/jobs/${encodeURIComponent(unit)}/detach`,{method:'POST',body:JSON.stringify({attachment_id})})}catch(_error){}}if(panel&&!userClosedTerminal){panel.hidden=false;interactiveKeybarState(true);terminalMessage(message,true);terminalStatus('Stream unavailable',true)}else if(!userClosedTerminal)notice(message,true);interactiveAttached.delete(unit);interactiveAttachments.delete(unit);interactiveQueues.delete(unit)}};
    const openLiveOutput=async unit=>{const job=jobs.find(item=>item.unit===unit);if(finalJobState(job))return;if(typeof Terminal!=='function'||typeof FitAddon==='undefined'||typeof FitAddon.FitAddon!=='function'){notice('The live output assets are unavailable.',true);return}if(interactiveTerminal?.unit===unit){interactiveTerminal.terminal.focus();return}if(interactiveTerminal)await disposeInteractiveTerminal(true);try{const panel=document.getElementById('interactive-terminal-panel'),container=document.getElementById('interactive-terminal'),currentJob=jobs.find(item=>item.unit===unit);panel.hidden=false;document.getElementById('interactive-terminal-heading').textContent='Live output';document.getElementById('interactive-terminal-title').textContent=currentJob?jobTitle(currentJob):unit;document.getElementById('interactive-terminal-download').href=`/api/jobs/${encodeURIComponent(unit)}/download`;terminalMessage('');interactiveKeybarVisibility(false);interactiveKeybarState(true);document.getElementById('interactive-terminal-help').hidden=true;const fontSize=readInteractiveFontSize(),terminal=new Terminal({scrollback:2000,convertEol:false,fontSize,disableStdin:true});const fitAddon=new FitAddon.FitAddon();terminal.loadAddon(fitAddon);terminal.open(container);interactiveTerminal={unit,mode:'output',attachment_id:null,terminal,fitAddon,fontSize,eventSource:null,inputBuffer:[],inputTimer:null,inputClosed:true,resizeObserver:null,resizeTimer:null,viewportHandler:null,resizeInFlight:false,resizeAgain:false,lastSize:null};const state=interactiveTerminal;updateInteractiveFontLabel(fontSize);fitAddon.fit();const refit=()=>{if(interactiveTerminal===state)scheduleInteractiveResize()};state.viewportHandler=refit;if(typeof ResizeObserver==='function'){state.resizeObserver=new ResizeObserver(refit);state.resizeObserver.observe(container)}window.addEventListener('orientationchange',refit);window.visualViewport?.addEventListener('resize',refit);terminal.focus();const source=new EventSource(`/api/jobs/${encodeURIComponent(unit)}/output-stream`);state.eventSource=source;terminalStatus('Connecting…');source.onopen=()=>{if(interactiveTerminal===state)terminalStatus('Connected')};source.addEventListener('attached',()=>{if(interactiveTerminal===state)terminalStatus('Connected')});source.addEventListener('output',event=>{if(interactiveTerminal!==state)return;try{terminal.write(terminalBytes(event.data))}catch(error){terminalMessage('Live output could not be rendered.',true);terminalStatus('Stream error',true)}});source.addEventListener('heartbeat',()=>{});source.addEventListener('closed',()=>{source.close();if(interactiveTerminal===state)terminalStatus('Job finished')});source.onerror=()=>{if(interactiveTerminal!==state||state.finalizing)return;if(source.readyState===EventSource.CLOSED){terminalStatus('Stream unavailable',true);terminalMessage('The live output stream ended. The existing job log remains available.',true)}else terminalStatus('Reconnecting…')};}catch(error){await disposeInteractiveTerminal(false);notice(error.message||'The live output could not be opened.',true)}};
    document.getElementById('interactive-terminal-detach').onclick=()=>closeInteractiveTerminal();
    document.getElementById('interactive-terminal-copy')?.addEventListener('click',event=>{if(interactiveTerminal?.unit)copyJobLog(interactiveTerminal.unit,event.currentTarget)});
    const decorateInteractiveJob=item=>{const unit=item.dataset.unit,job=jobs.find(candidate=>candidate.unit===unit),available=job?.interactive&&job?.socket_available&&job?.state==='running';let controls=item.querySelector('.interactive-controls');if(!available){if(controls)controls.remove();interactiveAttached.delete(unit);if(!interactiveTerminal||interactiveTerminal.unit!==unit)interactiveAttachments.delete(unit);return}if(!controls){controls=document.createElement('div');controls.className='interactive-controls';controls.innerHTML='<span class="interactive-status"></span><button type="button" data-interactive-terminal>Live terminal</button>';item.appendChild(controls);controls.querySelector('[data-interactive-terminal]').onclick=()=>openInteractiveTerminal(unit)}const attached=interactiveAttached.has(unit),status=controls.querySelector('.interactive-status'),terminalButton=controls.querySelector('[data-live-job],[data-interactive-terminal]');status.textContent=attached?'Interactive terminal attached':'Interactive terminal available';terminalButton.textContent=interactiveTerminal?.unit===unit?'Terminal open':'Live terminal';terminalButton.disabled=false};
    const decorateInteractiveJobs=()=>document.querySelectorAll('#jobs .job').forEach(decorateInteractiveJob);
    const decorateAllLiveJobs=()=>document.querySelectorAll('#jobs .job').forEach(item=>{const unit=item.dataset.unit,job=jobs.find(candidate=>candidate.unit===unit),active=isActiveJob(job),liveStream=job?.state==='running',interactive=job?.interactive===true;let controls=item.querySelector('.interactive-controls');if(!active){if(controls)controls.remove();if(!interactiveTerminal||interactiveTerminal.unit!==unit)interactiveAttachments.delete(unit);return}if(!controls){controls=document.createElement('div');controls.className='interactive-controls';controls.innerHTML='<span class="interactive-status"></span><button type="button" data-live-job></button><button type="button" class="danger job-stop-btn" data-stop-job>Stop job</button>';item.appendChild(controls);controls.querySelector('[data-live-job]').onclick=()=>interactive?openInteractiveTerminal(unit):openLiveOutput(unit);controls.querySelector('[data-stop-job]').onclick=event=>stopJobByUnit(unit,event.currentTarget)}const status=controls.querySelector('.interactive-status'),button=controls.querySelector('[data-live-job]'),stopButton=controls.querySelector('[data-stop-job]');status.textContent=liveStream?(interactive?(interactiveAttached.has(unit)?'Interactive terminal attached':'Interactive terminal available'):'Live output available'):`Job ${jobStateLabel(job.state).toLowerCase()}`;button.hidden=!liveStream;button.textContent=interactive?(interactiveTerminal?.unit===unit?'Terminal open':'Live terminal'):'Live output';button.disabled=!liveStream;if(stopButton){stopButton.dataset.stopJob=unit;if(stopButton.textContent!=='Stopping…'){stopButton.disabled=false;stopButton.textContent='Stop job'}}});
    const renderJobsBase=renderJobs;renderJobs=function(){renderJobsBase();renderRunningIndicator();renderDashboardJobStatus();syncGlobalActionButtons();decorateJobRows();decorateAllLiveJobs()};window.renderJobs=renderJobs;
    // Show log remains an independent server-side log view, including while a
    // job is running. Live terminal/output is opened only by its own action.
    document.getElementById('check-all').onclick=()=>globalAction(false);
    document.getElementById('update-all').onclick=()=>globalAction(true);
    clearTimeout(pollTimer);
  </script>
  <script>
    // Rebuild a lost interactive attachment from the same running job. The
    // terminal is reset before replaying the PTY backlog, so history is not
    // duplicated and no second job is created.
    const scheduleInteractiveReconnect=state=>{if(!state||userClosedTerminal||state.reconnectScheduled||state.mode==='final'||state.finalizing)return;const unit=state.unit,job=jobs.find(item=>item.unit===unit);if(!job||job.state!=='running')return;state.reconnectScheduled=true;const generation=++terminalGeneration;terminalStatus('Reconnecting…');reconnectTimer=setTimeout(async()=>{reconnectTimer=null;if(userClosedTerminal||generation!==terminalGeneration||interactiveTerminal!==state||jobs.find(item=>item.unit===unit)?.state!=='running'){return}const oldAttachment=state.attachment_id;state.finalizing=true;state.inputClosed=true;state.eventSource?.close();state.terminal?.dispose();state.resizeObserver?.disconnect();state.eventSource=null;interactiveTerminal=null;interactiveAttached.delete(unit);interactiveAttachments.delete(unit);try{if(oldAttachment)await api(`/api/jobs/${encodeURIComponent(unit)}/detach`,{method:'POST',body:JSON.stringify({attachment_id:oldAttachment})});if(!userClosedTerminal&&generation===terminalGeneration)await openInteractiveTerminal(unit,true,generation)}catch(error){if(!userClosedTerminal&&generation===terminalGeneration){terminalStatus('Stream unavailable',true);terminalMessage(error.message||'Live connection unavailable; the job is still running.',true)}}finally{if(interactiveTerminal?.unit===unit)interactiveTerminal.reconnectScheduled=false}},1000)};
    setInterval(()=>{const state=interactiveTerminal;if(!state||state.mode==='final'||!state.eventSource)return;if(state.eventSource.readyState===EventSource.CLOSED)scheduleInteractiveReconnect(state)},500);
  </script>
  <script>
    // Job polling is the authoritative source for the final interactive
    // status.  The stream's closed event only says that output ended; it does
    // not distinguish a successful update from a failed one.
    const renderJobsWithInteractiveResult=renderJobs;
    renderJobs=function(){renderJobsWithInteractiveResult();const state=interactiveTerminal;if(!state)return;const job=jobs.find(item=>item.unit===state.unit);if(finalJobState(job))void showFinalOutput(state,job)};
    window.renderJobs=renderJobs;
  </script>
  <script>
    const configBooleanKeys=['CHECK_WITH_HOST','CHECK_WITH_LXC','CHECK_WITH_VM','CHECK_RUNNING_CONTAINER','CHECK_STOPPED_CONTAINER','CHECK_RUNNING_VM','CHECK_STOPPED_VM','CHECK_PAUSED_VM','WITH_HOST','WITH_LXC','WITH_VM','RUNNING_CONTAINER','STOPPED_CONTAINER','RUNNING_VM','STOPPED_VM','REBOOT_IF_NEEDED','WINDOWS_UPDATE_ENABLED','APT_AUTO_REPAIR_DPKG','EXIT_ON_ERROR','DEBUG','SNAPSHOT','BACKUP','BACKUP_LXC_MP','EMAIL_DAILY_CHECK','EMAIL_SINGLE_RUNS','EMAIL_NO_UPDATES','EMAIL_ONLY_SECURITY','EMAIL_ONLY_ERROR','VERSION_CHECK','FREEBSD_UPDATES','INCLUDE_PHASED_UPDATES','VM_DIST_UPGRADE','INCLUDE_FSTRIM','FSTRIM_WITH_MOUNTPOINT','INCLUDE_HELPER_SCRIPTS','EXTRA_GLOBAL','IN_HEADLESS_MODE','PIHOLE','IOBROKER','PTERODACTYL','OCTOPRINT','DOCKER_COMPOSE','UNIFI','USE_INTERNAL_TARGET_SELECTION'];
    const configNumberKeys=['SSH_PORT','LXC_START_DELAY','VM_START_DELAY','KEEP_SNAPSHOTS'];
    const configStringKeys=['ONLY_UPDATE_CHECK','EXCLUDE_UPDATE_CHECK','ONLY','EXCLUDE','BACKUP_MODE','BACKUP_STORAGE','EMAIL_USER','EMAIL_SENDER','EXE_FOR_INTERNET_CHECK','URL_FOR_INTERNET_CHECK','PACMAN_ENVIRONMENT','COMPOSE_PATH'];
    const configLabels={CHECK_WITH_HOST:'Check host',CHECK_WITH_LXC:'Check LXC',CHECK_WITH_VM:'Check VM',CHECK_RUNNING_CONTAINER:'Check running containers',CHECK_STOPPED_CONTAINER:'Check stopped containers',CHECK_RUNNING_VM:'Check running VMs',CHECK_STOPPED_VM:'Check stopped VMs',CHECK_PAUSED_VM:'Check paused VMs',WITH_HOST:'Update host',WITH_LXC:'Update LXC',WITH_VM:'Update VM',RUNNING_CONTAINER:'Update running containers',STOPPED_CONTAINER:'Update stopped containers',RUNNING_VM:'Update running VMs',STOPPED_VM:'Update stopped VMs',REBOOT_IF_NEEDED:'Reboot if needed',WINDOWS_UPDATE_ENABLED:'Windows updates',APT_AUTO_REPAIR_DPKG:'Repair interrupted dpkg before APT updates',EXIT_ON_ERROR:'Continue after errors',DEBUG:'Debug logging',SNAPSHOT:'Create snapshots',KEEP_SNAPSHOTS:'Snapshots to keep',BACKUP:'Create backups',BACKUP_LXC_MP:'Backup LXC mount points',BACKUP_MODE:'Backup mode',BACKUP_STORAGE:'Backup storage',EMAIL_DAILY_CHECK:'Email for scheduled checks',EMAIL_SINGLE_RUNS:'Email for single-target runs',EMAIL_NO_UPDATES:'Email when no updates',EMAIL_ONLY_SECURITY:'Email security updates only',EMAIL_ONLY_ERROR:'Email errors only',VERSION_CHECK:'Check for updater updates',SSH_PORT:'SSH port',EXE_FOR_INTERNET_CHECK:'Internet check command',URL_FOR_INTERNET_CHECK:'Internet check address',FREEBSD_UPDATES:'Update FreeBSD guests',INCLUDE_PHASED_UPDATES:'Include phased updates',VM_DIST_UPGRADE:'Use dist-upgrade for Debian/Ubuntu VMs',INCLUDE_FSTRIM:'Run fstrim',FSTRIM_WITH_MOUNTPOINT:'Include mount points in fstrim',PACMAN_ENVIRONMENT:'Pacman environment',INCLUDE_HELPER_SCRIPTS:'Include helper scripts',EXTRA_GLOBAL:'Enable extra updates',IN_HEADLESS_MODE:'Run extras in headless mode',PIHOLE:'Update Pi-hole',IOBROKER:'Update ioBroker',PTERODACTYL:'Update Pterodactyl',OCTOPRINT:'Update OctoPrint',DOCKER_COMPOSE:'Update Docker Compose',UNIFI:'Update UniFi',COMPOSE_PATH:'Compose search path',LXC_START_DELAY:'LXC start delay',VM_START_DELAY:'VM start delay',ONLY_UPDATE_CHECK:'Only check filter',EXCLUDE_UPDATE_CHECK:'Exclude check filter',ONLY:'Only update filter',EXCLUDE:'Exclude update filter',EMAIL_USER:'Email recipient',EMAIL_SENDER:'Email sender'};
    configLabels.USE_INTERNAL_TARGET_SELECTION='Use Ultimate Updater target selection';
    const configGroups=[
      {title:'Host',hint:'Host checks and updates are controlled here. Guest settings below do not change host processing.',keys:['CHECK_WITH_HOST','WITH_HOST']},
      {title:'Containers / LXC',hint:'Choose which LXC guests and lifecycle states are included for checks and updates.',matrix:[{label:'Containers',check:'CHECK_WITH_LXC',update:'WITH_LXC'},{label:'Running containers',check:'CHECK_RUNNING_CONTAINER',update:'RUNNING_CONTAINER'},{label:'Stopped containers',check:'CHECK_STOPPED_CONTAINER',update:'STOPPED_CONTAINER'}],extras:['LXC_START_DELAY','BACKUP_LXC_MP']},
      {title:'Virtual Machines',hint:'Choose which VMs and lifecycle states are included for checks and updates.',matrix:[{label:'Virtual machines',check:'CHECK_WITH_VM',update:'WITH_VM'},{label:'Running VMs',check:'CHECK_RUNNING_VM',update:'RUNNING_VM'},{label:'Stopped VMs',check:'CHECK_STOPPED_VM',update:'STOPPED_VM'},{label:'Paused VMs',check:'CHECK_PAUSED_VM',update:null}],extras:['VM_START_DELAY']},
      {title:'Target filters',hint:'Check and update filters are independent. Only activates when an eligible target matches; with zero matches all eligible targets are used. Proxmox tags remain the default selection source.',keys:['USE_INTERNAL_TARGET_SELECTION'],filterGroups:[{title:'Check',keys:['ONLY_UPDATE_CHECK','EXCLUDE_UPDATE_CHECK'],preview:'check'},{title:'Update',keys:['ONLY','EXCLUDE'],preview:'update'}]},
      {title:'General update behavior',hint:'These options affect how the core processes checks and updates.',keys:['REBOOT_IF_NEEDED','WINDOWS_UPDATE_ENABLED','APT_AUTO_REPAIR_DPKG','EXIT_ON_ERROR','DEBUG','VERSION_CHECK','SSH_PORT','EXE_FOR_INTERNET_CHECK','URL_FOR_INTERNET_CHECK']},
      {title:'Advanced settings',hint:'Optional behavior for specialized guests and maintenance tasks.',keys:['FREEBSD_UPDATES','INCLUDE_PHASED_UPDATES','VM_DIST_UPGRADE','INCLUDE_FSTRIM','FSTRIM_WITH_MOUNTPOINT','PACMAN_ENVIRONMENT','INCLUDE_HELPER_SCRIPTS']},
      {title:'Extra updates',hint:'Optional service-specific updates. These apply only when extra updates are enabled.',keys:['EXTRA_GLOBAL','IN_HEADLESS_MODE','PIHOLE','IOBROKER','PTERODACTYL','OCTOPRINT','DOCKER_COMPOSE','UNIFI','COMPOSE_PATH']},
      {title:'Backup & safety',hint:'Configured protection is evaluated before guest updates.',keys:['SNAPSHOT','KEEP_SNAPSHOTS','BACKUP','BACKUP_MODE','BACKUP_STORAGE']},
      {title:'Notifications',hint:'Existing email notification settings only; no credentials are stored here.',keys:['EMAIL_DAILY_CHECK','EMAIL_SINGLE_RUNS','EMAIL_NO_UPDATES','EMAIL_ONLY_SECURITY','EMAIL_ONLY_ERROR','EMAIL_USER','EMAIL_SENDER']}
    ];
    const helpContent={
      'Host':['Purpose: Select whether the Proxmox host is checked or updated. Default: both are enabled. Node actions always remain host-only; guest settings do not expand them.'],
      'Containers / LXC':['Purpose: Choose whether LXC containers are checked or updated and which running/stopped states are included. Defaults: all listed LXC checks/updates are enabled.','Start delay: seconds before a stopped LXC is checked or updated; default 5, and 0 means no extra delay. Backup mount points applies to backup protection, not checking.'],
      'Virtual Machines':['Purpose: Choose whether VMs are checked or updated and which running/stopped/paused states are included. Defaults: all listed VM checks/updates are enabled.','Start delay: seconds before a stopped QEMU VM is handled; default 45, and 0 means no extra delay. Paused VMs are never resumed by Initial Inventory.'],
      'Target filters':['Only names an optional Proxmox tag. It becomes active only when at least one eligible target matches it; with zero matches, all eligible targets are used.','Exclude always removes matching targets after the effective selection. Examples: check-exclude and update-exclude.','Only and Exclude are separate for checking and updating; the live preview uses the same selector as the runtime. Opening or changing the preview does not contact any target.'],
      'General update behavior':['Reboot if needed defaults to disabled. Enabling it requires confirmation and permits only supported non-API updates with a fresh reboot-required result to request an automatic guest reboot; host and unsupported-target reboots remain manual. Windows update installation defaults to disabled; Windows checks remain available and installation requires explicit enablement. Continue after errors defaults to disabled.','Repair interrupted dpkg state before APT updates defaults to disabled. When enabled, dpkg --configure -a may run package configuration and maintainer scripts. Existing snapshot/backup protection is completed before guest repair, but the Proxmox host may not have snapshot protection. Enable this only when that behavior is explicitly desired.','Debug logging shows additional technical output such as Proxmox commands, transport details and helper output. For normal operation it should usually remain disabled.','Version check defaults to enabled and only checks for newer Ultimate Updater code; it is not a system package check.','SSH port default: 22. It is the configured port for internal/remote updater SSH connections; VM-specific Internal SSH settings may override it.','Internet check defaults to command ping and address google.com. It runs before an update starts, retries briefly up to three times, and blocks the update if all attempts fail.'],
      'Advanced settings':['FreeBSD updates default to disabled and only affect supported FreeBSD/pfSense-style update paths. Linux package-manager behavior is not implied.','Phased updates default to disabled; when enabled, the existing apt update path may include packages held back by phased rollout.','Fstrim defaults to disabled. The mount-point option defaults to enabled and only matters when fstrim is enabled.','Pacman environment is an optional command prefix, for example env http_proxy=http://proxy:8080. Leave empty for no prefix. Helper scripts default to enabled and use the existing updater script locations.'],
      'Extra updates':['Extra updates default to enabled globally; individual services are enabled by default in the distributed configuration. A service is only processed when its own toggle is enabled.','Headless mode defaults to disabled and controls whether extra-update commands run without interactive output. Compose search path defaults to /home and may be set to another absolute path such as /opt.'],
      'Backup & safety':['Snapshots default to enabled, backups default to disabled, and three snapshots are kept by default. Protection is evaluated before a guest update.','Backup mode is limited to stop, suspend, or snapshot. stop gives highest consistency but causes downtime; suspend reduces downtime; snapshot is live and depends on supported storage.','Backup storage expects a Proxmox storage ID, not a filesystem path or PBS datastore name. Example: pbs. Leave it empty to use the first active backup storage reported by pvesm.'],
      'Notifications':['Email recipient defaults to root and the sender defaults to the system user. Daily checks are enabled by default; single-target run mail, no-updates mail and security-only filtering are disabled by default.','Single-target mail is limited to the selected job target when enabled. These switches control existing notification selection only; they do not store SMTP credentials.']
    };
    const fieldHelpContent={
      SNAPSHOT:['Optional protection before a guest update. If snapshots are not supported for the guest or storage, the update continues without one; an unexpected snapshot error keeps the existing safety handling. An unsupported snapshot does not automatically enable a backup.'],
      APT_AUTO_REPAIR_DPKG:['Disabled by default. When enabled, a clearly interrupted dpkg state may be repaired with dpkg --configure -a before an APT update. This can run package configuration and maintainer scripts. Guest snapshot/backup protection is completed first; the Proxmox host may have no snapshot protection. Enable only when explicitly desired.'],
      REBOOT_IF_NEEDED:['Disabled by default. When enabled, successful non-API updates may reboot a supported running guest if a fresh reboot requirement is confirmed. API updates never auto-reboot; host and unsupported-target reboots remain manual.'],
      BACKUP:['Optional protection that is independent of snapshots and runs only when enabled. A backup may take significantly longer depending on guest size and storage. Snapshot and backup can be enabled together, separately, or both disabled.'],
      BACKUP_MODE:['Controls the vzdump backup mode: stop, suspend, or snapshot. This is the backup mode and is separate from the Ultimate Updater Snapshot option.']
    };
    function closeHelpControls(except=null){document.querySelectorAll('.help-control.open').forEach(control=>{if(control!==except){control.classList.remove('open');control.querySelector('.help-trigger')?.setAttribute('aria-expanded','false')}})}
    function createHelpControl(label,paragraphs){const control=document.createElement('span');control.className='help-control';const id=`help-popover-${label.toLowerCase().replace(/[^a-z0-9]+/g,'-')}`;const button=document.createElement('button');button.className='help-trigger';button.type='button';button.textContent='?';button.setAttribute('aria-label',`About ${label}`);button.setAttribute('aria-expanded','false');button.setAttribute('aria-controls',id);button.addEventListener('click',event=>event.preventDefault());const popover=document.createElement('span');popover.id=id;popover.className='help-popover';popover.setAttribute('role','tooltip');paragraphs.forEach(text=>{const paragraph=document.createElement('p');paragraph.textContent=text;popover.appendChild(paragraph)});control.append(button,popover);return control}
    document.addEventListener('click',event=>{const trigger=event.target.closest('.help-trigger');if(trigger){const control=trigger.closest('.help-control'),open=control.classList.contains('open');closeHelpControls(control);control.classList.toggle('open',!open);trigger.setAttribute('aria-expanded',String(!open));return}if(!event.target.closest('.help-control'))closeHelpControls()});
    document.addEventListener('keydown',event=>{if(event.key!=='Escape')return;const open=document.querySelector('.help-control.open');closeHelpControls();if(open)open.querySelector('.help-trigger')?.focus()});
    let managedTargets=[], editingTarget=null, internalSshTargets=[], internalSshAvailable=[];
    function setConfigOpen(open){const form=document.getElementById('config-form'),button=document.getElementById('config-open');if(!form)return;form.classList.toggle('open',open);document.querySelector('#settings-page .management-grid')?.classList.toggle('config-open',open);if(button){button.textContent=open?'Close editor':'Open editor';button.setAttribute('aria-expanded',String(open))}if(open)loadConfig()}
    function managementMessage(id,message,error=false){const n=document.getElementById(id);n.textContent=message||'';n.className=`management-message${error?' error':''}`}
    function configField(key,values,compact=false){const label=document.createElement('label');label.className=`config-field${configBooleanKeys.includes(key)?' boolean-field':''}${configNumberKeys.includes(key)?' numeric-field':''}${compact?' matrix-control':''}`;if(compact)label.title=configLabels[key]||key;const caption=document.createElement('span');caption.className='field-label';caption.textContent=configLabels[key]||key;if(!compact&&fieldHelpContent[key])caption.appendChild(createHelpControl(configLabels[key]||key,fieldHelpContent[key]));const input=key==='BACKUP_MODE'?document.createElement('select'):document.createElement('input');input.name=key;input.dataset.key=key;if(configBooleanKeys.includes(key)){input.type='checkbox';input.checked=values[key]===true;label.append(input,caption)}else if(key==='BACKUP_MODE'){const current=values[key]||'';['stop','suspend','snapshot'].forEach(option=>{const item=document.createElement('option');item.value=option;item.textContent=option;input.appendChild(item)});if(current&&!['stop','suspend','snapshot'].includes(current)){const item=document.createElement('option');item.value=current;item.textContent=`Legacy value: ${current}`;input.appendChild(item)}input.value=current||'stop';label.append(caption,input)}else{input.type=configNumberKeys.includes(key)?'number':'text';input.value=values[key]??'';if(input.type==='number'){input.min=key==='SSH_PORT'?'1':'0';if(key==='SSH_PORT')input.max='65535'}label.append(caption,input);if(configNumberKeys.includes(key)){const unit=document.createElement('span');unit.className='field-unit';unit.textContent=key==='KEEP_SNAPSHOTS'?'snapshots':key==='SSH_PORT'?'TCP port':'seconds';label.append(unit)}else if(key==='BACKUP_STORAGE'){const unit=document.createElement('span');unit.className='field-unit';unit.textContent='Proxmox storage ID, e.g. pbs';label.append(unit)}}return label}
    function configMatrix(groupData,values){const wrap=document.createElement('div');wrap.className='check-update-layout';const matrix=document.createElement('div');matrix.className='check-update-matrix';matrix.setAttribute('role','table');const header=document.createElement('div');header.className='matrix-row';const blank=document.createElement('span');blank.className='matrix-label';const checkHead=document.createElement('span');checkHead.className='matrix-cell matrix-head';checkHead.textContent='Check';const updateHead=document.createElement('span');updateHead.className='matrix-cell matrix-head';updateHead.textContent='Update';header.append(blank,checkHead,updateHead);matrix.appendChild(header);groupData.matrix.forEach(row=>{const item=document.createElement('div');item.className='matrix-row';const label=document.createElement('span');label.className='matrix-label';label.textContent=row.label;const check=document.createElement('span');check.className='matrix-cell';check.appendChild(configField(row.check,values,true));const update=document.createElement('span');update.className='matrix-cell';if(row.update)update.appendChild(configField(row.update,values,true));else{const dash=document.createElement('span');dash.className='matrix-empty';dash.textContent='—';update.appendChild(dash)}item.append(label,check,update);matrix.appendChild(item)});wrap.appendChild(matrix);if(groupData.extras){const extras=document.createElement('div');extras.className='matrix-extras';groupData.extras.forEach(key=>{const field=configField(key,values);if(configNumberKeys.includes(key)){const row=document.createElement('div');row.className='matrix-extra-row';const caption=field.querySelector('.field-label');caption.className='delay-label';const control=document.createElement('span');control.className='delay-control';control.append(field.querySelector('input'),field.querySelector('.field-unit'));row.append(caption,control);extras.appendChild(row)}else extras.appendChild(field)});wrap.appendChild(extras)}return wrap}
    const filterPreviewTimers={};
    let globalSelectionPreviewRequest=0;
    const previewIncludedItems=data=>data?.available===true&&Array.isArray(data.preview?.included)?data.preview.included:[];
    const previewEffectiveCount=data=>data?.available===true&&Number.isInteger(data.preview?.effective_count)&&data.preview.effective_count>=0?data.preview.effective_count:null;
    const previewSelectionSummary=(data,scope)=>{const count=previewEffectiveCount(data);return count===null?'Target selection unavailable':`${count} targets in scope`};
    function updateGlobalActionSelectionSummary(data,scope){const summary=document.getElementById(`${scope}-all-selection-summary`),card=summary?.closest('.global-selection-summary');if(!summary)return;summary.textContent=data?.available===true&&previewEffectiveCount(data)!==null?`✓ ${previewSelectionSummary(data,scope)}`:'Target selection unavailable';if(card)card.dataset.state=data?.available===true&&previewEffectiveCount(data)!==null?'ready':'unavailable'}
    async function loadGlobalActionSelectionPreviews(){const request=++globalSelectionPreviewRequest;await Promise.all(['check','update'].map(async scope=>{try{const data=await api(`/api/config-preview?scope=${scope}`);if(request===globalSelectionPreviewRequest)updateGlobalActionSelectionSummary(data,scope)}catch(error){if(request===globalSelectionPreviewRequest)updateGlobalActionSelectionSummary({available:false},scope)}}))}
    function renderFilterPreview(data,scope){updateGlobalActionSelectionSummary(data,scope);const box=document.getElementById(`${scope}-filter-preview`);if(!box)return;if(!data?.available){box.innerHTML='<div class="filter-preview-note">Target preview unavailable until the initial inventory has completed.</div>';return}const p=data.preview||{},included=previewIncludedItems(data),excluded=p.excluded||[],onlyUnknown=p.only_unknown||[],excludeUnknown=p.exclude_unknown||[],configured=p.only_configured||'',matches=Number.isInteger(p.only_matches)?p.only_matches:0,active=Boolean(p.only_active),internal=String(p.mode||'').startsWith('internal-'),summary=previewSelectionSummary(data,scope);const effective=active?(internal?`Only selected targets · matches: ${matches} · effective selection: only matching targets`:`Only configured: ${esc(configured)} · matches: ${matches} · effective selection: only matching targets`):(configured?`Only tag "${esc(configured)}" has no eligible matches. Using all eligible targets.`:'Effective selection: all eligible targets');const detail=(title,items,klass)=>items.length?`<section><h4>${title}</h4><div class="filter-preview-list">${items.map(item=>klass==='excluded'?`<div class="excluded"><span>✕ ${esc(item.label)}</span><span class="filter-preview-status skipped">Skipped</span></div>`:`<div class="${klass||''}">✓ ${esc(item.label)}</div>`).join('')}</div></section>`:'';const unknownDetail=(title,items)=>items.length?`<section><h4>${title}</h4><div class="filter-preview-list"><div class="unknown">⚠ ${items.map(item=>`<span>${esc(item)}</span>`).join(', ')}</div></div></section>`:'';box.innerHTML=`<button type="button" class="filter-preview-toggle" aria-expanded="false"><span class="filter-preview-chevron" aria-hidden="true"></span><span>✓ ${summary}</span></button><div class="filter-preview-details"><section><h4>Selection</h4><div class="filter-preview-note">${effective} Exclude is always applied afterwards.</div></section>${detail(active?'Selected':'Included',included,'')}${detail('Excluded targets (skipped)',excluded,'excluded')}${unknownDetail('Only tag not currently found',onlyUnknown)}${unknownDetail('Exclude tag not currently found',excludeUnknown)}</div>`;const toggle=box.querySelector('.filter-preview-toggle');toggle.onclick=()=>{const open=box.classList.toggle('open');toggle.setAttribute('aria-expanded',String(open))}}
    async function loadFilterPreview(form,scope){const keys=scope==='update'?['ONLY','EXCLUDE']:['ONLY_UPDATE_CHECK','EXCLUDE_UPDATE_CHECK'],only=form?.querySelector(`[data-key="${keys[0]}"]`)?.value||'',exclude=form?.querySelector(`[data-key="${keys[1]}"]`)?.value||'',box=document.getElementById(`${scope}-filter-preview`);if(box)box.innerHTML='<div class="filter-preview-note">Loading target preview…</div>';try{const query=new URLSearchParams({scope,only,exclude});const data=await api(`/api/config-preview?${query.toString()}`);renderFilterPreview(data,scope)}catch(error){if(box)box.innerHTML='<div class="filter-preview-note">Target preview is currently unavailable.</div>'}}
    function scheduleFilterPreview(form,scope){clearTimeout(filterPreviewTimers[scope]);filterPreviewTimers[scope]=setTimeout(()=>loadFilterPreview(form,scope),250)}
    function buildConfigForm(values){const form=document.getElementById('config-form');form.innerHTML='';form.dataset.initialConfig=JSON.stringify(values);for(const groupData of configGroups){const wide=groupData.title==='Host'||groupData.title==='Target filters'||groupData.filterGroups;const group=document.createElement('section');group.className=`settings-group${wide?' settings-group-wide':''}`;const heading=document.createElement('div');heading.className='settings-heading';const title=document.createElement('h3');title.textContent=groupData.title;heading.appendChild(title);if(helpContent[groupData.title])heading.appendChild(createHelpControl(groupData.title,helpContent[groupData.title]));group.appendChild(heading);const hint=document.createElement('p');hint.textContent=groupData.hint;group.appendChild(hint);if(groupData.filterGroups){const scopes=document.createElement('div');scopes.className='filter-scopes';groupData.filterGroups.forEach(scopeData=>{const scope=document.createElement('section');scope.className='filter-scope';const scopeTitle=document.createElement('h4');scopeTitle.textContent=scopeData.title;scope.appendChild(scopeTitle);const fields=document.createElement('div');fields.className='config-fields';scopeData.keys.forEach(key=>fields.appendChild(configField(key,values)));scope.appendChild(fields);const preview=document.createElement('div');preview.id=`${scopeData.preview}-filter-preview`;preview.className='filter-preview';scope.appendChild(preview);scopes.appendChild(scope)});group.appendChild(scopes)}else if(groupData.matrix){group.appendChild(configMatrix(groupData,values))}else if(groupData.columns){const columns=document.createElement('div');columns.className='settings-columns';groupData.columns.forEach(keys=>{const column=document.createElement('div');column.className='settings-column';keys.forEach(key=>column.appendChild(configField(key,values)));columns.appendChild(column)});group.appendChild(columns)}else{const fields=document.createElement('div');fields.className='config-fields';groupData.keys.forEach(key=>fields.appendChild(configField(key,values)));group.appendChild(fields)}form.appendChild(group)}const actions=document.createElement('div');actions.className='config-actions';actions.innerHTML='<button type="submit" class="primary">Save settings</button><button type="button" id="config-close">Cancel</button>';form.appendChild(actions);form.querySelectorAll('[data-key="ONLY_UPDATE_CHECK"],[data-key="EXCLUDE_UPDATE_CHECK"]').forEach(input=>input.addEventListener('input',()=>scheduleFilterPreview(form,'check')));form.querySelectorAll('[data-key="ONLY"],[data-key="EXCLUDE"]').forEach(input=>input.addEventListener('input',()=>scheduleFilterPreview(form,'update')));loadFilterPreview(form,'check');loadFilterPreview(form,'update');form.onsubmit=async e=>{e.preventDefault();const initial=JSON.parse(form.dataset.initialConfig||'{}'),next={};for(const input of form.querySelectorAll('[data-key]')){const value=input.type==='checkbox'?input.checked:input.type==='number'?Number(input.value):input.value,previous=initial[input.dataset.key]??'';if(value!==previous)next[input.dataset.key]=value}if(!Object.keys(next).length){setConfigOpen(false);return}try{const d=await api('/api/config',{method:'POST',body:JSON.stringify({values:next})});buildConfigForm(d.config);setConfigOpen(false);managementMessage('config-message','Configuration saved.');loadStatus();loadGlobalActionSelectionPreviews()}catch(error){managementMessage('config-message',error.message,true)}};document.getElementById('config-close').onclick=()=>setConfigOpen(false)}
    const buildConfigFormBase=buildConfigForm;buildConfigForm=function(values){buildConfigFormBase(values);const form=document.getElementById('config-form'),input=form?.querySelector('[data-key="EXIT_ON_ERROR"]');const filterGroup=[...form.querySelectorAll('.settings-group')].find(group=>group.querySelector('h3')?.textContent==='Target filters');if(filterGroup&&!filterGroup.querySelector('[data-key="USE_INTERNAL_TARGET_SELECTION"]')){const fields=document.createElement('div');fields.className='config-fields';fields.appendChild(configField('USE_INTERNAL_TARGET_SELECTION',values));const hint=document.createElement('p');hint.className='hint';hint.textContent='When enabled, Proxmox Only/Exclude tags are ignored; target selection is controlled by Ultimate Updater.';fields.appendChild(hint);filterGroup.insertBefore(fields,filterGroup.querySelector('.filter-scopes'))}if(!input)return;input.checked=values.EXIT_ON_ERROR!==true;const submit=form.onsubmit;form.onsubmit=async event=>{input.checked=!input.checked;await submit.call(form,event);if(input.isConnected)input.checked=!input.checked}};
    const buildConfigFormWithRebootConfirmation=buildConfigForm;buildConfigForm=function(values){buildConfigFormWithRebootConfirmation(values);const form=document.getElementById('config-form');if(!form)return;const submit=form.onsubmit;form.onsubmit=async event=>{const initial=JSON.parse(form.dataset.initialConfig||'{}'),input=form.querySelector('[data-key="REBOOT_IF_NEEDED"]'),enabling=input?.checked===true&&initial.REBOOT_IF_NEEDED!==true;if(!enabling){await submit.call(form,event);return}if(!confirm('Enable automatic reboots?\n\nSuccessful non-API updates may reboot supported running guests when a fresh reboot requirement is confirmed. Running services, VMs and containers may become temporarily unavailable. Proxmox host reboots can affect multiple systems.\n\nDo you really want to enable automatic reboots?')){input.checked=false;managementMessage('config-message','Automatic reboots remain disabled.');return}const originalApi=api;api=async(path,options={})=>{if(path==='/api/config'&&options.method==='POST'){const body=JSON.parse(options.body||'{}');body.confirm_reboot_if_needed=true;return originalApi(path,{...options,body:JSON.stringify(body)})}return originalApi(path,options)};try{await submit.call(form,event)}finally{api=originalApi}}};
    async function loadConfig(){try{const d=await api('/api/config');buildConfigForm(d.config)}catch(error){managementMessage('config-message',error.message,true)}}
    function renderManagedTargets(){const box=document.getElementById('managed-targets');if(!managedTargets.length){box.innerHTML='<div class="empty">No external systems configured.</div>';return}box.innerHTML=managedTargets.map(t=>`<div class="managed-target"><div><strong>${esc(t.id)}</strong><small>${esc(t.user)}@${esc(t.host)}:${esc(t.port)} · SSH</small></div><div class="managed-actions"><button data-edit="${esc(t.id)}">Edit</button><button data-test="${esc(t.id)}">Test connection</button><button data-remove="${esc(t.id)}">Remove</button></div></div>`).join('');box.querySelectorAll('[data-edit]').forEach(b=>b.onclick=()=>openTargetModal(managedTargets.find(t=>t.id===b.dataset.edit)));box.querySelectorAll('[data-test]').forEach(b=>b.onclick=()=>testTarget(b.dataset.test,null,b));box.querySelectorAll('[data-remove]').forEach(b=>b.onclick=()=>removeTarget(b.dataset.remove))}
    async function openExternalSettings(target){const form=document.getElementById('external-settings-form');form.elements.target.value=target;managementMessage('external-settings-message','Loading external settings…');document.getElementById('external-settings-modal').classList.add('open');try{const data=await api(`/api/external-settings/${encodeURIComponent(target)}`);const values=data.values||{};for(const key of ['ONLY_UPDATE_CHECK','EXCLUDE_UPDATE_CHECK','ONLY','EXCLUDE'])form.elements[key].value=values[key]??'';managementMessage('external-settings-message','These settings are stored on this external system.')}catch(error){managementMessage('external-settings-message',error.message,true)}}
    function closeExternalSettings(){document.getElementById('external-settings-modal').classList.remove('open')}
    async function saveExternalSettings(event){event.preventDefault();const form=event.currentTarget,target=form.elements.target.value,values={};for(const key of ['ONLY_UPDATE_CHECK','EXCLUDE_UPDATE_CHECK','ONLY','EXCLUDE'])values[key]=form.elements[key].value;try{await api(`/api/external-settings/${encodeURIComponent(target)}`,{method:'POST',body:JSON.stringify({values})});managementMessage('external-settings-message','External settings saved.')}catch(error){managementMessage('external-settings-message',error.message,true)}}
    const renderManagedTargetsBase=renderManagedTargets;renderManagedTargets=function(){renderManagedTargetsBase();const box=document.getElementById('managed-targets');box.querySelectorAll('.managed-actions').forEach(actions=>{const edit=actions.querySelector('[data-edit]');if(!edit)return;const settings=document.createElement('button');settings.type='button';settings.textContent='Settings';settings.dataset.settings=edit.dataset.edit;actions.insertBefore(settings,edit);settings.onclick=()=>openExternalSettings(settings.dataset.settings)})}
    function internalSshState(t){if(t.local)return 'Local · no SSH required';if(t.override)return t.enabled===false?'Internal SSH override · Disabled':'Internal SSH override';if(t.has_legacy_profile)return 'Existing SSH profile';return t.source||'QGA/default'}
    function renderInternalSsh(){const render=(kind,boxId,empty)=>{const box=document.getElementById(boxId),items=internalSshTargets.filter(t=>t.kind===kind);box.innerHTML=items.length?items.map(t=>{const state=internalSshState(t),disabled=t.override&&t.enabled===false;return `<div class="managed-target"><div><strong>${esc(kind==='node'?t.name:`${kind==='vm'?'VM':'CT'} ${t.id} · ${t.name||t.id}`)}</strong><small>${t.local?'Local · no SSH required':`${esc(t.host||'Not configured')} · ${esc(t.user)}:${esc(t.port)}`}</small><span class="ssh-state${disabled?' disabled':''}" data-ssh-state="${esc(t.kind)}:${esc(t.id)}">${esc(state)}</span><span class="ssh-test-feedback" data-ssh-feedback="${esc(t.kind)}:${esc(t.id)}" role="status"></span></div><div class="managed-actions">${t.local?'':`<button data-ssh-edit="${esc(t.kind)}:${esc(t.id)}">Edit SSH</button><button data-ssh-test="${esc(t.kind)}:${esc(t.id)}">Test connection</button>`}${t.override?`<button data-ssh-remove="${esc(t.kind)}:${esc(t.id)}">Remove override</button>`:''}</div></div>`}).join(''):`<div class="empty">${empty}</div>`};render('node','internal-ssh-nodes','No cluster nodes found.');render('vm','internal-ssh-vms','No additional VM SSH connections configured.');render('lxc','internal-ssh-lxcs','No additional LXC SSH connections configured.');document.querySelectorAll('[data-ssh-edit]').forEach(b=>b.onclick=()=>openInternalSsh(b.dataset.sshEdit));document.querySelectorAll('[data-ssh-test]').forEach(b=>b.onclick=()=>testInternalSsh(b.dataset.sshTest,b));document.querySelectorAll('[data-ssh-remove]').forEach(b=>b.onclick=()=>removeInternalSsh(b.dataset.sshRemove))}
    function internalSshLoadState(message,withRetry=false){for(const id of ['internal-ssh-nodes','internal-ssh-vms','internal-ssh-lxcs']){const box=document.getElementById(id);if(!box)continue;box.innerHTML=`<div class="empty error">${esc(message)}${withRetry?' <button type="button" class="internal-ssh-retry">Retry</button>':''}</div>`}document.querySelectorAll('.internal-ssh-retry').forEach(button=>button.onclick=loadInternalSsh)}
    async function loadInternalSsh(){internalSshLoadState('Loading…');try{const data=await api('/api/internal-ssh');internalSshTargets=data.targets||[];internalSshAvailable=data.available||[];renderInternalSsh()}catch(error){internalSshLoadState('Could not load Internal SSH connections.',true);managementMessage('internal-ssh-message',error.message,true)}}
    const mainViewElements=()=>['.dashboard-header','#notice','#systems','.management-grid','#jobs','footer'].map(selector=>document.querySelector(selector)).filter(Boolean);
    function setInternalSshView(open){mainViewElements().forEach(element=>{if(open){element.dataset.previousHidden=String(element.hidden);element.hidden=true}else if(element.dataset.previousHidden!==undefined){element.hidden=element.dataset.previousHidden==='true';delete element.dataset.previousHidden}});document.getElementById('internal-ssh-view').hidden=!open;if(open)loadInternalSsh()}
    function internalSshTargetLabel(t,includeNode=false){const label=t.kind==='node'?(t.name||t.id):`${t.kind==='vm'?'VM':'CT'} ${t.id} · ${t.name||t.id}`;return includeNode&&t.node?`${label} · ${t.node}`:label}
    function setInternalSshTargetPicker(form,visible){const picker=document.getElementById('internal-ssh-target-picker'),summary=document.getElementById('internal-ssh-target-summary');picker.hidden=!visible;summary.hidden=visible;picker.style.setProperty('display',visible?'':'none','important');summary.style.setProperty('display',visible?'none':'grid','important');form.elements.target_choice.disabled=!visible;form.elements.target_choice.required=visible}
    function openInternalSsh(key){const [kind,id]=key.split(':',2),t=internalSshTargets.find(item=>item.kind===kind&&item.id===id),form=document.getElementById('internal-ssh-form');if(!t)return;form.dataset.mode='edit';form.dataset.targetKey=key;form.elements.kind.value=kind;form.elements.id.value=id;form.elements.target_choice.value='';form.elements.host.value=t.host||'';form.elements.user.value=t.user||'root';form.elements.port.value=t.port||22;form.elements.identity_file.value=t.identity_file||'';form.elements.enabled.checked=t.enabled!==false;setInternalSshTargetPicker(form,false);document.getElementById('internal-ssh-title').textContent='Edit SSH settings';const summary=document.getElementById('internal-ssh-target-summary');summary.querySelector('span').textContent=internalSshTargetLabel({kind,id,name:t.name||id});document.getElementById('internal-ssh-save').textContent='Save SSH settings';document.getElementById('internal-ssh-remove').hidden=!t.override;document.getElementById('internal-ssh-form-message').textContent='';document.getElementById('internal-ssh-modal').classList.add('open')}
    function openInternalSshAdd(kind){const form=document.getElementById('internal-ssh-form'),choices=internalSshAvailable.filter(item=>item.kind===kind),picker=form.elements.target_choice;picker.innerHTML=choices.map(t=>`<option value="${esc(t.kind)}:${esc(t.id)}">${esc(internalSshTargetLabel(t,true))}</option>`).join('');if(!choices.length){managementMessage('internal-ssh-message',`No unconfigured ${kind==='vm'?'VM':'LXC'} systems are available.`);return}const applyChoice=()=>{const choice=choices.find(item=>`${item.kind}:${item.id}`===picker.value)||choices[0];form.elements.kind.value=choice.kind;form.elements.id.value=choice.id;form.elements.host.value=choice.host||'';form.elements.user.value=choice.user||'root';form.elements.port.value=choice.port||22};form.dataset.mode='add';setInternalSshTargetPicker(form,true);picker.onchange=applyChoice;picker.value=`${choices[0].kind}:${choices[0].id}`;applyChoice();form.elements.identity_file.value='';form.elements.enabled.checked=true;document.getElementById('internal-ssh-title').textContent=`Add ${kind==='vm'?'VM':'LXC'} SSH connection`;document.getElementById('internal-ssh-remove').hidden=true;document.getElementById('internal-ssh-save').textContent='Add SSH connection';document.getElementById('internal-ssh-form-message').textContent='';document.getElementById('internal-ssh-modal').classList.add('open')}
    function closeInternalSsh(){document.getElementById('internal-ssh-modal').classList.remove('open')}
    async function testInternalSsh(key,button){const [kind,id]=key.split(':'),feedback=button?.closest('.managed-target')?.querySelector('[data-ssh-feedback]');if(feedback){feedback.className='ssh-test-feedback';feedback.textContent='Testing connection…'}if(button)button.disabled=true;try{const d=await api(`/api/internal-ssh/${encodeURIComponent(kind)}/${encodeURIComponent(id)}/test`,{method:'POST',body:'{}'});if(feedback){feedback.className='ssh-test-feedback success';feedback.textContent=d.message||'Connection successful.'}managementMessage('internal-ssh-message',d.message||'Connection successful.')}catch(error){if(feedback){feedback.className='ssh-test-feedback error';feedback.textContent=error.message||'Connection failed.'}managementMessage('internal-ssh-message',error.message||'Connection failed.',true)}finally{if(button)button.disabled=false}}
    async function removeInternalSsh(key){const [kind,id]=key.split(':');if(!confirm('Remove this override and restore automatic/default resolution?'))return;try{await api(`/api/internal-ssh/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`,{method:'DELETE'});await loadInternalSsh();managementMessage('internal-ssh-message','Override removed; default resolution restored.')}catch(error){managementMessage('internal-ssh-message',error.message,true)}}
    document.getElementById('internal-ssh-form').onsubmit=async event=>{event.preventDefault();const f=event.currentTarget,values={host:f.elements.host.value,user:f.elements.user.value,port:Number(f.elements.port.value),enabled:f.elements.enabled.checked};if(f.elements.identity_file.value)values.identity_file=f.elements.identity_file.value;try{await api(`/api/internal-ssh/${encodeURIComponent(f.elements.kind.value)}/${encodeURIComponent(f.elements.id.value)}`,{method:'POST',body:JSON.stringify({values})});closeInternalSsh();await loadInternalSsh();managementMessage('internal-ssh-message','Internal SSH override saved.')}catch(error){managementMessage('internal-ssh-form-message',error.message,true)}};
    document.getElementById('internal-ssh-close').onclick=closeInternalSsh;document.getElementById('internal-ssh-remove').onclick=()=>removeInternalSsh(`${document.querySelector('#internal-ssh-form [name=kind]').value}:${document.querySelector('#internal-ssh-form [name=id]').value}`);document.querySelectorAll('[data-ssh-add]').forEach(b=>b.onclick=()=>openInternalSshAdd(b.dataset.sshAdd));
    async function loadTargets(generation=authGeneration){try{const data=await api('/api/targets');if(generation!==authGeneration||!window.__uu_authenticated)return;managedTargets=data.targets||[];renderManagedTargets()}catch(error){if(generation===authGeneration&&window.__uu_authenticated)managementMessage('target-message',error.message,true)}}
    function updateExternalTestAvailability(){const form=document.getElementById('target-modal-form'),button=document.getElementById('target-modal-test');if(form&&button&&!button.dataset.testing)button.disabled=!form.checkValidity()}
    function openTargetModal(target=null){editingTarget=target;const form=document.getElementById('target-modal-form');form.reset();form.elements.id.value=target?.id||'';form.elements.host.value=target?.host||'';form.elements.user.value=target?.user||'root';form.elements.port.value=target?.port||22;form.elements.identity_file.value=target?.identity_file||'';form.elements.id.readOnly=Boolean(target);document.getElementById('target-modal-title').textContent=target?'Edit external system':'Add external system';managementMessage('target-modal-message','');document.getElementById('target-modal').classList.add('open');updateExternalTestAvailability()}
    function closeTargetModal(){document.getElementById('target-modal').classList.remove('open');editingTarget=null}
    async function saveTarget(e){e.preventDefault();const form=e.currentTarget;const payload={id:form.elements.id.value,host:form.elements.host.value,user:form.elements.user.value,port:Number(form.elements.port.value),identity_file:form.elements.identity_file.value};try{await api(editingTarget?`/api/targets/${encodeURIComponent(editingTarget.id)}`:'/api/targets',{method:editingTarget?'PUT':'POST',body:JSON.stringify(payload)});closeTargetModal();await loadTargets();await loadStatus();managementMessage('target-message','External target saved.')}catch(error){managementMessage('target-modal-message',error.message,true)}}
    async function removeTarget(id){if(!confirm(`Remove external system "${id}"?`))return;try{await api(`/api/targets/${encodeURIComponent(id)}`,{method:'DELETE'});await loadTargets();await loadStatus();managementMessage('target-message','External target removed.')}catch(error){managementMessage('target-message',error.message,true)}}
    function externalFormPayload(form){return {id:form.elements.id.value,host:form.elements.host.value,user:form.elements.user.value,port:Number(form.elements.port.value),identity_file:form.elements.identity_file.value}}
    async function testTarget(id,payload=null,button=null){const messageId=payload?'target-modal-message':'target-message';const original=button?.textContent;if(button){button.dataset.testing='true';button.disabled=true;button.textContent='Testing…'}managementMessage(messageId,'Testing connection…');try{const d=await api(`/api/targets/${encodeURIComponent(id)}/test`,{method:'POST',body:JSON.stringify(payload||{})});const t=d.target||{};managementMessage(messageId,`Connection successful · ${t.os||'OS unknown'}`)}catch(error){managementMessage(messageId,error.message||'SSH connection failed.',true)}finally{if(button){button.textContent=original||'Test connection';delete button.dataset.testing;updateExternalTestAvailability()}}}
    function testExternalForm(event){event.preventDefault();const form=document.getElementById('target-modal-form'),button=event.currentTarget;if(!form.checkValidity()){form.reportValidity();updateExternalTestAvailability();return}const payload=externalFormPayload(form);testTarget(payload.id,payload,button)}
    function targetRow(t){const rebootField=t.type==='lxc'?'':`<div class="target-field"><span class="target-label">Reboot</span><strong class="${t.reboot_required===true?'reboot-required':''}">${t.reboot_required===true?'Yes':t.reboot_required===false?'No':'Unknown'}</strong></div>`;const row=document.createElement('div');row.className=`target-row ${securitySplitSupported(t)?'split-row':'total-only-row'}`;if(t.type==='lxc')row.classList.add('lxc-row');row.innerHTML=`<div><div class="target-name">${guestIdentity(t)}</div><div class="target-id">${esc(t.type)} · ${esc(t.transport)}</div></div><div class="target-field target-status">${statusTone(t)}</div>${securitySplitSupported(t)?`<div class="target-field"><span class="target-label">Normal</span><strong>${updateValue(knownNormalUpdates(t))}</strong></div><div class="target-field"><span class="target-label">Security</span><strong>${updateValue(knownSecurityUpdates(t))}</strong></div>`:`<div class="target-field"><span class="target-label">Updates</span><strong>${updateValue(knownTotalOnlyUpdates(t))}</strong></div>`}${rebootField}<div class="target-field row-os"><span class="target-label">OS</span><strong>${esc(osOverviewName(t))}</strong></div><div class="target-field row-last-check"><span class="target-label">Last check</span><strong>${esc(date(t.last_check))}</strong></div><div class="row-actions"><button class="check">Check</button><button class="primary update">${running(t.id)?'Running':'Update'}</button></div>`;row.addEventListener('click',e=>{if(!e.target.closest('button'))renderDetails(t)});row.querySelector('.check').addEventListener('click',e=>{e.stopPropagation();action(`/api/check/${encodeURIComponent(t.id)}`)});const update=row.querySelector('.update'),gate=updateGate(t);update.disabled=!gate.enabled;update.addEventListener('click',e=>{e.stopPropagation();action(`/api/update/${encodeURIComponent(t.id)}`,true,{warning:gate.warning})});return row}
    document.getElementById('config-open').onclick=()=>setConfigOpen(!document.getElementById('config-form').classList.contains('open'));document.getElementById('internal-ssh-open').onclick=()=>setInternalSshView(true);document.getElementById('internal-ssh-back').onclick=()=>setInternalSshView(false);document.getElementById('target-add').onclick=()=>openTargetModal();document.getElementById('target-modal-cancel').onclick=closeTargetModal;document.getElementById('target-modal-test').addEventListener('click',testExternalForm);document.getElementById('target-modal-form').addEventListener('input',updateExternalTestAvailability);document.getElementById('target-modal-form').onsubmit=saveTarget;document.getElementById('external-settings-close').onclick=closeExternalSettings;document.getElementById('external-settings-form').onsubmit=saveExternalSettings;
    let targetSelection={schema_version:1,check:{},update:{}},targetSelectionConfirmed={schema_version:1,check:{},update:{}},targetSelectionLoadState='loading',targetSelectionLoadError='',targetSelectionLoadRevision=0,targetSelectionSaveTimer=null,targetSelectionSaveInFlight=false,targetSelectionSaveQueued=false,targetSelectionRevision=0,targetSelectionEnablePromise=null;
    const selectionKey=t=>String(t.type||'').toLowerCase()==='host'?`host:${String(t.id||'').replace(/^host:/,'')}`:String(t.type||'').toLowerCase()==='external'?`external:${t.id}`:String(t.id||'');
    const selectionLabel=state=>state==='only'?'Only':state==='exclude'?'Exclude':'No explicit selection';
    const copyTargetSelection=selection=>({schema_version:1,check:{...(selection?.check||{})},update:{...(selection?.update||{})},...(selection?.enabled===undefined?{}:{enabled:selection.enabled})});
    function updateTargetSelectionIndicator(){const indicator=document.getElementById('target-selection-indicator'),retry=document.getElementById('target-selection-retry');if(!indicator)return;const labels={loading:'Target selection: Loading…',ready:`Target selection: ${targetSelection.enabled?'Ultimate Updater':'Proxmox tags'}`,error:'Target selection: Unavailable'};indicator.textContent=labels[targetSelectionLoadState];indicator.dataset.state=targetSelectionLoadState;indicator.title=targetSelectionLoadState==='error'?(targetSelectionLoadError||'Target selection is unavailable.'):' ';if(retry)retry.hidden=targetSelectionLoadState!=='error'}
    function paintTargetSelection(){const unavailable=targetSelectionLoadState!=='ready';document.querySelectorAll('.target-selection-state').forEach(button=>{const state=targetSelection[button.dataset.selectionScope]?.[button.dataset.selectionId]||'';button.className=`target-selection-state ${state}${unavailable?' unavailable':''}`;button.textContent=state==='only'?'✓':state==='exclude'?'✕':'';button.disabled=unavailable;button.title=unavailable?(targetSelectionLoadState==='loading'?'Target selection is loading.':'Target selection is unavailable.') : selectionLabel(state);button.setAttribute('aria-label',unavailable?`${button.dataset.selectionScope} selection unavailable`: `${button.dataset.selectionScope} selection: ${selectionLabel(state)}`)});updateTargetSelectionIndicator()}
    function rollbackTargetSelection(){targetSelection=copyTargetSelection(targetSelectionConfirmed);paintTargetSelection()}
    async function flushTargetSelectionSave(){if(targetSelectionSaveInFlight||!targetSelectionSaveQueued)return;targetSelectionSaveQueued=false;const revision=targetSelectionRevision,payload=copyTargetSelection(targetSelection);targetSelectionSaveInFlight=true;try{if(targetSelectionEnablePromise)await targetSelectionEnablePromise;const data=await api('/api/target-selection',{method:'POST',body:JSON.stringify({selection:payload})});if(revision===targetSelectionRevision){targetSelectionConfirmed=copyTargetSelection(data.selection||payload);targetSelectionConfirmed.enabled=true;targetSelection=copyTargetSelection(targetSelection);targetSelection.enabled=true;paintTargetSelection()}}catch(error){if(revision===targetSelectionRevision){rollbackTargetSelection();notice('Could not save target selection.',true)}}finally{targetSelectionSaveInFlight=false;if(targetSelectionSaveQueued)flushTargetSelectionSave()}}
    function queueTargetSelectionSave(){targetSelectionRevision+=1;targetSelectionSaveQueued=true;clearTimeout(targetSelectionSaveTimer);targetSelectionSaveTimer=setTimeout(flushTargetSelectionSave,180)}
    function enableTargetSelection(){if(targetSelection.enabled)return Promise.resolve();targetSelection.enabled=true;paintTargetSelection();targetSelectionEnablePromise=api('/api/config',{method:'POST',body:JSON.stringify({values:{USE_INTERNAL_TARGET_SELECTION:true}})}).then(()=>{targetSelectionConfirmed.enabled=true}).catch(error=>{targetSelection.enabled=false;rollbackTargetSelection();targetSelectionEnablePromise=null;throw error});return targetSelectionEnablePromise}
    async function loadTargetSelection(generation=authGeneration){clearTimeout(targetSelectionSaveTimer);targetSelectionSaveQueued=false;targetSelectionRevision+=1;targetSelectionEnablePromise=null;const request=++targetSelectionLoadRevision;targetSelectionLoadState='loading';targetSelectionLoadError='';paintTargetSelection();try{const data=await api('/api/target-selection');if(request!==targetSelectionLoadRevision||generation!==authGeneration||!window.__uu_authenticated)return;if(!data||!data.selection||typeof data.selection!=='object')throw new Error('Target selection data is unavailable.');targetSelection={...data.selection,enabled:data.enabled===true};targetSelectionConfirmed=copyTargetSelection(targetSelection);targetSelectionLoadState='ready';targetSelectionLoadError='';paintTargetSelection();loadGlobalActionSelectionPreviews();if(currentStatus?.targets?.length)render(currentStatus)}catch(error){if(request!==targetSelectionLoadRevision||generation!==authGeneration||!window.__uu_authenticated)return;targetSelectionLoadState='error';targetSelectionLoadError=error.message||'Target selection is unavailable.';paintTargetSelection();loadGlobalActionSelectionPreviews();managementMessage('config-message',targetSelectionLoadError,true)}}
    function retryTargetSelection(){if(targetSelectionLoadState==='loading')return;loadTargetSelection()}
    function selectionHeader(){return ''}
    function selectionControls(t,nodeActions=false){const id=selectionKey(t),controls=document.createElement('div');controls.className=`target-selection-controls${nodeActions?' node-selection-controls':''}`;controls.setAttribute('aria-label',nodeActions?'Bulk selection for this node':'Bulk action target selection');for(const scope of ['check','update']){const state=targetSelection[scope]?.[id]||'',column=document.createElement('span');column.className='target-selection-column';const label=document.createElement('span');label.className='target-selection-label';label.textContent=scope==='check'?'Check':'Update';const button=document.createElement('button');button.type='button';button.className=`target-selection-state ${state}${targetSelectionLoadState!=='ready'?' unavailable':''}`;button.textContent=state==='only'?'✓':state==='exclude'?'✕':'';button.disabled=targetSelectionLoadState!=='ready';button.title=targetSelectionLoadState==='loading'?'Target selection is loading.':targetSelectionLoadState==='error'?'Target selection is unavailable.':selectionLabel(state);button.setAttribute('aria-label',targetSelectionLoadState==='ready'?`${scope} selection: ${selectionLabel(state)}`:`${scope} selection unavailable`);button.dataset.selectionScope=scope;button.dataset.selectionId=id;button.onclick=event=>{event.stopPropagation();saveTargetSelection(scope,id,targetSelection[scope]?.[id]||'')};column.append(label,button);controls.appendChild(column)}return controls}
    function saveTargetSelection(scope,id,current){const next=current==='only'?'exclude':current==='exclude'?'':'only';if(!targetSelection.enabled&&next){if(!confirm('Enable Ultimate Updater target selection?\n\nThis will ignore existing Proxmox Only/Exclude tags. Existing tags will not be changed or removed.'))return;enableTargetSelection().catch(()=>notice('Could not enable target selection.',true))}const before=targetSelection[scope]?.[id]||'';if(next)targetSelection[scope][id]=next;else delete targetSelection[scope][id];paintTargetSelection();if(before!==next)queueTargetSelectionSave()}
    const targetRowWithSelection=targetRow;targetRow=function(t){const row=targetRowWithSelection(t),id=selectionKey(t);if(!id)return row;row.querySelector('.row-actions')?.prepend(selectionControls(t));return row};
    let bootstrapInProgress=false;
    async function bootstrap(){if(bootstrapInProgress)return;bootstrapInProgress=true;const loading=document.getElementById('auth-loading'),message=document.getElementById('auth-loading-message'),retry=document.getElementById('auth-loading-retry');loading.classList.add('open');message.textContent='Loading…';retry.hidden=true;retry.disabled=true;try{await ensureSession();showDashboard();applyPageRoute();startDashboardLoad()}catch(error){if(error.status===401)return;loading.classList.add('open');message.textContent=error.message||'Proxmox authorization is temporarily unavailable.';retry.hidden=false;retry.disabled=false}finally{bootstrapInProgress=false}}
    const aggregateField=field=>{const targets=visibleTargets(currentStatus);if(!targets.length)return 0;const values=targets.map(t=>field==='normal_updates'?knownNormalUpdates(t):field==='security_updates'?knownSecurityUpdates(t):t?.[field]).filter(Number.isInteger);return values.length?values.reduce((sum,value)=>sum+value,0):null};
    const aggregateTotalOnly=()=>{const targets=visibleTargets(currentStatus),values=targets.map(knownTotalOnlyUpdates).filter(Number.isInteger);return values.length?values.reduce((sum,value)=>sum+value,0):null};
    const aggregateFieldComplete=field=>aggregateField(field);
    const renderWithSplitSummary=render;
    render=function(data){renderWithSplitSummary(data);const normal=aggregateField('normal_updates'),security=aggregateFieldComplete('security_updates'),other=aggregateTotalOnly();set('normal-updates',normal===null?'Unknown':normal);set('security-updates',security===null?'Unknown':security);set('other-updates',other===null?'0':other)};
    bootstrap();
  </script>
</main></body></html>"""

# Keep the jobs view neutral: it contains checks as well as updates.  The
# replacement also covers the legacy render path kept for compatibility with
# older browser state; the active renderer adds CHECK/UPDATE labels per row.
PAGE = PAGE.replace("Update jobs", "Jobs")
PAGE = PAGE.replace(
    '<script>\n    const labels=',
    '''<script>
    const THEME_STORAGE_KEY='ultimate-updater-theme';
    const LAST_DARK_THEME_KEY='ultimate-updater-last-dark-theme';
    const SUPPORTED_THEMES=Object.freeze(['porkmox','porkmox-light','modern','classic']);
    const normalizeTheme=value=>SUPPORTED_THEMES.includes(value)?value:'porkmox';
    const isLightTheme=theme=>theme==='porkmox-light';
    const THEME_SUN_SVG='<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.5v2.2M12 19.3v2.2M4.8 4.8l1.6 1.6M17.6 17.6l1.6 1.6M2.5 12h2.2M19.3 12h2.2M4.8 19.2l1.6-1.6M17.6 6.4l1.6-1.6"/></svg>';
    const THEME_MOON_SVG='<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M20.2 14.8A8.5 8.5 0 0 1 9.2 3.8a8.5 8.5 0 1 0 11 11Z"/></svg>';
    function syncThemeQuickToggle(theme){const btn=document.getElementById('theme-quick-toggle');if(!btn)return;const light=isLightTheme(theme);btn.setAttribute('aria-pressed',String(light));btn.setAttribute('aria-label',light?'Switch to dark theme':'Switch to light theme');btn.title=light?'Switch to dark theme':'Switch to light theme';const icon=btn.querySelector('.theme-toggle-icon'),label=btn.querySelector('.theme-toggle-label');if(icon)icon.innerHTML=light?THEME_MOON_SVG:THEME_SUN_SVG;if(label)label.textContent=light?'Dark':'Light'}
    function applyTheme(value,persist=false){const theme=normalizeTheme(value);document.documentElement.dataset.theme=theme;if(document.documentElement.style)document.documentElement.style.colorScheme=isLightTheme(theme)?'light':'dark';if(persist){try{localStorage.setItem(THEME_STORAGE_KEY,theme);if(!isLightTheme(theme))localStorage.setItem(LAST_DARK_THEME_KEY,theme)}catch(_error){}}const select=document.getElementById('theme-select');if(select)select.value=theme;if(typeof syncThemeQuickToggle==='function')syncThemeQuickToggle(theme);return theme}
    function toggleLightDarkTheme(){const current=normalizeTheme(document.documentElement.dataset.theme);if(isLightTheme(current)){let darkTheme='porkmox';try{const saved=localStorage.getItem(LAST_DARK_THEME_KEY);if(saved&&SUPPORTED_THEMES.includes(saved)&&!isLightTheme(saved))darkTheme=saved}catch(_error){}return applyTheme(darkTheme,true)}return applyTheme('porkmox-light',true)}
    function initializeTheme(){let stored=document.documentElement.dataset.theme||'porkmox';try{stored=localStorage.getItem(THEME_STORAGE_KEY)||stored}catch(_error){}return applyTheme(stored)}
    initializeTheme();
    const labels=''',
    1,
)
PAGE = PAGE.replace(
    '<section class="management-grid settings-grid"><section class="settings-config-area" id="config-panel">',
    '<section class="management-grid settings-grid"><section class="management-panel theme-panel" id="theme-panel"><div class="section-title"><div><h2>Appearance</h2><span class="hint">Choose the Web UI visual style for this browser.</span></div></div><label class="theme-picker" for="theme-select">Theme<select id="theme-select"><option value="porkmox">PorkMox (Dark)</option><option value="porkmox-light">PorkMox (Light)</option><option value="modern">Modern</option><option value="classic">Classic</option></select></label></section><section class="settings-config-area" id="config-panel">',
    1,
)
PAGE = PAGE.replace("Schema ${text(data.schema_version)} · generated ${date(data.generated_at)}",
                    "Generated ${date(data.generated_at)}")
PAGE = PAGE.replace('return `<span class="pill ${tone}${securityClass}">${label}</span>`};', 'const iconKind=label===\'Security updates\'?\'shield\':label===\'Updates available\'?\'download\':label===\'Healthy\'?\'check\':label===\'Offline\'?\'offline\':label===\'Skipped\'?\'skipped\':label===\'Unknown\'?\'unknown\':\'attention\',accessibleLabel=label===\'Security updates\'?\'Security updates available\':label;return `<span class="pill ${tone}${securityClass}" title="${accessibleLabel}" aria-label="${accessibleLabel}">${statusIcon(iconKind)}${label}</span>`};')
PAGE = PAGE.replace('    .status-icon { display:inline-block; flex:0 0 auto; width:14px; height:14px; color:currentColor; }', '    .main-body > .page-section { margin-top:18px; } .status-icon { display:inline-block; flex:0 0 auto; width:14px; height:14px; min-width:14px; min-height:14px; color:currentColor; stroke:currentColor; stroke-width:1.8; opacity:1; visibility:visible; }')
PAGE = PAGE.replace('</style>', '<style>.dashboard-kpis .metric { display:flex; flex-direction:column; gap:7px; } .dashboard-kpis .metric-top { display:flex; align-items:center; justify-content:space-between; gap:8px; min-width:0; } .overview-summary-icon { display:inline-flex; flex:0 0 28px; width:28px; height:28px; align-items:center; justify-content:center; color:inherit; } .overview-summary-icon .status-icon { width:28px; height:28px; min-width:28px; min-height:28px; stroke-width:1.8; }</style>', 1)
PAGE = PAGE.replace("</body></html>", """<script>
    function loginVersionText(data){
      const version=versionDisplay(data,data?.installed,data?.commit,data?.beta);
      const state=data?.update_state==='checking'?'Checking for updates…':data?.update_state==='available'?'Update available':data?.update_state==='up_to_date'?'Up to date':data?.update_state==='unavailable'?'Update status unavailable':'';
      return `PorkMox Updater ${version}${state?' · '+state:''}`;
    }
    function applyPublicVersion(data){
      const login=document.getElementById('login-version');
      if(login)login.textContent=loginVersionText(data);
      const display={...data,state:data?.state==='local'?'ok':data?.state};
      renderUpdaterVersion(display);
      const button=document.getElementById('updater-version-update');
      if(button&&data?.update_state==='checking'){button.textContent='Checking…';button.disabled=true}
      if(button&&data?.update_state==='unavailable'){button.textContent='Check again';button.disabled=true}
    }
    async function loadPublicVersion(){
      try{
        const response=await fetch('/api/public-version',{cache:'no-store'});
        const data=await response.json();
        applyPublicVersion(data);
        clearTimeout(loginVersionTimer);
        if(data?.update_state==='checking')loginVersionTimer=setTimeout(loadPublicVersion,1200);
        else if(data?.update_state==='unavailable')loginVersionTimer=setTimeout(loadPublicVersion,7000);
      }catch(_error){
        const data={state:'local',installed:null,branch:null,commit:'unknown',update_state:'unavailable'};
        applyPublicVersion(data);
        clearTimeout(loginVersionTimer);
        loginVersionTimer=setTimeout(loadPublicVersion,7000);
      }
    }
    scheduleUpdaterVersionCheck=()=>{clearTimeout(versionStartupTimer);clearTimeout(versionRetryTimer);loadPublicVersion()};
    loadPublicVersion();
  </script></main></body></html>""")
PAGE = PAGE.replace('<span id="generated">Loading status…</span>', '')
PAGE = PAGE.replace('<h2>Ultimate Updater</h2>', '')
PAGE = PAGE.replace('<p class="hint">Sign in to access system status and actions.</p>', '')
PAGE = PAGE.replace('<p id="login-version" class="login-version" aria-live="polite">Ultimate Updater · checking local version…</p>', '')
PAGE = PAGE.replace('<label>Name<input name="id"', '<label>Name *<input name="id"')
PAGE = PAGE.replace('<button type="button" id="target-modal-test">Test connection</button>', '<button type="button" id="target-modal-test" disabled>Test connection</button>')
PAGE = PAGE.replace('<section class="management-panel" id="settings-entry"><div class="section-title"><div><h2>Configuration</h2><span class="hint">Manage Ultimate Updater settings</span></div><a class="button primary" href="/settings">Open settings</a></div></section>', '')
PAGE = PAGE.replace('<nav class="page-nav" aria-label="Primary"><a href="/" data-page="overview">Overview</a><a href="/settings" data-page="settings">Settings</a><a href="/scheduler" data-page="scheduler">Scheduler</a></nav><section class="summary dashboard-kpis" hidden><div class="metric"><strong id="total">–</strong><span>known systems</span></div><div class="metric"><strong id="online">–</strong><span>reachable</span></div><div class="metric"><strong id="normal-updates">–</strong><span>normal updates</span></div><div class="metric"><strong id="security-updates">–</strong><span>security updates</span></div><div class="metric"><strong id="other-updates">–</strong><span>other updates</span></div><div class="metric"><strong id="attention">–</strong><span>needs attention</span></div></section></header>', '</header><nav class="page-nav" aria-label="Primary"><button class="nav-toggle" type="button" aria-label="Open navigation" aria-expanded="false">☰</button><a href="/" data-page="overview" class="active" aria-current="page">Dashboard</a><a href="#systems" data-anchor="systems">Systems</a><a href="#systems" data-anchor="systems">Updates</a><a href="#global-actions" data-anchor="global-actions">Actions</a><a href="/settings" data-page="settings">Settings</a><a href="/api" data-page="api">API</a><a href="/scheduler" data-page="scheduler">Scheduler</a></nav>')
PAGE = re.sub(r'<nav class="page-nav" aria-label="Primary">.*?</nav><section class="summary dashboard-kpis" hidden>.*?</section></header>', '</header><nav class="page-nav" aria-label="Primary"><button class="nav-toggle" type="button" aria-label="Open navigation" aria-expanded="false">☰</button><a href="/" data-page="overview" class="active" aria-current="page">Dashboard</a><a href="#systems" data-anchor="systems">Systems</a><a href="#systems" data-anchor="systems">Updates</a><a href="#global-actions" data-anchor="global-actions">Actions</a><a href="/settings" data-page="settings">Settings</a><a href="/api" data-page="api">API</a><a href="/scheduler" data-page="scheduler">Scheduler</a></nav>', PAGE, count=1, flags=re.S)
PAGE = PAGE.replace('</header><nav class="page-nav"', '</header><div class="main-body"><nav class="page-nav"', 1)
PAGE = PAGE.replace('    <footer>', '    </div>\n    <footer>', 1)
PAGE = PAGE.replace('<section id="overview-page" class="page-section">', '<section id="overview-page" class="page-section"><section class="summary dashboard-kpis"><div class="metric"><strong id="total">–</strong><span>known systems</span></div><div class="metric"><strong id="online">–</strong><span>reachable</span></div><div class="metric"><strong id="normal-updates">–</strong><span>normal updates</span></div><div class="metric"><strong id="security-updates">–</strong><span>security updates</span></div><div class="metric"><strong id="other-updates">–</strong><span>other updates</span></div><div class="metric"><strong id="attention">–</strong><span>needs attention</span></div></section>')
PAGE = re.sub(r'<section class="summary dashboard-kpis"><div class="metric"><strong id="total">.*?</section>', '<section class="summary dashboard-kpis"><div class="metric"><div class="metric-top"><span class="overview-summary-icon" data-overview-icon="systems"></span><strong id="total">–</strong></div><span>known systems</span></div><div class="metric"><div class="metric-top"><span class="overview-summary-icon" data-overview-icon="check"></span><strong id="online">–</strong></div><span>reachable</span></div><div class="metric"><div class="metric-top"><span class="overview-summary-icon" data-overview-icon="download"></span><strong id="normal-updates">–</strong></div><span>normal updates</span></div><div class="metric"><div class="metric-top"><span class="overview-summary-icon" data-overview-icon="shield"></span><strong id="security-updates">–</strong></div><span>security updates</span></div><div class="metric"><div class="metric-top"><span class="overview-summary-icon" data-overview-icon="package"></span><strong id="other-updates">–</strong></div><span>other updates</span></div><div class="metric"><div class="metric-top"><span class="overview-summary-icon" data-overview-icon="attention"></span><strong id="attention">–</strong></div><span>needs attention</span></div></section>', PAGE, count=1, flags=re.S)
PAGE = PAGE.replace('    bootstrap();', '''    const statusIcon=kind=>{const paths={check:'<circle cx="12" cy="12" r="8.5"/><path d="m8 12 2.5 2.5L16 9"/>',download:'<path d="M12 4v10m0 0 4-4m-4 4-4-4M5 19h14"/>',shield:'<path d="M12 3 19 6v5c0 4.4-2.9 7.2-7 9-4.1-1.8-7-4.6-7-9V6l7-3Z"/><path d="M12 8v4m0 3h.01"/>',reboot:'<path d="M19 8a8 8 0 0 0-13.8-1.6L4 8"/><path d="M4 4v4h4M5 16a8 8 0 0 0 13.8 1.6L20 16"/><path d="M20 20v-4h-4"/>',offline:'<circle cx="12" cy="12" r="8.5"/><path d="m9 9 6 6m0-6-6 6"/>',skipped:'<circle cx="12" cy="12" r="8.5"/><path d="M8.5 12h7"/>',attention:'<path d="m12 3 9 16H3L12 3Z"/><path d="M12 9v4m0 3h.01"/>',unknown:'<circle cx="12" cy="12" r="8.5"/><path d="M9.6 9a2.5 2.5 0 1 1 4.1 1.9c-1 .8-1.7 1.2-1.7 2.6m0 2.5h.01"/>',activity:'<path d="M4 12h3l2-5 4 10 2-5h5"/>'};return `<svg class="status-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${paths[kind]||paths.unknown}</svg>`};
    const statusIconKind=element=>{const textValue=element.textContent.trim().toLowerCase();if(element.classList.contains('reboot-required-badge'))return'reboot';if(textValue.includes('skipped')||textValue==='disabled')return'skipped';if(textValue.includes('security'))return'shield';if(textValue.includes('update')||textValue.includes('available'))return'download';if(textValue.includes('healthy')||textValue.includes('completed')||textValue==='ok'||textValue==='online'||textValue==='connected'||textValue==='up'||textValue==='active')return'check';if(textValue.includes('offline')||textValue.includes('disconnected'))return'offline';if(textValue.includes('pending')||textValue.includes('error')||textValue.includes('failed')||textValue.includes('please check')||textValue.includes('attention')||textValue.includes('needs'))return'attention';if(textValue.includes('running')||textValue.includes('checking'))return'activity';return'unknown'};
    const decorateStatusIcons=root=>{root?.querySelectorAll('.pill:not([data-no-status-icon]),.reboot-required-badge').forEach(element=>{if(!element.querySelector('.status-icon'))element.insertAdjacentHTML('afterbegin',statusIcon(statusIconKind(element)))});};
    const renderWithStatusIcons=render;render=function(data){renderWithStatusIcons(data);decorateStatusIcons(document)};
    new MutationObserver(()=>{decorateStatusIcons(document.getElementById('details'));decorateStatusIcons(document.getElementById('jobs'))}).observe(document.getElementById('details'),{childList:true,subtree:true});
    new MutationObserver(()=>decorateStatusIcons(document.getElementById('jobs'))).observe(document.getElementById('jobs'),{childList:true,subtree:true});
    document.getElementById('auth-loading-retry').onclick=bootstrap;
    bootstrap();''')
PAGE = PAGE.replace('    const statusIcon=kind=>', '    const decorateOverviewIcons=()=>document.querySelectorAll("[data-overview-icon]").forEach(element=>{if(!element.querySelector(".status-icon"))element.innerHTML=statusIcon(element.dataset.overviewIcon)});\n    const statusIcon=kind=>')
PAGE = PAGE.replace("activity:'<path d=\"M4 12h3l2-5 4 10 2-5h5\"/>'};", "package:'<path d=\"m4 8 8-4 8 4-8 4-8-4Zm0 0v8l8 4 8-4V8m-8 4v8\"/>',activity:'<path d=\"M4 12h3l2-5 4 10 2-5h5\"/>'};")
PAGE = PAGE.replace('    bootstrap();', '    decorateOverviewIcons();\n    bootstrap();')
def reorder_overview_summary(match):
    blocks = re.findall(r'<div class="metric">.*?</div>\s*<span>.*?</span>\s*</div>', match.group(0), flags=re.S)
    order = ('systems', 'check', 'attention', 'shield', 'download', 'package')
    by_icon = {re.search(r'data-overview-icon="([^"]+)"', block).group(1): block for block in blocks}
    return '<section class="summary dashboard-kpis">' + ''.join(by_icon[key] for key in order) + '</section>'
PAGE = re.sub(r'<section class="summary dashboard-kpis">(?:<div class="metric">.*?</div>\s*<span>.*?</span>\s*</div>){6}</section>', reorder_overview_summary, PAGE, count=1, flags=re.S)
PAGE = PAGE.replace('<div class="section-title"><div><h2>Configuration</h2><span class="hint">Known settings only · update.conf remains the source of truth</span></div><button id="config-open" type="button">Open editor</button></div><form id="config-form" class="management-form"></form>', '<div class="section-title"><div><h2>Configuration</h2><span class="hint">Known settings only · update.conf remains the source of truth</span></div></div><form id="config-form" class="management-form open"></form>')
PAGE = PAGE.replace("document.getElementById('config-open').onclick=()=>setConfigOpen(!document.getElementById('config-form').classList.contains('open'));", "const configOpen=document.getElementById('config-open');if(configOpen)configOpen.onclick=()=>setConfigOpen(!document.getElementById('config-form').classList.contains('open'));")
PAGE = PAGE.replace('<div id="login-message" class="management-message" role="alert"></div></form></section>', '<div id="login-message" class="management-message" role="alert"></div><p id="login-version" class="login-version login-version-footer" aria-live="polite">PorkMox Updater · checking local version…</p></form></section>')
PAGE = PAGE.replace('const set=(id,v)=>document.getElementById(id).textContent=v;', 'const set=(id,v)=>{const element=document.getElementById(id);if(element)element.textContent=v};')
PAGE = PAGE.replace("set('generated',`Generated ${date(data.generated_at)}`);", '')
PAGE = PAGE.replace('<section class="summary dashboard-kpis">', '<section class="overview-actions-card"><h2>System overview</h2><section class="summary dashboard-kpis">', 1)
PAGE = PAGE.replace('</section>\n    <section id="systems"', '</section></section>\n    <section id="systems"', 1)
PAGE = PAGE.replace('<div class="section-title"><div><h2>Settings</h2><span class="hint">Configure the existing Ultimate Updater behavior.</span></div></div>', '<div class="settings-config-intro section-title"><div><h2>Configuration</h2><span class="hint">Known settings only · update.conf remains the source of truth</span></div></div>', 1)
PAGE = PAGE.replace('<section class="settings-config-area" id="config-panel"><div class="section-title"><div><h2>Configuration</h2><span class="hint">Known settings only · update.conf remains the source of truth</span></div></div><form', '<section class="settings-config-area" id="config-panel"><form', 1)
PAGE = PAGE.replace('<button id="internal-ssh-back" type="button">Back to settings</button>', '<button id="internal-ssh-back" type="button">Close</button>')
PAGE = PAGE.replace('<div class="settings-config-intro section-title"><div><h2>Configuration</h2><span class="hint">Known settings only · update.conf remains the source of truth</span></div></div>', '')
PAGE = PAGE.replace('<h2 class="settings-management-title">Connection management</h2>', '')
PAGE = PAGE.replace('</head>', '<style>.pill.security-warn{display:inline-flex;width:max-content;max-width:100%;white-space:nowrap}.pill .status-icon,.reboot-required-badge .status-icon{flex:0 0 auto}.main-body>#settings-page:not([hidden]){margin-top:0;padding-top:24px}.target-selection-controls{display:flex;gap:4px;align-items:flex-end;margin-right:8px}.target-selection-column{display:flex;flex-direction:column;align-items:center;gap:2px;min-width:26px}.target-selection-label{display:block;color:var(--muted);font-size:.58rem;line-height:1}.target-selection-state{box-sizing:border-box;display:inline-flex;align-items:center;justify-content:center;width:26px;min-width:26px;height:26px;min-height:26px;padding:0;border:1px solid var(--line);border-radius:6px;background:transparent;color:var(--muted);font-size:.78rem;font-weight:700;line-height:1}.target-selection-state.only{color:#75e6a1;border-color:#75e6a1}.target-selection-state.exclude{color:#ff8b8b;border-color:#ff8b8b}.target-selection-state.unavailable{cursor:not-allowed;opacity:.55}.target-selection-state:focus-visible{outline:2px solid var(--accent);outline-offset:2px}.target-selection-header{display:grid;grid-template-columns:minmax(0,1fr) auto auto auto;align-items:center;gap:8px;margin:0 12px;padding:7px 12px 3px;color:var(--muted);font-size:.68rem;text-align:center}.target-selection-header span:first-child{text-align:left}.target-selection-header span:last-child{text-align:right}.target-selection-legend{color:var(--muted)}#target-selection-indicator[data-state=loading],#target-selection-indicator[data-state=error]{color:var(--muted)}#target-selection-retry{margin-left:6px;padding:1px 6px;font-size:.7rem}.system-data-loading{display:flex;align-items:center;gap:8px;margin:0 0 14px;padding:9px 12px;border:1px solid #55d39a77;border-radius:10px;color:var(--good);background:#55d39a12;font-size:.78rem}.system-data-loading[hidden]{display:none}.system-data-loading-spinner{width:12px;height:12px;flex:0 0 auto;border:2px solid #55d39a44;border-top-color:var(--good);border-radius:50%;animation:system-data-loading-spin .8s linear infinite}.system-data-loading-spinner[aria-hidden=true]{pointer-events:none}@keyframes system-data-loading-spin{to{transform:rotate(360deg)}}html[data-theme="classic"] .system-data-loading{border-radius:0;border-color:#55d39a88;background:#55d39a16}@media(max-width:620px){.target-selection-header{display:none}.target-selection-controls{gap:4px;margin-right:4px}.target-selection-state{width:30px;min-width:30px;height:30px;min-height:30px;font-size:.82rem}}</style></head>', 1)
PAGE = PAGE.replace('<span class="view-note">Checks and updates use the existing CLI</span>', '<span class="view-note">Checks and updates use the existing CLI · <span id="target-selection-indicator" data-state="loading">Target selection: Loading…</span><button id="target-selection-retry" type="button" hidden onclick="retryTargetSelection()">Retry</button> · <span class="target-selection-legend">✓ Only · ✕ Exclude · empty = no explicit rule</span></span>')
day_toggle_markup = "".join(f'<label><input type="checkbox" name="days" value="{day}"><span>{day}</span></label>' for day in SCHEDULER_DAYS)
month_day_toggle_markup = "".join(f'<label><input type="checkbox" name="month_days" value="{day}"><span>{day}</span></label>' for day in range(1, 32))
scheduler_markup = f'''<section id="scheduler-page" class="page-section" hidden><section class="scheduler-head"><div><h2>Scheduler</h2><p>Automatic checks and updates using the existing Ultimate Updater safety rules.</p></div><button id="schedule-add" class="primary" type="button">+ Add schedule</button></section><section class="scheduler-summary"><div><span>Scheduler</span><strong id="scheduler-state">Disabled</strong></div><div><span>Active schedules</span><strong id="scheduler-count">0</strong></div><div><span>Next run</span><strong id="scheduler-next">—</strong></div></section><div id="scheduler-message" class="management-message" hidden></div><section id="scheduler-list" class="scheduler-list"></section><div id="scheduler-empty" class="scheduler-empty">No schedules configured. Add a schedule to automate a full check or update.</div><section id="schedule-modal" class="scheduler-modal" hidden><form id="schedule-form" class="management-panel"><div class="section-title"><div><h2 id="schedule-modal-title">Add schedule</h2><span class="hint">Use the existing configured filters and safety rules.</span></div><button id="schedule-cancel" type="button">Cancel</button></div><input type="hidden" name="id"><label>Name<input name="name" maxlength="80" required></label><label>Action<select name="type"><option value="check-all">Check all systems</option><option value="check-selected">Check selected</option><option value="update-all">Update all systems</option><option value="update-selected">Update selected</option></select></label><fieldset id="schedule-check-mode" class="schedule-days" hidden><legend>Check mode</legend><label><select name="check_lifecycle_mode"><option value="read_only">Read-only (recommended)</option><option value="normal">Normal check</option></select></label><span class="hint">Read-only checks do not start stopped guests or resume paused VMs. Normal checks use the configured guest lifecycle settings.</span><p id="schedule-normal-warning" class="scheduler-warning" hidden>Normal checks may temporarily start stopped guests or resume paused VMs according to the configured lifecycle settings. Confirm this choice before saving.</p></fieldset><fieldset class="schedule-days"><legend>Days of week</legend><div class="day-toggles">{day_toggle_markup}</div></fieldset><label>Time<input name="time" type="time" required></label><section id="schedule-targets" class="schedule-targets" hidden><div class="schedule-targets-head"><div><h3>Targets</h3><span class="hint">Select the concrete systems this schedule may run.</span></div><div class="schedule-target-tools"><button id="target-select-visible" type="button">Select all visible</button><button id="target-clear" type="button">Clear</button></div></div><label class="schedule-target-search">Search<input id="target-search" type="search" placeholder="Name, ID, node, type"></label><div id="schedule-missing" class="schedule-missing" hidden></div><div class="schedule-table-wrap"><table class="schedule-target-table"><thead><tr><th scope="col"><span class="visually-hidden">Select</span></th><th scope="col">ID</th><th scope="col">Node</th><th scope="col">Status</th><th scope="col">Name</th><th scope="col">Type</th></tr></thead><tbody id="schedule-target-body"></tbody></table></div><div id="schedule-selected" class="schedule-selected">Selected (0)</div></section><label class="schedule-enabled"><input name="enabled" type="checkbox" checked> Enabled</label><p id="schedule-update-warning" class="scheduler-warning" hidden>Scheduled updates use the same configured include/exclude and safety rules as manual updates. Reboots only occur according to the existing Ultimate Updater configuration.</p><div class="scheduler-form-actions"><button class="primary" type="submit">Save schedule</button><button id="schedule-delete" type="button" hidden>Delete</button></div></form></section></section>'''
scheduler_markup = scheduler_markup.replace(
    f'<fieldset class="schedule-days"><legend>Days of week</legend><div class="day-toggles">{day_toggle_markup}</div></fieldset>',
    f'<fieldset class="schedule-days"><legend>Days of week</legend><div class="day-toggles">{day_toggle_markup}</div></fieldset><fieldset class="schedule-days schedule-month-days"><legend>Days of month</legend><div class="day-toggles">{month_day_toggle_markup}</div><span class="hint schedule-day-hint">Optional. When selected, month days take precedence over weekdays.</span></fieldset>',
)
PAGE = re.sub(r'<section id="scheduler-page" class="page-section" hidden>.*?</section></section>', scheduler_markup, PAGE, count=1, flags=re.S)
api_markup = '''<section id="api-page" class="page-section" hidden><div class="section-title"><div><h2>API</h2><span class="hint">Manage integration API access without exposing token secrets.</span></div></div><section class="management-grid api-grid"><section class="management-panel"><div class="section-title"><div><h2>API status</h2><span class="hint">Read-only status for API v1 and the current endpoint.</span></div><span id="api-status-state" class="pill neutral">Loading…</span></div><div class="detail-grid api-status-details"><div><span>API v1</span><strong id="api-status-enabled">Unknown</strong></div><div><span>HTTPS required</span><strong id="api-status-https">Yes</strong></div><div><span>Endpoint</span><strong id="api-status-endpoint">Unknown</strong></div></div><p id="api-status-message" class="management-message" role="status"></p></section><section class="management-panel"><div class="section-title"><div><h2>Token management</h2><span class="hint">Only metadata is listed. A new secret is shown once after creation.</span></div></div><form id="api-token-form" class="management-form open"><label>Name<input name="name" maxlength="80" required autocomplete="off"></label><fieldset id="api-token-permissions" class="api-permissions"><legend>Permissions</legend><label><input type="checkbox" name="permission" value="read" checked> read</label><label><input type="checkbox" name="permission" value="logs"> logs (requires read)</label><label><input type="checkbox" name="permission" value="check"> check</label><label><input type="checkbox" name="permission" value="update"> update</label><label><input type="checkbox" name="permission" value="reboot"> reboot</label><label><input type="checkbox" name="permission" value="cancel"> cancel</label></fieldset><label>Expiry (optional ISO-8601 with timezone)<input name="expires_at" maxlength="64" placeholder="2027-01-01T00:00:00Z" autocomplete="off"></label><div class="form-actions"><button class="primary" type="submit">Create token</button></div></form><div id="api-token-secret" class="api-token-secret" hidden><strong>Token secret — store it now</strong><code id="api-token-secret-value"></code><p>This secret is shown only once and cannot be displayed again.</p></div><div id="api-token-message" class="management-message" role="status"></div><div id="api-token-list" class="api-token-list"><p class="empty">Loading token metadata…</p></div></section><section class="management-panel api-permissions-panel"><div class="section-title"><div><h2>Permissions</h2><span class="hint">Existing API permission rules remain unchanged.</span></div></div><ul><li><code>read</code> — read API data</li><li><code>logs</code> — read job logs; requires <code>read</code></li><li><code>check</code> — start checks</li><li><code>update</code> — start updates</li><li><code>reboot</code> — request reboots</li><li><code>cancel</code> — cancel jobs</li></ul></section><section class="management-panel api-endpoints-panel"><div class="section-title"><div><h2>API v1 endpoints</h2><span class="hint">See <a href="https://github.com/volcan96/Proxmox/blob/master/docs/api-v1.md" target="_blank" rel="noopener noreferrer">docs/api-v1.md</a> for the full contract.</span></div></div><p class="hint">Status summary is read-only and requires an API token with <code>read</code>; it starts no checks, updates, jobs, or guest actions.</p><ul><li><code>/api/v1/status-summary</code></li><li><code>/api/v1/status</code></li><li><code>/api/v1/jobs</code></li><li><code>/api/v1/jobs/{id}</code></li><li><code>/api/v1/jobs/{id}/log</code></li><li><code>/api/v1/updater-version</code></li><li><code>/api/v1/capabilities</code></li></ul></section></section></section>'''
api_markup = api_markup.replace(
    '<section id="api-page" class="page-section" hidden><div class="section-title"><div><h2>API</h2><span class="hint">Manage integration API access without exposing token secrets.</span></div></div>',
    '<section id="api-page" class="page-section" hidden><div class="section-title"><div><h2>API</h2><span class="hint">Manage integration API access without exposing token secrets.</span></div></div><div id="api-development-banner" class="management-message api-development-banner" role="note">API under development — endpoint names and semantics may change before release.</div>',
    1,
)
PAGE = PAGE.replace('<section id="scheduler-page"', api_markup + '<section id="scheduler-page"', 1)
PAGE = PAGE.replace('</head>', '<style>.api-grid{grid-template-columns:repeat(2,minmax(0,1fr));align-items:start}.api-status-details{margin-top:0}.api-development-banner{margin:0 0 18px;padding:10px 12px;border:1px solid #159cf055;border-radius:10px;color:#8fd2ff;background:#159cf012;line-height:1.45}.api-token-secret{margin-top:14px;padding:12px;border:1px solid #55d39a77;border-radius:10px;color:var(--good);background:#55d39a12}.api-token-secret code{display:block;margin-top:8px;padding:10px;overflow-wrap:anywhere;color:var(--text);background:#050914;border-radius:7px}.api-token-secret p{margin:8px 0 0;color:var(--muted);font-size:.72rem}.api-permissions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px 12px;margin:0;padding:10px;border:1px solid var(--line);border-radius:8px}.api-permissions legend{padding:0 4px;color:var(--muted);font-size:.72rem}.api-permissions label{display:flex;align-items:center;gap:7px;margin:0}.api-permissions input{width:auto;margin:0}.api-token-list{margin-top:16px;overflow-x:auto}.api-token-list table{width:100%;border-collapse:collapse;font-size:.72rem}.api-token-list th,.api-token-list td{padding:8px 6px;border-top:1px solid var(--line);text-align:left;vertical-align:top}.api-token-list th{color:var(--muted)}.api-token-list code{overflow-wrap:anywhere}.api-token-list .revoked{color:var(--muted)}.api-endpoints-panel,.api-permissions-panel{min-width:0}.api-grid ul{margin:0;padding-left:20px;color:var(--muted);font-size:.78rem;line-height:1.8}.api-grid a{color:var(--accent)}@media(max-width:760px){.api-grid{grid-template-columns:1fr}.api-permissions{grid-template-columns:1fr}}</style></head>', 1)
PAGE = PAGE.replace("if(page==='settings')loadConfig()}", "if(page==='settings')loadConfig();if(page==='api')loadApiManagement();if(page==='scheduler')window.dispatchEvent(new Event('scheduler-page-open'))}")
# The route function is assembled from the base page before the scheduler
# markup is injected. Keep the event hook explicit so in-page navigation
# refreshes scheduler data without changing the existing routing model.
if "window.dispatchEvent(new Event('scheduler-page-open'))" not in PAGE:
    PAGE = PAGE.replace("if(page==='settings')loadConfig()}", "if(page==='settings')loadConfig();if(page==='scheduler')window.dispatchEvent(new Event('scheduler-page-open'))}")
PAGE = PAGE.replace('</body></html>', '''<script>
(() => {
  const modal=document.getElementById('schedule-modal'),form=document.getElementById('schedule-form'),list=document.getElementById('scheduler-list'),empty=document.getElementById('scheduler-empty'),message=document.getElementById('scheduler-message');
  if(!modal||!form)return;
  let schedules=[],schedulerTargets=[],selectedTargets=new Set(),originalCheckLifecycleMode='read_only';
  const scheduleApi=async(path,options={})=>{const response=await fetch(path,{...options,headers:{'Content-Type':'application/json','X-CSRF-Token':csrfToken,...(options.headers||{})}});const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data?.error?.message||'Scheduler request failed.');return data};
  const showScheduleMessage=(text,error=false)=>{message.hidden=!text;message.textContent=text||'';message.className=`management-message${error?' error':''}`};
  const formatScheduleTime=value=>{if(!value)return'—';const date=new Date(value);if(Number.isNaN(date.getTime()))return'—';const parts=new Intl.DateTimeFormat('en-US',{month:'short',day:'numeric',hour:'numeric',minute:'2-digit',hour12:true}).formatToParts(date);const part=type=>parts.find(item=>item.type===type)?.value||'';return`${part('month')} ${part('day')} · ${part('hour')}:${part('minute')} ${part('dayPeriod')}`};
  const dayLabels={Mon:'Monday',Tue:'Tuesday',Wed:'Wednesday',Thu:'Thursday',Fri:'Friday',Sat:'Saturday',Sun:'Sunday'};
  const scheduleLabel=item=>{const monthDays=item.month_days||[];if(monthDays.length)return`Days ${monthDays.join(', ')} · ${item.time}`;const days=item.days||[];if(days.length===7)return`Daily · ${item.time}`;if(days.join(',')==='Mon,Tue,Wed,Thu,Fri')return`Weekdays · ${item.time}`;if(days.join(',')==='Sat,Sun')return`Weekend · ${item.time}`;if(days.length===1)return`${dayLabels[days[0]]||days[0]} · ${item.time}`;return`${days.join(', ')} · ${item.time}`};
  const lifecycleLabel=item=>item.type.startsWith('check-')?`Check mode: ${item.check_lifecycle_mode==='normal'?'Normal':'Read-only'}`:'';
  const resultLabel=item=>item.last_run?`${item.last_run.result||'Started'} · ${formatScheduleTime(item.last_run.timestamp)}`:'Not run yet';
  const isSelected=item=>item.type==='check-selected'||item.type==='update-selected';
  const targetLabel=item=>`${item.name||item.id} · ${item.type_label||item.type}`;
  const renderTargetTable=()=>{const query=document.getElementById('target-search').value.trim().toLowerCase(),body=document.getElementById('schedule-target-body');const visible=schedulerTargets.filter(item=>[item.id,item.node,item.name,item.type_label,item.status].join(' ').toLowerCase().includes(query));body.replaceChildren();visible.forEach(item=>{const row=document.createElement('tr');row.innerHTML=`<td><input type="checkbox" data-target-id="${esc(item.id)}" ${selectedTargets.has(item.id)?'checked':''} aria-label="Select ${esc(targetLabel(item))}"></td><td>${esc(item.id.replace(/^host:/,''))}</td><td>${esc(item.node)}</td><td>${esc(item.status)}</td><td>${esc(item.name)}</td><td>${esc(item.type_label)}</td>`;body.appendChild(row)});document.getElementById('schedule-selected').textContent=`Selected (${selectedTargets.size})`;const known=new Set(schedulerTargets.map(item=>item.id)),missing=[...selectedTargets].filter(id=>!known.has(id)),missingBox=document.getElementById('schedule-missing');missingBox.hidden=!missing.length;missingBox.textContent=missing.length?`Missing targets: ${missing.join(', ')}`:''};
  const loadSchedulerTargets=async()=>{try{const data=await scheduleApi('/api/scheduler-targets');schedulerTargets=Array.isArray(data.targets)?data.targets:[];renderTargetTable()}catch(error){showScheduleMessage(error.message,true)}};
  const renderSchedules=data=>{schedules=Array.isArray(data.schedules)?data.schedules:[];const enabled=schedules.filter(item=>item.enabled);document.getElementById('scheduler-state').textContent=enabled.length?'Enabled':'Disabled';document.getElementById('scheduler-count').textContent=enabled.length;const next=enabled.filter(item=>item.next_run).sort((a,b)=>a.next_run.localeCompare(b.next_run))[0];document.getElementById('scheduler-next').textContent=next?formatScheduleTime(next.next_run):'—';list.replaceChildren();empty.hidden=schedules.length>0;schedules.forEach(item=>{const card=document.createElement('article');card.className='scheduler-card';card.innerHTML=`<div class="scheduler-card-main"><div class="scheduler-card-title"><strong>${esc(item.name)}</strong><span class="schedule-state ${item.enabled?'enabled':'disabled'}">${item.enabled?'Enabled':'Disabled'}</span></div><span class="hint">${item.type==='check-all'?'Check all systems':item.type==='check-selected'?'Check selected':item.type==='update-all'?'Update all systems':'Update selected'} · ${item.type.endsWith('selected')?`${item.targets.length} targets · `:''}${lifecycleLabel(item)}${lifecycleLabel(item)?' · ':''}${scheduleLabel(item)}</span><small>Next run: ${item.enabled?formatScheduleTime(item.next_run):'Disabled'}<br>Last run: ${esc(resultLabel(item))}</small></div><div class="scheduler-card-actions"><button type="button" data-schedule-action="edit" data-schedule-id="${item.id}">Edit</button><button type="button" data-schedule-action="run" data-schedule-id="${item.id}">Run now</button><button type="button" data-schedule-action="toggle" data-schedule-id="${item.id}">${item.enabled?'Disable':'Enable'}</button><button type="button" data-schedule-action="delete" data-schedule-id="${item.id}">Delete</button></div>`;list.appendChild(card)})};
  const loadSchedules=async()=>{if(!csrfToken)return;try{renderSchedules(await scheduleApi('/api/schedules'));await loadSchedulerTargets()}catch(error){showScheduleMessage(error.message,true)}};
  const openSchedule=item=>{form.reset();form.elements.id.value=item?.id||'';form.elements.name.value=item?.name||'';form.elements.type.value=item?.type||'check-all';form.elements.check_lifecycle_mode.value=item?.check_lifecycle_mode||'read_only';originalCheckLifecycleMode=item?.check_lifecycle_mode||'read_only';form.elements.time.value=item?.time||'03:00';form.elements.enabled.checked=item?item.enabled:true;selectedTargets=new Set(item?.targets||[]);form.querySelectorAll('input[name="days"]').forEach(input=>input.checked=(item?.days||['Mon','Tue','Wed','Thu','Fri','Sat','Sun']).includes(input.value));form.querySelectorAll('input[name="month_days"]').forEach(input=>input.checked=(item?.month_days||[]).includes(Number(input.value)));document.getElementById('schedule-modal-title').textContent=item?'Edit schedule':'Add schedule';document.getElementById('schedule-delete').hidden=!item;modal.hidden=false;form.elements.type.dispatchEvent(new Event('change'));renderTargetTable()};
  const closeSchedule=()=>{modal.hidden=true};
  document.getElementById('schedule-add').onclick=()=>openSchedule();document.getElementById('schedule-cancel').onclick=closeSchedule;document.getElementById('schedule-delete').onclick=async()=>{const id=form.elements.id.value,item=schedules.find(candidate=>candidate.id===id);if(!item||!confirm(`Delete schedule "${item.name}"?`))return;try{await scheduleApi(`/api/schedules/${id}`,{method:'DELETE'});closeSchedule();await loadSchedules()}catch(error){showScheduleMessage(error.message,true)}};
  const syncScheduleDayMode=()=>{const monthSelected=form.querySelectorAll('input[name="month_days"]:checked').length>0;form.querySelectorAll('input[name="days"]').forEach(input=>{input.disabled=monthSelected;input.closest('label').title=monthSelected?'Month days take precedence over weekdays':''});document.querySelector('.schedule-day-hint').textContent=monthSelected?'Month days take precedence over weekdays.':'Optional. When selected, month days take precedence over weekdays.'};
  const syncScheduleMode=()=>{const check=form.elements.type.value.startsWith('check-'),modeBox=document.getElementById('schedule-check-mode');modeBox.hidden=!check;document.getElementById('schedule-normal-warning').hidden=!check||form.elements.check_lifecycle_mode.value!=='normal'};
  form.elements.type.onchange=()=>{const selected=isSelected({type:form.elements.type.value});document.getElementById('schedule-targets').hidden=!selected;document.getElementById('schedule-update-warning').hidden=!form.elements.type.value.startsWith('update');syncScheduleMode();syncScheduleDayMode();renderTargetTable()};form.elements.check_lifecycle_mode.onchange=syncScheduleMode;form.querySelectorAll('input[name="month_days"]').forEach(input=>input.onchange=syncScheduleDayMode);document.getElementById('target-search').oninput=renderTargetTable;document.getElementById('target-select-visible').onclick=()=>{document.querySelectorAll('#schedule-target-body [data-target-id]').forEach(input=>selectedTargets.add(input.dataset.targetId));renderTargetTable()};document.getElementById('target-clear').onclick=()=>{selectedTargets.clear();renderTargetTable()};document.getElementById('schedule-target-body').onchange=event=>{if(!event.target.matches('[data-target-id]'))return;if(event.target.checked)selectedTargets.add(event.target.dataset.targetId);else selectedTargets.delete(event.target.dataset.targetId);renderTargetTable()};
  form.onsubmit=async event=>{event.preventDefault();const type=form.elements.type.value,values={name:form.elements.name.value,type,days:[...form.querySelectorAll('input[name="days"]:checked')].map(input=>input.value),month_days:[...form.querySelectorAll('input[name="month_days"]:checked')].map(input=>Number(input.value)),time:form.elements.time.value,enabled:form.elements.enabled.checked,targets:isSelected({type})?[...selectedTargets]:[]},id=form.elements.id.value;if(type.startsWith('check-'))values.check_lifecycle_mode=form.elements.check_lifecycle_mode.value;try{if(!values.days.length&&!values.month_days.length)throw new Error('Select at least one weekday or month day.');if(isSelected(values)&&!values.targets.length)throw new Error('Select at least one target.');if(type.startsWith('check-')&&values.check_lifecycle_mode==='normal'&&originalCheckLifecycleMode!=='normal'&&!confirm('Normal checks may start stopped guests or resume paused VMs. Continue?'))return;if(type.startsWith('update')&&!id&&!confirm('This schedule can automatically update systems using the configured safety rules. Continue?'))return;await scheduleApi(id?`/api/schedules/${id}`:'/api/schedules',{method:id?'PUT':'POST',body:JSON.stringify(values)});closeSchedule();await loadSchedules()}catch(error){showScheduleMessage(error.message,true)} };
  list.onclick=async event=>{const button=event.target.closest('[data-schedule-action]');if(!button)return;const item=schedules.find(candidate=>candidate.id===button.dataset.scheduleId);if(!item)return;try{if(button.dataset.scheduleAction==='edit')return openSchedule(item);if(button.dataset.scheduleAction==='delete'){if(!confirm(`Delete schedule "${item.name}"?`))return;await scheduleApi(`/api/schedules/${item.id}`,{method:'DELETE'})}else if(button.dataset.scheduleAction==='toggle'){await scheduleApi(`/api/schedules/${item.id}`,{method:'PUT',body:JSON.stringify({enabled:!item.enabled})})}else if(button.dataset.scheduleAction==='run'){button.disabled=true;await scheduleApi(`/api/schedules/${item.id}/run`,{method:'POST',body:'{}'})}await loadSchedules()}catch(error){showScheduleMessage(error.message,true)}finally{button.disabled=false}};
  window.addEventListener('scheduler-page-open',loadSchedules);window.addEventListener('uu-auth-ready',loadSchedules);if(window.__uu_authenticated&&csrfToken)loadSchedules();setInterval(()=>{if(!document.getElementById('scheduler-page').hidden&&csrfToken)loadSchedules()},10000);
})();
</script></body></html>''', 1)
PAGE = PAGE.replace('</body>', '''<script>
(() => {
  const page=document.getElementById('api-page');
  if(!page)return;
  const managementMessage=(text,error=false)=>{const node=document.getElementById('api-token-message');node.textContent=text||'';node.className=`management-message${error?' error':''}`};
  const apiManagement=async()=>{const response=await fetch('/api/api-management',{cache:'no-store'}),data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data?.error?.message||'API management data is unavailable.');return data};
  const renderStatus=data=>{const status=data.api||{},state=status.state||'invalid',stateNode=document.getElementById('api-status-state');stateNode.textContent=state==='enabled'?'Enabled':state==='disabled'?'Disabled':'Unavailable';stateNode.className=`pill ${state==='enabled'?'good':state==='disabled'?'neutral':'bad'}`;document.getElementById('api-status-enabled').textContent=status.enabled===true?'Enabled':status.enabled===false?'Disabled':'Unknown';document.getElementById('api-status-https').textContent=status.https_required===true?'Yes':'Unknown';document.getElementById('api-status-endpoint').textContent=status.endpoint||'Unavailable';document.getElementById('api-status-message').textContent=status.message||'Machine API access remains HTTPS-only and permission-gated.'};
  const renderTokens=items=>{const list=document.getElementById('api-token-list');if(!Array.isArray(items)||!items.length){list.innerHTML='<p class="empty">No API tokens configured.</p>';return}const rows=items.map(item=>{const state=item.revoked?'Revoked':'Active';return `<tr class="${item.revoked?'revoked':''}"><td><strong>${esc(item.name)}</strong><br><code>${esc(item.id)}</code></td><td>${(item.permissions||[]).map(esc).join(', ')||'—'}</td><td>${esc(item.expires_at||'Never')}</td><td>${state}</td><td>${item.revoked?'':`<button type="button" data-api-token-revoke="${esc(item.id)}">Revoke</button>`}</td></tr>`}).join('');list.innerHTML=`<table><thead><tr><th>Name / ID</th><th>Permissions</th><th>Expires</th><th>Status</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>`};
  let loaded=false;
  async function loadApiManagement(){if(!window.__uu_authenticated||loaded&&page.hidden)return;try{const data=await apiManagement();renderStatus(data);renderTokens(data.tokens);loaded=true;managementMessage('')}catch(error){loaded=false;managementMessage(error.message||'API management data is unavailable.',true)}}
  window.loadApiManagement=loadApiManagement;
  document.getElementById('api-token-form').onsubmit=async event=>{event.preventDefault();const form=event.currentTarget,permissions=[...form.querySelectorAll('input[name="permission"]:checked')].map(input=>input.value),payload={name:form.elements.name.value,permissions,expires_at:form.elements.expires_at.value.trim()||null};try{const data=await api('/api/api-tokens',{method:'POST',body:JSON.stringify(payload)});document.getElementById('api-token-secret-value').textContent=data.token||'';document.getElementById('api-token-secret').hidden=false;form.reset();form.querySelector('input[value="read"]').checked=true;managementMessage(data.message||'Token created.')}catch(error){managementMessage(error.message||'Token could not be created.',true)}};
  document.getElementById('api-token-list').onclick=async event=>{const button=event.target.closest('[data-api-token-revoke]');if(!button)return;const id=button.dataset.apiTokenRevoke;if(!confirm(`Revoke API token "${id}"?`))return;button.disabled=true;try{await api(`/api/api-tokens/${encodeURIComponent(id)}`,{method:'DELETE'});loaded=false;await loadApiManagement();managementMessage('Token revoked.')}catch(error){managementMessage(error.message||'Token could not be revoked.',true);button.disabled=false}};
  window.addEventListener('uu-auth-ready',()=>{loaded=false;loadApiManagement()});if(window.__uu_authenticated&&!page.hidden)loadApiManagement();
})();
</script></body>''', 1)
PAGE = PAGE.replace(
    '<span id="interactive-terminal-status" class="pill warn">Disconnected</span><button id="interactive-terminal-detach"',
    '<span id="interactive-terminal-status" class="pill warn">Disconnected</span><button id="interactive-terminal-stop" class="danger" type="button" hidden>Stop job</button><button id="interactive-terminal-detach"',
    1,
)
PAGE = PAGE.replace(
    '</main>\n  <div id="external-settings-modal"',
    '</main>\n  <div id="interactive-stop-modal" class="modal-backdrop interactive-stop-modal" role="dialog" aria-modal="true" aria-labelledby="interactive-stop-title" hidden><form id="interactive-stop-form" class="modal"><h3 id="interactive-stop-title">Stop running job?</h3><p>This will stop the currently running job. Interrupting package management or an update process may leave the target in an incomplete state.</p><div class="form-actions"><button id="interactive-stop-cancel" type="button">Cancel</button><button id="interactive-stop-confirm" class="danger" type="submit">Stop job</button></div></form></div>\n  <div id="external-settings-modal"',
    1,
)
PAGE = PAGE.replace(
    'interactiveTerminal={unit,attachment_id,terminal,fitAddon',
    'interactiveTerminal={unit,mode:\'interactive\',attachment_id,terminal,fitAddon',
    1,
)
PAGE = PAGE.replace('</body>', '''<script>
    const interactiveStopButton=document.getElementById('interactive-terminal-stop'),interactiveStopModal=document.getElementById('interactive-stop-modal'),interactiveStopForm=document.getElementById('interactive-stop-form'),interactiveStopCancel=document.getElementById('interactive-stop-cancel'),interactiveStopConfirm=document.getElementById('interactive-stop-confirm');
    const syncInteractiveStopButton=()=>{const state=interactiveTerminal,job=state&&jobs.find(item=>item.unit===state.unit),visible=!!state&&isActiveJob(job);if(!interactiveStopButton)return;interactiveStopButton.hidden=!visible;interactiveStopButton.disabled=!!state?.stopping;interactiveStopButton.textContent=state?.stopping?'Stopping…':'Stop job'};
    interactiveStopButton?.addEventListener('click',()=>{const state=interactiveTerminal,job=state&&jobs.find(item=>item.unit===state.unit);if(!state||!isActiveJob(job)||state.stopping)return;interactiveStopModal.hidden=false;interactiveStopModal.classList.add('open');interactiveStopConfirm.focus()});
    interactiveStopCancel?.addEventListener('click',()=>{interactiveStopModal.hidden=true;interactiveStopModal.classList.remove('open')});
    interactiveStopModal?.addEventListener('click',event=>{if(event.target===interactiveStopModal){interactiveStopModal.hidden=true;interactiveStopModal.classList.remove('open')}});
    interactiveStopForm?.addEventListener('submit',async event=>{event.preventDefault();const state=interactiveTerminal,job=state&&jobs.find(item=>item.unit===state.unit);if(!state||!isActiveJob(job)||state.stopping)return;state.stopping=true;state.inputClosed=true;syncInteractiveStopButton();interactiveStopConfirm.disabled=true;try{await api(`/api/jobs/${encodeURIComponent(state.unit)}/cancel`,{method:'POST',body:'{}'});interactiveStopModal.hidden=true;interactiveStopModal.classList.remove('open');terminalMessage('Stopping…');terminalStatus('Stopping…')}catch(error){state.stopping=false;interactiveStopConfirm.disabled=false;syncInteractiveStopButton();terminalMessage(error.message||'The job could not be stopped.',true);terminalStatus('Stop failed',true)}});
    document.addEventListener('keydown',event=>{if(event.key==='Escape'&&interactiveStopModal&&!interactiveStopModal.hidden){interactiveStopModal.hidden=true;interactiveStopModal.classList.remove('open');interactiveStopConfirm.disabled=false}});
    setInterval(syncInteractiveStopButton,500);
</script></body>''', 1)
PAGE = re.sub(r'<nav class="page-nav" aria-label="Primary">.*?</nav>', '', PAGE, count=1, flags=re.S)
PAGE = PAGE.replace('</head>', '''<style>
    :root { --surface-subtle:#0e162b99; --surface-input:#0b1224; --surface-terminal:#050914; --surface-overlay:#030712aa; --theme-shadow:0 18px 50px #00000029; --theme-card-radius:16px; --theme-control-radius:9px; --theme-nav:#061323f5; --theme-nav-active:#087ecb; }
    html[data-theme="classic"] { --bg:#20252b; --panel:#2c333be8; --strong:#39434d; --text:#eef1f3; --muted:#aeb8c1; --line:#aeb8c144; --accent:#9bb8c9; --good:#77c99b; --warn:#e6c17a; --security:#e3a866; --bad:#ed8d98; --surface-subtle:#343b42; --surface-input:#20262c; --surface-terminal:#171b1f; --surface-overlay:#111417dd; --theme-shadow:0 8px 24px #00000040; --theme-card-radius:5px; --theme-control-radius:4px; --theme-nav:#292f35; --theme-nav-active:#536e7d; color-scheme:dark; }
    html[data-theme="classic"] body { background:linear-gradient(180deg,#2a3036 0,var(--bg) 28rem); }
    html[data-theme="classic"] .metric,html[data-theme="classic"] .notice,html[data-theme="classic"] .details,html[data-theme="classic"] .target-card,html[data-theme="classic"] .jobs,html[data-theme="classic"] .systems-panel,html[data-theme="classic"] .management-panel,html[data-theme="classic"] .modal { box-shadow:var(--theme-shadow); border-radius:var(--theme-card-radius); }
    html[data-theme="classic"] .dashboard-kpis,html[data-theme="classic"] .guest-panel,html[data-theme="classic"] .node-group,html[data-theme="classic"] .external-group,html[data-theme="classic"] .scheduler-card { background:var(--surface-subtle); }
    html[data-theme="classic"] .dashboard-kpis .metric,html[data-theme="classic"] .target-row:hover,html[data-theme="classic"] .group-header:hover { background:#ffffff08; }
    html[data-theme="classic"] .management-form input,html[data-theme="classic"] .management-form select,html[data-theme="classic"] .config-field input,html[data-theme="classic"] .config-field select,html[data-theme="classic"] .modal label input,html[data-theme="classic"] .modal label select,html[data-theme="classic"] .scheduler-modal input,html[data-theme="classic"] .scheduler-modal select { background:var(--surface-input); border-radius:var(--theme-control-radius); }
    html[data-theme="classic"] button,html[data-theme="classic"] .job-download { background:#ffffff08; border-radius:var(--theme-control-radius); }
    html[data-theme="classic"] button.primary { background:#9bb8c926; border-color:#9bb8c966; }
    html[data-theme="classic"] .pill,html[data-theme="classic"] .reboot-required-badge { border-radius:4px; }
    html[data-theme="classic"] .interactive-terminal-dialog { background:#252b30; border-color:var(--line); border-radius:var(--theme-card-radius); box-shadow:var(--theme-shadow); }
    html[data-theme="classic"] .interactive-terminal { background:var(--surface-terminal); border-color:var(--line); border-radius:var(--theme-control-radius); }
    html[data-theme="classic"] .log { background:#171b1f; border-radius:var(--theme-control-radius); }
    html[data-theme="classic"] .modal-backdrop,html[data-theme="classic"] .interactive-terminal-panel { background:var(--surface-overlay); }
    html[data-theme="classic"] .dashboard-meta .page-nav { background:var(--theme-nav); border-color:var(--line); box-shadow:var(--theme-shadow); }
    html[data-theme="classic"] .dashboard-meta .page-nav a.active { background:var(--theme-nav-active); border-color:#c4d5df66; box-shadow:none; }
    html[data-theme="classic"] .dashboard-meta .nav-toggle { background:var(--theme-nav); border-color:var(--line); }
    html[data-theme="classic"] .brand-header-art,html[data-theme="classic"] .login-branding { filter:none; }
    html[data-theme="classic"] .systems-panel,html[data-theme="classic"] .management-panel,html[data-theme="classic"] .scheduler-placeholder,html[data-theme="classic"] .node-group,html[data-theme="classic"] .external-group,html[data-theme="classic"] .guest-panel { border-color:#69737b; border-radius:4px; background:#2b3238; box-shadow:none; }
    html[data-theme="classic"] .dashboard-kpis { border-color:#69737b; border-radius:4px; background:#2b3238; box-shadow:none; }
    html[data-theme="classic"] .dashboard-kpis .metric,html[data-theme="classic"] .metric,html[data-theme="classic"] .target-card,html[data-theme="classic"] .jobs,html[data-theme="classic"] .details { border-color:#69737b; border-radius:4px; background:#30373d; box-shadow:none; }
    html[data-theme="classic"] .dashboard-kpis .metric { border-color:#566169; background:#343b41; }
    html[data-theme="classic"] .target-card:hover,html[data-theme="classic"] .target-card:focus-within { transform:none; border-color:#a9bbc5; background:#384148; }
    html[data-theme="classic"] .node-group,html[data-theme="classic"] .external-group { overflow:hidden; }
    html[data-theme="classic"] .node-group .group-header,html[data-theme="classic"] .external-group .group-header { background:#30373d; }
    html[data-theme="classic"] .node-group .group-header:hover,html[data-theme="classic"] .external-group .group-header:hover { background:#394249; }
    html[data-theme="classic"] .target-row,html[data-theme="classic"] .managed-target,html[data-theme="classic"] .job { border-color:#69737b; }
    html[data-theme="classic"] .target-row:hover { background:#3a4248; }
    html[data-theme="classic"] .group-toggle,html[data-theme="classic"] .node-group .group-toggle,html[data-theme="classic"] .external-group .group-toggle { border-color:#69737b; background:transparent; box-shadow:none; }
    html[data-theme="classic"] .group-toggle:hover,html[data-theme="classic"] .node-group .group-toggle:hover,html[data-theme="classic"] .external-group .group-toggle:hover { background:#465159; color:var(--text); transform:none; box-shadow:none; }
    html[data-theme="classic"] button:hover:not(:disabled),html[data-theme="classic"] button:focus-visible,html[data-theme="classic"] .job-download:hover,html[data-theme="classic"] .job-download:focus-visible { border-color:#a9bbc5; outline-color:#a9bbc588; box-shadow:none; }
    html[data-theme="classic"] button.primary { background:#5b7482; border-color:#9db5c1; color:#f4f7f8; }
    html[data-theme="classic"] .details,html[data-theme="classic"] .modal,html[data-theme="classic"] .version-dialog { background:#30373d; }
    html[data-theme="classic"] .modal-backdrop,html[data-theme="classic"] .interactive-terminal-panel { backdrop-filter:none; }
    html[data-theme="classic"] .detail-sections section,html[data-theme="classic"] .section-title,html[data-theme="classic"] .config-actions { border-color:#69737b; }
    html[data-theme="classic"] .dashboard-meta .page-nav { background:#293036; border-color:#69737b; box-shadow:none; }
    html[data-theme="classic"] .dashboard-meta .page-nav a,html[data-theme="classic"] .dashboard-meta .page-nav .nav-logout { border-radius:4px; color:#c2ccd1; }
    html[data-theme="classic"] .dashboard-meta .page-nav a:hover,html[data-theme="classic"] .dashboard-meta .page-nav a:focus-visible,html[data-theme="classic"] .dashboard-meta .page-nav .nav-logout:hover,html[data-theme="classic"] .dashboard-meta .page-nav .nav-logout:focus-visible { color:#fff; border-color:#8899a3; }
    html[data-theme="classic"] .dashboard-meta .page-nav a.active { background:#566d7a; border-color:#a9bbc5; box-shadow:none; }
    html[data-theme="classic"] .scheduler-summary>div,html[data-theme="classic"] .scheduler-card,html[data-theme="classic"] .schedule-targets { border-color:#69737b; background:#30373d; box-shadow:none; border-radius:4px; }
    html[data-theme="classic"] .schedule-target-table th { background:#394249; }
    html[data-theme="classic"] .schedule-target-table th,html[data-theme="classic"] .schedule-target-table td { border-color:#69737b; }
    html[data-theme="classic"] .schedule-table-wrap { border-color:#69737b; border-radius:4px; }
    html[data-theme="classic"] .theme-panel { background:#30373d; }
    html[data-theme="classic"] .theme-panel { grid-column:1 / -1; }
    .theme-picker { display:grid; grid-template-columns:minmax(100px,.35fr) minmax(160px,.65fr); align-items:center; gap:10px; color:var(--muted); font-size:.78rem; }
    .theme-picker select { width:100%; min-height:40px; border:1px solid var(--line); border-radius:var(--theme-control-radius); padding:8px 10px; color:var(--text); background:var(--surface-input); font:inherit; }
    .theme-picker select:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
    @media(max-width:760px) { .theme-picker { grid-template-columns:1fr; gap:5px; } }
  </style></head>''', 1)
header_nav = '<button class="nav-toggle" type="button" aria-label="Open navigation" aria-expanded="false"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button><nav class="page-nav" aria-label="Primary"><a href="/" data-page="overview"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="m3.5 11 8.5-7 8.5 7v8.5a1.5 1.5 0 0 1-1.5 1.5H5a1.5 1.5 0 0 1-1.5-1.5Z"/><path d="M9 21v-6h6v6"/></svg><span>Dashboard</span></a><a href="/settings" data-page="settings"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="m9.7 3.4.5-1.4h3.6l.5.6 1.4.6 1.4-.6 2.5 2.5-.6 1.4.6 1.4 1.4.5v3.6l-1.4.5-.6 1.4.6 1.4-2.5 2.5-1.4-.6-1.4.6-.5 1.4h-3.6l-.5-1.4-1.4-.6-1.4.6-2.5-2.5.6-1.4-.6-1.4-1.4-.5V9.2l1.4-.5-.6-1.4-.6-1.4 2.5-2.5 1.4.6Z"/><circle cx="12" cy="11" r="3.2"/></svg><span>Settings</span></a><a href="/scheduler" data-page="scheduler"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.5 2"/></svg><span>Scheduler</span></a><span class="nav-separator" aria-hidden="true"></span><a class="nav-support" href="https://ko-fi.com/basst" target="_blank" rel="noopener noreferrer"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M5 7h10v7.5A4.5 4.5 0 0 1 10.5 19h-1A4.5 4.5 0 0 1 5 14.5Z"/><path d="M15 9h2a2.5 2.5 0 0 1 0 5h-2M7 4h6"/></svg><span>Support project</span></a><button id="logout-menu" class="nav-logout" type="button"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M10 4H5.5A1.5 1.5 0 0 0 4 5.5v13A1.5 1.5 0 0 0 5.5 20H10M14 8l4 4-4 4M18 12H9"/></svg><span>Log out</span></button></nav>'
PAGE = PAGE.replace('</head>', '<style>.api-development-banner{border-color:#c43d4a;color:#000;background:var(--bad);text-align:center}</style></head>', 1)
header_nav = header_nav.replace('h3.6l.5.6 1.4.6', 'h3.6l.5 1.4 1.4.6')
header_nav = header_nav.replace(
    '</svg><span>Settings</span></a><a href="/scheduler"',
    '</svg><span>Settings</span></a><a href="/api" data-page="api"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4 7h16M4 12h16M4 17h16"/><circle cx="7" cy="7" r="1"/><circle cx="7" cy="12" r="1"/><circle cx="7" cy="17" r="1"/></svg><span>API</span></a><a href="/arcane" data-page="arcane"><svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M12 3 4 7.5v9L12 21l8-4.5v-9L12 3Z"/><path d="M12 12 4 7.5M12 12l8-4.5M12 12v9"/></svg><span>Arcane</span></a><a href="/scheduler"',
    1,
)
PAGE = PAGE.replace('<button id="logout" type="button">Log out</button></div></div></header>', '<button id="logout" type="button">Log out</button>' + header_nav + '</div></div></header>', 1)
PAGE = PAGE.replace('</head>', '<style>.job-state-hint{grid-column:1 / -1;margin:0;color:var(--warn);font-size:.72rem;line-height:1.45}.job-state-hint[hidden]{display:none}</style></head>', 1)
PAGE = PAGE.replace(
    '<section id="jobs" class="jobs" hidden></section>',
    '<section id="jobs" class="jobs"><div class="section-title"><h2>Jobs</h2><span class="job-summary">Server-side state · safe across browser/device changes</span></div><div class="empty job-empty">No active or recent jobs.</div></section>',
    1,
)
job_state_helpers = """const jobStateLabel=state=>({running:'Running',starting:'Starting',completed:'Completed',skipped:'No updates needed',cancelled:'Cancelled',failed:'Failed',pending:'Pending',unresolved:'Status unresolved',remote_unavailable:'Remote state unavailable',interrupted:'Interrupted',completed_with_warnings:'Please check'}[state]||state);const jobStateTone=state=>state==='completed'?'good':state==='failed'||state==='interrupted'?'bad':state==='cancelled'||state==='skipped'?'neutral':'warn';const jobStateHint=state=>state==='unresolved'?'The job status could not be confirmed. The operation may still be running. Starting another update is blocked until the existing job state has been resolved.':state==='remote_unavailable'?'The remote job state is currently unavailable. Do not start another update until the existing job state is confirmed.':'';"""
PAGE = PAGE.replace(
    "function renderJobsStable(){const n=document.getElementById('jobs');if(!jobs.length){n.hidden=true;openJobLogId=null;return}",
    job_state_helpers + "function renderJobsStable(){const n=document.getElementById('jobs');if(!jobs.length){n.hidden=false;openJobLogId=null;n.classList.remove('collapsed');n.innerHTML='<div class=\"section-title\"><h2>Jobs</h2><span class=\"job-summary\">Server-side state · safe across browser/device changes</span></div><div class=\"empty job-empty\">No active or recent jobs.</div>';return}",
    1,
)
PAGE = PAGE.replace(
    "j.state==='completed_with_warnings'?'Please check':j.state",
    'jobStateLabel(j.state)',
)
PAGE = PAGE.replace(
    "j.state==='completed'?'good':j.state==='failed'||j.state==='interrupted'?'bad':'warn'",
    'jobStateTone(j.state)',
)
PAGE = PAGE.replace(
    '</button><div class="log"',
    '</button><small class="job-state-hint" hidden></small><div class="log"',
)
PAGE = PAGE.replace(
    "state.className=`pill ${jobStateTone(j.state)}`;const button=item.querySelector('button[data-job]')",
    "state.className=`pill ${jobStateTone(j.state)}`;const hint=item.querySelector('.job-state-hint');hint.textContent=jobStateHint(j.state);hint.hidden=!hint.textContent;const button=item.querySelector('button[data-job]')",
)
PAGE = PAGE.replace(
    "applyPageRoute(false,'overview');document.getElementById(link.dataset.anchor)?.scrollIntoView",
    "applyPageRoute(false,'overview');if(link.dataset.anchor==='jobs')renderJobs();document.getElementById(link.dataset.anchor)?.scrollIntoView",
    1,
)
PAGE = PAGE.replace('</head>', '<style>.dashboard-header-top{position:relative}.dashboard-meta{position:relative;display:flex;flex-direction:column;align-items:flex-end;gap:8px;padding-top:0}.dashboard-meta .nav-toggle{display:grid!important;place-items:center;width:40px;height:34px;margin:0;padding:0;border:1px solid #159cf0aa;border-radius:9px;color:#8fd2ff;background:#0b2745cc;font:inherit;font-size:1.05rem;line-height:1;cursor:pointer}.dashboard-meta .nav-toggle:hover,.dashboard-meta .nav-toggle:focus-visible{color:#fff;background:#0878c966;outline:2px solid #41baff66}.dashboard-meta .page-nav{position:absolute!important;top:calc(100% + 8px)!important;right:0!important;left:auto!important;z-index:30;display:none;flex-direction:column;width:180px;min-width:180px;margin:0;padding:6px;border:1px solid #159cf0aa;border-radius:12px;background:linear-gradient(180deg,#0a2745f5,#06172bf2);box-shadow:0 18px 55px #000b,0 0 28px #008cff28}.dashboard-meta .page-nav.expanded{display:flex!important}.dashboard-meta .page-nav a,.dashboard-meta .page-nav.expanded a{display:flex!important;align-items:center;gap:8px;min-width:0;min-height:36px;padding:7px 9px;color:#9eb7d6;border:1px solid transparent;border-radius:8px;text-align:left;font-size:.78rem;white-space:nowrap}.dashboard-meta .page-nav a .nav-icon{display:block;flex:0 0 17px;width:17px;height:17px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}.dashboard-meta .page-nav a:hover,.dashboard-meta .page-nav a:focus-visible{color:#fff;border-color:#41baff66;outline:none}.dashboard-meta .page-nav a.active{color:#fff;background:linear-gradient(90deg,#087ecb,#075694cc);border-color:#35b4ff99;box-shadow:0 0 14px #008cff30,inset 0 1px #ffffff20;font-weight:700}.dashboard-meta .page-nav a::before{content:none!important}.main-body>.page-nav{display:none!important}@media(max-width:760px){.dashboard-meta{align-items:flex-end}.dashboard-meta .page-nav{width:min(180px,calc(100vw - 28px));min-width:0}.dashboard-meta .nav-toggle{width:38px;height:34px}}</style></head>', 1)
PAGE = PAGE.replace('</head>', '<style>.dashboard-meta .nav-separator{display:block;margin:5px 8px;border-top:1px solid #159cf055}.dashboard-meta .page-nav .nav-logout{display:flex;align-items:center;gap:8px;min-width:0;min-height:36px;margin:0;padding:7px 9px;border:1px solid transparent;border-radius:8px;color:#9eb7d6;background:transparent;text-align:left;font:inherit;font-size:.78rem;white-space:nowrap;cursor:pointer}.dashboard-meta .page-nav .nav-logout:hover,.dashboard-meta .page-nav .nav-logout:focus-visible{color:#fff;border-color:#41baff66;outline:none}.dashboard-meta .page-nav .nav-logout .nav-icon{display:block;flex:0 0 17px;width:17px;height:17px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}.dashboard-meta .page-nav .nav-support{color:#86a9c8}.dashboard-meta .page-nav .nav-support:hover,.dashboard-meta .page-nav .nav-support:focus-visible{color:#d8edff}.dashboard-meta .page-nav .nav-separator + .nav-support{margin-top:0}@media(max-width:760px){.dashboard-header-top{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:8px;padding:10px 12px}.dashboard-brand .brand-header-art{width:min(210px,62vw)}.dashboard-brand .subtitle{display:none}.dashboard-meta{display:flex;flex-direction:row;align-items:center;gap:6px;margin:0;max-width:none;padding:0}.dashboard-meta>#generated,.dashboard-meta>#logout{display:none}.dashboard-meta>.nav-toggle{flex:0 0 auto}.dashboard-meta .page-nav{top:calc(100% + 8px)!important}.dashboard-meta .page-nav .nav-logout{font-size:.78rem}}</style></head>', 1)
PAGE = PAGE.replace('</head>', '<style>.version-dialog{width:min(720px,calc(100vw - 32px))}.version-dialog-header{display:flex;align-items:center;justify-content:space-between;gap:16px}.version-dialog-brand{display:flex;align-items:center;gap:12px;min-width:0}.version-dialog-brand img{display:block;width:42px;height:42px;flex:0 0 42px;object-fit:contain}.version-dialog-brand h3{margin:0;min-width:0}.version-dialog-footer{margin-top:16px;padding-top:10px;border-top:1px solid var(--line);text-align:center;font-size:.72rem}.version-dialog-footer a{color:#79bde8;text-decoration:none}.version-dialog-footer a:hover,.version-dialog-footer a:focus-visible{color:#fff;text-decoration:underline}@media(max-width:520px){.version-dialog{width:min(100vw - 20px,720px)}.version-dialog-header{align-items:flex-start;gap:10px}.version-dialog-brand{align-items:center;gap:10px}.version-dialog-brand img{width:36px;height:36px;flex-basis:36px}.version-dialog-brand h3{font-size:1rem}}</style></head>', 1)
PAGE = PAGE.replace('</head>', '<style>.dashboard-kpis .metric:nth-child(1) .metric-top{color:#72c8ff}.dashboard-kpis .metric:nth-child(2) .metric-top{color:var(--good)}.dashboard-kpis .metric:nth-child(3) .metric-top{color:var(--bad)}.dashboard-kpis .metric:nth-child(4) .metric-top{color:var(--security)}.dashboard-kpis .metric:nth-child(5) .metric-top{color:var(--warn)}.dashboard-kpis .metric:nth-child(6) .metric-top{color:#72c8ff}.dashboard-kpis .metric .metric-top strong{color:inherit}</style></head>', 1)
PAGE = PAGE.replace('</head>', '<style>.dashboard-meta .nav-toggle svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round}</style></head>', 1)
PAGE = PAGE.replace('</head>', '<style>@media(max-width:760px){.dashboard-meta{position:static}}</style></head>', 1)
PAGE = PAGE.replace('</head>', '<style>@media(max-width:760px){.dashboard-header-top{grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:7px;padding:9px 10px}.dashboard-brand{min-width:0}.dashboard-brand .brand-header-art{width:min(200px,calc(100vw - 170px));max-width:100%}.dashboard-meta{flex:0 0 auto;gap:5px}.dashboard-meta>.job-running-indicator,.dashboard-meta>.updater-update-indicator{width:30px;min-width:30px;height:30px;min-height:30px;margin:0;padding:0;justify-content:center;gap:0;overflow:hidden;font-size:0}.dashboard-meta>.job-running-indicator .job-running-dot{width:8px;height:8px}.dashboard-meta>.updater-update-indicator::before{content:"!";font-size:.8rem}.dashboard-meta>.nav-toggle{width:34px;height:32px}}</style></head>', 1)
PAGE = PAGE.replace('</head>', '<style>.interactive-controls{grid-column:1/-1;display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:8px;padding-top:8px;border-top:1px solid #159cf033}.interactive-status{color:var(--muted);font-size:.72rem}.interactive-controls button{padding:7px 9px;font-size:.72rem}.interactive-terminal-header-actions{display:flex;align-items:center;justify-content:flex-end;gap:8px;flex:0 1 auto;flex-wrap:wrap}.interactive-stop-modal{z-index:100}.interactive-terminal-keybar{display:none;align-items:center;justify-content:center;gap:6px;flex-wrap:wrap;margin-top:8px}.interactive-terminal-keybar[hidden]{display:none}.interactive-terminal-keybar button{min-width:42px;min-height:40px;padding:7px 10px;font-size:.75rem;white-space:nowrap;touch-action:manipulation}.interactive-terminal-actions{display:flex;align-items:center;justify-content:flex-end;gap:8px;flex-wrap:wrap;margin-top:12px}.interactive-terminal-font-controls{display:flex;align-items:center;gap:5px;color:var(--muted);font-size:.7rem}.interactive-terminal-font-controls button{min-width:36px;min-height:32px;padding:5px 8px;font-size:.75rem}.interactive-terminal-help{margin:8px 0 0;color:var(--muted);font-size:.7rem}@media(max-width:720px){html,body{overflow-x:hidden}.interactive-terminal-panel{place-items:stretch;padding:0}.interactive-terminal-dialog{width:100%;height:100vh;height:100dvh;max-height:none;padding:8px;border-radius:0}.interactive-terminal-dialog .section-title{gap:7px;margin-bottom:7px}.interactive-terminal-dialog .section-title h2{display:none}.interactive-terminal-dialog .section-title .hint{font-size:.76rem}.interactive-terminal-header-actions{gap:5px}.interactive-terminal-header-actions .pill{max-width:115px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.interactive-terminal-header-actions button{width:auto;min-width:0;min-height:40px;flex:0 1 auto;padding:8px 12px;white-space:nowrap}.interactive-terminal{padding:3px;border-radius:6px}.interactive-terminal .xterm{font-size:11px;line-height:1.1}.interactive-terminal-keybar{display:flex}.interactive-terminal-actions{margin-top:6px;justify-content:space-between}.interactive-terminal-font-controls{display:flex}.interactive-terminal-actions .job-download{padding:5px 8px;font-size:.68rem}.interactive-terminal-help{margin:5px 0;font-size:.64rem}.interactive-terminal-dialog .management-message{margin:5px 0!important;max-height:44px;overflow:auto;font-size:.68rem}}@media(max-width:380px){.interactive-terminal-dialog{padding:5px}.interactive-terminal-keybar{gap:3px}.interactive-terminal-keybar button{min-width:38px;min-height:40px;padding:6px 7px;font-size:.7rem}.interactive-terminal-header-actions{width:100%;justify-content:flex-end}.interactive-terminal-header-actions button{padding-inline:7px}.interactive-terminal-header-actions .pill{max-width:82px}.interactive-terminal-help{display:none}}@media(orientation:landscape) and (max-width:720px){.interactive-terminal-keybar{margin-top:4px}.interactive-terminal-help{display:none}}</style></head>', 1)
PAGE = PAGE.replace('</head>', '<style>.scheduler-head{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:18px}.scheduler-head p{margin:5px 0 0;color:var(--muted);font-size:.78rem}.scheduler-summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-bottom:18px}.scheduler-summary>div{padding:13px 14px;border:1px solid #159cf055;border-radius:12px;background:#0b172acc}.scheduler-summary span{display:block;color:var(--muted);font-size:.68rem;text-transform:uppercase;letter-spacing:.06em}.scheduler-summary strong{display:block;margin-top:5px;font-size:.9rem}.scheduler-list{display:grid;gap:10px}.scheduler-card{display:flex;align-items:center;justify-content:space-between;gap:18px;padding:15px 16px;border:1px solid var(--line);border-radius:14px;background:#0e162b99}.scheduler-card-main{min-width:0}.scheduler-card-title{display:flex;align-items:center;gap:9px}.scheduler-card-title strong{font-size:.92rem;overflow-wrap:anywhere}.scheduler-card-main>.hint{display:block;margin-top:5px}.scheduler-card-main small{display:block;margin-top:9px;color:var(--muted);line-height:1.55}.schedule-state{padding:3px 7px;border-radius:999px;font-size:.65rem;font-weight:700}.schedule-state.enabled{color:var(--good);background:#55d39a1f}.schedule-state.disabled{color:var(--muted);background:#aab7cf1f}.scheduler-card-actions{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:7px;flex:0 0 auto}.scheduler-card-actions button{padding:7px 9px;font-size:.72rem}.scheduler-empty{padding:30px;border:1px dashed var(--line);border-radius:14px;text-align:center;color:var(--muted)}.scheduler-modal{position:fixed;inset:0;z-index:40;display:grid;place-items:center;padding:18px;background:#00000088}.scheduler-modal[hidden]{display:none}.scheduler-modal form{width:min(520px,100%);display:grid;grid-template-columns:1fr 1fr;gap:12px}.scheduler-modal .section-title,.scheduler-modal input[type=hidden],.scheduler-modal .scheduler-warning,.scheduler-modal .scheduler-form-actions{grid-column:1 / -1}.scheduler-modal label{display:flex;flex-direction:column;gap:5px;color:var(--muted);font-size:.72rem}.scheduler-modal input,.scheduler-modal select{width:100%;padding:8px 9px;border:1px solid var(--line);border-radius:8px;color:var(--text);background:#081426;font:inherit}.scheduler-modal .schedule-enabled{flex-direction:row;align-items:center;gap:7px}.scheduler-modal .schedule-enabled input{width:auto}.scheduler-warning{margin:0;padding:10px 12px;border:1px solid #f0a83a66;border-radius:9px;color:var(--warn);background:#f0a83a12;font-size:.74rem;line-height:1.45}.scheduler-form-actions{display:flex;justify-content:flex-end;gap:8px}@media(max-width:720px){.scheduler-head{align-items:flex-start;flex-direction:column}.scheduler-summary{grid-template-columns:repeat(3,minmax(0,1fr))}.scheduler-card{align-items:stretch;flex-direction:column}.scheduler-card-actions{justify-content:flex-start}.scheduler-modal form{grid-template-columns:1fr}}</style></head>', 1)
PAGE = PAGE.replace('</head>', '<style>.scheduler-modal form{width:min(920px,100%);max-height:calc(100vh - 36px);overflow:auto}.schedule-days{grid-column:1 / -1;margin:0;padding:10px 12px;border:1px solid var(--line);border-radius:10px}.schedule-days legend{padding:0 5px;color:var(--muted);font-size:.72rem}.day-toggles{display:flex;flex-wrap:wrap;gap:6px}.day-toggles label{display:block}.day-toggles input{position:absolute;opacity:0;pointer-events:none}.day-toggles input:disabled+span{cursor:not-allowed;opacity:.45}.day-toggles span{display:block;padding:7px 11px;border:1px solid var(--line);border-radius:7px;color:var(--muted);cursor:pointer;font-size:.75rem}.day-toggles input:checked+span{color:#fff;border-color:#159cf0aa;background:#087ecb66}.schedule-day-hint{display:block;margin-top:9px;font-size:.7rem}.schedule-targets{grid-column:1 / -1;min-width:0;padding:14px;border:1px solid #159cf055;border-radius:12px;background:#08172aaa}.schedule-targets[hidden]{display:none}.schedule-targets-head{display:flex;align-items:center;justify-content:space-between;gap:12px}.schedule-targets h3{margin:0;font-size:.88rem}.schedule-target-tools{display:flex;flex-wrap:wrap;gap:7px}.schedule-target-tools button{font-size:.72rem;padding:6px 8px}.schedule-target-search{display:block!important;margin:10px 0}.schedule-target-table{width:100%;border-collapse:collapse;font-size:.73rem}.schedule-target-table th,.schedule-target-table td{padding:8px 7px;border-bottom:1px solid #159cf033;text-align:left;white-space:nowrap}.schedule-target-table th{position:sticky;top:0;z-index:1;color:var(--muted);background:#0a1b31}.schedule-target-table td:first-child,.schedule-target-table th:first-child{width:28px;text-align:center}.schedule-target-table input{width:16px;height:16px}.schedule-table-wrap{max-height:360px;overflow:auto;border:1px solid #159cf044;border-radius:8px}.schedule-selected{margin-top:9px;color:#8fd2ff;font-size:.75rem;font-weight:700}.schedule-missing{margin:8px 0;padding:8px 10px;border:1px solid #ed6b7a88;border-radius:8px;color:#ff9aaa;background:#ed6b7a12;font-size:.73rem}.schedule-missing[hidden]{display:none}.schedule-enabled{grid-column:1 / -1;width:max-content}.scheduler-modal .scheduler-warning{grid-column:1 / -1}@media(max-width:720px){.scheduler-modal form{width:100%;grid-template-columns:1fr}.schedule-targets-head{align-items:flex-start;flex-direction:column}.schedule-table-wrap{overflow-x:auto}.schedule-target-table{min-width:650px}}</style></head>', 1)

# Classic's final surface pass deliberately overrides the later dashboard and
# navigation skin rules above.  Keep this scoped to the theme so the accepted
# Modern appearance remains byte-for-byte unaffected.
PAGE = PAGE.replace('</head>', '''<style>
html[data-theme="classic"] .dashboard-header-top,
html[data-theme="classic"] .overview-actions-card,
html[data-theme="classic"] .global-actions,
html[data-theme="classic"] .systems-panel,
html[data-theme="classic"] .jobs,
html[data-theme="classic"] .details,
html[data-theme="classic"] .management-panel,
html[data-theme="classic"] .scheduler-placeholder,
html[data-theme="classic"] .node-group,
html[data-theme="classic"] .external-group,
html[data-theme="classic"] .guest-panel {
    border-color:#69737b;
    border-radius:4px;
    background:#2b3238;
    box-shadow:none;
}
html[data-theme="classic"] .dashboard-header-top { padding:18px 20px 16px; }
html[data-theme="classic"] .dashboard-kpis,
html[data-theme="classic"] .overview-actions-card .dashboard-kpis { background:#30373d; }
html[data-theme="classic"] .overview-actions-card h2,
html[data-theme="classic"] .systems-panel > .section-title h2,
html[data-theme="classic"] .jobs h2 { color:var(--text); letter-spacing:normal; }
html[data-theme="classic"] .global-actions { border-top-color:#69737b; }
html[data-theme="classic"] .global-action,
html[data-theme="classic"] .managed-actions button,
html[data-theme="classic"] .row-actions button,
html[data-theme="classic"] .scheduler-card-actions button,
html[data-theme="classic"] .schedule-target-tools button,
html[data-theme="classic"] .details-close { background:#3a4248; border-color:#69737b; color:var(--text); }
html[data-theme="classic"] .global-action.update-all { background:#5b7482; border-color:#9db5c1; }
html[data-theme="classic"] .global-action.check-all { background:#3f6554; border-color:#77c99b99; }
html[data-theme="classic"] .job-running-indicator,
html[data-theme="classic"] .updater-update-indicator { box-shadow:none; }
html[data-theme="classic"] .dashboard-meta .nav-toggle { border-radius:4px; color:#d1d9dd; }
html[data-theme="classic"] .dashboard-meta .page-nav { border-radius:4px; }
html[data-theme="classic"] .dashboard-meta .page-nav a.active { background:#566d7a; }
html[data-theme="classic"] .guest-panel,
html[data-theme="classic"] .guest-panel-title { border-color:#69737b; background:#30373d; }
html[data-theme="classic"] .guest-panel-title { color:var(--text); }
html[data-theme="classic"] .node-group .group-header,
html[data-theme="classic"] .external-group .group-header { min-height:78px; }
html[data-theme="classic"] .node-group .group-toggle,
html[data-theme="classic"] .external-group .group-toggle { width:32px; height:32px; }
html[data-theme="classic"] .schedule-targets,
html[data-theme="classic"] .schedule-table-wrap,
html[data-theme="classic"] .check-update-matrix,
html[data-theme="classic"] .schedule-days { border-color:#69737b; border-radius:4px; background:#30373d; }
html[data-theme="classic"] .schedule-target-table th { background:#394249; }
html[data-theme="classic"] .schedule-target-table th,
html[data-theme="classic"] .schedule-target-table td { border-color:#69737b; }
html[data-theme="classic"] .scheduler-card,
html[data-theme="classic"] .scheduler-summary>div { border-color:#69737b; border-radius:4px; background:#30373d; box-shadow:none; }
html[data-theme="classic"] .scheduler-empty,
html[data-theme="classic"] .notice,
html[data-theme="classic"] .empty { border-color:#69737b; border-radius:4px; box-shadow:none; }
html[data-theme="classic"] #login-screen .modal,
html[data-theme="classic"] #auth-loading .modal { border-color:#69737b; border-radius:4px; background:#30373d; box-shadow:none; }
html[data-theme="classic"] .interactive-terminal-dialog { border-color:#69737b; background:#252b30; box-shadow:none; }
html[data-theme="classic"] .interactive-terminal { border-color:#69737b; }
html[data-theme="classic"] .node-group .group-actions .node-details,
html[data-theme="classic"] .node-group .group-actions .node-action,
html[data-theme="classic"] .row-actions button,
html[data-theme="classic"] .target-selection-state {
    background:#3a4248;
    border-color:#69737b;
    color:var(--text);
    box-shadow:none;
}
html[data-theme="classic"] .target-selection-state.only {
    background:#345746;
    border-color:#77c99b;
    color:#b9f2cf;
}
html[data-theme="classic"] .target-selection-state.exclude {
    background:#5a3b40;
    border-color:#ed8d98;
    color:#ffc0c7;
}
html[data-theme="classic"] .target-selection-state:hover:not(:disabled),
html[data-theme="classic"] .node-group .group-actions .node-action:hover:not(:disabled),
html[data-theme="classic"] .node-group .group-actions .node-details:hover:not(:disabled),
html[data-theme="classic"] .row-actions button:hover:not(:disabled) {
    background:#465159;
    border-color:#a9bbc5;
    color:#fff;
    box-shadow:none;
}
html[data-theme="classic"] .target-selection-state:focus-visible,
html[data-theme="classic"] .node-group .group-actions button:focus-visible,
html[data-theme="classic"] .row-actions button:focus-visible {
    outline:2px solid var(--accent);
    outline-offset:2px;
}
/* Keep the Classic skin angular and graphite even for the later feature
   styles which are injected below the main stylesheet. */
html[data-theme="classic"] .eyebrow,
html[data-theme="classic"] .detail-sections h4,
html[data-theme="classic"] .schedule-selected,
html[data-theme="classic"] .dashboard-kpis .metric:nth-child(1) .metric-top,
html[data-theme="classic"] .dashboard-kpis .metric:nth-child(6) .metric-top {
    color:#c2ccd1;
}
html[data-theme="classic"] .config-field input[type="checkbox"],
html[data-theme="classic"] .target-selection-state:focus-visible,
html[data-theme="classic"] .theme-picker select:focus-visible {
    accent-color:#a9bbc5;
}
html[data-theme="classic"] .settings-group h3,
html[data-theme="classic"] .settings-group p,
html[data-theme="classic"] .settings-page a,
html[data-theme="classic"] #settings-page a,
html[data-theme="classic"] .theme-picker,
html[data-theme="classic"] .theme-picker label,
html[data-theme="classic"] .config-field,
html[data-theme="classic"] .config-field .field-unit {
    color:#b8c3c9;
}
html[data-theme="classic"] #settings-page a:hover,
html[data-theme="classic"] #settings-page a:focus-visible {
    color:#f2f5f6;
}
html[data-theme="classic"] .dashboard-meta .nav-toggle,
html[data-theme="classic"] .dashboard-meta .page-nav,
html[data-theme="classic"] .dashboard-meta .page-nav a,
html[data-theme="classic"] .dashboard-meta .page-nav .nav-logout,
html[data-theme="classic"] .dashboard-meta .page-nav .nav-support,
html[data-theme="classic"] .dashboard-meta .page-nav a.active {
    border-radius:4px;
    color:#c2ccd1;
    background:#30373d;
    border-color:#69737b;
    box-shadow:none;
}
html[data-theme="classic"] .dashboard-meta .page-nav a:hover,
html[data-theme="classic"] .dashboard-meta .page-nav a:focus-visible,
html[data-theme="classic"] .dashboard-meta .page-nav .nav-logout:hover,
html[data-theme="classic"] .dashboard-meta .page-nav .nav-logout:focus-visible,
html[data-theme="classic"] .dashboard-meta .nav-toggle:hover,
html[data-theme="classic"] .dashboard-meta .nav-toggle:focus-visible {
    color:#fff;
    background:#465159;
    border-color:#a9bbc5;
    outline:2px solid #a9bbc588;
}
html[data-theme="classic"] .dashboard-meta .page-nav a.active {
    color:#fff;
    background:#566d7a;
    border-color:#a9bbc5;
}
html[data-theme="classic"] .dashboard-meta .nav-separator {
    border-color:#69737b;
}
html[data-theme="classic"] .version-dialog-footer a,
html[data-theme="classic"] .version-dialog-footer a:hover,
html[data-theme="classic"] .version-dialog-footer a:focus-visible {
    color:#c2ccd1;
}
html[data-theme="classic"] .node-group .group-toggle,
html[data-theme="classic"] .external-group .group-toggle,
html[data-theme="classic"] .group-toggle {
    border-radius:4px;
    color:#c2ccd1;
    background:transparent;
}
html[data-theme="classic"] .node-group .group-toggle:hover,
html[data-theme="classic"] .external-group .group-toggle:hover,
html[data-theme="classic"] .group-toggle:hover {
    color:#fff;
    background:#465159;
}
html[data-theme="classic"] .node-group.open .chevron,
html[data-theme="classic"] .external-group.open .chevron {
    color:#c2ccd1;
}
html[data-theme="classic"] .group-header:hover,
html[data-theme="classic"] .node-group .group-header:hover,
html[data-theme="classic"] .external-group .group-header:hover {
    background:#394249;
}
html[data-theme="classic"] .reboot-required-badge,
html[data-theme="classic"] .pill,
html[data-theme="classic"] .schedule-state,
html[data-theme="classic"] .day-toggles span,
html[data-theme="classic"] .schedule-missing,
html[data-theme="classic"] .scheduler-warning,
html[data-theme="classic"] .scheduler-empty,
html[data-theme="classic"] .schedule-days,
html[data-theme="classic"] .schedule-targets,
html[data-theme="classic"] .schedule-table-wrap,
html[data-theme="classic"] .scheduler-modal,
html[data-theme="classic"] .scheduler-modal form,
html[data-theme="classic"] .scheduler-modal input,
html[data-theme="classic"] .scheduler-modal select,
html[data-theme="classic"] .node-group,
html[data-theme="classic"] .external-group,
html[data-theme="classic"] .guest-panel,
html[data-theme="classic"] .guest-panel-title,
html[data-theme="classic"] .management-form input,
html[data-theme="classic"] .management-form select,
html[data-theme="classic"] .config-field input,
html[data-theme="classic"] .config-field select,
html[data-theme="classic"] .modal label input,
html[data-theme="classic"] .modal label select,
html[data-theme="classic"] .theme-picker select,
html[data-theme="classic"] .job-download,
html[data-theme="classic"] .log,
html[data-theme="classic"] .interactive-terminal,
html[data-theme="classic"] .target-selection-state {
    border-radius:4px;
}
html[data-theme="classic"] .node-group,
html[data-theme="classic"] .external-group,
html[data-theme="classic"] .guest-panel,
html[data-theme="classic"] .guest-panel-title {
    border-radius:4px;
}
html[data-theme="classic"] .day-toggles input:checked + span {
    color:#fff;
    border-color:#a9bbc5;
    background:#566d7a;
}
html[data-theme="classic"] .schedule-targets,
html[data-theme="classic"] .schedule-table-wrap,
html[data-theme="classic"] .schedule-days,
html[data-theme="classic"] .scheduler-summary > div,
html[data-theme="classic"] .scheduler-card,
html[data-theme="classic"] .scheduler-empty {
    border-color:#69737b;
    background:#30373d;
}
html[data-theme="classic"] .schedule-target-table th,
html[data-theme="classic"] .schedule-target-table td {
    border-color:#69737b;
}
html[data-theme="classic"] .schedule-target-table th {
    background:#394249;
}
html[data-theme="classic"] .scheduler-summary > div,
html[data-theme="classic"] .scheduler-card,
html[data-theme="classic"] .scheduler-empty,
html[data-theme="classic"] .scheduler-warning,
html[data-theme="classic"] .schedule-missing {
    box-shadow:none;
}
html[data-theme="classic"] input:focus-visible,
html[data-theme="classic"] select:focus-visible,
html[data-theme="classic"] textarea:focus-visible,
html[data-theme="classic"] button:focus-visible,
html[data-theme="classic"] a:focus-visible {
    outline:2px solid #a9bbc5;
    outline-offset:2px;
}
/* Settings-specific neutralization: these controls retain Modern's blue
   defaults unless they are explicitly restyled in the Classic cascade. */
html[data-theme="classic"] {
    --theme-card-radius:0;
    --theme-control-radius:0;
    --theme-nav-active:#465159;
}
html[data-theme="classic"] .settings-group,
html[data-theme="classic"] .filter-scope,
html[data-theme="classic"] .filter-preview,
html[data-theme="classic"] .internal-ssh-target-summary,
html[data-theme="classic"] .help-popover,
html[data-theme="classic"] .settings-config-area,
html[data-theme="classic"] .settings-management-title,
html[data-theme="classic"] .connection-management-grid {
    border-radius:0;
    border-color:#69737b;
    background:#30373d;
    box-shadow:none;
}
html[data-theme="classic"] .filter-preview-toggle,
html[data-theme="classic"] .filter-preview-toggle:hover,
html[data-theme="classic"] .filter-preview.open .filter-preview-toggle,
html[data-theme="classic"] .filter-scope h4,
html[data-theme="classic"] .filter-preview-chevron,
html[data-theme="classic"] .filter-preview.open .filter-preview-chevron,
html[data-theme="classic"] .help-trigger,
html[data-theme="classic"] .help-control.open .help-trigger {
    color:#c2ccd1;
}
html[data-theme="classic"] .filter-preview-toggle:hover,
html[data-theme="classic"] .filter-preview.open .filter-preview-toggle,
html[data-theme="classic"] .filter-preview-toggle:hover .filter-preview-chevron,
html[data-theme="classic"] .help-trigger:hover,
html[data-theme="classic"] .help-control.open .help-trigger {
    background:#465159;
    border-color:#a9bbc5;
    box-shadow:none;
}
html[data-theme="classic"] .filter-preview-toggle:focus-visible,
html[data-theme="classic"] .help-trigger:focus-visible {
    outline:2px solid #a9bbc5;
    outline-offset:2px;
}
html[data-theme="classic"] .filter-preview-chevron,
html[data-theme="classic"] .help-trigger {
    border-radius:0;
}
html[data-theme="classic"] .help-popover {
    background:#30373d;
}
html[data-theme="classic"] .management-form input,
html[data-theme="classic"] .management-form select,
html[data-theme="classic"] .config-field input[type="text"],
html[data-theme="classic"] .config-field input[type="number"],
html[data-theme="classic"] .config-field select,
html[data-theme="classic"] .internal-ssh-target-picker select,
html[data-theme="classic"] .theme-picker select,
html[data-theme="classic"] .modal label input,
html[data-theme="classic"] .modal label select {
    border-radius:0;
    border-color:#69737b;
    background:#252a2e;
    color:#eef1f3;
}
html[data-theme="classic"] .filter-scope,
html[data-theme="classic"] .internal-ssh-target-summary {
    background:#2b3034;
}
html[data-theme="classic"] .filter-preview-details {
    border-color:#69737b;
}
html[data-theme="classic"] .filter-preview-list,
html[data-theme="classic"] .filter-preview-note,
html[data-theme="classic"] .internal-ssh-target-summary strong {
    color:#b8c0c5;
}
html[data-theme="classic"] .settings-group,
html[data-theme="classic"] .filter-scope,
html[data-theme="classic"] .filter-preview,
html[data-theme="classic"] .internal-ssh-target-summary,
html[data-theme="classic"] .help-popover,
html[data-theme="classic"] .settings-config-area,
html[data-theme="classic"] .settings-management-title,
html[data-theme="classic"] .connection-management-grid,
html[data-theme="classic"] .filter-preview-chevron,
html[data-theme="classic"] .help-trigger,
html[data-theme="classic"] .management-form input,
html[data-theme="classic"] .management-form select,
html[data-theme="classic"] .config-field input,
html[data-theme="classic"] .config-field select,
html[data-theme="classic"] .internal-ssh-target-picker select,
html[data-theme="classic"] .theme-picker select,
html[data-theme="classic"] .modal label input,
html[data-theme="classic"] .modal label select,
html[data-theme="classic"] button,
html[data-theme="classic"] .job-download,
html[data-theme="classic"] .node-group,
html[data-theme="classic"] .external-group,
html[data-theme="classic"] .guest-panel,
html[data-theme="classic"] .scheduler-card,
html[data-theme="classic"] .schedule-targets,
html[data-theme="classic"] .schedule-table-wrap,
html[data-theme="classic"] .schedule-days,
html[data-theme="classic"] .modal,
html[data-theme="classic"] .interactive-terminal-dialog,
html[data-theme="classic"] .interactive-terminal,
html[data-theme="classic"] .log,
html[data-theme="classic"] .target-selection-state {
    border-radius:0;
}
html[data-theme="classic"] .dashboard-meta .page-nav a.active,
html[data-theme="classic"] .day-toggles input:checked + span {
    background:#465159;
    border-color:#a9bbc5;
}
html[data-theme="classic"] #settings-page #config-form .settings-group,
html[data-theme="classic"] #settings-page .internal-ssh-view .settings-group {
    border-radius:0;
    border-color:#69737b;
    background:#30373d;
    box-shadow:none;
}
html[data-theme="classic"] #settings-page .filter-scope {
    border-radius:0;
    border-color:#69737b;
    background:#2b3034;
    box-shadow:none;
}
html[data-theme="classic"] #settings-page .filter-preview {
    border-radius:0;
    border-color:#69737b;
    background:#30373d;
    box-shadow:none;
}
html[data-theme="classic"] #settings-page .help-trigger {
    border-radius:0;
    border-color:#69737b;
    color:#c2ccd1;
    background:#30373d;
    box-shadow:none;
}
html[data-theme="classic"] #settings-page .help-trigger:hover,
html[data-theme="classic"] #settings-page .help-control.open .help-trigger {
    border-color:#a9bbc5;
    color:#fff;
    background:#465159;
    box-shadow:none;
}
html[data-theme="classic"] #settings-page .help-trigger:focus-visible {
    outline:2px solid #a9bbc5;
    outline-offset:2px;
}
html[data-theme="classic"] #settings-page .help-popover {
    border-radius:0;
    border-color:#69737b;
    color:#eef1f3;
    background:#30373d;
    box-shadow:none;
}
html[data-theme="classic"] #settings-page .filter-preview-toggle,
html[data-theme="classic"] #settings-page .filter-preview-toggle:hover,
html[data-theme="classic"] #settings-page .filter-preview.open .filter-preview-toggle,
html[data-theme="classic"] #settings-page .filter-scope h4,
html[data-theme="classic"] #settings-page .filter-preview-chevron,
html[data-theme="classic"] #settings-page .filter-preview.open .filter-preview-chevron {
    color:#c2ccd1;
}
html[data-theme="classic"] #settings-page .filter-preview-toggle:hover,
html[data-theme="classic"] #settings-page .filter-preview.open .filter-preview-toggle,
html[data-theme="classic"] #settings-page .filter-preview-toggle:focus-visible,
html[data-theme="classic"] #settings-page .filter-preview-toggle:hover .filter-preview-chevron {
    background:#465159;
    border-color:#a9bbc5;
    box-shadow:none;
    outline-color:#a9bbc5;
}
html[data-theme="classic"] #settings-page .management-form input,
html[data-theme="classic"] #settings-page .management-form select,
html[data-theme="classic"] #settings-page .config-field input,
html[data-theme="classic"] #settings-page .config-field select,
html[data-theme="classic"] #settings-page .internal-ssh-target-picker select,
html[data-theme="classic"] #settings-page .theme-picker select {
    border-radius:0;
    border-color:#69737b;
    color:#eef1f3;
    background:#252a2e;
}
html[data-theme="classic"] #settings-page .config-field input[type="checkbox"] {
    accent-color:#a9bbc5;
}
html[data-theme="classic"] .help-trigger {
    border-radius:0;
    border-color:#69737b;
    color:#c2ccd1;
    background:#30373d;
    box-shadow:none;
}
html[data-theme="classic"] .help-trigger:hover,
html[data-theme="classic"] .help-control.open .help-trigger {
    border-color:#a9bbc5;
    color:#fff;
    background:#465159;
    box-shadow:none;
}
html[data-theme="classic"] .help-trigger:focus-visible {
    outline:2px solid #a9bbc5;
    outline-offset:2px;
}
html[data-theme="classic"] .dashboard-meta .nav-toggle,
html[data-theme="classic"] .dashboard-meta .page-nav,
html[data-theme="classic"] .dashboard-meta .page-nav a,
html[data-theme="classic"] .dashboard-meta .page-nav .nav-logout {
    border-radius:0;
}
</style></head>''', 1)

PAGE = PAGE.replace(
    '<div class="global-actions-copy"><strong id="global-actions-title">Run the configured updater</strong><span>Configured include/exclude and safety rules are respected.</span></div>',
    '<div class="global-actions-copy"><strong id="global-actions-title">Run the configured updater</strong><span>Configured include/exclude and safety rules are respected.</span><div class="action-guide" role="note"><div><strong>Check</strong><span>Reads package status and installs nothing.</span></div><div><strong>Update</strong><span>Installs available updates under the configured safety rules.</span></div><div><strong>Bulk selection</strong><span>Only, Exclude and empty states control the targets used by these actions.</span></div><div><strong>Safety gates</strong><span>Snapshot, backup and lifecycle rules remain active.</span></div></div></div>',
    1,
)
PAGE = PAGE.replace('</head>', '''<style>
.action-guide { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:8px; margin-top:12px; }
.action-guide > div { min-width:0; padding:9px 10px; border:1px solid #159cf044; border-radius:9px; background:#06142688; }
.action-guide strong { display:block; color:#dceeff; font-size:.7rem; letter-spacing:.02em; }
.action-guide span { display:block; margin-top:4px; color:#8fb1d4; font-size:.68rem; line-height:1.35; }
.target-selection-header { display:flex; flex-wrap:wrap; align-items:baseline; gap:5px 10px; margin:0 12px 5px; padding:9px 12px; border:1px solid #159cf044; border-radius:9px; color:var(--muted); background:#06142666; font-size:.68rem; }
.target-selection-header strong { color:#dceeff; font-size:.7rem; }
.target-selection-header .selection-legend { margin-left:auto; color:#8fd2ff; }
.target-selection-controls { position:relative; align-items:flex-end; gap:5px; margin-right:9px; padding:0 10px 0 0; border-right:1px solid #159cf055; }
.node-selection-controls::before { content:'Bulk selection'; align-self:center; margin-right:2px; color:#8fb1d4; font-size:.58rem; font-weight:700; letter-spacing:.03em; text-transform:uppercase; }
.group-actions-label { align-self:center; margin-right:2px; color:#8fb1d4; font-size:.62rem; font-weight:700; letter-spacing:.04em; text-transform:uppercase; }
.node-group .group-actions { flex-wrap:nowrap; overflow-x:auto; overscroll-behavior-x:contain; scrollbar-width:thin; }
.node-group .group-actions > * { flex:0 0 auto; }
@media(max-width:980px) { .action-guide { grid-template-columns:repeat(2,minmax(0,1fr)); } }
@media(max-width:620px) { .action-guide { grid-template-columns:1fr; } .target-selection-header { display:flex; margin-inline:8px; } .target-selection-header .selection-legend { width:100%; margin-left:0; } .target-selection-controls { margin-right:0; padding-right:0; border-right:0; padding-bottom:7px; border-bottom:1px solid #159cf055; } .group-actions-label { width:100%; } }
</style></head>''', 1)

# The persistent target-selection model remains on the node and guest
# controls; the normal Systems layout does not add a separate explanation
# panel between the Systems help and the target cards.
PAGE = PAGE.replace('✓ Only · ✕ Exclude · empty = no explicit rule', 'Default = no explicit rule · Only = explicitly include · Exclude = explicitly omit')
PAGE = PAGE.replace('Only, Exclude and empty states control the targets used by these actions.', 'Default, Only and Exclude states control the targets used by these actions.')
PAGE = PAGE.replace(
    '<p id="page-subtitle" class="subtitle">A clear overview of updates across your systems.</p>',
    '<p id="page-subtitle" class="subtitle" hidden></p>',
    1,
)
PAGE = PAGE.replace(
    "const subtitles={overview:'A clear overview of updates across your systems.',",
    "const subtitles={overview:'',",
    1,
)
PAGE = PAGE.replace(
    "document.getElementById('page-subtitle').textContent=subtitles[page];",
    "const pageSubtitle=document.getElementById('page-subtitle');pageSubtitle.textContent=subtitles[page]||'';pageSubtitle.hidden=!subtitles[page];",
    1,
)
PAGE = PAGE.replace('</head>', '''<style>
.node-scope-help { margin-bottom:4px; line-height:1.35; }
.selection-legend { color:#8fd2ff; }
.global-selection-controls { display:flex; align-items:flex-end; gap:7px; padding:0; border:0; }
.global-selection-controls .target-selection-column { min-width:72px; }
.global-selection-controls .target-selection-label { color:#8fd2ff; font-size:.62rem; font-weight:700; white-space:nowrap; }
.global-selection-controls .target-selection-state { width:auto; min-width:72px; padding:0 8px; font-size:.68rem; font-weight:750; }
.global-selection-controls select.target-selection-state { display:block; min-height:30px; cursor:pointer; appearance:auto; background:#081426; }
.global-selection-controls .target-selection-state.default { color:var(--muted); border-color:var(--line); }
.global-selection-controls .target-selection-state.only { color:#8fd2ff; border-color:#8fd2ff; background:#159cf01a; }
.global-selection-controls .target-selection-state.exclude { color:#ffb0b0; border-color:#ff8b8b; background:#ed6b7a18; }
.global-selection-controls .target-selection-state:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
.target-selection-field { position:relative; z-index:1; display:inline-flex; flex:0 0 auto; width:100%; min-width:0; }
.target-selection-field.open { z-index:130; }
.target-selection-trigger { position:relative; box-sizing:border-box; display:flex; align-items:center; justify-content:flex-start; gap:0; width:100%; min-width:0; height:34px; min-height:34px; max-height:34px; padding:0 18px 0 8px; overflow:hidden; cursor:pointer; appearance:none; border:1px solid var(--line); border-radius:var(--theme-control-radius); color:var(--text); background:#081426; line-height:1; text-align:left; }
.target-selection-trigger.default { border-color:var(--line); color:var(--text); background:#0b172a; }
.target-selection-trigger.only { border-color:#77c99b; color:#c5f8d7; background:#55d39a24; }
.target-selection-trigger.exclude { border-color:#ed8d98; color:#ffd5d9; background:#ed6b7a2b; }
.global-selection-controls .target-selection-trigger.default { border-color:var(--line); color:var(--text); background:#0b172a; }
.global-selection-controls .target-selection-trigger.only { border-color:#77c99b; color:#c5f8d7; background:#55d39a24; }
.global-selection-controls .target-selection-trigger.exclude { border-color:#ed8d98; color:#ffd5d9; background:#ed6b7a2b; }
.target-selection-trigger.pending { box-shadow:0 0 0 2px #73a7ff35; }
.target-selection-trigger[aria-expanded="true"] { border-color:var(--accent); box-shadow:0 0 0 2px #73a7ff35; }
.target-selection-trigger .target-selection-value { display:block; min-width:0; max-width:100%; overflow:hidden; text-align:left; text-overflow:ellipsis; white-space:nowrap; }
.target-selection-trigger .target-selection-chevron { position:absolute; top:50%; right:7px; flex:0 0 auto; width:0; height:0; transform:translateY(-35%); border-left:4px solid transparent; border-right:4px solid transparent; border-top:5px solid currentColor; }
.target-selection-trigger[aria-expanded="true"] .target-selection-chevron { top:50%; transform:translateY(-65%); border-top:0; border-bottom:5px solid currentColor; }
.target-selection-trigger:disabled { cursor:not-allowed; }
.target-selection-menu { position:fixed; top:0; left:0; z-index:140; display:grid; width:max-content; min-width:min(112px,calc(100vw - 16px)); max-width:min(180px,calc(100vw - 16px)); max-height:calc(100vh - 16px); overflow-y:auto; padding:4px; border:1px solid var(--line); border-radius:9px; background:#101b31; box-shadow:0 14px 30px #0009; }
.target-selection-menu[hidden] { display:none; }
.target-selection-option { display:flex; align-items:center; justify-content:space-between; gap:10px; width:100%; min-height:30px; padding:6px 8px; border:1px solid transparent; border-radius:6px; color:var(--text); background:transparent; font:inherit; font-size:.7rem; text-align:left; white-space:nowrap; }
.target-selection-option::after { content:''; width:12px; color:currentColor; font-weight:800; text-align:center; }
.target-selection-option:hover,.target-selection-option:focus-visible { border-color:#73a7ff88; background:#73a7ff1f; color:var(--text); outline:none; }
.target-selection-option[aria-selected="true"] { border-color:#73a7ff99; background:#73a7ff2a; }
.target-selection-option[aria-selected="true"]::after { content:'✓'; }
.target-selection-option.only { color:#9be8b8; }
.target-selection-option.only[aria-selected="true"],.target-selection-option.only:hover,.target-selection-option.only:focus-visible { border-color:#77c99b; background:#55d39a24; color:#c5f8d7; }
.target-selection-option.exclude { color:#ffb6bd; }
.target-selection-option.exclude[aria-selected="true"],.target-selection-option.exclude:hover,.target-selection-option.exclude:focus-visible { border-color:#ed8d98; background:#ed6b7a2b; color:#ffd5d9; }
.node-global-actions .target-selection-field { width:72px; min-width:72px; max-width:72px; }
.node-global-actions .target-selection-trigger { width:72px; min-width:72px; max-width:72px; }
.node-group.selection-menu-open { overflow:visible; }
.guest-panel .guest-list { overflow-x:auto; }
.guest-table-header,.target-row,.target-row.split-row,.target-row.total-only-row,.target-row.lxc-row,.target-row.lxc-row.split-row,.target-row.lxc-row.total-only-row { grid-template-columns:minmax(170px,1.25fr) minmax(110px,.8fr) minmax(170px,1.15fr) minmax(120px,.9fr) minmax(145px,1fr) minmax(110px,.8fr) minmax(110px,.8fr) minmax(175px,max-content); min-width:1200px; }
.guest-table-header { display:grid; grid-column:1/-1; align-items:end; gap:10px; padding:9px 12px 7px; border-top:1px solid #94a3a815; color:var(--muted); background:#0b172acc; font-size:.66rem; font-weight:700; text-transform:uppercase; letter-spacing:.04em; }
.guest-table-header > span { min-width:0; overflow-wrap:anywhere; }
.guest-table-header .header-global-actions { display:grid; grid-column:6 / span 2; gap:4px; text-align:center; justify-items:center; }
.guest-table-header > [role="columnheader"]:last-child { grid-column:8; justify-self:stretch; text-align:center; }
.guest-table-header .header-global-actions small { display:grid; grid-template-columns:1fr 1fr; gap:7px; width:100%; justify-items:center; color:#8fd2ff; font-size:.59rem; font-weight:700; text-transform:none; letter-spacing:0; text-align:center; }
.target-updates { display:grid; grid-template-columns:repeat(auto-fit,minmax(68px,1fr)); align-items:center; gap:6px; }
.target-updates > .target-field { min-width:0; padding:0; border:0; }
.target-updates > .target-field .target-label { font-size:.6rem; }
.target-updates > .target-field strong { font-size:.74rem; }
.target-row.total-only-row:not(.lxc-row)>:nth-child(3) { grid-column:auto; }
.node-global-actions { display:grid; grid-template-columns:max-content minmax(0,1fr); grid-template-rows:auto; align-items:center; gap:8px 18px; margin-top:10px; padding:10px 14px 12px 56px; border-top:1px solid #94a3b815; overflow:visible; white-space:normal; }
.node-global-actions::before { content:'Global actions'; grid-column:1; grid-row:1; width:auto; align-self:center; color:#8fb1d4; font-size:.62rem; font-weight:700; letter-spacing:.04em; text-align:left; text-transform:uppercase; }
.node-global-actions .global-selection-controls { display:grid; grid-column:2; grid-row:1; grid-template-columns:repeat(2,max-content); align-items:start; justify-self:end; gap:8px 14px; width:max-content; max-width:100%; min-width:0; }
.node-global-actions .global-selection-controls .target-selection-column,.row-global-actions .global-selection-controls .target-selection-column { display:flex; flex-direction:column; align-items:center; justify-content:flex-start; gap:4px; min-width:0; }
.node-global-actions .global-selection-controls .target-selection-column { flex:0 0 auto; width:72px; }
.node-global-actions .global-selection-controls .target-selection-label { width:100%; text-align:center; }
.node-global-actions .global-selection-controls .target-selection-label,.row-global-actions .global-selection-controls .target-selection-label { font-size:.58rem; white-space:nowrap; }
.node-global-actions .global-selection-controls .target-selection-state { box-sizing:border-box; display:block; width:72px !important; min-width:72px !important; max-width:72px !important; height:34px !important; min-height:34px !important; max-height:34px !important; flex:0 0 72px !important; padding:0 4px; font-size:.6rem; }
.row-global-selection .target-selection-field { box-sizing:border-box; display:inline-flex; width:92px !important; min-width:92px !important; max-width:92px !important; height:34px !important; min-height:34px !important; max-height:34px !important; flex:0 0 92px !important; }
.row-global-selection .target-selection-trigger { width:92px !important; min-width:92px !important; max-width:92px !important; height:34px !important; min-height:34px !important; max-height:34px !important; flex:0 0 92px !important; }
.guest-selection-state { box-sizing:border-box; display:block; width:92px !important; min-width:92px !important; max-width:92px !important; height:34px !important; min-height:34px !important; max-height:34px !important; flex:0 0 92px !important; padding:0 5px; font-size:.64rem; }
.row-global-actions { display:flex; align-items:center; justify-content:center; min-width:0; margin:0; padding:0 4px; border-right:0; overflow:visible; white-space:nowrap; }
.target-row > :first-child { grid-column:1; grid-row:1; }
.target-row > .target-status { grid-column:2; grid-row:1; }
.target-row > .target-updates { grid-column:3; grid-row:1; }
.target-row > .row-os { grid-column:4; grid-row:1; }
.target-row > .row-last-check { grid-column:5; grid-row:1; }
.target-row .row-global-selection-check { grid-column:6; }
.target-row .row-global-selection-update { grid-column:7; border-right:0; }
.row-global-selection .target-selection-state { flex:0 0 auto; }
.row-global-actions .global-selection-controls { display:flex; align-items:center; gap:8px; flex-wrap:nowrap; padding:0; border:0; }
.target-row .row-actions { display:flex; grid-column:8; grid-row:1; align-items:center; justify-content:center; width:100%; min-width:max-content; padding:0 8px; border:0; gap:6px; white-space:nowrap; }
.node-group .group-actions .group-actions-label { flex:0 0 auto; margin-right:auto; }
@media(max-width:900px) { .guest-table-header,.target-row,.target-row.split-row,.target-row.total-only-row,.target-row.lxc-row,.target-row.lxc-row.split-row,.target-row.lxc-row.total-only-row { min-width:1200px; } }
@media(max-width:760px) { .global-selection-controls { border-right:0; padding-right:0; } .row-global-actions { padding-inline:2px; border-right:0; } .guest-table-header,.target-row,.target-row.split-row,.target-row.total-only-row,.target-row.lxc-row,.target-row.lxc-row.split-row,.target-row.lxc-row.total-only-row { min-width:1200px; } }
</style></head>''', 1)

# The shared target-selection layout is injected after the original theme
# block. Re-apply the Classic palette at the end of the cascade so these
# controls do not retain Modern blue accents when Classic is selected.
PAGE = PAGE.replace('</head>', '''<style>
html[data-theme="classic"] .action-guide > div { border-color:#69737b; background:#30373d; }
html[data-theme="classic"] .action-guide strong { color:#c2ccd1; }
html[data-theme="classic"] .action-guide span { color:#aeb8c1; }
html[data-theme="classic"] .target-selection-header { border-color:#69737b; background:#30373d; }
html[data-theme="classic"] .target-selection-header strong,
html[data-theme="classic"] .target-selection-header .selection-legend,
html[data-theme="classic"] .selection-legend,
html[data-theme="classic"] .global-selection-controls .target-selection-label,
html[data-theme="classic"] .node-global-actions::before,
html[data-theme="classic"] .node-selection-controls::before,
html[data-theme="classic"] .group-actions-label { color:#c2ccd1; }
html[data-theme="classic"] .target-selection-controls { border-color:#69737b; }
html[data-theme="classic"] .guest-table-header { border-top-color:#69737b; background:#30373d; }
html[data-theme="classic"] .guest-table-header .header-global-actions small { color:#c2ccd1; }
html[data-theme="classic"] .node-global-actions { border-top-color:#69737b; }
html[data-theme="classic"] .global-selection-controls select.target-selection-state,
html[data-theme="classic"] .global-selection-controls .target-selection-state {
    background:#334b5b;
    border-color:#718ea1;
    color:#e3eff4;
}
html[data-theme="classic"] .global-selection-controls .target-selection-state.only,
html[data-theme="classic"] .node-global-actions .global-selection-controls .target-selection-state.only {
    background:#345746;
    border-color:#77c99b;
    color:#b9f2cf;
}
html[data-theme="classic"] .global-selection-controls .target-selection-state.exclude,
html[data-theme="classic"] .node-global-actions .global-selection-controls .target-selection-state.exclude {
    background:#5a3b40;
    border-color:#ed8d98;
    color:#ffc0c7;
}
html[data-theme="classic"] .target-selection-trigger.default { border-color:#718ea1; background:#334b5b; color:#e3eff4; }
html[data-theme="classic"] .global-selection-controls .target-selection-trigger.default { border-color:#718ea1; background:#334b5b; color:#e3eff4; }
html[data-theme="classic"] .target-selection-trigger.default[aria-expanded="true"] { border-color:#9bb8c9; background:#455e70; color:#f4fbff; box-shadow:0 0 0 2px #9bb8c944; }
html[data-theme="classic"] .target-selection-trigger.only,
html[data-theme="classic"] .global-selection-controls .target-selection-trigger.only,
html[data-theme="classic"] .node-global-actions .global-selection-controls .target-selection-trigger.only { border-color:#77c99b; background:#345746; color:#b9f2cf; }
html[data-theme="classic"] .target-selection-trigger.exclude,
html[data-theme="classic"] .global-selection-controls .target-selection-trigger.exclude,
html[data-theme="classic"] .node-global-actions .global-selection-controls .target-selection-trigger.exclude { border-color:#ed8d98; background:#5a3b40; color:#ffc0c7; }
html[data-theme="classic"] .target-selection-menu { border-color:#718ea1; border-radius:0; background:#2d3b45; box-shadow:0 10px 24px #0008; }
html[data-theme="classic"] .target-selection-option { border-radius:0; color:#e3eff4; }
html[data-theme="classic"] .target-selection-option.default,
html[data-theme="classic"] .target-selection-option.default[aria-selected="true"],
html[data-theme="classic"] .target-selection-option.default:hover,
html[data-theme="classic"] .target-selection-option.default:focus-visible { border-color:#9bb8c9; background:#455e70; color:#f4fbff; }
html[data-theme="classic"] .target-selection-option:hover,
html[data-theme="classic"] .target-selection-option:focus-visible,
html[data-theme="classic"] .target-selection-option[aria-selected="true"] { border-color:#a9bbc5; background:#465159; color:#fff; }
html[data-theme="classic"] .target-selection-option.only,
html[data-theme="classic"] .target-selection-option.only[aria-selected="true"],
html[data-theme="classic"] .target-selection-option.only:hover,
html[data-theme="classic"] .target-selection-option.only:focus-visible { border-color:#77c99b; background:#345746; color:#b9f2cf; }
html[data-theme="classic"] .target-selection-option.exclude,
html[data-theme="classic"] .target-selection-option.exclude[aria-selected="true"],
html[data-theme="classic"] .target-selection-option.exclude:hover,
html[data-theme="classic"] .target-selection-option.exclude:focus-visible { border-color:#ed8d98; background:#5a3b40; color:#ffc0c7; }
html[data-theme="classic"] .global-selection-controls .target-selection-state:focus-visible,
html[data-theme="classic"] .guest-selection-state:focus-visible {
    outline:2px solid #a9bbc5;
    outline-offset:2px;
}
/* Keep the Classic skin consistently square across all UI surfaces. Images
   and the intentionally circular loading indicators retain their shape. */
html[data-theme="classic"] body *:not(img):not(svg):not(.job-running-dot):not(.login-spinner):not(.system-data-loading-spinner) {
    border-radius:0;
}
html[data-theme="classic"] .global-selection-summary {
    border-radius:0;
    border-color:#69737b;
    background:#3a4248;
    color:#eef1f3;
}
html[data-theme="classic"] .global-selection-summary-label { color:#c2ccd1; }
</style><style>
/* Shared job queue controls & danger button styling across all themes */
.job-header-actions { display:flex; align-items:center; justify-content:flex-end; gap:8px; flex-wrap:wrap; }
.job-clear-btn, .job-stop-btn { padding:6px 10px; font-size:.72rem; white-space:nowrap; }
button.danger { border-color:#ff6b8188; color:#ffb3be; background:#ff5a721a; }
button.danger:hover:not(:disabled), button.danger:focus-visible { color:#fff; border-color:#ff7b8e; background:#d93d5640; outline-color:#ff7b8e88; }
.dashboard-kpis .metric strong, .job-meta, .job-count { font-variant-numeric:tabular-nums; }
@media (max-width:720px) {
  .jobs > .section-title { flex-direction:column; align-items:flex-start; gap:8px; }
  .job-header-actions { width:100%; justify-content:flex-start; }
}

/* PorkMox Updater default pig-based theme */
html[data-theme="porkmox"] {
  --bg:#160d14;
  --panel:#231520eb;
  --strong:#311d2c;
  --text:#fff3f7;
  --muted:#cfa9b8;
  --line:#f48fb138;
  --accent:#ff8fab;
  --good:#5ad89c;
  --warn:#f7c66b;
  --security:#f2a63b;
  --bad:#ff7086;
  --surface-subtle:#1d111be0;
  --surface-input:#140b12;
  --surface-terminal:#0f080d;
  --surface-overlay:#0d060bcc;
  --theme-shadow:0 18px 50px #00000045;
  --theme-card-radius:16px;
  --theme-control-radius:10px;
  --theme-nav:#241320f5;
  --theme-nav-active:#c83e6d;
  color-scheme:dark;
}
html[data-theme="porkmox"] body {
  background:radial-gradient(circle at top right,#521e3a 0,#21111d 26rem,#160d14 54rem);
}
html[data-theme="porkmox"] .dashboard-header-top,
html[data-theme="porkmox"] .overview-actions-card,
html[data-theme="porkmox"] .systems-panel,
html[data-theme="porkmox"] .jobs,
html[data-theme="porkmox"] .details,
html[data-theme="porkmox"] .management-panel,
html[data-theme="porkmox"] .modal,
html[data-theme="porkmox"] .version-dialog {
  border-color:#f48fb138;
  background:linear-gradient(180deg,#291825ee,#21131eee);
  box-shadow:0 18px 50px #00000040, inset 0 1px 0 #ffb3c618;
}
html[data-theme="porkmox"] .dashboard-header-top {
  border-top:2px solid #ff8fab88;
}
html[data-theme="porkmox"] .brand-header-art,
html[data-theme="porkmox"] .login-branding {
  filter:drop-shadow(0 6px 18px #ff5c8a33);
}
html[data-theme="porkmox"] .dashboard-kpis {
  border-color:#f48fb138;
  background:#1d111bcc;
}
html[data-theme="porkmox"] .dashboard-kpis .metric {
  border-color:#f48fb126;
  background:#140b1280;
}
html[data-theme="porkmox"] .dashboard-kpis .metric:nth-child(1) .metric-top,
html[data-theme="porkmox"] .dashboard-kpis .metric:nth-child(6) .metric-top {
  color:#ff8fab;
}
html[data-theme="porkmox"] .node-group,
html[data-theme="porkmox"] .external-group,
html[data-theme="porkmox"] .guest-panel,
html[data-theme="porkmox"] .scheduler-card,
html[data-theme="porkmox"] .scheduler-summary > div,
html[data-theme="porkmox"] .schedule-targets,
html[data-theme="porkmox"] #settings-page #config-form .settings-group,
html[data-theme="porkmox"] #settings-page .internal-ssh-view .settings-group {
  border-color:#f48fb133;
  background:#1c101acc;
}
html[data-theme="porkmox"] .guest-panel-title,
html[data-theme="porkmox"] .guest-table-header,
html[data-theme="porkmox"] .schedule-target-table th {
  background:#281624e0;
  border-color:#f48fb12e;
}
html[data-theme="porkmox"] .group-header:hover,
html[data-theme="porkmox"] .target-row:hover {
  background:#ff8fab14;
}
html[data-theme="porkmox"] .target-card:hover,
html[data-theme="porkmox"] .target-card:focus-within {
  border-color:#ff8fab99;
  background:#311d2c;
}
html[data-theme="porkmox"] button,
html[data-theme="porkmox"] .button,
html[data-theme="porkmox"] .job-download {
  border-color:#f48fb13d;
  background:#ff8fab12;
  color:var(--text);
}
html[data-theme="porkmox"] button:hover:not(:disabled),
html[data-theme="porkmox"] button:focus-visible,
html[data-theme="porkmox"] .button:hover,
html[data-theme="porkmox"] .job-download:hover,
html[data-theme="porkmox"] .job-download:focus-visible {
  border-color:#ff8fab;
  background:#ff8fab24;
  outline-color:#ff8fab66;
}
html[data-theme="porkmox"] button.primary,
html[data-theme="porkmox"] .button.primary,
html[data-theme="porkmox"] .global-action.update-all,
html[data-theme="porkmox"] .node-group .group-actions .node-update {
  background:linear-gradient(135deg,#d84b7a,#b5325d);
  border-color:#ff9bb5;
  color:#fff;
  font-weight:650;
}
html[data-theme="porkmox"] button.primary:hover:not(:disabled),
html[data-theme="porkmox"] .global-action.update-all:hover:not(:disabled),
html[data-theme="porkmox"] .node-group .group-actions .node-update:hover:not(:disabled) {
  background:linear-gradient(135deg,#e45a88,#c73c6a);
  border-color:#ffc2d4;
}
html[data-theme="porkmox"] .global-action.check-all {
  background:linear-gradient(135deg,#2d7a5e,#215d47);
  border-color:#5ad89c99;
  color:#f4fff9;
  font-weight:650;
}
html[data-theme="porkmox"] .global-action.check-all:hover:not(:disabled) {
  background:linear-gradient(135deg,#358c6c,#276d53);
  border-color:#7ceab5;
}
html[data-theme="porkmox"] button.danger {
  border-color:#ff6b8199;
  background:#ff4d6d24;
  color:#ffc2cc;
}
html[data-theme="porkmox"] button.danger:hover:not(:disabled),
html[data-theme="porkmox"] button.danger:focus-visible {
  background:#d63354;
  border-color:#ff9eb0;
  color:#fff;
}
html[data-theme="porkmox"] .dashboard-meta .nav-toggle {
  border-color:#ff8fab88;
  color:#ffb3c6;
  background:#34182acc;
}
html[data-theme="porkmox"] .dashboard-meta .nav-toggle:hover,
html[data-theme="porkmox"] .dashboard-meta .nav-toggle:focus-visible {
  color:#fff;
  background:#c83e6d66;
  outline-color:#ff8fab88;
}
html[data-theme="porkmox"] .dashboard-meta .page-nav {
  border-color:#ff8fab77;
  background:linear-gradient(180deg,#2c1627f8,#1c0e19f8);
  box-shadow:0 18px 55px #000c, 0 0 28px #ff5c8a28;
}
html[data-theme="porkmox"] .dashboard-meta .page-nav a,
html[data-theme="porkmox"] .dashboard-meta .page-nav .nav-logout {
  color:#deb8c7;
}
html[data-theme="porkmox"] .dashboard-meta .page-nav a:hover,
html[data-theme="porkmox"] .dashboard-meta .page-nav a:focus-visible,
html[data-theme="porkmox"] .dashboard-meta .page-nav .nav-logout:hover {
  color:#fff;
  border-color:#ff8fab77;
}
html[data-theme="porkmox"] .dashboard-meta .page-nav a.active {
  color:#fff;
  background:linear-gradient(90deg,#c83e6d,#9d2d54cc);
  border-color:#ff9bb599;
  box-shadow:0 0 14px #ff5c8a30, inset 0 1px #ffffff26;
}
html[data-theme="porkmox"] .dashboard-meta .nav-separator {
  border-top-color:#f48fb144;
}
html[data-theme="porkmox"] .interactive-controls {
  border-top-color:#f48fb138;
}
html[data-theme="porkmox"] .interactive-terminal-dialog {
  border-color:#ff8fab66;
  background:linear-gradient(145deg,#241320f8,#150b13f8);
}
html[data-theme="porkmox"] .interactive-terminal {
  border-color:#f48fb144;
  background:var(--surface-terminal);
}
html[data-theme="porkmox"] .management-form input,
html[data-theme="porkmox"] .management-form select,
html[data-theme="porkmox"] .config-field input,
html[data-theme="porkmox"] .config-field select,
html[data-theme="porkmox"] .modal label input,
html[data-theme="porkmox"] .modal label select,
html[data-theme="porkmox"] .scheduler-modal input,
html[data-theme="porkmox"] .scheduler-modal select,
html[data-theme="porkmox"] .internal-ssh-target-picker select,
html[data-theme="porkmox"] .delay-control input[type=number] {
  background:var(--surface-input);
  border-color:#f48fb13d;
}
html[data-theme="porkmox"] .help-trigger {
  border-color:#ff8fab77;
  color:#ffb3c6;
  background:#ff8fab14;
}
html[data-theme="porkmox"] .help-popover {
  background:#261522;
  border-color:#ff8fab55;
}
html[data-theme="porkmox"] .filter-preview {
  border-color:#f48fb144;
  background:#ff8fab0e;
}
html[data-theme="porkmox"] .day-toggles input:checked + span {
  color:#fff;
  border-color:#ff8fabbb;
  background:#c83e6d88;
}
html[data-theme="porkmox"] .version-dialog-footer a,
html[data-theme="porkmox"] .api-grid a {
  color:#ff9bb5;
}
html[data-theme="porkmox"] .global-selection-summary {
  border-color:#f48fb138;
  background:#1c101acc;
}
html[data-theme="porkmox"] .target-selection-trigger.default {
  border-color:#f48fb155;
  background:#2c1828;
  color:#ffeef4;
}
html[data-theme="porkmox"] .target-selection-menu {
  border-color:#ff8fab66;
  background:#231420;
}
/* Live job progress bar, clear-errors controls, and dashboard light/dark toggle */
.systems-header-actions { display:flex; align-items:center; gap:10px; flex-wrap:wrap; justify-content:flex-end; }
.clear-errors-btn { padding:6px 11px; font-size:.73rem; font-weight:650; white-space:nowrap; }
.error-detail-action { margin-top:8px; }
.job-progress { grid-column:1 / -1; display:flex; flex-direction:column; gap:6px; margin-top:4px; padding:8px 10px; border-radius:10px; border:1px solid var(--line); background:rgba(255,255,255,0.03); }
.job-progress-head { display:flex; align-items:center; justify-content:space-between; gap:12px; font-size:.74rem; }
.job-progress-label { color:var(--muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; min-width:0; }
.job-progress-pct { color:var(--text); font-variant-numeric:tabular-nums; font-weight:700; white-space:nowrap; }
.job-progress-track { position:relative; width:100%; height:8px; border-radius:999px; overflow:hidden; background:rgba(148,163,184,0.22); }
.job-progress-fill { height:100%; border-radius:999px; background:linear-gradient(90deg,var(--accent),var(--good)); transition:width .35s ease; }
.job-progress-fill.indeterminate { position:relative; animation:uu-progress-indeterminate 1.6s ease-in-out infinite; }
@keyframes uu-progress-indeterminate { 0% { transform:translateX(-85%); } 50% { transform:translateX(120%); } 100% { transform:translateX(295%); } }
@media (prefers-reduced-motion:reduce) { .job-progress-fill.indeterminate { animation:none; transform:none; width:100% !important; opacity:.55; } }
.dashboard-meta .theme-quick-toggle { display:inline-flex; align-items:center; gap:6px; height:32px; min-height:32px; margin:0; padding:0 10px; border-radius:9px; font-size:.72rem; font-weight:650; cursor:pointer; }
.dashboard-meta .theme-quick-toggle .theme-toggle-icon { display:inline-flex; width:15px; height:15px; align-items:center; justify-content:center; }
.dashboard-meta .theme-quick-toggle svg { width:15px; height:15px; fill:none; stroke:currentColor; stroke-width:2; stroke-linecap:round; stroke-linejoin:round; }
@media (max-width:760px) {
  .dashboard-meta .theme-quick-toggle { width:34px; min-width:34px; height:32px; padding:0; justify-content:center; }
  .dashboard-meta .theme-quick-toggle .theme-toggle-label { display:none; }
}
html[data-theme="porkmox"] .dashboard-meta .theme-quick-toggle {
  border-color:#ff8fab88;
  color:#ffd6e2;
  background:#34182acc;
}
html[data-theme="porkmox"] .dashboard-meta .theme-quick-toggle:hover,
html[data-theme="porkmox"] .dashboard-meta .theme-quick-toggle:focus-visible {
  color:#fff;
  background:#c83e6d66;
  border-color:#ffb3c6;
}
html[data-theme="porkmox"] .job-progress {
  border-color:#ff8fab44;
  background:#2a1525aa;
}
html[data-theme="porkmox"] .job-progress-fill {
  background:linear-gradient(90deg,#ff6f9c,#ff9bb5 55%,#5ad89c);
}

/* Repair modal & detail-panel quick-fix actions (shared across themes) */
.repair-dialog { width:min(640px,100%); max-height:calc(100vh - 36px); overflow-y:auto; }
.repair-dialog-header { display:flex; align-items:flex-start; justify-content:space-between; gap:12px; margin-bottom:10px; }
.repair-dialog-header h3 { margin:0; }
.repair-dialog-header .hint { margin:4px 0 0; font-size:.78rem; }
.repair-error-callout { margin:10px 0 12px; padding:10px 12px; border:1px solid #f43f5e66; border-radius:10px; background:#f43f5e14; font-size:.76rem; line-height:1.4; }
.repair-error-callout strong { display:block; color:var(--bad); margin-bottom:4px; font-size:.72rem; text-transform:uppercase; letter-spacing:.04em; }
.repair-error-callout span { display:block; color:var(--text); white-space:pre-wrap; overflow-wrap:anywhere; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.72rem; }
.repair-options-list { display:grid; gap:8px; margin:12px 0 4px; }
.modal label.repair-option { display:flex; align-items:flex-start; gap:10px; margin:0; padding:10px 12px; border:1px solid var(--line); border-radius:10px; background:rgba(255,255,255,0.03); cursor:pointer; transition:border-color .15s ease,background-color .15s ease; }
.modal label.repair-option:hover { border-color:var(--accent); background:rgba(255,255,255,0.06); }
.modal label.repair-option:has(input:checked) { border-color:var(--accent); background:rgba(255,143,171,0.1); }
.modal label.repair-option input[type="radio"] { display:inline-block; width:16px; height:16px; min-height:0; margin:3px 0 0; padding:0; border:0; background:transparent; box-shadow:none; flex:0 0 auto; accent-color:var(--accent); }
.repair-option-body { display:flex; flex-direction:column; gap:3px; min-width:0; flex:1; }
.repair-option-body strong { color:var(--text); font-size:.82rem; font-weight:650; }
.repair-option-desc { color:var(--muted); font-size:.74rem; line-height:1.35; }
.repair-option-cmd { display:inline-block; margin-top:3px; padding:3px 7px; border-radius:6px; background:rgba(0,0,0,0.28); color:var(--text); font:500 .7rem/1.35 ui-monospace,SFMono-Regular,Menlo,monospace; overflow-wrap:anywhere; }
.repair-detail-section { grid-column:1 / -1; }
.repair-detail-section .hint { margin:6px 0 10px; font-size:.75rem; }
.repair-quick-grid { display:flex; flex-wrap:wrap; gap:8px; }
.repair-quick-btn { padding:7px 11px; font-size:.74rem; font-weight:600; }
.node-fix, .target-fix { font-weight:600; }

/* PorkMox Light Theme: crisp neutral slate-and-white canvas, high-contrast ink (WCAG AA/AAA),
   restrained PorkMox rose accent strictly on primary controls & active states */
html[data-theme="porkmox-light"] {
  color-scheme:light;
  --bg:#f1f5f9;
  --panel:#ffffff;
  --strong:#f8fafc;
  --text:#0f172a;
  --muted:#475569;
  --line:#cbd5e1;
  --accent:#be185d;
  --good:#047857;
  --warn:#b45309;
  --security:#c2410c;
  --bad:#b91c1c;
  --surface-subtle:#f8fafc;
  --surface-input:#ffffff;
  --surface-terminal:#0f172a;
  --theme-panel:#ffffff;
  --theme-panel-alt:#f8fafc;
  --theme-nav:#ffffff;
  --theme-nav-active:#be185d;
  --theme-shadow:0 1px 3px rgba(15,23,42,0.06),0 8px 24px rgba(15,23,42,0.04);
}
html[data-theme="porkmox-light"] body {
  color:var(--text);
  background:linear-gradient(180deg,#f8fafc 0%,#f1f5f9 100%);
}
html[data-theme="porkmox-light"] #auth-loading,
html[data-theme="porkmox-light"] #login-screen {
  background:#f1f5f9;
}
html[data-theme="porkmox-light"] .modal-backdrop {
  background:rgba(15,23,42,0.48);
}
html[data-theme="porkmox-light"] #login-screen .modal,
html[data-theme="porkmox-light"] #auth-loading .modal,
html[data-theme="porkmox-light"] .modal,
html[data-theme="porkmox-light"] .version-dialog,
html[data-theme="porkmox-light"] .details {
  background:#ffffff;
  border-color:#cbd5e1;
  box-shadow:0 20px 50px rgba(15,23,42,0.16);
  color:#0f172a;
}
html[data-theme="porkmox-light"] .dashboard-header-top,
html[data-theme="porkmox-light"] .overview-actions-card,
html[data-theme="porkmox-light"] .systems-panel,
html[data-theme="porkmox-light"] .jobs,
html[data-theme="porkmox-light"] .management-panel,
html[data-theme="porkmox-light"] .scheduler-placeholder,
html[data-theme="porkmox-light"] .settings-config-area,
html[data-theme="porkmox-light"] .theme-panel,
html[data-theme="porkmox-light"] .notice {
  border-color:#e2e8f0;
  background:#ffffff;
  box-shadow:0 1px 3px rgba(15,23,42,0.05),0 6px 20px rgba(15,23,42,0.04);
  color:#0f172a;
}
html[data-theme="porkmox-light"] .dashboard-header-top {
  border-top:3px solid #be185d;
}
html[data-theme="porkmox-light"] .notice {
  background:#fffbeb;
  border-color:#fcd34d;
  color:#92400e;
}
html[data-theme="porkmox-light"] .notice.error {
  background:#fef2f2;
  border-color:#fca5a5;
  color:#991b1b;
}
html[data-theme="porkmox-light"] .dashboard-brand .brand-header-art,
html[data-theme="porkmox-light"] .login-branding {
  background:#1e293b;
  padding:8px 16px;
  border-radius:12px;
  border:1px solid #334155;
  box-shadow:0 4px 12px rgba(15,23,42,0.14);
  filter:none;
}
html[data-theme="porkmox-light"] .dashboard-brand .subtitle {
  color:#475569;
  font-weight:500;
}
html[data-theme="porkmox-light"] .dashboard-meta,
html[data-theme="porkmox-light"] .subtitle,
html[data-theme="porkmox-light"] .hint,
html[data-theme="porkmox-light"] .meta,
html[data-theme="porkmox-light"] .view-note,
html[data-theme="porkmox-light"] .node-scope-help,
html[data-theme="porkmox-light"] .job-summary,
html[data-theme="porkmox-light"] .job-count,
html[data-theme="porkmox-light"] .job-meta,
html[data-theme="porkmox-light"] .job small,
html[data-theme="porkmox-light"] .group-actions-label,
html[data-theme="porkmox-light"] .node-global-actions::before,
html[data-theme="porkmox-light"] .node-selection-controls::before,
html[data-theme="porkmox-light"] .global-selection-controls .target-selection-label,
html[data-theme="porkmox-light"] .selection-legend,
html[data-theme="porkmox-light"] .target-selection-header .selection-legend,
html[data-theme="porkmox-light"] .guest-table-header .header-global-actions small,
html[data-theme="porkmox-light"] .managed-target small,
html[data-theme="porkmox-light"] .settings-group p,
html[data-theme="porkmox-light"] .config-field,
html[data-theme="porkmox-light"] .config-field .field-unit,
html[data-theme="porkmox-light"] .matrix-head,
html[data-theme="porkmox-light"] .matrix-extra-row,
html[data-theme="porkmox-light"] .modal label,
html[data-theme="porkmox-light"] .management-form label,
html[data-theme="porkmox-light"] .login-account-hint,
html[data-theme="porkmox-light"] .login-version,
html[data-theme="porkmox-light"] footer {
  color:#475569;
}
html[data-theme="porkmox-light"] h1,
html[data-theme="porkmox-light"] h2,
html[data-theme="porkmox-light"] h3,
html[data-theme="porkmox-light"] .overview-actions-card h2,
html[data-theme="porkmox-light"] .systems-panel > .section-title h2,
html[data-theme="porkmox-light"] .jobs h2,
html[data-theme="porkmox-light"] .global-actions-copy strong,
html[data-theme="porkmox-light"] .node-group .group-title strong,
html[data-theme="porkmox-light"] .external-group .group-title strong,
html[data-theme="porkmox-light"] .target-row .target-name,
html[data-theme="porkmox-light"] .target-row .target-field strong,
html[data-theme="porkmox-light"] .detail-grid strong,
html[data-theme="porkmox-light"] .settings-group h3,
html[data-theme="porkmox-light"] .matrix-label,
html[data-theme="porkmox-light"] .job code,
html[data-theme="porkmox-light"] .managed-target strong {
  color:#0f172a;
}
html[data-theme="porkmox-light"] .detail-sections h4,
html[data-theme="porkmox-light"] .filter-scope h4 {
  color:#9d174d;
}
html[data-theme="porkmox-light"] .detail-sections section,
html[data-theme="porkmox-light"] .managed-target,
html[data-theme="porkmox-light"] .windows-history th,
html[data-theme="porkmox-light"] .windows-history td {
  border-color:#e2e8f0;
}
html[data-theme="porkmox-light"] .detail-grid span,
html[data-theme="porkmox-light"] .target-info span,
html[data-theme="porkmox-light"] .target-row .target-id,
html[data-theme="porkmox-light"] .target-row .target-label,
html[data-theme="porkmox-light"] .node-group .group-title small,
html[data-theme="porkmox-light"] .external-group .group-title small,
html[data-theme="porkmox-light"] .node-group .group-info,
html[data-theme="porkmox-light"] .node-group .group-updates,
html[data-theme="porkmox-light"] .group-summary {
  color:#475569;
}
html[data-theme="porkmox-light"] .dashboard-kpis {
  border-color:#e2e8f0;
  background:#f8fafc;
  box-shadow:none;
}
html[data-theme="porkmox-light"] .dashboard-kpis .metric {
  border-color:#e2e8f0;
  background:#ffffff;
  box-shadow:0 1px 2px rgba(15,23,42,0.03);
}
html[data-theme="porkmox-light"] .dashboard-kpis .metric strong {
  color:#0f172a;
}
html[data-theme="porkmox-light"] .dashboard-kpis .metric span {
  color:#475569;
}
html[data-theme="porkmox-light"] .dashboard-kpis .metric:nth-child(2) strong { color:#047857; }
html[data-theme="porkmox-light"] .dashboard-kpis .metric:nth-child(3) strong { color:#b45309; }
html[data-theme="porkmox-light"] .dashboard-kpis .metric:nth-child(4) strong { color:#c2410c; }
html[data-theme="porkmox-light"] .dashboard-kpis .metric:nth-child(6) strong { color:#b91c1c; }
html[data-theme="porkmox-light"] .dashboard-kpis .metric:nth-child(1) .metric-top,
html[data-theme="porkmox-light"] .dashboard-kpis .metric:nth-child(6) .metric-top {
  color:#be185d;
}
html[data-theme="porkmox-light"] .global-actions {
  border-top-color:#e2e8f0;
}
html[data-theme="porkmox-light"] .action-guide > div {
  border-color:#e2e8f0;
  background:#f8fafc;
}
html[data-theme="porkmox-light"] .action-guide strong {
  color:#0f172a;
}
html[data-theme="porkmox-light"] .action-guide span {
  color:#475569;
}
html[data-theme="porkmox-light"] .node-group,
html[data-theme="porkmox-light"] .external-group,
html[data-theme="porkmox-light"] .guest-panel,
html[data-theme="porkmox-light"] .scheduler-card,
html[data-theme="porkmox-light"] .scheduler-summary > div,
html[data-theme="porkmox-light"] .schedule-targets,
html[data-theme="porkmox-light"] #settings-page #config-form .settings-group,
html[data-theme="porkmox-light"] #settings-page .internal-ssh-view .settings-group {
  border-color:#cbd5e1;
  background:#ffffff;
}
html[data-theme="porkmox-light"] .node-group .group-header,
html[data-theme="porkmox-light"] .external-group .group-header {
  background:#f8fafc;
  border-bottom:1px solid #e2e8f0;
}
html[data-theme="porkmox-light"] .node-group .group-header:hover,
html[data-theme="porkmox-light"] .external-group .group-header:hover {
  background:#f1f5f9;
}
html[data-theme="porkmox-light"] .node-group .group-actions,
html[data-theme="porkmox-light"] .node-global-actions {
  border-top-color:#e2e8f0;
}
html[data-theme="porkmox-light"] .guest-panel-title,
html[data-theme="porkmox-light"] .guest-table-header,
html[data-theme="porkmox-light"] .schedule-target-table th {
  background:#f1f5f9;
  border-color:#e2e8f0;
  color:#334155;
}
html[data-theme="porkmox-light"] .target-selection-header {
  background:#f8fafc;
  border-color:#e2e8f0;
  color:#475569;
}
html[data-theme="porkmox-light"] .target-selection-header strong {
  color:#0f172a;
}
html[data-theme="porkmox-light"] .target-row {
  border-top-color:#e2e8f0;
  background:#ffffff;
}
html[data-theme="porkmox-light"] .target-row:hover {
  background:#f8fafc;
}
html[data-theme="porkmox-light"] .target-card {
  background:#ffffff;
  border-color:#cbd5e1;
}
html[data-theme="porkmox-light"] .target-card:hover,
html[data-theme="porkmox-light"] .target-card:focus-within {
  border-color:#be185d;
  background:#f8fafc;
}
html[data-theme="porkmox-light"] .node-group .group-toggle,
html[data-theme="porkmox-light"] .external-group .group-toggle {
  color:#475569;
  background:#ffffff;
  border-color:#cbd5e1;
}
html[data-theme="porkmox-light"] .node-group .group-toggle:hover,
html[data-theme="porkmox-light"] .external-group .group-toggle:hover {
  background:#f1f5f9;
  color:#0f172a;
  box-shadow:none;
}
html[data-theme="porkmox-light"] button,
html[data-theme="porkmox-light"] .button,
html[data-theme="porkmox-light"] .job-download,
html[data-theme="porkmox-light"] .row-actions button,
html[data-theme="porkmox-light"] .node-group .group-actions button,
html[data-theme="porkmox-light"] .details-close {
  border-color:#cbd5e1;
  background:#ffffff;
  color:#0f172a;
}
html[data-theme="porkmox-light"] button:hover:not(:disabled),
html[data-theme="porkmox-light"] button:focus-visible,
html[data-theme="porkmox-light"] .button:hover,
html[data-theme="porkmox-light"] .job-download:hover,
html[data-theme="porkmox-light"] .job-download:focus-visible,
html[data-theme="porkmox-light"] .row-actions button:hover:not(:disabled),
html[data-theme="porkmox-light"] .node-group .group-actions button:hover:not(:disabled) {
  border-color:#94a3b8;
  background:#f1f5f9;
  color:#0f172a;
  outline-color:#be185d55;
}
html[data-theme="porkmox-light"] button.primary,
html[data-theme="porkmox-light"] .button.primary,
html[data-theme="porkmox-light"] .global-action.update-all,
html[data-theme="porkmox-light"] .row-actions button.primary,
html[data-theme="porkmox-light"] .node-group .group-actions .node-update {
  background:#be185d;
  border-color:#9d174d;
  color:#ffffff;
  font-weight:650;
}
html[data-theme="porkmox-light"] button.primary:hover:not(:disabled),
html[data-theme="porkmox-light"] .global-action.update-all:hover:not(:disabled),
html[data-theme="porkmox-light"] .row-actions button.primary:hover:not(:disabled),
html[data-theme="porkmox-light"] .node-group .group-actions .node-update:hover:not(:disabled) {
  background:#9d174d;
  border-color:#831843;
  color:#ffffff;
}
html[data-theme="porkmox-light"] .global-action.check-all {
  background:#047857;
  border-color:#065f46;
  color:#ffffff;
  font-weight:650;
}
html[data-theme="porkmox-light"] .global-action.check-all:hover:not(:disabled) {
  background:#065f46;
  border-color:#064e3b;
  color:#ffffff;
}
html[data-theme="porkmox-light"] button.danger,
html[data-theme="porkmox-light"] .reboot-detail-action .danger {
  border-color:#fca5a5;
  background:#fef2f2;
  color:#991b1b;
}
html[data-theme="porkmox-light"] button.danger:hover:not(:disabled),
html[data-theme="porkmox-light"] button.danger:focus-visible,
html[data-theme="porkmox-light"] .reboot-detail-action .danger:hover:not(:disabled),
html[data-theme="porkmox-light"] .reboot-detail-action .danger:focus-visible {
  background:#b91c1c;
  border-color:#991b1b;
  color:#ffffff;
}
html[data-theme="porkmox-light"] .node-fix,
html[data-theme="porkmox-light"] .target-fix {
  border-color:#cbd5e1;
  background:#f8fafc;
  color:#334155;
}
html[data-theme="porkmox-light"] .node-fix:hover:not(:disabled),
html[data-theme="porkmox-light"] .target-fix:hover:not(:disabled) {
  border-color:#be185d;
  background:#fdf2f8;
  color:#9d174d;
}
html[data-theme="porkmox-light"] .dashboard-meta .nav-toggle,
html[data-theme="porkmox-light"] .dashboard-meta .theme-quick-toggle {
  border-color:#cbd5e1;
  color:#0f172a;
  background:#ffffff;
}
html[data-theme="porkmox-light"] .dashboard-meta .nav-toggle:hover,
html[data-theme="porkmox-light"] .dashboard-meta .nav-toggle:focus-visible,
html[data-theme="porkmox-light"] .dashboard-meta .theme-quick-toggle:hover,
html[data-theme="porkmox-light"] .dashboard-meta .theme-quick-toggle:focus-visible {
  color:#ffffff;
  background:#be185d;
  border-color:#9d174d;
}
html[data-theme="porkmox-light"] .dashboard-meta .page-nav {
  border-color:#cbd5e1;
  background:#ffffff;
  box-shadow:0 16px 40px rgba(15,23,42,0.14);
}
html[data-theme="porkmox-light"] .dashboard-meta .page-nav a,
html[data-theme="porkmox-light"] .dashboard-meta .page-nav .nav-logout {
  color:#334155;
}
html[data-theme="porkmox-light"] .dashboard-meta .page-nav a:hover,
html[data-theme="porkmox-light"] .dashboard-meta .page-nav a:focus-visible,
html[data-theme="porkmox-light"] .dashboard-meta .page-nav .nav-logout:hover {
  color:#0f172a;
  background:#f1f5f9;
  border-color:#cbd5e1;
}
html[data-theme="porkmox-light"] .dashboard-meta .page-nav a.active {
  color:#ffffff;
  background:#be185d;
  border-color:#9d174d;
  box-shadow:0 2px 8px rgba(190,24,93,0.22);
}
html[data-theme="porkmox-light"] .dashboard-meta .nav-separator {
  border-top-color:#e2e8f0;
}
html[data-theme="porkmox-light"] .pill.good { color:#065f46; background:#d1fae5; border:1px solid #a7f3d0; }
html[data-theme="porkmox-light"] .pill.warn { color:#92400e; background:#fef3c7; border:1px solid #fde68a; }
html[data-theme="porkmox-light"] .pill.security-warn { color:#9a3412; background:#ffedd5; border:1px solid #fdba74; }
html[data-theme="porkmox-light"] .pill.bad { color:#991b1b; background:#fee2e2; border:1px solid #fecaca; }
html[data-theme="porkmox-light"] .pill.neutral { color:#334155; background:#e2e8f0; border:1px solid #cbd5e1; }
html[data-theme="porkmox-light"] .reboot-required-badge { color:#92400e; background:#fef3c7; border-color:#f59e0b; }
html[data-theme="porkmox-light"] .reboot-required { color:#b45309; }
html[data-theme="porkmox-light"] .job-running-indicator { color:#065f46; border-color:#6ee7b7; background:#ecfdf5; }
html[data-theme="porkmox-light"] .updater-update-indicator { color:#92400e; border-color:#fcd34d; background:#fffbeb; }
html[data-theme="porkmox-light"] .job-progress {
  border-color:#e2e8f0;
  background:#f8fafc;
}
html[data-theme="porkmox-light"] .job-progress-track {
  background:#e2e8f0;
}
html[data-theme="porkmox-light"] .job-progress-fill {
  background:linear-gradient(90deg,#be185d,#047857);
}
html[data-theme="porkmox-light"] .log {
  background:#0f172a;
  color:#e2e8f0;
  border:1px solid #334155;
}
html[data-theme="porkmox-light"] .interactive-controls {
  border-top-color:#e2e8f0;
}
html[data-theme="porkmox-light"] .interactive-terminal-panel {
  background:rgba(15,23,42,0.58);
}
html[data-theme="porkmox-light"] .interactive-terminal-dialog {
  border-color:#cbd5e1;
  background:#ffffff;
  color:#0f172a;
  box-shadow:0 24px 64px rgba(15,23,42,0.22);
}
html[data-theme="porkmox-light"] .interactive-terminal {
  border-color:#334155;
  background:var(--surface-terminal);
}
html[data-theme="porkmox-light"] .management-form input,
html[data-theme="porkmox-light"] .management-form select,
html[data-theme="porkmox-light"] .config-field input,
html[data-theme="porkmox-light"] .config-field select,
html[data-theme="porkmox-light"] .modal label input,
html[data-theme="porkmox-light"] .modal label select,
html[data-theme="porkmox-light"] .scheduler-modal input,
html[data-theme="porkmox-light"] .scheduler-modal select,
html[data-theme="porkmox-light"] .internal-ssh-target-picker select,
html[data-theme="porkmox-light"] .delay-control input[type=number],
html[data-theme="porkmox-light"] .theme-picker select {
  background:#ffffff;
  color:#0f172a;
  border-color:#cbd5e1;
  color-scheme:light;
}
html[data-theme="porkmox-light"] .check-update-matrix,
html[data-theme="porkmox-light"] .filter-scope,
html[data-theme="porkmox-light"] .internal-ssh-target-summary,
html[data-theme="porkmox-light"] .empty {
  border-color:#cbd5e1;
  background:#f8fafc;
  color:#475569;
}
html[data-theme="porkmox-light"] .matrix-label,
html[data-theme="porkmox-light"] .matrix-cell {
  border-bottom-color:#e2e8f0;
}
html[data-theme="porkmox-light"] .help-trigger {
  border-color:#cbd5e1;
  color:#475569;
  background:#f8fafc;
}
html[data-theme="porkmox-light"] .help-trigger:hover,
html[data-theme="porkmox-light"] .help-control.open .help-trigger {
  color:#ffffff;
  border-color:#be185d;
  background:#be185d;
}
html[data-theme="porkmox-light"] .help-popover {
  background:#ffffff;
  border-color:#cbd5e1;
  color:#0f172a;
  box-shadow:0 12px 32px rgba(15,23,42,0.14);
}
html[data-theme="porkmox-light"] .filter-preview {
  border-color:#cbd5e1;
  background:#f8fafc;
}
html[data-theme="porkmox-light"] .filter-preview-toggle {
  color:#0f172a;
}
html[data-theme="porkmox-light"] .day-toggles input:checked + span {
  color:#ffffff;
  border-color:#9d174d;
  background:#be185d;
}
html[data-theme="porkmox-light"] .version-dialog-footer a,
html[data-theme="porkmox-light"] .api-grid a {
  color:#9d174d;
}
html[data-theme="porkmox-light"] .global-selection-summary {
  border-color:#e2e8f0;
  background:#f8fafc;
  color:#0f172a;
}
html[data-theme="porkmox-light"] .target-selection-trigger.default,
html[data-theme="porkmox-light"] .global-selection-controls .target-selection-trigger.default {
  border-color:#cbd5e1;
  background:#ffffff;
  color:#0f172a;
}
html[data-theme="porkmox-light"] .target-selection-trigger.only,
html[data-theme="porkmox-light"] .global-selection-controls .target-selection-trigger.only {
  border-color:#6ee7b7;
  background:#ecfdf5;
  color:#065f46;
}
html[data-theme="porkmox-light"] .target-selection-trigger.exclude,
html[data-theme="porkmox-light"] .global-selection-controls .target-selection-trigger.exclude {
  border-color:#fca5a5;
  background:#fef2f2;
  color:#991b1b;
}
html[data-theme="porkmox-light"] .target-selection-menu {
  border-color:#cbd5e1;
  background:#ffffff;
  color:#0f172a;
  box-shadow:0 12px 30px rgba(15,23,42,0.14);
}
html[data-theme="porkmox-light"] .target-selection-option {
  color:#0f172a;
}
html[data-theme="porkmox-light"] .target-selection-option:hover,
html[data-theme="porkmox-light"] .target-selection-option:focus-visible,
html[data-theme="porkmox-light"] .target-selection-option[aria-selected="true"] {
  border-color:#94a3b8;
  background:#f1f5f9;
  color:#0f172a;
}
html[data-theme="porkmox-light"] .target-selection-option.only {
  color:#065f46;
}
html[data-theme="porkmox-light"] .target-selection-option.only[aria-selected="true"],
html[data-theme="porkmox-light"] .target-selection-option.only:hover,
html[data-theme="porkmox-light"] .target-selection-option.only:focus-visible {
  border-color:#34d399;
  background:#d1fae5;
  color:#064e3b;
}
html[data-theme="porkmox-light"] .target-selection-option.exclude {
  color:#991b1b;
}
html[data-theme="porkmox-light"] .target-selection-option.exclude[aria-selected="true"],
html[data-theme="porkmox-light"] .target-selection-option.exclude:hover,
html[data-theme="porkmox-light"] .target-selection-option.exclude:focus-visible {
  border-color:#f87171;
  background:#fee2e2;
  color:#7f1d1d;
}
html[data-theme="porkmox-light"] .modal label.repair-option {
  border-color:#cbd5e1;
  background:#f8fafc;
}
html[data-theme="porkmox-light"] .modal label.repair-option:hover {
  border-color:#94a3b8;
  background:#f1f5f9;
}
html[data-theme="porkmox-light"] .modal label.repair-option:has(input:checked) {
  border-color:#be185d;
  background:#fdf2f8;
}
html[data-theme="porkmox-light"] .repair-option-cmd {
  background:#e2e8f0;
  color:#0f172a;
}
html[data-theme="porkmox-light"] .repair-error-callout {
  background:#fef2f2;
  border-color:#fca5a5;
}
html[data-theme="porkmox-light"] .job-toggle { background:transparent; border:0; color:#0f172a; }
html[data-theme="porkmox-light"] .job-toggle:hover { background:transparent; }
html[data-theme="porkmox-light"] .version-footer { background:transparent; border:0; color:#475569; }
html[data-theme="porkmox-light"] .version-footer:hover { background:transparent; color:#0f172a; }
.dashboard-job-status { display:grid; gap:10px; margin-bottom:14px; }
.dashboard-job-status[hidden] { display:none; }
.dashboard-job-card { display:grid; gap:10px; padding:13px 16px; border:1px solid var(--line); border-radius:var(--theme-card-radius,14px); background:var(--surface-panel,var(--card)); box-shadow:0 6px 20px rgba(0,0,0,0.16); }
.dashboard-job-card.tone-running { border-color:var(--warn); }
.dashboard-job-card.tone-good { border-color:var(--good); }
.dashboard-job-card.tone-warn { border-color:var(--warn); }
.dashboard-job-card.tone-bad { border-color:var(--bad); }
.dashboard-job-head { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; }
.dashboard-job-title { display:flex; align-items:center; gap:8px; flex-wrap:wrap; min-width:0; }
.dashboard-job-title strong { font-size:.9rem; color:var(--text); }
.dashboard-job-dot { width:9px; height:9px; border-radius:50%; background:var(--warn); box-shadow:0 0 0 3px rgba(240,168,58,0.25); flex:0 0 auto; animation:uuJobPulse 1.5s ease-in-out infinite; }
@keyframes uuJobPulse { 0%,100% { opacity:1; transform:scale(1); } 50% { opacity:.55; transform:scale(.85); } }
.dashboard-job-kind { font-size:.66rem; font-weight:750; letter-spacing:.06em; padding:2px 7px; border-radius:6px; border:1px solid var(--line); color:var(--muted); background:rgba(128,128,128,0.12); }
.dashboard-job-actions { display:flex; align-items:center; gap:7px; flex-wrap:wrap; }
.dashboard-job-actions button { padding:5px 10px; font-size:.74rem; }
.dashboard-job-progress { display:grid; gap:6px; }
.dashboard-job-progress-meta { display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; font-size:.78rem; }
.dashboard-job-step { color:var(--muted); }
.dashboard-job-pct { color:var(--text); font-size:.76rem; }
.dashboard-job-meta { display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; font-size:.8rem; color:var(--text); }
.dashboard-job-meta small { color:var(--muted); font-size:.73rem; }
html[data-theme="porkmox"] .dashboard-job-card { background:linear-gradient(160deg,#281423ee,#1b0d17ee); border-color:#ff8fab66; }
html[data-theme="porkmox"] .dashboard-job-card.tone-running,
html[data-theme="porkmox"] .dashboard-job-card.tone-warn { border-color:#f6c45399; }
html[data-theme="porkmox"] .dashboard-job-card.tone-good { border-color:#6de2ad99; }
html[data-theme="porkmox"] .dashboard-job-card.tone-bad { border-color:#ff6b81aa; }
html[data-theme="porkmox-light"] .dashboard-job-card { background:#ffffff; border-color:#cbd5e1; box-shadow:0 1px 3px rgba(15,23,42,0.06); }
html[data-theme="porkmox-light"] .dashboard-job-card.tone-running,
html[data-theme="porkmox-light"] .dashboard-job-card.tone-warn { border-color:#f59e0b; background:#fffbeb; }
html[data-theme="porkmox-light"] .dashboard-job-card.tone-good { border-color:#10b981; background:#ecfdf5; }
html[data-theme="porkmox-light"] .dashboard-job-card.tone-bad { border-color:#ef4444; background:#fef2f2; }
html[data-theme="porkmox-light"] .dashboard-job-kind { background:#f1f5f9; border-color:#cbd5e1; color:#334155; }
html[data-theme="porkmox-light"] .dashboard-job-step,
html[data-theme="porkmox-light"] .dashboard-job-meta small { color:#475569; }
html[data-theme="classic"] .dashboard-job-card { border-radius:4px; background:#30373d; box-shadow:none; }
.dashboard-job-card.is-clickable { cursor:pointer; }
.notice.has-job-link { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; cursor:pointer; }
.notice-job-btn { padding:4px 10px; font-size:.74rem; flex:0 0 auto; }
.dashboard-kpis .metric.metric-interactive { cursor:pointer; transition:border-color .15s ease,transform .15s ease; }
.dashboard-kpis .metric.metric-interactive:hover,
.dashboard-kpis .metric.metric-interactive:focus-visible { border-color:var(--warn); transform:translateY(-1px); outline:none; }
.dashboard-work-needed { margin-bottom:16px; }
.dashboard-work-needed[hidden] { display:none; }
.work-needed-panel { display:grid; gap:12px; padding:14px 16px; border:1px solid var(--line); border-radius:var(--theme-card-radius,14px); background:var(--surface-panel,var(--card)); box-shadow:0 6px 20px rgba(0,0,0,0.14); font-variant-numeric:tabular-nums; }
.work-needed-panel.tone-bad { border-left:3px solid var(--bad); }
.work-needed-panel.tone-warn { border-left:3px solid var(--warn); }
.work-needed-panel.tone-good { border-left:3px solid var(--good); }
.work-needed-head { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; }
.work-needed-title { display:flex; align-items:baseline; gap:10px; flex-wrap:wrap; min-width:0; }
.work-needed-title strong { font-size:.94rem; color:var(--text); }
.work-needed-count { font-size:.78rem; font-weight:700; }
.work-needed-count.bad { color:var(--bad); }
.work-needed-count.warn { color:var(--warn); }
.work-needed-count.good { color:var(--good); }
.work-needed-summary { font-size:.8rem; color:var(--muted); }
.work-needed-controls { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
.work-needed-controls button { padding:5px 10px; font-size:.74rem; }
.work-needed-body { display:grid; gap:10px; }
.work-needed-body[hidden] { display:none; }
.work-needed-group { border:1px solid var(--line); border-radius:10px; overflow:hidden; background:rgba(128,128,128,0.05); }
.work-needed-group-head { display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; padding:8px 12px; border-bottom:1px solid var(--line); background:rgba(128,128,128,0.08); }
.work-needed-group-title { display:flex; align-items:baseline; gap:8px; flex-wrap:wrap; }
.work-needed-group-title strong { font-size:.84rem; color:var(--text); }
.work-needed-group-title small { font-size:.72rem; color:var(--muted); }
.work-needed-group-meta { font-size:.74rem; color:var(--muted); }
.work-needed-list { display:grid; }
.work-needed-row { display:grid; grid-template-columns:minmax(150px,1.1fr) minmax(180px,1.8fr) auto; align-items:center; gap:10px 14px; padding:9px 12px; border-bottom:1px solid var(--line); border-left:3px solid transparent; }
.work-needed-row:last-child { border-bottom:0; }
.work-needed-row.tone-bad { border-left-color:var(--bad); }
.work-needed-row.tone-warn { border-left-color:var(--warn); }
.work-target { display:flex; align-items:center; gap:8px; min-width:0; }
.work-target-type { font-size:.64rem; font-weight:750; letter-spacing:.06em; padding:2px 5px; border-radius:4px; border:1px solid var(--line); color:var(--muted); flex:0 0 auto; }
.work-target-name { background:transparent; border:0; padding:0; color:var(--text); font-size:.84rem; font-weight:650; text-align:left; cursor:pointer; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.work-target-name:hover { text-decoration:underline; background:transparent; }
.work-reasons { display:flex; flex-wrap:wrap; gap:6px 12px; align-items:center; min-width:0; }
.work-reason { font-size:.79rem; color:var(--text); line-height:1.35; }
.work-reason.kind-error, .work-reason.kind-offline { color:var(--bad); font-weight:600; }
.work-reason.kind-security { color:var(--warn); font-weight:650; }
.work-reason.kind-reboot { color:var(--warn); font-weight:600; }
.work-actions { display:flex; align-items:center; gap:6px; flex-wrap:wrap; justify-content:flex-end; }
.work-actions button { padding:4px 9px; font-size:.73rem; }
@media (max-width:760px) {
  .work-needed-row { grid-template-columns:1fr; gap:6px; }
  .work-actions { justify-content:flex-start; }
}
html[data-theme="porkmox"] .work-needed-panel { background:linear-gradient(160deg,#281423ee,#1b0d17ee); border-color:#ff8fab55; }
html[data-theme="porkmox"] .work-needed-group { background:rgba(15,8,14,0.35); border-color:#ff8fab33; }
html[data-theme="porkmox"] .work-needed-group-head { background:rgba(255,143,171,0.08); border-color:#ff8fab33; }
html[data-theme="porkmox-light"] .work-needed-panel { background:#ffffff; border-color:#cbd5e1; box-shadow:0 1px 3px rgba(15,23,42,0.06); }
html[data-theme="porkmox-light"] .work-needed-panel.tone-bad { border-left-color:#dc2626; }
html[data-theme="porkmox-light"] .work-needed-panel.tone-warn { border-left-color:#d97706; }
html[data-theme="porkmox-light"] .work-needed-panel.tone-good { border-left-color:#059669; background:#ecfdf5; }
html[data-theme="porkmox-light"] .work-needed-group { background:#f8fafc; border-color:#e2e8f0; }
html[data-theme="porkmox-light"] .work-needed-group-head { background:#f1f5f9; border-color:#e2e8f0; }
html[data-theme="porkmox-light"] .work-needed-row { background:#ffffff; border-color:#e2e8f0; }
html[data-theme="porkmox-light"] .work-needed-row.tone-bad { border-left-color:#dc2626; }
html[data-theme="porkmox-light"] .work-needed-row.tone-warn { border-left-color:#d97706; }
html[data-theme="porkmox-light"] .work-target-type { background:#f1f5f9; border-color:#cbd5e1; color:#475569; }
html[data-theme="porkmox-light"] .work-target-name { color:#0f172a; }
html[data-theme="porkmox-light"] .work-reason { color:#1e293b; }
html[data-theme="porkmox-light"] .work-reason.kind-error,
html[data-theme="porkmox-light"] .work-reason.kind-offline { color:#b91c1c; }
html[data-theme="porkmox-light"] .work-reason.kind-security,
html[data-theme="porkmox-light"] .work-reason.kind-reboot { color:#b45309; }
html[data-theme="porkmox-light"] .work-needed-count.bad { color:#b91c1c; }
html[data-theme="porkmox-light"] .work-needed-count.warn { color:#b45309; }
html[data-theme="porkmox-light"] .work-needed-count.good { color:#047857; }
html[data-theme="porkmox-light"] .work-needed-summary,
html[data-theme="porkmox-light"] .work-needed-group-title small,
html[data-theme="porkmox-light"] .work-needed-group-meta { color:#475569; }
html[data-theme="classic"] .work-needed-panel { border-radius:4px; background:#30373d; box-shadow:none; }
html[data-theme="classic"] .work-needed-group { border-radius:3px; background:#272d32; }
.filter-preview-list .excluded { display:flex; align-items:center; justify-content:space-between; gap:8px; }
.filter-preview-status.skipped { display:inline-flex; align-items:center; padding:1px 7px; border-radius:4px; border:1px solid var(--line); font-size:.66rem; font-weight:700; letter-spacing:.03em; text-transform:uppercase; color:var(--muted); background:rgba(148,163,184,0.12); flex:0 0 auto; }
.pending-packages { margin-top:12px; padding-top:10px; border-top:1px solid #94a3b81f; }
.pending-packages > span { display:block; color:var(--muted); font-size:.72rem; margin-bottom:6px; }
.pending-packages ul { list-style:none; margin:0; padding:0; display:grid; gap:4px; max-height:180px; overflow:auto; }
.pending-packages li { display:flex; align-items:baseline; justify-content:space-between; gap:10px; font-size:.76rem; padding:4px 7px; border-radius:6px; background:rgba(148,163,184,0.08); }
.pending-packages li code { font-weight:600; color:var(--text); }
.pending-packages li span { color:var(--muted); font-size:.71rem; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
html[data-theme="porkmox-light"] .pending-packages { border-top-color:#e2e8f0; }
html[data-theme="porkmox-light"] .pending-packages li { background:#f1f5f9; }
html[data-theme="porkmox-light"] .pending-packages li code { color:#0f172a; }
html[data-theme="porkmox-light"] .pending-packages li span { color:#475569; }
.node-group.has-attention.tone-warn { border-left:3px solid var(--warn); }
.node-group.has-attention.tone-bad { border-left:3px solid var(--bad); }
.node-attention-summary { display:block; margin-top:4px; font-size:.74rem; line-height:1.35; color:var(--warn); font-weight:600; overflow-wrap:anywhere; }
.node-attention-summary.tone-bad { color:var(--bad); }
.guest-panel-title { display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; }
.guest-panel-summary { font-size:.73rem; font-weight:600; color:var(--muted); }
.job-copy { display:inline-flex; align-items:center; justify-content:center; padding:6px 10px; border-radius:8px; border:1px solid var(--line); background:transparent; color:var(--text); font-size:.78rem; font-weight:600; cursor:pointer; }
.job-copy:hover:not(:disabled), .job-copy:focus-visible { border-color:var(--accent); }
.job-copy.copied { border-color:var(--good); color:var(--good); }
.interactive-terminal-log-buttons { display:inline-flex; align-items:center; gap:8px; flex-wrap:wrap; }
.job-diagnostic { grid-column:1 / -1; display:grid; gap:6px; padding:10px 12px; border-radius:9px; border:1px solid var(--line); background:rgba(148,163,184,0.08); font-size:.8rem; line-height:1.4; }
.job-diagnostic.tone-bad { border-left:3px solid var(--bad); background:rgba(239,68,68,0.08); }
.job-diagnostic.tone-warn { border-left:3px solid var(--warn); background:rgba(245,158,11,0.09); }
.job-diagnostic.tone-info { border-left:3px solid var(--muted); background:rgba(148,163,184,0.08); }
.job-diagnostic-summary strong { margin-right:4px; }
.job-diagnostic.tone-bad .job-diagnostic-summary strong { color:var(--bad); }
.job-diagnostic.tone-warn .job-diagnostic-summary strong { color:var(--warn); }
.job-diagnostic-lines { display:grid; gap:4px; padding:7px 9px; border-radius:6px; background:rgba(2,6,23,0.35); border:1px solid rgba(148,163,184,0.16); overflow-x:auto; }
.job-diagnostic-lines code { font-size:.73rem; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; white-space:pre-wrap; overflow-wrap:anywhere; color:var(--text); }
.job-diagnostic-fix { display:flex; align-items:center; gap:8px; flex-wrap:wrap; color:var(--muted); font-size:.77rem; }
.job-diagnostic-fix strong { color:var(--text); }
.job-diag-repair { margin-left:auto; padding:4px 10px; font-size:.74rem; }
.dashboard-job-fix { margin-top:4px; font-size:.76rem; color:var(--muted); line-height:1.35; }
.dashboard-job-fix strong { color:var(--text); }
html[data-theme="porkmox"] .job-copy { border-color:#f48fb13d; background:#ff8fab12; color:var(--text); }
html[data-theme="porkmox"] .job-copy:hover:not(:disabled), html[data-theme="porkmox"] .job-copy:focus-visible { border-color:#ff8fab; background:#ff8fab24; }
html[data-theme="porkmox-light"] .job-copy { border-color:#cbd5e1; background:#ffffff; color:#0f172a; }
html[data-theme="porkmox-light"] .job-copy:hover:not(:disabled), html[data-theme="porkmox-light"] .job-copy:focus-visible { border-color:#94a3b8; background:#f1f5f9; color:#0f172a; }
html[data-theme="porkmox-light"] .job-copy.copied { border-color:#059669; color:#047857; background:#ecfdf5; }
html[data-theme="porkmox-light"] .job-diagnostic { background:#f8fafc; border-color:#cbd5e1; color:#0f172a; }
html[data-theme="porkmox-light"] .job-diagnostic.tone-bad { background:#fef2f2; border-color:#fecaca; border-left-color:#dc2626; }
html[data-theme="porkmox-light"] .job-diagnostic.tone-warn { background:#fffbeb; border-color:#fde68a; border-left-color:#d97706; }
html[data-theme="porkmox-light"] .job-diagnostic.tone-bad .job-diagnostic-summary strong { color:#b91c1c; }
html[data-theme="porkmox-light"] .job-diagnostic.tone-warn .job-diagnostic-summary strong { color:#b45309; }
html[data-theme="porkmox-light"] .job-diagnostic-lines { background:#f1f5f9; border-color:#cbd5e1; }
html[data-theme="porkmox-light"] .job-diagnostic-lines code { color:#0f172a; }
html[data-theme="porkmox-light"] .job-diagnostic-fix { color:#475569; }
html[data-theme="porkmox-light"] .job-diagnostic-fix strong { color:#0f172a; }
html[data-theme="classic"] .job-diagnostic { border-radius:4px; }
.guest-panel-summary.tone-warn { color:var(--warn); }
.guest-panel-summary.tone-bad { color:var(--bad); }
.guest-panel-summary.tone-good { color:var(--good); }
.target-row.host-row { background:rgba(115,167,255,0.06); }
.target-row.target-row-attention { border-left:3px solid var(--warn); }
.target-row.target-row-attention.tone-bad { border-left:3px solid var(--bad); }
.target-attention-hint { margin-top:3px; font-size:.71rem; line-height:1.3; font-weight:600; color:var(--warn); }
.target-attention-hint.tone-bad { color:var(--bad); }
.external-group .group-summary { display:flex; align-items:center; gap:10px; flex-wrap:wrap; justify-content:flex-end; }
.external-attention-badge { font-size:.74rem; font-weight:700; color:var(--warn); }
.external-attention-badge.tone-bad { color:var(--bad); }
html[data-theme="porkmox-light"] .node-attention-summary,
html[data-theme="porkmox-light"] .guest-panel-summary.tone-warn,
html[data-theme="porkmox-light"] .target-attention-hint,
html[data-theme="porkmox-light"] .external-attention-badge { color:#b45309; }
html[data-theme="porkmox-light"] .node-attention-summary.tone-bad,
html[data-theme="porkmox-light"] .guest-panel-summary.tone-bad,
html[data-theme="porkmox-light"] .target-attention-hint.tone-bad,
html[data-theme="porkmox-light"] .external-attention-badge.tone-bad { color:#b91c1c; }
html[data-theme="porkmox-light"] .guest-panel-summary.tone-good { color:#047857; }
html[data-theme="porkmox-light"] .target-row.host-row { background:#f1f5f9; }
html[data-theme="porkmox-light"] .filter-preview-status.skipped { background:#e2e8f0; border-color:#cbd5e1; color:#475569; }
</style></head>''', 1)

# Present the existing persistent selection model with explicit labels. The
# backend selection payload, Only/Exclude cycling, and direct target actions
# remain unchanged.
PAGE = PAGE.replace(
    "function saveTargetSelection(scope,id,current){const next=current==='only'?'exclude':current==='exclude'?'':'only';",
    "function saveTargetSelection(scope,id,current,desired=null){const next=desired===null?(current==='only'?'exclude':current==='exclude'?'':'only'):desired;",
    1,
)
PAGE = PAGE.replace(
    '    decorateOverviewIcons();\n    bootstrap();',
    '''    decorateOverviewIcons();
    const legacyTargetRow=targetRowWithSelection;
    const legacyNodeGroup=nodeGroup;
    const legacyExternalGroup=externalGroup;
    const legacySelectionControls=selectionControls,legacyPaintTargetSelection=paintTargetSelection;
    const selectionFieldState=new Map();
    const selectionStateLabel=state=>state==='only'?'Only':state==='exclude'?'Exclude':'Default';
    const selectionFieldKey=(scope,id)=>`${scope}:${id}`;
    const setSelectionState=(selection,scope,id,state)=>{if(state)selection[scope][id]=state;else delete selection[scope][id]};
    const ensureSelectionOptions=select=>{if(select.options.length===3)return;const state=select.value;select.replaceChildren();for(const [value,text] of [['','Default'],['only','Only'],['exclude','Exclude']]){const option=document.createElement('option');option.value=value;option.textContent=text;select.appendChild(option)}select.value=state};
    const selectionVariantClass=select=>select.dataset.selectionVariant==='guest'?' guest-selection-state':select.dataset.selectionVariant==='node'?' node-selection-state':'';
    const refreshSelectionFields=()=>document.querySelectorAll('select.target-selection-state').forEach(select=>{ensureSelectionOptions(select);const state=targetSelection[select.dataset.selectionScope]?.[select.dataset.selectionId]||'',unavailable=targetSelectionLoadState!=='ready',pending=selectionFieldState.get(selectionFieldKey(select.dataset.selectionScope,select.dataset.selectionId));select.className=`target-selection-state ${state||'default'}${unavailable?' unavailable':''}${pending?' pending':''}${selectionVariantClass(select)}`;select.value=state;select.disabled=unavailable;select.dataset.pending=String(Boolean(pending));select.setAttribute('aria-busy',String(Boolean(pending)));select.title=pending?'Saving selection…':unavailable?(targetSelectionLoadState==='loading'?'Target selection is loading.':'Target selection is unavailable.'):`${select.dataset.selectionScope==='check'?'Check all':'Update all'}: ${selectionStateLabel(state)}`;select.setAttribute('aria-label',pending?`${select.dataset.selectionScope==='check'?'Check all':'Update all'}: ${selectionStateLabel(state)} (saving)`:unavailable?`${select.dataset.selectionScope} selection unavailable`:`${select.dataset.selectionScope==='check'?'Check all':'Update all'}: ${selectionStateLabel(state)}`)});
    paintTargetSelection=()=>{legacyPaintTargetSelection();refreshSelectionFields()};
    selectionControls=function(t,nodeActions=false){const id=selectionKey(t),variant=nodeActions?'node':'guest',controls=document.createElement('div');controls.className='target-selection-controls global-selection-controls';controls.setAttribute('aria-label',nodeActions?'Global actions for this node':'Global actions for this target');for(const scope of ['check','update']){const state=targetSelection[scope]?.[id]||'',column=document.createElement('span'),label=document.createElement('span'),title=scope==='check'?'Check all':'Update all';column.className='target-selection-column';label.className='target-selection-label';label.textContent=title;label.id=`target-selection-label-${scope}-${encodeURIComponent(id)}`;const field=buildNodeSelectionField(scope,id,state,title,variant);field.setAttribute('aria-labelledby',label.id);column.append(label,field);controls.appendChild(column)}return controls};
    flushTargetSelectionSave=async function(){if(targetSelectionSaveInFlight||!targetSelectionSaveQueued)return;targetSelectionSaveQueued=false;const revision=targetSelectionRevision,payload=copyTargetSelection(targetSelection),batch=[...selectionFieldState.values()].filter(record=>record.revision<=revision);targetSelectionSaveInFlight=true;try{if(targetSelectionEnablePromise)await targetSelectionEnablePromise;const data=await api('/api/target-selection',{method:'POST',body:JSON.stringify({selection:payload})}),saved=copyTargetSelection(data.selection||payload);for(const record of batch){setSelectionState(targetSelectionConfirmed,record.scope,record.id,saved[record.scope]?.[record.id]||'');const current=selectionFieldState.get(selectionFieldKey(record.scope,record.id));if(!current)continue;if(current.revision<=revision)selectionFieldState.delete(selectionFieldKey(record.scope,record.id));else current.previous=saved[record.scope]?.[record.id]||''}targetSelectionConfirmed.enabled=true;paintTargetSelection();loadGlobalActionSelectionPreviews();if(currentStatus?.targets)render(currentStatus)}catch(error){let reverted=false;for(const record of batch){const current=selectionFieldState.get(selectionFieldKey(record.scope,record.id));if(!current||current.revision>revision)continue;setSelectionState(targetSelection,record.scope,record.id,record.previous);selectionFieldState.delete(selectionFieldKey(record.scope,record.id));reverted=true}if(reverted){paintTargetSelection();loadGlobalActionSelectionPreviews();notice('Could not save target selection.',true)}}finally{targetSelectionSaveInFlight=false;if(targetSelectionSaveQueued)flushTargetSelectionSave()}};
    selectionHeader=()=>'';
    const guestTableHeader=()=>'<div class="guest-table-header" role="row"><span role="columnheader">Target</span><span role="columnheader">Status</span><span role="columnheader">Updates</span><span role="columnheader">OS</span><span role="columnheader">Last check</span><span class="header-global-actions" role="columnheader">Global actions<small><span>Check all</span><span>Update all</span></small></span><span role="columnheader">Actions</span></div>';
    const insertGuestTableHeader=container=>{const list=container?.querySelector('.guest-list');if(list&&!list.querySelector('.guest-table-header'))list.insertAdjacentHTML('afterbegin',guestTableHeader())};
    const sortTargetsByAttention=items=>[...items].sort((a,b)=>{const aAttn=targetNeedsAttention(a)?0:1,bAttn=targetNeedsAttention(b)?0:1;if(aAttn!==bAttn)return aAttn-bAttn;if(aAttn===0){const aSev=describeTargetWork(a).severity,bSev=describeTargetWork(b).severity;if(aSev!==bSev)return aSev-bSev}return nodeNameOrder.compare(String(a?.id||''),String(b?.id||''))});
    targetRow=function(t){const row=legacyTargetRow(t),actions=row.querySelector('.row-actions');if(!actions)return row;const updateFields=[...row.children].filter(item=>['Normal','Security','Updates','Reboot'].includes(item.querySelector('.target-label')?.textContent));if(updateFields.length){const updates=document.createElement('div');updates.className='target-field target-updates';row.insertBefore(updates,updateFields[0]);updateFields.forEach(field=>{field.remove();updates.appendChild(field)})}const selection=selectionControls(t),selectionFields=[...selection.querySelectorAll('.target-selection-field')],selectionCells=selectionFields.map((field,index)=>{const cell=document.createElement('div');cell.className=`row-global-actions row-global-selection ${index===0?'row-global-selection-check':'row-global-selection-update'}`;cell.setAttribute('aria-label',index===0?'Check all selection':'Update all selection');cell.appendChild(field);return cell});const directActions=document.createElement('div');directActions.className='row-actions';directActions.append(...actions.querySelectorAll('button'));if(t.type==='host'){row.classList.add('host-row');const idLine=row.querySelector('.target-id');if(idLine)idLine.textContent=`Proxmox node · ${t.transport||'local'}`;const checkBtn=directActions.querySelector('.check'),updBtn=directActions.querySelector('.update');if(checkBtn){const clone=checkBtn.cloneNode(true);clone.addEventListener('click',event=>{event.stopPropagation();nodeAction(t.id,false,t)});checkBtn.replaceWith(clone)}if(updBtn){const clone=updBtn.cloneNode(true);clone.disabled=!updateGate(t).enabled;clone.addEventListener('click',event=>{event.stopPropagation();nodeAction(t.id,true,t)});updBtn.replaceWith(clone)}}if(repairTargetSupported(t)){const fixBtn=document.createElement('button');fixBtn.type='button';fixBtn.className='target-fix';fixBtn.textContent='Fix';fixBtn.title='Run APT/dpkg repair or stale-lock cleanup on this target';fixBtn.disabled=repairTargetBlocked(t);fixBtn.addEventListener('click',event=>{event.stopPropagation();openRepairModal(t)});directActions.appendChild(fixBtn)}if(targetNeedsAttention(t)){const info=describeTargetWork(t);row.classList.add('target-row-attention',`tone-${info.tone}`);const nameBox=row.firstElementChild;if(nameBox){const hint=document.createElement('div');hint.className=`target-attention-hint tone-${info.tone}`;hint.textContent=info.reasons.map(r=>r.label).join(' · ');nameBox.appendChild(hint)}}row.replaceChild(selectionCells[0],actions);row.append(selectionCells[1],directActions);row.addEventListener('click',event=>{if(event.target.closest('.target-selection-field'))event.stopPropagation()});return row};
    nodeGroup=function(node,guests,host){const parts=legacyNodeGroup(node,guests,host),actions=parts.card.querySelector('.group-actions'),controls=actions?.querySelector('.global-selection-controls'),allNodeTargets=[host,...guests].filter(Boolean),attentionTargets=allNodeTargets.filter(targetNeedsAttention),hostAttention=host?targetNeedsAttention(host):false,guestsAttention=guests.filter(targetNeedsAttention),hasSevere=attentionTargets.some(t=>{const info=describeTargetWork(t);return info.hasError||info.offline}),groupUpdates=parts.card.querySelector('.group-updates'),groupInfo=parts.card.querySelector('.group-info'),header=parts.card.querySelector('.group-header');if(groupUpdates){const guestLabel=`${guests.length} guest${guests.length===1?'':'s'}`;groupUpdates.textContent=`${updateSummary(allNodeTargets)} · ${guestLabel}`}if(attentionTargets.length){parts.card.classList.add('has-attention',hasSevere?'tone-bad':'tone-warn');if(guestsAttention.length&&header){let statusBox=header.querySelector('.group-status');if(!statusBox){statusBox=document.createElement('div');statusBox.className='group-status';header.appendChild(statusBox)}const guestTone=guestsAttention.some(t=>{const info=describeTargetWork(t);return info.hasError||info.offline})?'bad':'warn';const guestBadge=document.createElement('span');guestBadge.className=`pill ${guestTone} node-guest-attention-pill`;guestBadge.textContent=`${guestsAttention.length} guest${guestsAttention.length===1?'':'s'} need${guestsAttention.length===1?'s':''} attention`;statusBox.appendChild(guestBadge)}if(groupInfo){const partsList=[];if(hostAttention){const hInfo=describeTargetWork(host);partsList.push(`Host: ${hInfo.reasons.map(r=>r.label).join(', ')}`)}if(guestsAttention.length){const previewNames=guestsAttention.slice(0,3).map(friendlyTarget).join(', ');const more=guestsAttention.length>3?` +${guestsAttention.length-3} more`:'';partsList.push(`Guests (${guestsAttention.length}): ${previewNames}${more}`)}const summary=document.createElement('span');summary.className=`node-attention-summary${hasSevere?' tone-bad':''}`;summary.textContent=`Needs attention (${attentionTargets.length}): ${partsList.join(' · ')}`;groupInfo.appendChild(summary)}}if(parts.panel){const titleEl=parts.panel.querySelector('.guest-panel-title'),listEl=parts.panel.querySelector('.guest-list');if(titleEl){const countTone=attentionTargets.length?(hasSevere?'tone-bad':'tone-warn'):'tone-good';const countLabel=attentionTargets.length?`${attentionTargets.length} system${attentionTargets.length===1?'':'s'} need${attentionTargets.length===1?'s':''} attention`:'All systems healthy';titleEl.innerHTML=`<span>${host?`Systems on ${esc(node)}`:`Guests on ${esc(node)}`}</span><span class="guest-panel-summary ${countTone}">${esc(countLabel)}</span>`}if(listEl){listEl.replaceChildren();insertGuestTableHeader(parts.panel);if(host)listEl.appendChild(targetRow(host));sortTargetsByAttention(guests).forEach(t=>listEl.appendChild(targetRow(t)))}}if(actions&&controls){const group=document.createElement('section');group.className='node-global-actions';group.setAttribute('aria-label','Global actions for this node');group.appendChild(controls);parts.card.insertBefore(group,actions)}if(actions&&host&&repairTargetSupported(host)){const fixBtn=document.createElement('button');fixBtn.type='button';fixBtn.className='node-action node-fix';fixBtn.textContent='Fix';fixBtn.title='Run APT/dpkg repair or stale-lock cleanup on this node';fixBtn.disabled=repairTargetBlocked(host);fixBtn.addEventListener('click',event=>{event.stopPropagation();openRepairModal(host)});actions.appendChild(fixBtn)}if(!host&&actions){const checkBtn=actions.querySelector('.node-check'),updBtn=actions.querySelector('.node-update'),detBtn=actions.querySelector('.node-details');if(checkBtn)checkBtn.hidden=true;if(updBtn)updBtn.hidden=true;if(detBtn)detBtn.hidden=true}return parts};
    externalGroup=function(targets){const sorted=sortTargetsByAttention(targets),group=legacyExternalGroup(sorted),attention=sorted.filter(targetNeedsAttention);insertGuestTableHeader(group);if(attention.length){const severe=attention.some(t=>{const info=describeTargetWork(t);return info.hasError||info.offline}),summary=group.querySelector('.group-summary');if(summary){const badge=document.createElement('span');badge.className=`external-attention-badge${severe?' tone-bad':''}`;badge.textContent=`${attention.length} need${attention.length===1?'s':''} attention`;summary.appendChild(badge)}}return group};
    bootstrap();''',
    1,
)
PAGE = PAGE.replace(
    "    flushTargetSelectionSave=async function(){",
    """    const nativeSelectionControls=selectionControls;
    let selectionMenuDocumentHandlerInstalled=false;
    const selectionMenuOptions=[['','Default'],['only','Only'],['exclude','Exclude']];
    const resetSelectionMenuPosition=menu=>{if(!menu)return;menu.style.position='';menu.style.left='';menu.style.top='';menu.style.visibility=''};
    const closeSelectionMenu= (field,focusTrigger=false)=>{const menu=field?.querySelector('.target-selection-menu'),trigger=field?.querySelector('.target-selection-trigger');if(!field||!menu||!trigger)return;menu.hidden=true;field.classList.remove('open');field.removeAttribute('data-menu-placement');trigger.setAttribute('aria-expanded','false');field.closest('.node-group')?.classList.remove('selection-menu-open');resetSelectionMenuPosition(menu);if(focusTrigger&&trigger.isConnected)trigger.focus()};
    const closeSelectionMenus=focusField=>{document.querySelectorAll('.target-selection-field.open').forEach(field=>closeSelectionMenu(field,field===focusField));};
    const focusSelectionOption=(field,index)=>{const options=[...field.querySelectorAll('[role="option"]')];if(!options.length)return;const next=(index+options.length)%options.length;options[next].focus()};
    const positionSelectionMenu=field=>{const menu=field?.querySelector('.target-selection-menu'),trigger=field?.querySelector('.target-selection-trigger');if(!field||!menu||!trigger||menu.hidden||!field.isConnected||!menu.isConnected||!trigger.isConnected||trigger.disabled){if(field?.classList.contains('open'))closeSelectionMenu(field);return false}const rect=trigger.getBoundingClientRect(),viewportWidth=window.innerWidth||document.documentElement.clientWidth,viewportHeight=window.innerHeight||document.documentElement.clientHeight;if(!rect.width||!rect.height||![rect.left,rect.right,rect.top,rect.bottom].every(Number.isFinite)||viewportWidth<=0||viewportHeight<=0){closeSelectionMenu(field);return false}const padding=8,gap=6;menu.style.position='fixed';menu.style.visibility='hidden';const menuRect=menu.getBoundingClientRect();if(!menuRect.width||!menuRect.height||![menuRect.width,menuRect.height].every(Number.isFinite)){closeSelectionMenu(field);return false}const openUp=rect.bottom+menuRect.height+gap>viewportHeight-padding&&rect.top-menuRect.height-gap>=padding;let left=rect.right-menuRect.width;left=Math.min(Math.max(padding,left),Math.max(padding,viewportWidth-menuRect.width-padding));let top=openUp?rect.top-menuRect.height-gap:rect.bottom+gap;if(!openUp&&top+menuRect.height>viewportHeight-padding)top=Math.max(padding,viewportHeight-menuRect.height-padding);menu.style.left=`${Math.round(left)}px`;menu.style.top=`${Math.round(top)}px`;field.dataset.menuPlacement=openUp?'above':'below';return true};
    const openSelectionMenu=(field,index)=>{closeSelectionMenus();const menu=field?.querySelector('.target-selection-menu'),trigger=field?.querySelector('.target-selection-trigger');if(!field||!menu||!trigger||!field.isConnected||!menu.isConnected||!trigger.isConnected||trigger.disabled)return;field.classList.add('open');field.closest('.node-group')?.classList.add('selection-menu-open');menu.hidden=false;menu.style.visibility='hidden';trigger.setAttribute('aria-expanded','true');if(!positionSelectionMenu(field)){closeSelectionMenu(field);return}menu.style.visibility='';focusSelectionOption(field,index)};
    const chooseSelectionOption=(field,desired)=>{const scope=field.dataset.selectionScope,id=field.dataset.selectionId,current=targetSelection[scope]?.[id]||'';if(desired===current){closeSelectionMenu(field,true);return}const previous=selectionFieldState.get(selectionFieldKey(scope,id))?.previous??current;saveTargetSelection(scope,id,current,desired);const applied=targetSelection[scope]?.[id]||'';if(applied!==desired){paintTargetSelection();return}const record=selectionFieldState.get(selectionFieldKey(scope,id));selectionFieldState.set(selectionFieldKey(scope,id),{scope,id,previous,revision:targetSelectionRevision,sequence:(record?.sequence||0)+1});paintTargetSelection();closeSelectionMenu(field,true)};
    const refreshCustomSelectionFields=()=>document.querySelectorAll('.target-selection-trigger').forEach(trigger=>{const field=trigger.closest('.target-selection-field'),scope=field?.dataset.selectionScope,id=field?.dataset.selectionId;if(!field||!scope||!id)return;const state=targetSelection[scope]?.[id]||'',unavailable=targetSelectionLoadState!=='ready',pending=selectionFieldState.get(selectionFieldKey(scope,id)),open=field.classList.contains('open'),value=trigger.querySelector('.target-selection-value'),menu=field.querySelector('.target-selection-menu');trigger.className=`target-selection-trigger target-selection-state ${state||'default'}${unavailable?' unavailable':''}${pending?' pending':''}${selectionVariantClass(trigger)}`;trigger.disabled=unavailable;trigger.dataset.pending=String(Boolean(pending));trigger.setAttribute('aria-busy',String(Boolean(pending)));trigger.setAttribute('aria-expanded',String(open&&!unavailable));trigger.title=pending?'Saving selection…':unavailable?(targetSelectionLoadState==='loading'?'Target selection is loading.':'Target selection is unavailable.'):`${scope==='check'?'Check all':'Update all'}: ${selectionStateLabel(state)}`;trigger.setAttribute('aria-label',pending?`${scope==='check'?'Check all':'Update all'}: ${selectionStateLabel(state)} (saving)`:unavailable?`${scope} selection unavailable`:`${scope==='check'?'Check all':'Update all'}: ${selectionStateLabel(state)}`);if(value)value.textContent=selectionStateLabel(state);if(menu){menu.hidden=unavailable||!open;menu.querySelectorAll('[role="option"]').forEach(option=>{const selected=option.dataset.selectionValue===state;option.setAttribute('aria-selected',String(selected));option.className=`target-selection-option ${option.dataset.selectionValue||'default'}`})}});
    const buildNodeSelectionField=(scope,id,state,title,variant='node')=>{const field=document.createElement('div'),inputId=`target-selection-${scope}-${encodeURIComponent(id)}`,trigger=document.createElement('button'),value=document.createElement('span'),chevron=document.createElement('span'),menu=document.createElement('div');field.className='target-selection-field';field.dataset.selectionVariant=variant;field.dataset.selectionScope=scope;field.dataset.selectionId=id;trigger.type='button';trigger.id=inputId;trigger.dataset.selectionVariant=variant;trigger.dataset.selectionScope=scope;trigger.dataset.selectionId=id;trigger.className=`target-selection-trigger target-selection-state ${state||'default'}${targetSelectionLoadState!=='ready'?' unavailable':''}${selectionVariantClass(trigger)}`;trigger.setAttribute('aria-haspopup','listbox');trigger.setAttribute('aria-expanded','false');trigger.setAttribute('aria-controls',`${inputId}-menu`);trigger.setAttribute('aria-label',`${title}: ${selectionStateLabel(state)}`);trigger.title=`${title}: ${selectionStateLabel(state)}`;value.className='target-selection-value';value.textContent=selectionStateLabel(state);chevron.className='target-selection-chevron';chevron.setAttribute('aria-hidden','true');trigger.append(value,chevron);menu.id=`${inputId}-menu`;menu.className='target-selection-menu';menu.hidden=true;menu.setAttribute('role','listbox');menu.setAttribute('aria-label',title);selectionMenuOptions.forEach(([optionValue,optionText],index)=>{const option=document.createElement('button');option.type='button';option.className=`target-selection-option ${optionValue||'default'}`;option.dataset.selectionValue=optionValue;option.dataset.selectionIndex=String(index);option.setAttribute('role','option');option.setAttribute('aria-selected',String(optionValue===state));option.tabIndex=-1;option.textContent=optionText;option.onclick=event=>{event.preventDefault();event.stopPropagation();chooseSelectionOption(field,optionValue)};option.onkeydown=event=>{if(event.key==='ArrowDown'||event.key==='ArrowUp'){event.preventDefault();focusSelectionOption(field,index+(event.key==='ArrowDown'?1:-1))}else if(event.key==='Home'||event.key==='End'){event.preventDefault();focusSelectionOption(field,event.key==='Home'?0:selectionMenuOptions.length-1)}else if(event.key==='Enter'||event.key===' '){event.preventDefault();chooseSelectionOption(field,optionValue)}else if(event.key==='Escape'){event.preventDefault();closeSelectionMenu(field,true)}};menu.appendChild(option)});trigger.onclick=event=>{event.preventDefault();event.stopPropagation();const currentIndex=selectionMenuOptions.findIndex(([optionValue])=>optionValue===((targetSelection[scope]?.[id])||''));if(field.classList.contains('open'))closeSelectionMenu(field,true);else openSelectionMenu(field,currentIndex<0?0:currentIndex)};trigger.onkeydown=event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();if(field.classList.contains('open'))closeSelectionMenu(field,true);else openSelectionMenu(field,selectionMenuOptions.findIndex(([optionValue])=>optionValue===((targetSelection[scope]?.[id])||'')))}else if(event.key==='ArrowDown'||event.key==='ArrowUp'){event.preventDefault();openSelectionMenu(field,selectionMenuOptions.findIndex(([optionValue])=>optionValue===((targetSelection[scope]?.[id])||''))+(event.key==='ArrowDown'?1:-1))}else if(event.key==='Escape'&&field.classList.contains('open')){event.preventDefault();closeSelectionMenu(field,true)}};field.append(trigger,menu);return field};
    const repositionOpenSelectionMenus=()=>document.querySelectorAll('.target-selection-field.open').forEach(positionSelectionMenu);
    const cleanupSelectionMenus=mutations=>mutations.forEach(mutation=>{mutation.removedNodes.forEach(node=>{if(node.nodeType!==1)return;const fields=[];if(node.matches?.('.target-selection-field.open'))fields.push(node);node.querySelectorAll?.('.target-selection-field.open').forEach(field=>fields.push(field));fields.forEach(field=>closeSelectionMenu(field))});});
    if(!selectionMenuDocumentHandlerInstalled){document.addEventListener('click',event=>{if(!event.target.closest('.target-selection-field'))closeSelectionMenus()});window.addEventListener('resize',repositionOpenSelectionMenus);window.addEventListener('scroll',repositionOpenSelectionMenus,true);if(document.body)new MutationObserver(cleanupSelectionMenus).observe(document.body,{childList:true,subtree:true});selectionMenuDocumentHandlerInstalled=true}
    selectionControls=function(t,nodeActions=false){const id=selectionKey(t),variant=nodeActions?'node':'guest',controls=document.createElement('div');controls.className='target-selection-controls global-selection-controls';controls.setAttribute('aria-label',nodeActions?'Global actions for this node':'Global actions for this target');for(const scope of ['check','update']){const state=targetSelection[scope]?.[id]||'',column=document.createElement('span'),label=document.createElement('span'),title=scope==='check'?'Check all':'Update all';column.className='target-selection-column';label.className='target-selection-label';label.textContent=title;label.id=`target-selection-label-${scope}-${encodeURIComponent(id)}`;const field=buildNodeSelectionField(scope,id,state,title,variant);field.setAttribute('aria-labelledby',label.id);column.append(label,field);controls.appendChild(column)}return controls};
    paintTargetSelection=()=>{refreshSelectionFields();refreshCustomSelectionFields();updateTargetSelectionIndicator()};
    """ + "    flushTargetSelectionSave=async function(){",
    1,
)

ARCANE_STYLES = """<style>
.docker-badge{display:inline-flex;align-items:center;gap:5px;margin-top:5px;margin-right:6px;padding:2px 8px;border-radius:999px;border:1px solid #38bdf866;background:#0ea5e91a;color:#7dd3fc;font-size:.69rem;font-weight:600;line-height:1.35;text-decoration:none;width:max-content;max-width:100%;transition:background .15s,border-color .15s}
.docker-badge:hover,.docker-badge:focus-visible{background:#0ea5e933;border-color:#38bdf8;text-decoration:none}
.docker-badge.tone-warn{border-color:#f59e0b88;background:#f59e0b1f;color:#fcd34d}
.docker-badge.tone-bad{border-color:#f43f5e88;background:#f43f5e24;color:#fda4af}
.docker-badge.tone-good{border-color:#10b98177;background:#10b9811a;color:#6ee7b7}
.docker-badge.tone-neutral{border-color:var(--line);background:rgba(148,163,184,.12);color:var(--muted)}
.docker-node-badge{display:inline-flex;align-items:center;gap:4px;margin-left:6px;padding:2px 8px;border-radius:999px;font-size:.68rem;font-weight:600;border:1px solid #38bdf866;background:#0ea5e918;color:#7dd3fc}
.docker-node-badge.tone-warn{border-color:#f59e0b88;background:#f59e0b1f;color:#fcd34d}
.docker-node-badge.tone-bad{border-color:#f43f5e88;background:#f43f5e24;color:#fda4af}
.arcane-detail-section{margin-top:14px;padding:12px 14px;border:1px solid var(--line);border-radius:10px;background:rgba(14,165,233,.06)}
.arcane-detail-header{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}
.arcane-detail-header h4{margin:0}
.arcane-detail-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.arcane-cve-pills{display:flex;gap:6px;flex-wrap:wrap;margin-top:2px}
.arcane-cve-pill{display:inline-flex;align-items:center;padding:1px 7px;border-radius:999px;font-size:.68rem;font-weight:700;border:1px solid var(--line)}
.arcane-cve-pill.crit{border-color:#f43f5e99;background:#f43f5e26;color:#fda4af}
.arcane-cve-pill.high{border-color:#f9731699;background:#f9731624;color:#fdba74}
.arcane-cve-pill.med{border-color:#eab30888;background:#eab30820;color:#fde047}
.arcane-cve-pill.low{border-color:#38bdf877;background:#38bdf81c;color:#7dd3fc}
.arcane-cve-pill.none{border-color:#10b98177;background:#10b9811a;color:#6ee7b7}
.arcane-grid-fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-bottom:12px}
.arcane-url-grid{display:grid;grid-template-columns:minmax(220px,1.6fr) minmax(130px,.75fr) minmax(220px,1.4fr);gap:10px;margin-bottom:12px}
.arcane-url-hint{display:block;margin-top:4px;font-size:.72rem;color:var(--muted)}
#arcane-form label.inline-check{display:flex;flex-direction:row;align-items:center;gap:8px;cursor:pointer;margin:0}
#arcane-form label.inline-check input[type="checkbox"]{width:auto;min-height:auto;margin:0;flex:0 0 auto}
.arcane-error-banner{padding:10px 12px;border:1px solid #f43f5e88;border-radius:8px;background:#f43f5e16;color:#fda4af;font-size:.82rem}
.arcane-key-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:4px;font-size:.74rem;color:var(--muted)}
.arcane-mapping-list{display:flex;flex-direction:column;gap:8px;margin:10px 0}
.arcane-mapping-row{display:grid;grid-template-columns:minmax(130px,1fr) minmax(180px,1.4fr) auto auto auto;gap:8px;align-items:center;padding:8px;border:1px solid var(--line);border-radius:8px;background:rgba(148,163,184,.05)}
.arcane-mapping-row label.inline-check{display:inline-flex;align-items:center;gap:5px;font-size:.74rem;white-space:nowrap;margin:0}
.arcane-suggestions{margin:10px 0;padding:10px 12px;border:1px solid #38bdf866;border-radius:8px;background:#0ea5e912;font-size:.76rem}
.arcane-suggestions ul{margin:6px 0 8px 18px;padding:0}
.arcane-perms-box{margin-top:12px;font-size:.75rem;color:var(--muted)}
.arcane-perms-box summary{cursor:pointer;font-weight:600;color:var(--text)}
.arcane-perms-box code{font-size:.7rem;word-break:break-word}
.arcane-page-grid{display:grid;grid-template-columns:minmax(0,1fr);gap:16px;align-items:start}
.arcane-page-title-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.arcane-page-title-row h2{margin:0}
.arcane-header-controls{display:flex;align-items:center;justify-content:flex-end;gap:8px;flex-wrap:wrap;flex:0 0 auto}
.arcane-header-controls button{white-space:nowrap}
.arcane-mapping-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:8px}
#arcane-kpis{margin:10px 0 0;padding:0;border:0;background:transparent;box-shadow:none}
.arcane-toolbar{display:flex;flex-direction:column;gap:10px;margin-top:14px;padding-top:14px;border-top:1px solid var(--line)}
.arcane-toolbar-row{display:flex;align-items:center;justify-content:space-between;gap:10px 16px;flex-wrap:wrap}
.arcane-filter-group{display:flex;align-items:center;gap:8px;flex-wrap:wrap;flex:1 1 320px;min-width:0}
.arcane-filter-group input[type="search"]{flex:1 1 220px;min-width:180px;margin:0}
.arcane-filter-group select{width:auto;min-width:165px;margin:0}
.arcane-select-group{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.arcane-selection-summary{font-size:.78rem;color:var(--muted);font-weight:600;margin-right:4px;white-space:nowrap}
.arcane-bulk-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;flex:1 1 auto}
.arcane-bulk-danger{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-left:auto}
.arcane-agents-list{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:14px;margin-top:10px;align-items:stretch}
.arcane-agent-card{padding:14px 15px;border:1px solid var(--line);border-radius:10px;background:rgba(148,163,184,.05);display:flex;flex-direction:column;gap:10px;min-width:0;transition:border-color .15s,background .15s,box-shadow .15s}
.arcane-agent-card.selected{border-color:#38bdf8;background:rgba(14,165,233,.11);box-shadow:0 0 0 1px rgba(56,189,248,.35)}
.arcane-agent-card.offline{opacity:.88;border-style:dashed}
.arcane-agent-card-head{display:flex;flex-direction:column;gap:6px;min-width:0}
.arcane-agent-card-top{display:flex;align-items:center;justify-content:space-between;gap:10px;min-width:0}
.arcane-agent-check{display:flex;align-items:center;gap:9px;cursor:pointer;min-width:0;flex:1 1 auto;margin:0}
.arcane-agent-check input[type="checkbox"]{width:16px;height:16px;min-height:16px;margin:0;flex:0 0 auto;cursor:pointer}
.arcane-agent-name{font-size:.96rem;font-weight:700;line-height:1.3;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.arcane-agent-status{flex:0 0 auto;white-space:nowrap}
.arcane-agent-meta{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding-left:25px;min-width:0}
.arcane-pve-chip{display:inline-flex;align-items:center;max-width:100%;padding:2px 8px;border-radius:999px;font-size:.71rem;font-weight:600;color:var(--text);background:rgba(148,163,184,.14);border:1px solid rgba(148,163,184,.28);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.arcane-id-chip{display:inline-flex;align-items:center;max-width:100%;padding:2px 7px;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:.7rem;color:var(--muted);background:rgba(15,23,42,.24);border:1px solid rgba(148,163,184,.18);cursor:pointer;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.arcane-id-chip:hover{color:var(--text);border-color:var(--accent)}
.arcane-agent-stats{display:grid;grid-template-columns:minmax(74px,auto) minmax(82px,auto) minmax(0,1fr);gap:10px 14px;align-items:start;padding:9px 11px;border-radius:8px;background:rgba(15,23,42,.22);border:1px solid rgba(148,163,184,.12)}
.arcane-stat-cell{display:flex;flex-direction:column;gap:3px;min-width:0}
.arcane-stat-cell span{font-size:.65rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);white-space:nowrap}
.arcane-stat-cell strong{font-size:.88rem;white-space:nowrap}
.arcane-stat-cell strong.tone-warn{color:#fcd34d}
.arcane-stat-cell strong.tone-bad{color:#fda4af}
.arcane-stat-cell strong.tone-good{color:#6ee7b7}
.arcane-agent-last-job{font-size:.73rem;color:var(--muted);display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.arcane-agent-card-actions{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-top:auto;padding-top:2px}
.arcane-agent-card-actions button{padding:5px 9px;font-size:.74rem;white-space:nowrap}
.arcane-agent-card-actions .job-download{padding:5px 9px;font-size:.74rem;white-space:nowrap}
.arcane-agent-containers{margin-top:4px;padding:9px 10px;border-radius:8px;border:1px solid var(--line);background:rgba(15,23,42,.28);font-size:.75rem}
.arcane-agent-containers[hidden]{display:none}
.arcane-container-row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:5px 0;border-bottom:1px solid rgba(148,163,184,.12);min-width:0}
.arcane-container-row:last-child{border-bottom:0}
.arcane-container-info{min-width:0;flex:1 1 auto}
.arcane-container-name{display:block;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.arcane-container-img{display:block;font-size:.69rem;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.arcane-container-row .pill{flex:0 0 auto;white-space:nowrap}
.arcane-card-controls{display:flex;align-items:center;gap:8px}
#arcane-jobs .job-result-summary{margin-top:6px;font-size:.76rem;color:var(--muted)}
.arcane-add-dialog{width:min(680px,95vw);max-height:90vh;overflow:auto}
.arcane-modal-header{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin-bottom:12px}
.arcane-modal-header h3{margin:0}
.arcane-modal-tabs{display:flex;gap:8px;margin-bottom:14px;border-bottom:1px solid var(--line);padding-bottom:10px;flex-wrap:wrap}
.arcane-tab-btn{padding:7px 12px;font-size:.8rem;border-radius:8px}
.arcane-tab-btn.active{border-color:#38bdf8;background:rgba(14,165,233,.18);color:var(--text);font-weight:700}
.arcane-enroll-checks{display:flex;flex-direction:column;gap:8px;margin:10px 0}
.arcane-enroll-checks label.inline-check{display:flex;flex-direction:row;align-items:center;gap:8px;cursor:pointer;margin:0;font-size:.82rem}
.arcane-enroll-checks label.inline-check input[type="checkbox"]{width:auto;min-height:auto;margin:0;flex:0 0 auto}
.arcane-snippet-box{margin-top:12px;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:rgba(15,23,42,.35)}
.arcane-snippet-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;font-size:.78rem;font-weight:600}
.arcane-snippet-pre{margin:0;padding:8px 10px;border-radius:6px;background:rgba(2,6,23,.55);border:1px solid rgba(148,163,184,.18);font-size:.73rem;line-height:1.45;overflow-x:auto;white-space:pre-wrap;word-break:break-all;max-height:200px}
html[data-theme="porkmox-light"] .docker-badge{background:#e0f2fe;border-color:#0284c766;color:#0369a1}
html[data-theme="porkmox-light"] .docker-badge.tone-good{background:#d1fae5;border-color:#05966966;color:#047857}
html[data-theme="porkmox-light"] .docker-badge.tone-warn{background:#fef3c7;border-color:#d9770688;color:#b45309}
html[data-theme="porkmox-light"] .docker-badge.tone-bad{background:#ffe4e6;border-color:#e11d4888;color:#be123c}
html[data-theme="porkmox-light"] .docker-node-badge{background:#e0f2fe;border-color:#0284c766;color:#0369a1}
html[data-theme="porkmox-light"] .docker-node-badge.tone-warn{background:#fef3c7;border-color:#d9770688;color:#b45309}
html[data-theme="porkmox-light"] .docker-node-badge.tone-bad{background:#ffe4e6;border-color:#e11d4888;color:#be123c}
html[data-theme="porkmox-light"] .arcane-detail-section{background:#f0f9ff;border-color:#bae6fd}
html[data-theme="porkmox-light"] .arcane-error-banner{background:#ffe4e6;border-color:#e11d4877;color:#be123c}
html[data-theme="porkmox-light"] .arcane-cve-pill.crit{background:#ffe4e6;border-color:#e11d4877;color:#be123c}
html[data-theme="porkmox-light"] .arcane-cve-pill.high{background:#ffedd5;border-color:#ea580c77;color:#c2410c}
html[data-theme="porkmox-light"] .arcane-cve-pill.med{background:#fef9c3;border-color:#ca8a0477;color:#a16207}
html[data-theme="porkmox-light"] .arcane-cve-pill.low{background:#e0f2fe;border-color:#0284c766;color:#0369a1}
html[data-theme="porkmox-light"] .arcane-cve-pill.none{background:#d1fae5;border-color:#05966966;color:#047857}
html[data-theme="porkmox-light"] .arcane-mapping-row,html[data-theme="porkmox-light"] .arcane-agent-card{background:#f8fafc;border-color:#cbd5e1}
html[data-theme="porkmox-light"] .arcane-agent-card.selected{background:#e0f2fe;border-color:#0284c7;box-shadow:0 0 0 1px rgba(2,132,199,.3)}
html[data-theme="porkmox-light"] .arcane-agent-stats,html[data-theme="porkmox-light"] .arcane-agent-containers,html[data-theme="porkmox-light"] .arcane-snippet-box{background:#ffffff;border-color:#e2e8f0}
html[data-theme="porkmox-light"] .arcane-pve-chip{background:#e2e8f0;border-color:#cbd5e1;color:#1e293b}
html[data-theme="porkmox-light"] .arcane-id-chip{background:#f1f5f9;border-color:#cbd5e1;color:#475569}
html[data-theme="porkmox-light"] .arcane-snippet-pre{background:#f8fafc;border-color:#cbd5e1;color:#0f172a}
html[data-theme="porkmox-light"] .arcane-stat-cell strong.tone-warn{color:#b45309}
html[data-theme="porkmox-light"] .arcane-stat-cell strong.tone-bad{color:#be123c}
html[data-theme="porkmox-light"] .arcane-stat-cell strong.tone-good{color:#047857}
html[data-theme="classic"] .docker-badge,html[data-theme="classic"] .arcane-detail-section,html[data-theme="classic"] .arcane-mapping-row,html[data-theme="classic"] .arcane-agent-card,html[data-theme="classic"] .arcane-agent-stats,html[data-theme="classic"] .arcane-agent-containers,html[data-theme="classic"] .arcane-snippet-box,html[data-theme="classic"] .arcane-snippet-pre,html[data-theme="classic"] .arcane-pve-chip,html[data-theme="classic"] .arcane-id-chip{border-radius:0}
@media(max-width:720px){.arcane-mapping-row,.arcane-url-grid{grid-template-columns:1fr}.arcane-agents-list{grid-template-columns:1fr}.arcane-bulk-danger{margin-left:0}.arcane-agent-meta{padding-left:0}}
</style></head>"""

ARCANE_SETTINGS_CARD_HTML = (
    '<section class="management-panel" id="arcane-settings-card">'
    '<div class="section-title"><div><h2>Arcane (Docker)</h2>'
    '<span class="hint">Configure Arcane Manager URL, API key, target mappings, and Trivy CVE gate.</span>'
    '</div><div class="arcane-card-controls">'
    '<span id="arcane-settings-card-pill" class="pill neutral">Disabled</span>'
    '<button id="arcane-settings-open" type="button">Open Arcane</button>'
    '</div></div></section>'
)

ARCANE_PAGE_HTML = (
    '<section id="arcane-page" class="page-section" hidden>'
    '<div class="section-title"><div>'
    '<div class="arcane-page-title-row"><h2>Arcane Docker Dashboard</h2><span id="arcane-header-pill" class="pill neutral">Disabled</span></div>'
    '<span class="hint">Check, update, scan, patch, and onboard Docker containers across all Arcane agents directly from PorkMox.</span>'
    '</div><div class="arcane-header-controls">'
    '<button type="button" class="primary" id="arcane-add-agent-btn" data-arcane-open-add>+ Add Container / Agent</button>'
    '<button type="button" id="arcane-toggle-settings">Connection &amp; Settings</button>'
    '<button type="button" id="arcane-refresh-summary">Refresh Docker status</button>'
    '</div></div>'
    '<section class="arcane-page-grid">'
    '<section class="management-panel" id="arcane-panel">'
    '<div class="section-title"><div><h2>Connection &amp; Security Policy</h2>'
    '<span class="hint">Stored in root-only <code>/etc/ultimate-updater/arcane.conf</code> (mode 0600). Disabled until enabled below.</span>'
    '</div><span id="arcane-status-pill" class="pill neutral">Disabled</span></div>'
    '<form id="arcane-form" class="management-form open">'
    '<div class="arcane-grid-fields">'
    '<label class="inline-check"><input type="checkbox" id="arcane-enabled" name="enabled"> Enable Arcane integration (<code>USE_ARCANE</code>)</label>'
    '<label class="inline-check"><input type="checkbox" id="arcane-verify-tls" name="verify_tls" checked> Verify Arcane Manager TLS certificate (uncheck for self-signed LAN certs)</label>'
    '</div>'
    '<div class="arcane-url-grid">'
    '<label>Arcane Manager URL<input id="arcane-url" name="url" type="url" placeholder="http://192.168.1.124 or https://arcane.example.com" autocomplete="off"><span id="arcane-effective-url" class="arcane-url-hint"></span></label>'
    '<label>Port (optional)<input id="arcane-port" name="port" type="number" min="1" max="65535" step="1" inputmode="numeric" placeholder="e.g. 3552" autocomplete="off"><span class="arcane-url-hint">Direct Arcane container uses http:// + port 3552.</span></label>'
    '<label>Scoped API Key (<code>X-API-Key</code>)<input id="arcane-api-key" name="api_key" type="password" placeholder="arc_... (leave blank to keep saved key)" autocomplete="new-password">'
    '<div class="arcane-key-row"><span id="arcane-key-state">No key saved</span><label class="inline-check" id="arcane-clear-key-wrap" hidden><input type="checkbox" id="arcane-clear-key"> Clear saved key</label></div></label>'
    '</div>'
    '<div class="arcane-grid-fields">'
    '<label>CVE Security Gate (<code>ARCANE_BLOCK_ON</code>)<select id="arcane-block-on" name="block_on"><option value="none">None (disabled)</option><option value="critical">Critical CVEs only</option><option value="high">High &amp; Critical CVEs</option></select></label>'
    '<label>Security Gate Mode (<code>ARCANE_BLOCK_MODE</code>)<select id="arcane-block-mode" name="block_mode"><option value="warn">Warn only (complete with warnings)</option><option value="enforce">Enforce (skip redeploy &amp; keep running container)</option></select></label>'
    '</div>'
    '<div class="arcane-grid-fields">'
    '<label class="inline-check"><input type="checkbox" id="arcane-update-with-guest" name="update_with_guest"> Default: update Docker after guest OS updates</label>'
    '<label class="inline-check"><input type="checkbox" id="arcane-project-backup" name="project_backup"> Default: create Arcane project backup before update</label>'
    '</div>'
    '<div class="settings-group"><h3>Optional Target ↔ Arcane Agent Mappings</h3>'
    '<p class="hint">All Arcane agents appear automatically on the dashboard below. Map Proxmox VMIDs here if you also want Docker badges on the main Overview page and coordinated OS + Docker snapshots.</p>'
    '<div id="arcane-suggestions" class="arcane-suggestions" hidden></div>'
    '<div id="arcane-mappings-list" class="arcane-mapping-list"></div>'
    '<div class="arcane-mapping-actions"><button type="button" id="arcane-add-mapping">+ Add mapping</button><button type="button" class="primary" id="arcane-mapping-add-agent-btn" data-arcane-open-add>+ Add Container / Agent</button></div></div>'
    '<div class="form-actions"><button type="button" id="arcane-test-btn">Test &amp; Discover Agents</button><button type="submit" class="primary" id="arcane-save-btn">Save Arcane settings</button></div>'
    '</form>'
    '<div id="arcane-message" class="management-message" role="status"></div>'
    '<details class="arcane-perms-box"><summary>Recommended Arcane role permissions for the "porkmox" user</summary>'
    '<p><strong>Phase 1 (read-only):</strong> <code>agents:read, containers:list, containers:read, projects:read, images:read, updater:read, vulnerabilities:read</code></p>'
    '<p><strong>Phase 2 (updates &amp; backups):</strong> <code>containers:update, containers:redeploy, images:pull, projects:deploy, projects:backup, updater:run</code></p>'
    '<p><strong>Phase 3 (Trivy scan &amp; Copacetic patch):</strong> <code>vulnerabilities:read, vulnerabilities:scan, vulnerabilities:patch</code></p>'
    '<p><strong>Phase 4 (agent enrollment &amp; cleanup):</strong> <code>agents:create, agents:delete, enrollment-tokens:create</code> (or paste a single-use token manually)</p>'
    '</details></section>'
    '<section class="overview-actions-card" id="arcane-overview-card">'
    '<h2>Docker fleet overview</h2>'
    '<section class="summary dashboard-kpis" id="arcane-kpis">'
    '<div class="metric"><strong id="arcane-kpi-agents">–</strong><span>Arcane agents</span></div>'
    '<div class="metric"><strong id="arcane-kpi-online">–</strong><span>online</span></div>'
    '<div class="metric"><strong id="arcane-kpi-containers">–</strong><span>containers up</span></div>'
    '<div class="metric"><strong id="arcane-kpi-updates">–</strong><span>image updates</span></div>'
    '<div class="metric"><strong id="arcane-kpi-cves">–</strong><span>crit / high CVEs</span></div>'
    '<div class="metric"><strong id="arcane-kpi-attention">–</strong><span>needs attention</span></div>'
    '</section>'
    '<div class="arcane-toolbar" id="arcane-actions-bar">'
    '<div class="arcane-toolbar-row">'
    '<div class="arcane-filter-group">'
    '<input type="search" id="arcane-filter-search" placeholder="Filter agents by name, host, container, or ID…" aria-label="Filter Arcane agents">'
    '<select id="arcane-filter-status" aria-label="Filter Arcane agents by status">'
    '<option value="all">All agents</option>'
    '<option value="attention">Needs attention</option>'
    '<option value="updates">Updates available</option>'
    '<option value="cves">Open CVEs</option>'
    '<option value="online">Online only</option>'
    '<option value="offline">Offline / Pending</option>'
    '<option value="mapped">Mapped to Proxmox</option>'
    '</select>'
    '</div>'
    '<div class="arcane-select-group">'
    '<span id="arcane-selection-summary" class="arcane-selection-summary">0 agents</span>'
    '<button type="button" id="arcane-select-online">Select online</button>'
    '<button type="button" id="arcane-select-all">Select all</button>'
    '<button type="button" id="arcane-select-attention">Select attention</button>'
    '<button type="button" id="arcane-select-clear">Clear</button>'
    '</div>'
    '</div>'
    '<div class="arcane-toolbar-row">'
    '<div class="arcane-bulk-actions">'
    '<button type="button" id="arcane-bulk-check">Check updates</button>'
    '<button type="button" class="primary" id="arcane-bulk-update">Update containers</button>'
    '<button type="button" id="arcane-bulk-scan">Scan CVEs</button>'
    '<button type="button" id="arcane-bulk-patch">Patch CVEs</button>'
    '</div>'
    '<div class="arcane-bulk-danger">'
    '<button type="button" id="arcane-bulk-remove" class="danger" disabled title="Select one or more remote agents to remove">Remove agent</button>'
    '</div>'
    '</div>'
    '</div>'
    '</section>'
    '<section class="management-panel" id="arcane-agents-overview">'
    '<div class="section-title"><div><h2 id="arcane-agents-heading">Arcane Agents</h2>'
    '<span class="hint">Select one or more agents for bulk actions, or run check, update, scan, patch, and remove directly per agent.</span>'
    '</div><button type="button" class="primary" id="arcane-agents-add-btn" data-arcane-open-add>+ Add Container / Agent</button></div>'
    '<div id="arcane-agents-list" class="arcane-agents-list"><p class="empty">Enable Arcane and save your Manager URL &amp; API key to load your Docker agents.</p></div>'
    '</section>'
    '<section id="arcane-jobs" class="jobs">'
    '<div class="section-title"><h2>Arcane Jobs</h2><span class="job-summary">Live Docker check, update, scan &amp; patch jobs</span></div>'
    '<div class="empty job-empty">No active or recent Arcane jobs.</div>'
    '</section>'
    '</section></section>'
)

ARCANE_JS = """
    let arcaneSummary={enabled:false,configured:false,agents:[],targets:{},totals:{}};
    let arcaneConfigCache=null;
    let arcaneLastSuggestions=[];
    let arcaneSelectedIds=new Set();
    let arcaneExpandedContainers=new Set();
    let arcaneSettingsOpen=null;
    let arcaneJobs=[];
    let arcaneJobsExpanded=true;
    let arcaneJobsUserCollapsed=false;
    let arcaneOpenJobLogId=null;
    let arcaneJobLogAutoFollow=true;
    let arcaneJobLogScrollTop=0;
    let arcaneJobPollTimer=null;
    let arcaneHadRunningJob=false;
    const safeArcaneHref=url=>typeof url==='string'&&/^https?:\\/\\//i.test(url)?url:'';
    const arcaneTargetInfo=t=>{if(!t)return null;const id=String(t.id||'');const live=arcaneSummary?.enabled&&arcaneSummary.targets?arcaneSummary.targets[id]:null;if(live)return live;if(t.docker&&typeof t.docker==='object')return t.docker;return null};
    const isArcaneJobActive=j=>Boolean(j&&['running','cancelling','starting','queued'].includes(String(j.state||'').toLowerCase()));
    const formatArcaneBadge=info=>{if(!info)return null;const status=String(info.status||'unknown').toLowerCase(),upd=Number(info.updates_available||0),cves=info.cve_counts||{},crit=Number(cves.critical||info.critical_cves||0),high=Number(cves.high||info.high_cves||0),running=Number(info.containers_running||0),total=Number(info.containers_total||0);let text='Docker',tone='neutral';if(status==='offline'){text='Docker · Offline';tone='bad'}else if(crit>0){text=`Docker · ${crit} Critical CVE${crit===1?'':'s'}`;tone='bad'}else if(upd>0){text=`Docker · ${upd} update${upd===1?'':'s'}`;tone='warn'}else if(high>0){text=`Docker · ${high} High CVE${high===1?'':'s'}`;tone='warn'}else if(total>0){text=`Docker · ${running}/${total} up`;tone='good'}else{text=`Docker · ${status==='online'?'Online':status}`;tone=status==='online'?'good':'neutral'}return{text,tone,href:safeArcaneHref(info.deep_link||'')}};
    function updateArcaneEffectiveUrlPreview(){const hint=document.getElementById('arcane-effective-url');if(!hint)return;const rawUrl=(document.getElementById('arcane-url')?.value||'').trim(),rawPort=(document.getElementById('arcane-port')?.value||'').trim();if(!rawUrl){hint.textContent='';return}try{const parsed=new URL(rawUrl);if(rawPort){const p=Number(rawPort);if(Number.isInteger(p)&&p>=1&&p<=65535)parsed.port=String(p)}const defaultPort=parsed.protocol==='https:'?'443':'80';const shownPort=parsed.port||`${defaultPort} (default ${parsed.protocol==='https:'?'HTTPS':'HTTP'})`;const cleanPath=parsed.pathname.replace(/\\/+$/,'');hint.textContent=`Will connect to: ${parsed.protocol}//${parsed.hostname}:${shownPort}${cleanPath}`}catch(_err){hint.textContent=''}}
    function syncArcaneSettingsVisibility(){const panel=document.getElementById('arcane-panel'),btn=document.getElementById('arcane-toggle-settings');if(!panel)return;const ready=Boolean((arcaneSummary?.enabled||arcaneConfigCache?.enabled)&&(arcaneSummary?.configured||arcaneConfigCache?.configured)&&!arcaneSummary?.error);const open=arcaneSettingsOpen===null?!ready:Boolean(arcaneSettingsOpen);panel.hidden=!open;if(btn){btn.textContent=open?'Hide Settings':'Connection & Settings';btn.setAttribute('aria-expanded',String(open))}}
    const isArcaneAgentOnline=a=>['online','connected','healthy','up','active'].includes(String(a?.status||'').toLowerCase());
    const isArcaneAgentRemovable=a=>Boolean(a&&String(a.agent_id||'').trim()&&String(a.agent_id).trim()!=='0');
    const shortArcaneId=id=>{const s=String(id||'');return s.length>14?`${s.slice(0,8)}…${s.slice(-4)}`:s};
    const formatArcaneStatusLabel=st=>{const s=String(st||'unknown').toLowerCase();return s?s.charAt(0).toUpperCase()+s.slice(1):'Unknown'};
    function arcaneAllAgents(){if(Array.isArray(arcaneSummary?.agents)&&arcaneSummary.agents.length)return arcaneSummary.agents;const entries=Object.entries(arcaneSummary?.targets||{});return entries.map(([tid,info])=>Object.assign({},info,{mapped_target_id:tid}))}
    function arcaneAgentNeedsAttention(a){if(!a)return false;const cves=a.cve_counts||{};return !isArcaneAgentOnline(a)||Number(a.updates_available||0)>0||Number(cves.critical||0)>0||Number(cves.high||0)>0}
    function arcaneFilteredAgents(){const all=arcaneAllAgents();const q=(document.getElementById('arcane-filter-search')?.value||'').trim().toLowerCase();const filter=document.getElementById('arcane-filter-status')?.value||'all';return all.filter(a=>{const online=isArcaneAgentOnline(a),cves=a.cve_counts||{},totalCves=Number(cves.critical||0)+Number(cves.high||0)+Number(cves.medium||0)+Number(cves.low||0);if(filter==='attention'&&!arcaneAgentNeedsAttention(a))return false;if(filter==='updates'&&Number(a.updates_available||0)<=0)return false;if(filter==='cves'&&totalCves<=0)return false;if(filter==='online'&&!online)return false;if(filter==='offline'&&online)return false;if(filter==='mapped'&&!a.mapped_target_id)return false;if(!q)return true;const hay=[a.agent_name,a.agent_id,a.hostname,a.mapped_target_id,...(Array.isArray(a.containers)?a.containers.map(c=>`${c.name||''} ${c.image||''}`):[])].join(' ').toLowerCase();return hay.includes(q)})}
    function arcaneLatestResultForAgent(agentId){for(const j of arcaneJobs){const res=j?.results&&typeof j.results==='object'?j.results[String(agentId)]:null;if(res)return{job:j,result:res}}return null}
    function renderArcaneKpis(){const all=arcaneAllAgents(),totals=arcaneSummary?.totals||{};const enabled=Boolean(arcaneSummary?.enabled&&arcaneSummary?.configured&&!arcaneSummary?.error);const set=(id,val)=>{const el=document.getElementById(id);if(el)el.textContent=val};if(!enabled){['arcane-kpi-agents','arcane-kpi-online','arcane-kpi-containers','arcane-kpi-updates','arcane-kpi-cves','arcane-kpi-attention'].forEach(id=>set(id,'–'));return}const agentsTotal=Number(totals.agents_total??all.length),agentsOnline=Number(totals.agents_online??all.filter(isArcaneAgentOnline).length),cRun=Number(totals.containers_running??all.reduce((s,a)=>s+Number(a.containers_running||0),0)),cTot=Number(totals.containers_total??all.reduce((s,a)=>s+Number(a.containers_total||0),0)),upd=Number(totals.updates_available??all.reduce((s,a)=>s+Number(a.updates_available||0),0)),crit=Number(totals.critical_cves??all.reduce((s,a)=>s+Number((a.cve_counts||{}).critical||0),0)),high=Number(totals.high_cves??all.reduce((s,a)=>s+Number((a.cve_counts||{}).high||0),0)),attn=Number(totals.needs_attention??all.filter(arcaneAgentNeedsAttention).length);set('arcane-kpi-agents',String(agentsTotal));set('arcane-kpi-online',`${agentsOnline}/${agentsTotal}`);set('arcane-kpi-containers',`${cRun}/${cTot}`);set('arcane-kpi-updates',String(upd));set('arcane-kpi-cves',`${crit} / ${high}`);set('arcane-kpi-attention',String(attn))}
    function arcaneSelectedRemovableAgents(){return arcaneAllAgents().filter(a=>arcaneSelectedIds.has(String(a.agent_id))&&isArcaneAgentRemovable(a))}
    function arcaneDefaultBulkAgents(){const visible=arcaneFilteredAgents();const filter=document.getElementById('arcane-filter-status')?.value||'all';if(filter==='offline')return visible;const onlineVis=visible.filter(isArcaneAgentOnline);return onlineVis.length?onlineVis:visible}
    function updateArcaneSelectionControls(){const all=arcaneAllAgents(),visible=arcaneFilteredAgents(),defaultTargets=arcaneDefaultBulkAgents();const validIds=new Set(all.map(a=>String(a.agent_id)));for(const id of [...arcaneSelectedIds]){if(!validIds.has(id))arcaneSelectedIds.delete(id)}const selCount=arcaneSelectedIds.size,visCount=visible.length,defCount=defaultTargets.length,skippedNonOnline=selCount===0&&defCount<visCount,selectedRemovable=arcaneSelectedRemovableAgents();const summaryEl=document.getElementById('arcane-selection-summary');if(summaryEl){if(selCount>0)summaryEl.textContent=`${selCount} of ${all.length} agent${all.length===1?'':'s'} selected`;else if(skippedNonOnline)summaryEl.textContent=`${defCount} online of ${visCount} visible · offline/pending skipped`;else if(all.length>0)summaryEl.textContent=`${visCount} agent${visCount===1?'':'s'} · actions run on all visible`;else summaryEl.textContent='0 agents'}const targetCount=selCount>0?selCount:defCount,hasTargets=targetCount>0,enabled=Boolean(arcaneSummary?.enabled&&arcaneSummary?.configured&&!arcaneSummary?.error);const suffix=targetCount>0?` (${targetCount})`:'';const mapBtn=[['arcane-bulk-check',selCount>0?'Check selected':skippedNonOnline?'Check online':'Check all'],['arcane-bulk-update',selCount>0?'Update selected':skippedNonOnline?'Update online':'Update all'],['arcane-bulk-scan',selCount>0?'Scan CVEs':skippedNonOnline?'Scan online CVEs':'Scan all CVEs'],['arcane-bulk-patch',selCount>0?'Patch CVEs':skippedNonOnline?'Patch online CVEs':'Patch all CVEs']];mapBtn.forEach(([id,label])=>{const b=document.getElementById(id);if(!b)return;b.textContent=`${label}${suffix}`;b.disabled=!enabled||!hasTargets});const selClear=document.getElementById('arcane-select-clear');if(selClear)selClear.disabled=selCount===0;const selOnline=document.getElementById('arcane-select-online');if(selOnline)selOnline.disabled=!enabled||!visible.some(isArcaneAgentOnline);const selAll=document.getElementById('arcane-select-all');if(selAll)selAll.disabled=!enabled||visCount===0;const selAttn=document.getElementById('arcane-select-attention');if(selAttn)selAttn.disabled=!enabled||!visible.some(arcaneAgentNeedsAttention);const remBtn=document.getElementById('arcane-bulk-remove');if(remBtn){remBtn.hidden=false;remBtn.disabled=!enabled||selectedRemovable.length===0;remBtn.textContent=selectedRemovable.length>0?`Remove agent${selectedRemovable.length===1?'':'s'} (${selectedRemovable.length})`:'Remove agent';remBtn.title=!enabled?'Enable Arcane first':selectedRemovable.length>0?`Remove ${selectedRemovable.length} selected remote agent${selectedRemovable.length===1?'':'s'} from Arcane Manager`:arcaneSelectedIds.has('0')&&selCount===1?'Local Arcane Manager agent (0) cannot be removed':'Select one or more remote agents to remove'}}
    async function removeArcaneAgents(agentsList,btn=null){const list=(Array.isArray(agentsList)?agentsList:[]).filter(isArcaneAgentRemovable);if(!list.length){notice('Select one or more remote Arcane agents to remove (local manager agent 0 cannot be removed).',true);return}const onlineOnes=list.filter(isArcaneAgentOnline);const lines=list.map(a=>`• ${a.agent_name||a.agent_id} [${formatArcaneStatusLabel(a.status)}] (${a.agent_id})`).join('\\n');const onlineWarn=onlineOnes.length?`\\n\\nWARNING: ${onlineOnes.length} selected agent${onlineOnes.length===1?' is':'s are'} currently ONLINE (${onlineOnes.map(a=>a.agent_name||a.agent_id).join(', ')}). Removing an online agent will disconnect it from Arcane Manager until re-enrolled.`:'';const promptText=list.length===1?`Remove Arcane agent "${list[0].agent_name||list[0].agent_id}" (${list[0].agent_id}) from Arcane Manager and clean up any PorkMox mappings?${onlineWarn}\\n\\nThis cannot be undone.`:`Remove ${list.length} Arcane agents from Arcane Manager and clean up any PorkMox mappings?\\n\\n${lines}${onlineWarn}\\n\\nThis cannot be undone.`;if(!confirm(promptText))return;const orig=btn?btn.textContent:'';if(btn){btn.disabled=true;btn.textContent='Removing…'}let okCount=0;const errs=[];try{for(const ag of list){const aid=String(ag.agent_id||'').trim(),name=String(ag.agent_name||aid);try{await api('/api/arcane/agents/remove',{method:'POST',body:JSON.stringify({agent_id:aid,allow_online:true})});arcaneSelectedIds.delete(aid);okCount++}catch(err){errs.push(`${name}: ${err.message||'failed'}`)}}if(errs.length)notice(`Removed ${okCount}/${list.length} agent(s). Errors: ${errs.join('; ')}`,true);else notice(list.length===1?`Removed Arcane agent "${list[0].agent_name||list[0].agent_id}".`:`Removed ${okCount} Arcane agent${okCount===1?'':'s'}.`);await Promise.all([loadArcaneSummary(true),loadArcaneSettings()])}finally{if(btn&&btn.isConnected){btn.disabled=false;btn.textContent=orig||'Remove agent';updateArcaneSelectionControls()}}}
    function renderArcaneOverviewList(){renderArcaneKpis();syncArcaneSettingsVisibility();const host=document.getElementById('arcane-agents-list'),heading=document.getElementById('arcane-agents-heading');if(!host)return;if(arcaneSummary?.error){if(heading)heading.textContent='Arcane Agents';host.innerHTML=`<div class="arcane-error-banner"><strong>Could not connect to Arcane Manager:</strong> ${esc(arcaneSummary.error)}</div>`;updateArcaneSelectionControls();return}const isEnabled=Boolean(arcaneSummary?.enabled||arcaneConfigCache?.enabled);if(!isEnabled){if(heading)heading.textContent='Arcane Agents';host.innerHTML='<p class="empty">Arcane integration is currently disabled. Enable it in Connection &amp; Settings above to manage your Docker agents.</p>';updateArcaneSelectionControls();return}if(!arcaneSummary?.configured&&!arcaneConfigCache?.configured){if(heading)heading.textContent='Arcane Agents';host.innerHTML='<p class="empty">Configure Arcane Manager URL and API key above, then save.</p>';updateArcaneSelectionControls();return}const all=arcaneAllAgents(),visible=arcaneFilteredAgents();if(heading)heading.textContent=all.length?`Arcane Agents (${visible.length}${visible.length!==all.length?` of ${all.length}`:''})`:'Arcane Agents';updateArcaneSelectionControls();if(!all.length){host.innerHTML='<p class="empty">Connected to Arcane Manager, but no agents were reported yet. Check your API key permissions (<code>agents:read</code>) or enroll an agent in Arcane.</p>';return}if(!visible.length){host.innerHTML='<p class="empty">No Arcane agents match the current filter.</p>';return}host.replaceChildren(...visible.map(info=>{const aid=String(info.agent_id||''),name=String(info.agent_name||aid||'Agent'),status=String(info.status||'unknown').toLowerCase(),online=isArcaneAgentOnline(info),cves=info.cve_counts||{},crit=Number(cves.critical||0),high=Number(cves.high||0),med=Number(cves.medium||0),low=Number(cves.low||0),upd=Number(info.updates_available||0),cRun=Number(info.containers_running||0),cTot=Number(info.containers_total||0),href=safeArcaneHref(info.deep_link||''),mappedTid=info.mapped_target_id?String(info.mapped_target_id):'',containers=Array.isArray(info.containers)?info.containers:[];const selected=arcaneSelectedIds.has(aid),expanded=arcaneExpandedContainers.has(aid),canRemove=isArcaneAgentRemovable(info);const targetRec=mappedTid&&Array.isArray(currentStatus?.targets)?currentStatus.targets.find(t=>String(t.id)===mappedTid):null;const mappedLabel=mappedTid?(targetRec?`${mappedTid} · ${targetRec.name||mappedTid}`:mappedTid):'';const statusTone=online?'good':status==='offline'?'bad':'warn';const statusLabel=formatArcaneStatusLabel(status);const idChipText=aid==='0'?'Local manager (0)':shortArcaneId(aid);const idChipTitle=info.hostname&&info.hostname!==name?`Host: ${info.hostname} · Agent ID: ${aid} (click to copy)`:`Agent ID: ${aid} (click to copy)`;const cvePills=(crit+high+med+low)===0?'<span class="arcane-cve-pill none">No CVEs</span>':[crit?`<span class="arcane-cve-pill crit">${crit} Crit</span>`:'',high?`<span class="arcane-cve-pill high">${high} High</span>`:'',med?`<span class="arcane-cve-pill med">${med} Med</span>`:'',low?`<span class="arcane-cve-pill low">${low} Low</span>`:''].filter(Boolean).join('');const latest=arcaneLatestResultForAgent(aid);const latestHtml=latest?`<div class="arcane-agent-last-job"><span class="pill ${latest.result.status==='completed'?'good':latest.result.status==='failed'?'bad':'warn'}">${esc(latest.job.action_label||latest.job.action||'Job')}: ${esc(latest.result.status||'done')}</span><span>${esc(latest.result.detail||'')}</span></div>`:'';const containersHtml=containers.length?containers.map(c=>`<div class="arcane-container-row"><div class="arcane-container-info"><span class="arcane-container-name" title="${esc(c.name||'container')}">${esc(c.name||'container')}</span><span class="arcane-container-img" title="${esc(c.image||'')}">${esc(c.image||'')}</span></div><span class="pill ${String(c.state||'').toLowerCase()==='running'?'good':'neutral'}">${esc(c.state||'unknown')}</span></div>`).join(''):'<p class="empty">No containers reported on this agent.</p>';const card=document.createElement('article');card.className=`arcane-agent-card${selected?' selected':''}${!online?' offline':''}`;card.dataset.agentId=aid;card.innerHTML=`<div class="arcane-agent-card-head"><div class="arcane-agent-card-top"><label class="arcane-agent-check"><input type="checkbox" data-agent-select${selected?' checked':''}><strong class="arcane-agent-name" title="${esc(name)}">${esc(name)}</strong></label><span class="pill ${statusTone} arcane-agent-status">${esc(statusLabel)}</span></div><div class="arcane-agent-meta">${mappedLabel?`<span class="arcane-pve-chip" title="Mapped Proxmox target: PVE ${esc(mappedLabel)}">PVE ${esc(mappedLabel)}</span>`:''}<button type="button" class="arcane-id-chip" data-copy-id title="${esc(idChipTitle)}">${esc(idChipText)}</button></div></div><div class="arcane-agent-stats"><div class="arcane-stat-cell"><span>Containers</span><strong class="${cTot>0&&cRun===cTot?'tone-good':''}">${cRun}/${cTot} up</strong></div><div class="arcane-stat-cell"><span>Image updates</span><strong class="${upd>0?'tone-warn':'tone-good'}">${upd}</strong></div><div class="arcane-stat-cell"><span>Vulnerabilities</span><div class="arcane-cve-pills">${cvePills}</div></div></div>${latestHtml}<div class="arcane-agent-card-actions"><button type="button" data-ag-check>Check</button><button type="button" class="primary" data-ag-update>Update</button><button type="button" data-ag-scan>Scan</button><button type="button" data-ag-patch>Patch</button><button type="button" data-ag-containers>${expanded?'Hide containers':`Containers (${cTot})`}</button>${mappedTid?'<button type="button" data-ag-both>OS + Docker</button>':''}${canRemove?'<button type="button" class="danger" data-ag-remove>Remove</button>':''}${href?`<a class="job-download" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Arcane ↗</a>`:''}</div><div class="arcane-agent-containers"${expanded?'':' hidden'}>${containersHtml}</div>`;const cb=card.querySelector('[data-agent-select]');cb.addEventListener('change',()=>{if(cb.checked)arcaneSelectedIds.add(aid);else arcaneSelectedIds.delete(aid);card.classList.toggle('selected',cb.checked);updateArcaneSelectionControls()});const idBtn=card.querySelector('[data-copy-id]');if(idBtn)idBtn.addEventListener('click',async ev=>{ev.preventDefault();const b=ev.currentTarget,orig=b.textContent;const ok=await copyTextToClipboard(aid);b.textContent=ok?'Copied ID!':orig;setTimeout(()=>{if(b.isConnected)b.textContent=orig},1400)});card.querySelector('[data-ag-check]').onclick=ev=>startArcaneAgentsJob('check',[aid],{[aid]:name},ev.currentTarget);card.querySelector('[data-ag-update]').onclick=ev=>startArcaneAgentsJob('update',[aid],{[aid]:name},ev.currentTarget);card.querySelector('[data-ag-scan]').onclick=ev=>startArcaneAgentsJob('scan',[aid],{[aid]:name},ev.currentTarget);card.querySelector('[data-ag-patch]').onclick=ev=>startArcaneAgentsJob('patch',[aid],{[aid]:name},ev.currentTarget);card.querySelector('[data-ag-containers]').onclick=()=>{if(arcaneExpandedContainers.has(aid))arcaneExpandedContainers.delete(aid);else arcaneExpandedContainers.add(aid);renderArcaneOverviewList()};const bothBtn=card.querySelector('[data-ag-both]');if(bothBtn&&mappedTid)bothBtn.onclick=ev=>triggerArcaneUpdate(mappedTid,true,ev.currentTarget);const remBtn=card.querySelector('[data-ag-remove]');if(remBtn&&canRemove)remBtn.onclick=ev=>removeArcaneAgents([info],ev.currentTarget);return card}));if(typeof decorateStatusIcons==='function')decorateStatusIcons(host)}
    async function loadArcaneSummary(force=false){if(!window.__uu_authenticated)return;try{const data=await api(`/api/arcane/summary${force?'?force=1':''}`);arcaneSummary=data&&typeof data==='object'?data:{enabled:false,configured:false,agents:[],targets:{},totals:{}};renderArcaneOverviewList();if(currentStatus?.targets)render(currentStatus)}catch(err){if(arcaneConfigCache?.enabled||arcaneSummary?.enabled){arcaneSummary={enabled:true,configured:true,agents:[],targets:{},totals:{},error:err?.message||'Could not connect to Arcane Manager.'};renderArcaneOverviewList()}}}
    async function startArcaneAgentsJob(action,agentIds,agentNames={},btn=null){const ids=Array.isArray(agentIds)?agentIds.filter(Boolean):[];if(!ids.length){notice('Select or show at least one Arcane agent first.',true);return}const verbs={check:'Check image updates',update:'Update Docker containers',scan:'Scan images for CVEs (Trivy)',patch:'Patch image CVEs (Copacetic)'};const label=verbs[action]||action;if((action==='update'||action==='patch')&&!confirm(`${label} on ${ids.length} Arcane agent${ids.length===1?'':'s'}?\\n\\nLive progress and logs will appear in the Arcane Jobs section below.`))return;const orig=btn?btn.textContent:'';if(btn){btn.disabled=true;btn.textContent='Starting…'}try{const d=await api('/api/arcane/jobs/run',{method:'POST',body:JSON.stringify({action,agent_ids:ids,agent_names:agentNames})});notice(d.message||`Started Arcane ${action} job.`);arcaneJobsUserCollapsed=false;arcaneJobsExpanded=true;if(d.job?.id)arcaneOpenJobLogId=d.job.id;await loadArcaneJobs();document.getElementById('arcane-jobs')?.scrollIntoView({behavior:'smooth',block:'nearest'})}catch(err){notice(err.message||`Could not start Arcane ${action} job.`,true)}finally{if(btn&&btn.isConnected){btn.disabled=false;btn.textContent=orig||label;updateArcaneSelectionControls()}}}
    function startArcaneBulkJob(action,btn=null){const chosen=arcaneSelectedIds.size>0?arcaneAllAgents().filter(a=>arcaneSelectedIds.has(String(a.agent_id))):arcaneDefaultBulkAgents();const ids=chosen.map(a=>String(a.agent_id)).filter(Boolean);const names={};chosen.forEach(a=>{names[String(a.agent_id)]=String(a.agent_name||a.agent_id)});startArcaneAgentsJob(action,ids,names,btn)}
    async function loadArcaneJobLog(jobId,node){if(!jobId||!node)return;try{const d=await api(`/api/arcane/jobs/${encodeURIComponent(jobId)}/log`);if(arcaneOpenJobLogId!==jobId||!node.isConnected)return;const wasBottom=arcaneJobLogAutoFollow;node.textContent=d.log||'Waiting for Arcane job output…';if(wasBottom)node.scrollTop=node.scrollHeight;else node.scrollTop=arcaneJobLogScrollTop}catch(err){if(arcaneOpenJobLogId===jobId&&node.isConnected)node.textContent=err.message||'Job log is not available yet.'}}
    async function cancelArcaneJob(jobId,btn=null){if(!jobId||!confirm(`Stop running Arcane job ${jobId}?`))return;if(btn)btn.disabled=true;try{const d=await api(`/api/arcane/jobs/${encodeURIComponent(jobId)}/cancel`,{method:'POST',body:'{}'});notice(d.message||'Stop requested.');await loadArcaneJobs()}catch(err){notice(err.message||'Could not stop Arcane job.',true)}finally{if(btn&&btn.isConnected)btn.disabled=false}}
    async function clearArcaneJobs(includeRunning=false,btn=null){if(includeRunning&&!confirm('Stop all running Arcane jobs and clear the Arcane job history?'))return;if(btn)btn.disabled=true;try{const d=await api('/api/arcane/jobs/clear',{method:'POST',body:JSON.stringify({include_running:Boolean(includeRunning)})});notice(d.message||'Arcane jobs cleared.');if(includeRunning)arcaneOpenJobLogId=null;await loadArcaneJobs()}catch(err){notice(err.message||'Could not clear Arcane jobs.',true)}finally{if(btn&&btn.isConnected)btn.disabled=false}}
    function renderArcaneJobs(){const n=document.getElementById('arcane-jobs');if(!n)return;if(!arcaneJobs.length){arcaneOpenJobLogId=null;n.classList.remove('collapsed');n.innerHTML='<div class="section-title"><h2>Arcane Jobs</h2><span class="job-summary">Live Docker check, update, scan &amp; patch jobs</span></div><div class="empty job-empty">No active or recent Arcane jobs. Select agents above and click Check, Update, Scan, or Patch.</div>';return}if(arcaneOpenJobLogId&&!arcaneJobs.some(j=>String(j.id||j.unit)===arcaneOpenJobLogId))arcaneOpenJobLogId=null;const runningCount=arcaneJobs.filter(isArcaneJobActive).length,finishedCount=arcaneJobs.length-runningCount;if(runningCount>0&&!arcaneJobsUserCollapsed)arcaneJobsExpanded=true;let list=n.querySelector('.job-list');if(!list||!n.querySelector('.job-toggle')){n.innerHTML='<div class="section-title"><button type="button" class="job-toggle"><span class="chevron" aria-hidden="true"></span><span>Arcane Jobs <span class="job-count"></span></span></button><div class="job-header-actions"><span class="job-summary">Server-side state · logs saved per run</span><button type="button" id="arcane-jobs-clear-finished" class="job-clear-btn">Clear finished</button><button type="button" id="arcane-jobs-clear-all" class="danger job-clear-btn" hidden>Stop &amp; clear all</button></div></div><div class="job-list"></div>';n.querySelector('.job-toggle').addEventListener('click',()=>{arcaneJobsExpanded=!arcaneJobsExpanded;arcaneJobsUserCollapsed=!arcaneJobsExpanded;n.classList.toggle('collapsed',!arcaneJobsExpanded)});n.querySelector('#arcane-jobs-clear-finished').addEventListener('click',ev=>clearArcaneJobs(false,ev.currentTarget));n.querySelector('#arcane-jobs-clear-all').addEventListener('click',ev=>clearArcaneJobs(true,ev.currentTarget));list=n.querySelector('.job-list')}n.classList.toggle('collapsed',!arcaneJobsExpanded);n.querySelector('.job-count').textContent=`(${runningCount} running, ${finishedCount} finished)`;const clearFin=n.querySelector('#arcane-jobs-clear-finished'),clearAll=n.querySelector('#arcane-jobs-clear-all');if(clearFin)clearFin.disabled=finishedCount===0;if(clearAll){clearAll.hidden=runningCount===0;clearAll.disabled=arcaneJobs.length===0}const existing=new Map([...list.querySelectorAll('.job')].map(el=>[el.dataset.jobId,el]));const seen=new Set();for(const j of arcaneJobs){const jid=String(j.id||j.unit||'');if(!jid)continue;seen.add(jid);let item=existing.get(jid);const active=isArcaneJobActive(j),open=jid===arcaneOpenJobLogId;if(!item){item=document.createElement('div');item.className='job';item.dataset.jobId=jid;item.innerHTML=`<code class="arcane-job-id"></code><span class="arcane-job-title"></span><span class="pill arcane-job-pill"></span><button type="button" class="danger job-stop-btn" data-aj-stop hidden>Stop</button><button type="button" data-aj-log>Show log</button><div class="job-progress" hidden><div class="job-progress-head"><span class="job-progress-label"></span><strong class="job-progress-pct"></strong></div><div class="job-progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100"><div class="job-progress-fill"></div></div></div><div class="job-diagnostic" hidden></div><div class="log-actions" hidden><a class="job-download" href="/api/arcane/jobs/${encodeURIComponent(jid)}/download">Download full log</a><button type="button" class="job-download" data-aj-copy>Copy log</button><button type="button" class="job-download" data-aj-latest>Jump to latest</button></div><div class="log" id="arcane-log-${esc(jid)}" hidden></div><small class="job-meta"></small>`;item.querySelector('[data-aj-stop]').addEventListener('click',ev=>cancelArcaneJob(jid,ev.currentTarget));item.querySelector('[data-aj-log]').addEventListener('click',async()=>{if(arcaneOpenJobLogId===jid){arcaneOpenJobLogId=null;renderArcaneJobs();return}arcaneOpenJobLogId=jid;arcaneJobLogAutoFollow=true;arcaneJobLogScrollTop=0;renderArcaneJobs();const logEl=item.querySelector('.log');await loadArcaneJobLog(jid,logEl)});item.querySelector('[data-aj-copy]').addEventListener('click',async ev=>{const b=ev.currentTarget,orig=b.textContent,logEl=item.querySelector('.log');let text=logEl?.textContent||'';try{const fresh=await api(`/api/arcane/jobs/${encodeURIComponent(jid)}/log`);if(fresh?.log)text=fresh.log}catch(_err){}const ok=await copyTextToClipboard(text);b.textContent=ok?'Copied!':'Copy failed';setTimeout(()=>{if(b.isConnected)b.textContent=orig},1800)});item.querySelector('[data-aj-latest]').addEventListener('click',()=>{const logEl=item.querySelector('.log');if(logEl){arcaneJobLogAutoFollow=true;logEl.scrollTop=logEl.scrollHeight}});const logNode=item.querySelector('.log');logNode.addEventListener('scroll',()=>{arcaneJobLogScrollTop=logNode.scrollTop;arcaneJobLogAutoFollow=(logNode.scrollHeight-logNode.scrollTop-logNode.clientHeight)<28});list.appendChild(item)}item.dataset.running=String(active);item.querySelector('.arcane-job-id').textContent=jid;item.querySelector('.arcane-job-id').title=jid;const actionTag=String(j.action_label||j.action||'Arcane').toUpperCase();item.querySelector('.arcane-job-title').textContent=`${actionTag} · ${j.target_summary||'Arcane agents'}`;const pill=item.querySelector('.arcane-job-pill');const st=String(j.state||'unknown');pill.textContent=st==='completed_with_warnings'?'Please check':st;pill.className=`pill arcane-job-pill ${st==='completed'?'good':st==='failed'||st==='interrupted'||st==='cancelled'?'bad':'warn'}`;item.querySelector('[data-aj-stop]').hidden=!active;item.querySelector('[data-aj-log]').textContent=open?'Hide log':'Show log';const pWrap=item.querySelector('.job-progress');if(active){pWrap.hidden=false;const prog=j.progress||{};const pct=Number(prog.percent||0),cur=Number(prog.current||0),tot=Number(prog.total||0);pWrap.querySelector('.job-progress-label').textContent=prog.label||`Running ${j.action_label||j.action||'job'}…`;pWrap.querySelector('.job-progress-pct').textContent=tot>0?`${pct}% · ${cur}/${tot}`:`${pct}%`;const fill=pWrap.querySelector('.job-progress-fill');fill.style.width=`${Math.max(5,pct)}%`;fill.classList.toggle('indeterminate',tot===0)}else{pWrap.hidden=true}const diagEl=item.querySelector('.job-diagnostic');const errs=Array.isArray(j.errors)?j.errors:[],warns=Array.isArray(j.warnings)?j.warnings:[];if(!active&&(j.summary||errs.length||warns.length)){diagEl.hidden=false;const sev=st==='failed'||st==='interrupted'||errs.length?'bad':st==='completed_with_warnings'||warns.length?'warn':'info';diagEl.className=`job-diagnostic tone-${sev}`;const head=sev==='bad'?'Error':sev==='warn'?'Warning':'Summary';const lines=[...errs,...warns].slice(0,3);diagEl.innerHTML=`<div class="job-diagnostic-summary"><strong>${esc(head)}:</strong> <span>${esc(j.summary||lines[0]||'')}</span></div>${lines.length?`<div class="job-diagnostic-lines">${lines.map(l=>`<code>${esc(l)}</code>`).join('')}</div>`:''}`}else{diagEl.hidden=true}item.querySelector('.log-actions').hidden=!open;const logEl=item.querySelector('.log');logEl.hidden=!open;const started=j.started_at?date(j.started_at):'Unknown';let dur='';if(j.started_at){const end=j.finished_at?Date.parse(j.finished_at):Date.now(),s=Date.parse(j.started_at);if(Number.isFinite(s)&&Number.isFinite(end))dur=` · ${Math.max(0,Math.round((end-s)/1000))}s`}item.querySelector('.job-meta').textContent=`Started ${started}${dur} · Exit ${j.exit_code===null||j.exit_code===undefined?'—':j.exit_code}`}for(const [jid,el] of existing){if(!seen.has(jid))el.remove()}if(arcaneOpenJobLogId){const activeEl=list.querySelector(`.job[data-job-id="${CSS.escape(arcaneOpenJobLogId)}"] .log`);if(activeEl)loadArcaneJobLog(arcaneOpenJobLogId,activeEl)}}
    function scheduleArcaneJobsPoll(){if(arcaneJobPollTimer){clearTimeout(arcaneJobPollTimer);arcaneJobPollTimer=null}const hasRunning=arcaneJobs.some(isArcaneJobActive);if(hasRunning&&window.__uu_authenticated){arcaneJobPollTimer=setTimeout(()=>loadArcaneJobs(),2000)}}
    async function loadArcaneJobs(){if(!window.__uu_authenticated)return;try{const d=await api('/api/arcane/jobs');arcaneJobs=Array.isArray(d?.jobs)?d.jobs:[];const hasRunning=arcaneJobs.some(isArcaneJobActive);renderArcaneJobs();renderArcaneOverviewList();if(arcaneHadRunningJob&&!hasRunning){loadArcaneSummary(true);loadArcaneSettings();if(typeof loadStatus==='function')loadStatus()}arcaneHadRunningJob=hasRunning;scheduleArcaneJobsPoll()}catch(_err){}}
    async function checkArcaneTarget(targetId,btn=null){if(!targetId)return;const orig=btn?btn.textContent:'';if(btn){btn.disabled=true;btn.textContent='Checking…'}try{const d=await api(`/api/arcane/check/${encodeURIComponent(targetId)}`,{method:'POST',body:'{}'});notice(d.message||'Docker image check completed.');await loadArcaneSummary(true);await loadStatus()}catch(err){notice(err.message||'Arcane check failed.',true)}finally{if(btn&&btn.isConnected){btn.disabled=false;btn.textContent=orig||'Check Docker updates'}}}
    async function triggerArcaneUpdate(targetId,withGuestOs=false,btn=null){if(!targetId)return;const label=withGuestOs?'guest OS + Docker containers':'Docker containers via Arcane';if(!confirm(`Start coordinated update (${label}) for ${targetId}?\\n\\nLive progress and output will appear in the Jobs section.`))return;if(btn)btn.disabled=true;try{const d=await api(`/api/arcane/update/${encodeURIComponent(targetId)}`,{method:'POST',body:JSON.stringify({with_guest_os:Boolean(withGuestOs)})});notice(d.message||'Arcane Docker update started.');if(location.pathname==='/arcane'){arcaneJobsUserCollapsed=false;arcaneJobsExpanded=true;await loadArcaneJobs();document.getElementById('arcane-jobs')?.scrollIntoView({behavior:'smooth',block:'nearest'})}else{applyPageRoute(true,'overview');jobsUserCollapsed=false;jobsExpanded=true;await loadJobs();document.getElementById('jobs')?.scrollIntoView({behavior:'smooth',block:'nearest'})}}catch(err){notice(err.message||'Could not start Arcane update job.',true)}finally{if(btn&&btn.isConnected)btn.disabled=false}}
    const renderArcaneDetailSection=t=>{const info=arcaneTargetInfo(t);if(!info)return'';const cves=info.cve_counts||{},crit=Number(cves.critical||info.critical_cves||0),high=Number(cves.high||info.high_cves||0),med=Number(cves.medium||info.medium_cves||0),low=Number(cves.low||info.low_cves||0),href=safeArcaneHref(info.deep_link||''),lastUpd=info.last_update&&typeof info.last_update==='object'?info.last_update:null,gate=info.security_gate&&typeof info.security_gate==='object'?info.security_gate:null;const cvePills=(crit+high+med+low)===0?'<span class="arcane-cve-pill none">No open CVEs</span>':[crit?`<span class="arcane-cve-pill crit">${crit} Critical</span>`:'',high?`<span class="arcane-cve-pill high">${high} High</span>`:'',med?`<span class="arcane-cve-pill med">${med} Medium</span>`:'',low?`<span class="arcane-cve-pill low">${low} Low</span>`:''].filter(Boolean).join('');const openBtn=href?`<a class="job-download" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Open in Arcane ↗</a>`:'';const canRun=Boolean(arcaneSummary?.enabled);return`<section class="arcane-detail-section"><div class="arcane-detail-header"><h4>Docker (Arcane)</h4>${openBtn}</div><div class="detail-grid"><div><span>Agent</span><strong>${esc(info.agent_name||info.agent_id||'Unknown')} (${esc(info.status||'unknown')})</strong></div><div><span>Containers</span><strong>${Number(info.containers_running||0)} running / ${Number(info.containers_total||0)} total</strong></div><div><span>Image updates</span><strong>${Number(info.updates_available||0)} available</strong></div><div><span>Vulnerabilities</span><div class="arcane-cve-pills">${cvePills}</div></div>${lastUpd?`<div><span>Last Docker update</span><strong>${esc(lastUpd.status||'unknown')}${lastUpd.blocked_by_security_gate?' (gate blocked)':''}</strong></div>`:''}${gate&&gate.policy&&gate.policy!=='none'?`<div><span>Security gate</span><strong>Block ${esc(gate.policy)} (${esc(gate.mode||'warn')})</strong></div>`:''}</div>${canRun?`<div class="arcane-detail-actions"><button type="button" data-arcane-check="${esc(t.id)}">Check Docker updates</button><button type="button" class="primary" data-arcane-update="${esc(t.id)}">Update Docker containers</button><button type="button" data-arcane-update-both="${esc(t.id)}">Update OS + Docker</button></div>`:''}</section>`};
    const _baseTargetRowBeforeArcane=targetRow;
    targetRow=function(t){const row=_baseTargetRowBeforeArcane(t);const info=arcaneTargetInfo(t),badgeData=formatArcaneBadge(info);if(badgeData){const nameBox=row.firstElementChild;if(nameBox){const el=badgeData.href?document.createElement('a'):document.createElement('span');el.className=`docker-badge tone-${badgeData.tone}`;el.textContent=badgeData.href?`${badgeData.text} ↗`:badgeData.text;el.title=badgeData.href?'Open Docker containers for this agent in Arcane':'Arcane Docker status';if(badgeData.href){el.href=badgeData.href;el.target='_blank';el.rel='noopener noreferrer';el.addEventListener('click',ev=>ev.stopPropagation())}nameBox.appendChild(el)}}return row};
    const _baseNodeGroupBeforeArcane=nodeGroup;
    nodeGroup=function(node,guests,host){const parts=_baseNodeGroupBeforeArcane(node,guests,host);const mapped=[host,...guests].filter(Boolean).map(arcaneTargetInfo).filter(Boolean);if(mapped.length){const updSum=mapped.reduce((s,i)=>s+Number(i.updates_available||0),0),critSum=mapped.reduce((s,i)=>s+Number((i.cve_counts||{}).critical||i.critical_cves||0),0),highSum=mapped.reduce((s,i)=>s+Number((i.cve_counts||{}).high||i.high_cves||0),0),header=parts.card.querySelector('.group-status');if(header&&(updSum>0||critSum>0||highSum>0)){const b=document.createElement('span');b.className=`docker-node-badge ${critSum>0?'tone-bad':updSum>0||highSum>0?'tone-warn':''}`;b.textContent=critSum>0?`Docker · ${critSum} Critical CVE${critSum===1?'':'s'}`:updSum>0?`Docker · ${updSum} update${updSum===1?'':'s'}`:`Docker · ${highSum} High CVE${highSum===1?'':'s'}`;header.appendChild(b)}}return parts};
    const _baseRenderDetailsBeforeArcane=renderDetails;
    renderDetails=function(t){_baseRenderDetailsBeforeArcane(t);const container=document.querySelector('#details .detail-sections');if(!container||openDetailId!==t.id)return;const html=renderArcaneDetailSection(t);if(!html)return;container.insertAdjacentHTML('beforeend',html);container.querySelector('[data-arcane-check]')?.addEventListener('click',ev=>checkArcaneTarget(t.id,ev.currentTarget));container.querySelector('[data-arcane-update]')?.addEventListener('click',ev=>triggerArcaneUpdate(t.id,false,ev.currentTarget));container.querySelector('[data-arcane-update-both]')?.addEventListener('click',ev=>triggerArcaneUpdate(t.id,true,ev.currentTarget))};
    function renderArcaneMappingRow(entry={},availableTargets=[]){const row=document.createElement('div');row.className='arcane-mapping-row';const optsHtml=['<option value="">Select or type target…</option>',...availableTargets.map(t=>`<option value="${esc(t.id)}"${String(entry.target_id||'')===String(t.id)?' selected':''}>${esc(t.id)} · ${esc(t.name)} (${esc(t.type)})</option>`)].join('');const customKnown=!entry.target_id||availableTargets.some(t=>String(t.id)===String(entry.target_id));row.innerHTML=`<select class="arcane-map-target">${optsHtml}${!customKnown?`<option value="${esc(entry.target_id)}" selected>${esc(entry.target_id)}</option>`:''}</select><input type="text" class="arcane-map-agent" placeholder="Arcane agent UUID (or 0)" value="${esc(entry.agent_id||'')}"><label class="inline-check"><input type="checkbox" class="arcane-map-with-guest"${entry.update_with_guest?' checked':''}> With OS</label><label class="inline-check"><input type="checkbox" class="arcane-map-backup"${entry.project_backup?' checked':''}> Backup</label><button type="button" class="arcane-map-remove">Remove</button>`;row.querySelector('.arcane-map-remove').addEventListener('click',()=>row.remove());return row}
    async function loadArcaneSettings(){if(!window.__uu_authenticated)return;const form=document.getElementById('arcane-form');if(!form)return;try{const cfg=await api('/api/arcane/config');arcaneConfigCache=cfg;document.getElementById('arcane-enabled').checked=Boolean(cfg.enabled);document.getElementById('arcane-verify-tls').checked=cfg.verify_tls!==false;document.getElementById('arcane-url').value=cfg.url||'';const portInput=document.getElementById('arcane-port');if(portInput)portInput.value=cfg.port?String(cfg.port):'';updateArcaneEffectiveUrlPreview();document.getElementById('arcane-api-key').value='';document.getElementById('arcane-clear-key').checked=false;document.getElementById('arcane-clear-key-wrap').hidden=!cfg.api_key_configured;document.getElementById('arcane-key-state').textContent=cfg.api_key_configured?`Saved (${cfg.api_key_hint||'configured'})`:'No API key saved';document.getElementById('arcane-block-on').value=cfg.block_on||'none';document.getElementById('arcane-block-mode').value=cfg.block_mode||'warn';document.getElementById('arcane-update-with-guest').checked=Boolean(cfg.update_with_guest);document.getElementById('arcane-project-backup').checked=Boolean(cfg.project_backup);const pillClass=`pill ${cfg.enabled?(cfg.configured?'good':'warn'):'neutral'}`;const pillText=cfg.enabled?(cfg.configured?'Connected':'Needs URL/Key'):'Disabled';['arcane-status-pill','arcane-header-pill','arcane-settings-card-pill'].forEach(id=>{const p=document.getElementById(id);if(p){p.className=pillClass;p.textContent=pillText}});if(typeof decorateStatusIcons==='function')decorateStatusIcons(document.getElementById('arcane-page'));const list=document.getElementById('arcane-mappings-list');list.replaceChildren();const avail=Array.isArray(cfg.available_targets)?cfg.available_targets:[];(cfg.mappings||[]).forEach(m=>list.appendChild(renderArcaneMappingRow(m,avail)));renderArcaneOverviewList()}catch(err){const msg=document.getElementById('arcane-message');if(msg){msg.className='management-message error';msg.textContent=err.message||'Could not load Arcane settings.'}}}
    document.getElementById('arcane-url')?.addEventListener('input',updateArcaneEffectiveUrlPreview);
    document.getElementById('arcane-port')?.addEventListener('input',updateArcaneEffectiveUrlPreview);
    document.getElementById('arcane-settings-open')?.addEventListener('click',()=>applyPageRoute(true,'arcane'));
    document.getElementById('arcane-toggle-settings')?.addEventListener('click',()=>{const panel=document.getElementById('arcane-panel');arcaneSettingsOpen=Boolean(panel?.hidden);syncArcaneSettingsVisibility()});
    document.getElementById('arcane-filter-search')?.addEventListener('input',()=>renderArcaneOverviewList());
    document.getElementById('arcane-filter-status')?.addEventListener('change',()=>renderArcaneOverviewList());
    document.getElementById('arcane-select-online')?.addEventListener('click',()=>{arcaneSelectedIds.clear();arcaneFilteredAgents().filter(isArcaneAgentOnline).forEach(a=>arcaneSelectedIds.add(String(a.agent_id)));renderArcaneOverviewList()});
    document.getElementById('arcane-select-all')?.addEventListener('click',()=>{arcaneFilteredAgents().forEach(a=>arcaneSelectedIds.add(String(a.agent_id)));renderArcaneOverviewList()});
    document.getElementById('arcane-select-attention')?.addEventListener('click',()=>{arcaneSelectedIds.clear();arcaneFilteredAgents().filter(arcaneAgentNeedsAttention).forEach(a=>arcaneSelectedIds.add(String(a.agent_id)));renderArcaneOverviewList()});
    document.getElementById('arcane-select-clear')?.addEventListener('click',()=>{arcaneSelectedIds.clear();renderArcaneOverviewList()});
    document.getElementById('arcane-bulk-remove')?.addEventListener('click',ev=>removeArcaneAgents(arcaneSelectedRemovableAgents(),ev.currentTarget));
    document.getElementById('arcane-bulk-check')?.addEventListener('click',ev=>startArcaneBulkJob('check',ev.currentTarget));
    document.getElementById('arcane-bulk-update')?.addEventListener('click',ev=>startArcaneBulkJob('update',ev.currentTarget));
    document.getElementById('arcane-bulk-scan')?.addEventListener('click',ev=>startArcaneBulkJob('scan',ev.currentTarget));
    document.getElementById('arcane-bulk-patch')?.addEventListener('click',ev=>startArcaneBulkJob('patch',ev.currentTarget));
    document.getElementById('arcane-refresh-summary')?.addEventListener('click',async ev=>{const b=ev.currentTarget;b.disabled=true;b.textContent='Refreshing…';try{await Promise.all([loadArcaneSummary(true),loadArcaneJobs()])}finally{b.disabled=false;b.textContent='Refresh Docker status'}});
    document.getElementById('arcane-add-mapping')?.addEventListener('click',()=>{const list=document.getElementById('arcane-mappings-list');if(!list)return;const avail=Array.isArray(arcaneConfigCache?.available_targets)?arcaneConfigCache.available_targets:[];list.appendChild(renderArcaneMappingRow({update_with_guest:document.getElementById('arcane-update-with-guest')?.checked,project_backup:document.getElementById('arcane-project-backup')?.checked},avail))});
    document.getElementById('arcane-test-btn')?.addEventListener('click',async event=>{const btn=event.currentTarget,msg=document.getElementById('arcane-message'),sugBox=document.getElementById('arcane-suggestions');btn.disabled=true;btn.textContent='Testing…';if(msg){msg.className='management-message';msg.textContent=''}try{const res=await api('/api/arcane/test',{method:'POST',body:JSON.stringify({url:document.getElementById('arcane-url').value.trim(),port:document.getElementById('arcane-port')?.value.trim()||'',api_key:document.getElementById('arcane-api-key').value.trim(),verify_tls:document.getElementById('arcane-verify-tls').checked})});arcaneLastSuggestions=Array.isArray(res.agents)?res.agents:[];if(msg){msg.className='management-message ok';msg.textContent=res.message||'Connected to Arcane Manager.'}if(sugBox){if(arcaneLastSuggestions.length){sugBox.hidden=false;const items=arcaneLastSuggestions.map(a=>`<li><strong>${esc(a.agent_name)}</strong> (<code>${esc(a.agent_id)}</code>, ${esc(a.status)})${a.suggested_target_id?` → suggested Proxmox target <strong>${esc(a.suggested_target_id)} · ${esc(a.suggested_target_name)}</strong>`:' — no automatic guest match'}</li>`).join('');sugBox.innerHTML=`<strong>Discovered Arcane Agents (${arcaneLastSuggestions.length})</strong><ul>${items}</ul><button type="button" id="arcane-apply-suggestions">Apply suggested mappings</button>`;document.getElementById('arcane-apply-suggestions')?.addEventListener('click',()=>{const list=document.getElementById('arcane-mappings-list'),avail=Array.isArray(arcaneConfigCache?.available_targets)?arcaneConfigCache.available_targets:[],existing=new Set([...list.querySelectorAll('.arcane-map-target')].map(s=>s.value).filter(Boolean));let added=0;arcaneLastSuggestions.forEach(a=>{if(!a.suggested_target_id||existing.has(String(a.suggested_target_id)))return;existing.add(String(a.suggested_target_id));list.appendChild(renderArcaneMappingRow({target_id:a.suggested_target_id,agent_id:a.agent_id,agent_name:a.agent_name,update_with_guest:document.getElementById('arcane-update-with-guest')?.checked,project_backup:document.getElementById('arcane-project-backup')?.checked},avail));added++});notice(added?`Added ${added} suggested Arcane mapping${added===1?'':'s'}. Click Save to persist.`:'All suggested mappings are already listed.')})}else{sugBox.hidden=true}}}catch(err){if(msg){msg.className='management-message error';msg.textContent=err.message||'Connection to Arcane Manager failed.'}}finally{btn.disabled=false;btn.textContent='Test & Discover Agents'}});
    document.getElementById('arcane-form')?.addEventListener('submit',async event=>{event.preventDefault();const msg=document.getElementById('arcane-message'),saveBtn=document.getElementById('arcane-save-btn');saveBtn.disabled=true;try{const mappings=[...document.querySelectorAll('#arcane-mappings-list .arcane-mapping-row')].map(row=>({target_id:row.querySelector('.arcane-map-target')?.value.trim()||'',agent_id:row.querySelector('.arcane-map-agent')?.value.trim()||'',update_with_guest:Boolean(row.querySelector('.arcane-map-with-guest')?.checked),project_backup:Boolean(row.querySelector('.arcane-map-backup')?.checked)})).filter(item=>item.target_id&&item.agent_id);const payload={enabled:document.getElementById('arcane-enabled').checked,url:document.getElementById('arcane-url').value.trim(),port:document.getElementById('arcane-port')?.value.trim()||'',api_key:document.getElementById('arcane-api-key').value.trim(),clear_api_key:document.getElementById('arcane-clear-key').checked,verify_tls:document.getElementById('arcane-verify-tls').checked,block_on:document.getElementById('arcane-block-on').value,block_mode:document.getElementById('arcane-block-mode').value,update_with_guest:document.getElementById('arcane-update-with-guest').checked,project_backup:document.getElementById('arcane-project-backup').checked,mappings};const res=await api('/api/arcane/config',{method:'POST',body:JSON.stringify(payload)});if(msg){msg.className='management-message ok';msg.textContent=res.message||'Arcane settings saved.'}arcaneSettingsOpen=null;await loadArcaneSettings();await loadArcaneSummary(true);await loadArcaneJobs()}catch(err){if(msg){msg.className='management-message error';msg.textContent=err.message||'Could not save Arcane settings.'}}finally{saveBtn.disabled=false}});
    function sanitizeArcaneAgentName(raw){return String(raw||'').trim().replace(/[^A-Za-z0-9._-]+/g,'-').replace(/^[-._]+|[-._]+$/g,'').slice(0,64)}
    function setArcaneAddTab(tab){const isAuto=tab!=='manual';document.getElementById('arcane-add-tab-auto')?.classList.toggle('active',isAuto);document.getElementById('arcane-add-tab-manual')?.classList.toggle('active',!isAuto);const autoForm=document.getElementById('arcane-enroll-form'),manForm=document.getElementById('arcane-manual-form');if(autoForm)autoForm.hidden=!isAuto;if(manForm)manForm.hidden=isAuto}
    function populateArcaneEnrollTargets(){const sel=document.getElementById('arcane-enroll-target');if(!sel)return;const mappedSet=new Set((arcaneConfigCache?.mappings||[]).map(m=>String(m.target_id)));const list=[];const seen=new Set();const add=(id,name,type,node,osText)=>{const sid=String(id||'');if(!sid||seen.has(sid))return;if(/windows/i.test(String(osText||'')))return;seen.add(sid);list.push({id:sid,name:String(name||sid),type:String(type||'lxc'),node:String(node||''),mapped:mappedSet.has(sid)})};(arcaneConfigCache?.available_targets||[]).forEach(t=>add(t.id,t.name,t.type,t.node,''));(currentStatus?.targets||[]).forEach(t=>add(t.id,t.name,t.type,t.node,`${t.os||''} ${t.os_display||''} ${t.updater||''}`));list.sort((a,b)=>(Number(a.mapped)-Number(b.mapped))||a.type.localeCompare(b.type)||a.name.localeCompare(b.name));const prev=sel.value;sel.replaceChildren();const defOpt=document.createElement('option');defOpt.value='';defOpt.textContent=list.length?'Select a Proxmox container, VM, host, or external server…':'No Linux targets found in inventory';sel.appendChild(defOpt);list.forEach(t=>{const opt=document.createElement('option');opt.value=t.id;opt.dataset.name=t.name;opt.textContent=`${t.id} · ${t.name} (${t.type.toUpperCase()}${t.node&&t.type!=='host'?` on ${t.node}`:''})${t.mapped?' [already mapped]':''}`;sel.appendChild(opt)});if(prev&&list.some(t=>t.id===prev))sel.value=prev}
    function closeArcaneAddModal(){document.getElementById('arcane-add-modal')?.classList.remove('open')}
    async function openArcaneAddModal(){if(!arcaneConfigCache&&window.__uu_authenticated){await loadArcaneSettings()}const ready=Boolean((arcaneConfigCache?.enabled||arcaneSummary?.enabled)&&(arcaneConfigCache?.configured||arcaneSummary?.configured));if(!ready){arcaneSettingsOpen=true;syncArcaneSettingsVisibility();notice('Enable and save your Arcane Manager connection first.',true);document.getElementById('arcane-panel')?.scrollIntoView({behavior:'smooth',block:'nearest'});return}populateArcaneEnrollTargets();const effUrl=arcaneConfigCache?.effective_url||arcaneSummary?.url||arcaneConfigCache?.url||'';const urlA=document.getElementById('arcane-enroll-url'),urlM=document.getElementById('arcane-manual-url');if(urlA&&!urlA.value)urlA.value=effUrl;if(urlM&&!urlM.value)urlM.value=effUrl;const m1=document.getElementById('arcane-enroll-message'),m2=document.getElementById('arcane-manual-message');if(m1){m1.className='management-message';m1.textContent=''}if(m2){m2.className='management-message';m2.textContent=''}const tokA=document.getElementById('arcane-enroll-token');if(tokA)tokA.value='';const outBox=document.getElementById('arcane-manual-output');if(outBox)outBox.hidden=true;setArcaneAddTab('auto');document.getElementById('arcane-add-modal')?.classList.add('open')}
    document.querySelectorAll('[data-arcane-open-add]').forEach(btn=>btn.addEventListener('click',openArcaneAddModal));
    document.getElementById('arcane-add-modal-close')?.addEventListener('click',closeArcaneAddModal);
    document.getElementById('arcane-add-modal')?.addEventListener('click',ev=>{if(ev.target.id==='arcane-add-modal')closeArcaneAddModal()});
    document.getElementById('arcane-add-tab-auto')?.addEventListener('click',()=>setArcaneAddTab('auto'));
    document.getElementById('arcane-add-tab-manual')?.addEventListener('click',()=>setArcaneAddTab('manual'));
    document.getElementById('arcane-enroll-target')?.addEventListener('change',ev=>{const opt=ev.currentTarget.selectedOptions[0];const nameInput=document.getElementById('arcane-enroll-name');if(opt&&nameInput&&opt.value){nameInput.value=sanitizeArcaneAgentName(opt.dataset.name||opt.value)||`agent-${sanitizeArcaneAgentName(opt.value)}`}});
    document.getElementById('arcane-enroll-form')?.addEventListener('submit',async ev=>{ev.preventDefault();const msg=document.getElementById('arcane-enroll-message'),btn=document.getElementById('arcane-enroll-submit');const targetId=document.getElementById('arcane-enroll-target')?.value.trim()||'';const agentName=document.getElementById('arcane-enroll-name')?.value.trim()||'';if(!targetId){if(msg){msg.className='management-message error';msg.textContent='Select a Proxmox container, VM, host, or external server first.'}return}btn.disabled=true;btn.textContent='Starting install…';if(msg){msg.className='management-message';msg.textContent=''}try{const payload={target_id:targetId,agent_name:agentName,manager_url:document.getElementById('arcane-enroll-url')?.value.trim()||'',transport:document.getElementById('arcane-enroll-transport')?.value||'auto',auto_map:Boolean(document.getElementById('arcane-enroll-auto-map')?.checked),install_docker:Boolean(document.getElementById('arcane-enroll-install-docker')?.checked),replace_existing:Boolean(document.getElementById('arcane-enroll-replace')?.checked),enrollment_token:document.getElementById('arcane-enroll-token')?.value.trim()||''};const res=await api('/api/arcane/enroll',{method:'POST',body:JSON.stringify(payload)});notice(res.message||'Arcane agent installation started.');closeArcaneAddModal();arcaneJobsUserCollapsed=false;arcaneJobsExpanded=true;if(res.job?.id)arcaneOpenJobLogId=res.job.id;await loadArcaneJobs();document.getElementById('arcane-jobs')?.scrollIntoView({behavior:'smooth',block:'nearest'})}catch(err){if(msg){msg.className='management-message error';msg.textContent=err.message||'Could not start Arcane agent installation.'}}finally{btn.disabled=false;btn.textContent='Install Agent & Connect'}});
    document.getElementById('arcane-manual-form')?.addEventListener('submit',async ev=>{ev.preventDefault();const msg=document.getElementById('arcane-manual-message'),btn=document.getElementById('arcane-manual-generate'),outBox=document.getElementById('arcane-manual-output');btn.disabled=true;btn.textContent='Generating…';if(msg){msg.className='management-message';msg.textContent=''}try{const payload={agent_name:document.getElementById('arcane-manual-name')?.value.trim()||'',manager_url:document.getElementById('arcane-manual-url')?.value.trim()||'',transport:document.getElementById('arcane-manual-transport')?.value||'auto',enrollment_token:document.getElementById('arcane-manual-token')?.value.trim()||''};const res=await api('/api/arcane/enroll/token',{method:'POST',body:JSON.stringify(payload)});if(msg){msg.className='management-message ok';msg.textContent=res.message||'Install commands ready.'}const composeEl=document.getElementById('arcane-manual-compose'),runEl=document.getElementById('arcane-manual-run');if(composeEl)composeEl.textContent=res.docker_compose_yaml||'';if(runEl)runEl.textContent=res.docker_run_cmd||'';if(outBox)outBox.hidden=false}catch(err){if(msg){msg.className='management-message error';msg.textContent=err.message||'Could not generate install commands.'}}finally{btn.disabled=false;btn.textContent='Generate Install Commands'}});
    document.getElementById('arcane-copy-compose')?.addEventListener('click',async ev=>{const b=ev.currentTarget,orig=b.textContent;const ok=await copyTextToClipboard(document.getElementById('arcane-manual-compose')?.textContent||'');b.textContent=ok?'Copied!':'Copy failed';setTimeout(()=>{if(b.isConnected)b.textContent=orig},1800)});
    document.getElementById('arcane-copy-run')?.addEventListener('click',async ev=>{const b=ev.currentTarget,orig=b.textContent;const ok=await copyTextToClipboard(document.getElementById('arcane-manual-run')?.textContent||'');b.textContent=ok?'Copied!':'Copy failed';setTimeout(()=>{if(b.isConnected)b.textContent=orig},1800)});
    document.getElementById('arcane-manual-refresh')?.addEventListener('click',async()=>{closeArcaneAddModal();await loadArcaneSummary(true);await loadArcaneSettings()});
    const _baseApplyPageRouteBeforeArcane=applyPageRoute;
    applyPageRoute=function(push=false,requestedPage=null){_baseApplyPageRouteBeforeArcane(push,requestedPage);if(!window.__uu_authenticated)return;const activePage=requestedPage||(location.pathname==='/settings'?'settings':location.pathname==='/api'?'api':location.pathname==='/scheduler'?'scheduler':location.pathname==='/arcane'?'arcane':'overview');if(activePage==='settings'||activePage==='arcane')loadArcaneSettings();if(activePage==='arcane'){loadArcaneSummary(false);loadArcaneJobs()}};
    const _baseStartDashboardLoadBeforeArcane=startDashboardLoad;
    startDashboardLoad=function(generation=authGeneration){_baseStartDashboardLoadBeforeArcane(generation);if(window.__uu_authenticated){loadArcaneSummary(false);if(location.pathname==='/arcane')loadArcaneJobs()}};
"""

ARCANE_ADD_MODAL_HTML = (
    '<div id="arcane-add-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="arcane-add-modal-title">'
    '<section class="modal arcane-add-dialog">'
    '<div class="arcane-modal-header"><div>'
    '<h3 id="arcane-add-modal-title">Add Docker Container / Arcane Agent</h3>'
    '<p class="hint">Install <code>ghcr.io/getarcaneapp/agent</code> on a Proxmox container, VM, or Docker host and connect it automatically to your Arcane Manager.</p>'
    '</div><button type="button" class="modal-close" id="arcane-add-modal-close">Close</button></div>'
    '<div class="arcane-modal-tabs" role="tablist">'
    '<button type="button" id="arcane-add-tab-auto" class="arcane-tab-btn active" role="tab">Install on Proxmox / Linux Target</button>'
    '<button type="button" id="arcane-add-tab-manual" class="arcane-tab-btn" role="tab">Manual / Custom Docker Host</button>'
    '</div>'
    '<form id="arcane-enroll-form" class="management-form open">'
    '<label>Target Proxmox Container / VM / Host<select id="arcane-enroll-target" required><option value="">Select a target…</option></select></label>'
    '<div class="arcane-grid-fields">'
    '<label>Agent Name in Arcane<input id="arcane-enroll-name" type="text" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}" placeholder="e.g. docker-media" autocomplete="off"></label>'
    '<label>Agent Transport<select id="arcane-enroll-transport"><option value="auto">Auto (gRPC / WebSocket)</option><option value="grpc">gRPC</option><option value="websocket">WebSocket</option></select></label>'
    '</div>'
    '<label>Arcane Manager URL (reachable from the container)<input id="arcane-enroll-url" type="url" required placeholder="http://192.168.1.124:3552" autocomplete="off"></label>'
    '<div class="arcane-enroll-checks">'
    '<label class="inline-check"><input type="checkbox" id="arcane-enroll-auto-map" checked> Auto-map this Proxmox target to the new Arcane agent in PorkMox</label>'
    '<label class="inline-check"><input type="checkbox" id="arcane-enroll-replace" checked> Replace existing <code>arcane-agent</code> container if already installed</label>'
    '<label class="inline-check"><input type="checkbox" id="arcane-enroll-install-docker"> Install Docker automatically if missing on the target</label>'
    '</div>'
    '<details class="arcane-perms-box"><summary>Optional: use a manual Arcane enrollment token</summary>'
    '<p>Leave blank to generate a single-use token automatically via Arcane Manager. If your API key is read/update-only, paste a token from Arcane (<em>Agents → Add Agent</em>) below.</p>'
    '<label>Manual Enrollment Token<input id="arcane-enroll-token" type="password" placeholder="arc_etkn_... (optional)" autocomplete="new-password"></label>'
    '</details>'
    '<div class="form-actions"><button type="submit" class="primary" id="arcane-enroll-submit">Install Agent &amp; Connect</button></div>'
    '<div id="arcane-enroll-message" class="management-message" role="status"></div>'
    '</form>'
    '<form id="arcane-manual-form" class="management-form open" hidden>'
    '<div class="arcane-grid-fields">'
    '<label>Agent Name<input id="arcane-manual-name" type="text" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}" placeholder="e.g. truenas-docker" autocomplete="off"></label>'
    '<label>Agent Transport<select id="arcane-manual-transport"><option value="auto">Auto (gRPC / WebSocket)</option><option value="grpc">gRPC</option><option value="websocket">WebSocket</option></select></label>'
    '</div>'
    '<label>Arcane Manager URL<input id="arcane-manual-url" type="url" required placeholder="http://192.168.1.124:3552" autocomplete="off"></label>'
    '<label>Manual Enrollment Token (optional — leave blank to auto-generate)<input id="arcane-manual-token" type="password" placeholder="arc_etkn_... (optional)" autocomplete="new-password"></label>'
    '<div class="form-actions"><button type="submit" class="primary" id="arcane-manual-generate">Generate Install Commands</button></div>'
    '<div id="arcane-manual-message" class="management-message" role="status"></div>'
    '<div id="arcane-manual-output" hidden>'
    '<div class="arcane-snippet-box"><div class="arcane-snippet-head"><span>docker-compose.yml</span><button type="button" class="job-download" id="arcane-copy-compose">Copy YAML</button></div><pre class="arcane-snippet-pre" id="arcane-manual-compose"></pre></div>'
    '<div class="arcane-snippet-box"><div class="arcane-snippet-head"><span>One-line docker run</span><button type="button" class="job-download" id="arcane-copy-run">Copy docker run</button></div><pre class="arcane-snippet-pre" id="arcane-manual-run"></pre></div>'
    '<div class="form-actions"><button type="button" id="arcane-manual-refresh">I ran it — Refresh Agents Now</button></div>'
    '</div></form>'
    '</section></div>'
)

PAGE = PAGE.replace('</head>', ARCANE_STYLES, 1)
PAGE = PAGE.replace('<section id="scheduler-page"', ARCANE_PAGE_HTML + '<section id="scheduler-page"', 1)
PAGE = PAGE.replace('<div id="repair-modal"', ARCANE_ADD_MODAL_HTML + '\n  <div id="repair-modal"', 1)
PAGE = PAGE.replace(
    '</section><section class="management-panel internal-ssh-view"',
    '</section>' + ARCANE_SETTINGS_CARD_HTML + '<section class="management-panel internal-ssh-view"',
    1,
)
PAGE = PAGE.replace('    bootstrap();', ARCANE_JS + '\n    bootstrap();', 1)


def error_payload(code, message):
    return {"error": {"code": code, "message": message}}


def update_start_failure_message(result, generic_message, operation=None):
    """Return a useful update-start error without exposing command details."""
    diagnostic = "\n".join(
        str(value or "") for value in (getattr(result, "stdout", ""), getattr(result, "stderr", ""))
    )
    if (operation == "update-all" and getattr(result, "returncode", None) == 41
            and any(line.strip() == "Reason: no verified recent backup." for line in diagnostic.splitlines())):
        return ("Full update blocked: selected External targets require a recent verified backup. "
                "Verify their backups or exclude them from this update.")
    if "Interactive job bridge is not available" in diagnostic:
        return "Interactive job setup failed."
    if "Could not prepare remote update workspace" in diagnostic:
        return "The remote node is unavailable."
    if "Could not transfer remote update helper" in diagnostic:
        return "The remote job runner could not be prepared."
    if "Could not start update job" in diagnostic:
        return "The remote job runner could not start the job."
    if "Unknown assignment: LogFilterPatterns=" in diagnostic:
        return "The installed systemd does not support the job log filter."
    if getattr(result, "returncode", None) == 124:
        return "Job start timed out."
    return f"{generic_message} (exit code {getattr(result, 'returncode', 'unknown')})."


def parse_state_line(line):
    fields = line.rstrip("\n").split("\t")
    if len(fields) < 6:
        return None
    unit, target, state, started, finished, exit_code = fields[:6]
    source = None
    if len(fields) > 8:
        source = fields[8] or None
    interactive = len(fields) > 9 and fields[9].lower() == "true"
    socket_available = len(fields) > 10 and fields[10].lower() == "true"
    if len(fields) > 7:
        job_type = fields[6] or "update"
        owner_node = fields[7] or None
    elif len(fields) > 6:
        if fields[6] in {"check", "update", ""}:
            job_type = fields[6] or "update"
            owner_node = None
        else:
            job_type = "update"
            owner_node = fields[6]
    else:
        job_type = "update"
        owner_node = None
    return {"unit": unit, "target": target, "state": state,
            "started_at": started or None, "finished_at": finished or None,
            "exit_code": int(exit_code) if exit_code.lstrip("-").isdigit() else None,
            "type": job_type if job_type in {"check", "update", "selfupdate", "reboot", "repair", "arcane"} else "update",
            "source": source, "owner_node": owner_node, "remote": owner_node is not None,
            "interactive": interactive, "socket_available": socket_available}


_JOB_DIAGNOSTIC_CACHE = {}


def _clean_diagnostic_lines(log_text):
    """Return meaningful non-xtrace lines from a job log for error/warning diagnosis."""
    if not log_text:
        return []
    cleaned = strip_ansi(log_text)
    lines = []
    skip_py_block = False
    for raw in cleaned.splitlines():
        line = raw.strip()
        if not line:
            continue
        # Skip raw bash `set -x` trace lines and massive base64 payloads.
        if line.startswith("+"):
            continue
        if line.startswith(("import ", "from ", "def ", "class ", "try:", "except ", "raise ", "normalized.", "values = {", "if not isinstance(", "for item in ", "print(json.dumps(")):
            skip_py_block = True
            continue
        if skip_py_block and (line.startswith(("'", '"')) or line.endswith(("'", '"'))):
            skip_py_block = False
            continue
        if len(line) > 320 and " " not in line[:120]:
            continue
        if line.startswith(("STATUS_MODEL_INIT ", "STATUS_MODEL_FINISH ")):
            continue
        lines.append(line)
    return lines


def extract_job_diagnostic(job, state_message="", log_text="", status_targets=None):
    """Extract a plain-English error/warning summary and actionable fix hint for a terminal job."""
    if not isinstance(job, dict):
        return None
    state = str(job.get("state") or "")
    if state not in {"failed", "interrupted", "completed_with_warnings", "skipped"}:
        return None
    exit_code = job.get("exit_code")
    target = str(job.get("target") or "")
    job_type = str(job.get("type") or "update")
    msg = (state_message or "").strip()
    raw_stripped = strip_ansi(log_text or "")
    lines = _clean_diagnostic_lines(raw_stripped)
    combined = "\n".join([part for part in (msg, "\n".join(lines)) if part])

    error_markers = re.compile(
        r"(\[ERROR\]|^E:\s|^dpkg:\s*error|Sub-process .* returned an error|Unmet dependencies|"
        r"Could not get lock|Unable to acquire|ACTIVE LOCK:|is not running|did not become ready|"
        r"Guest agent is not running|Permission denied|Connection refused|Connection timed out|"
        r"No route to host|Host key verification failed|can't connect|No space left on device|"
        r"not valid yet|Failed to start|failed with result|status=[1-9]\d*/FAILURE|"
        r"^\s*⚠|^\s*❌|ERROR:|Error:)",
        re.IGNORECASE,
    )
    error_lines = []
    for line in lines:
        if error_markers.search(line) and line not in error_lines:
            error_lines.append(line[:240])
    # Filter systemd boilerplate when more specific errors are present
    specific_errors = [
        line for line in error_lines
        if not re.match(r"^(Failed to start |ultimate-updater-.*: (Main process exited|Failed with result))", line)
    ]
    picked_details = (specific_errors or error_lines)[:3]

    def build(summary, fix_hint, severity=None, details=None, repair_action=None):
        sev = severity or ("bad" if state in {"failed", "interrupted"} else "warn" if state == "completed_with_warnings" else "info")
        detail_list = [d for d in (details if details is not None else picked_details) if d and d != summary][:3]
        result = {
            "summary": summary[:260],
            "details": detail_list,
            "fix_hint": fix_hint[:320],
            "severity": sev,
        }
        if repair_action:
            result["repair_action"] = repair_action
            if target and target != "all-systems":
                result["repair_target_id"] = target
        return result

    # 1. Stopped guest during repair
    m_stopped = re.search(r"((?:VM|LXC container)\s+\d+\s+is not running[^\n]*)", combined, re.IGNORECASE)
    if m_stopped:
        return build(
            m_stopped.group(1).strip(),
            "Run the repair job again — stopped LXCs and VMs are now started automatically for repair and shut back down afterward.",
            repair_action="full-repair",
        )

    # 2. QEMU Guest Agent timeout / not running
    if re.search(r"QEMU Guest Agent did not become ready|Guest agent is not running|QGA_NOT_READY|QGA_TRANSPORT|qm agent.*failed", combined, re.IGNORECASE):
        return build(
            "QEMU Guest Agent did not respond on this VM.",
            "Confirm qemu-guest-agent is installed and running inside the VM and enabled in Proxmox VM Options, or configure Internal SSH for this VM.",
        )

    # 3. APT / dpkg lock held or stale
    if re.search(r"Could not get lock|Unable to acquire the dpkg|ACTIVE LOCK:|lock-frontend", combined, re.IGNORECASE):
        return build(
            "Another process held the APT/dpkg lock (or a stale lock file remained).",
            'Wait for background package tasks to finish, then run "Clear stale APT / dpkg locks" if the lock persists.',
            repair_action="clear-apt-locks",
        )

    # 4. Clock skew / Release file not valid yet
    if re.search(r"Release file for .* is not valid yet|invalid for another", combined, re.IGNORECASE):
        return build(
            "APT rejected repository metadata because the target clock is behind.",
            'Synchronize the system clock (NTP) or run "Refresh APT lists (clock-skew safe)".',
            repair_action="apt-refresh-clock",
        )

    # 5. Interrupted dpkg / broken packages / APT errors
    if re.search(r"dpkg was interrupted|dpkg --configure -a|Sub-process /usr/bin/dpkg returned an error|Unmet dependencies|apt --fix-broken install|^E:\s", combined, re.IGNORECASE | re.MULTILINE):
        first_apt = next((ln for ln in specific_errors if re.search(r"^(E:|dpkg:)|dpkg|Unmet|Sub-process", ln, re.I)), None)
        return build(
            first_apt or "APT/dpkg encountered a package management error.",
            'Run "Full APT / dpkg repair" on this target to finish interrupted configuration and fix broken dependencies.',
            repair_action="full-repair",
        )

    # 6. Disk full
    if re.search(r"No space left on device|not enough free space", combined, re.IGNORECASE):
        return build(
            "The target ran out of disk space during package operations.",
            'Free disk space on the target (or run "Clean APT cache & autoremove") and retry.',
            repair_action="apt-clean",
        )

    # 7. SSH / connectivity errors
    if re.search(r"Permission denied \(publickey|Connection refused|Connection timed out|No route to host|Host key verification failed|can't connect|Could not resolve hostname|SSH_UNREACHABLE", combined, re.IGNORECASE):
        first_ssh = next((ln for ln in specific_errors if re.search(r"Permission denied|Connection|No route|Host key|can't connect|resolve", ln, re.I)), None)
        return build(
            first_ssh or "Could not connect to the target over SSH.",
            "Verify the target is online, SSH is listening on the configured port, and key authentication succeeds.",
        )

    # 7b. Arcane security gate / API diagnostics
    if re.search(r"Blocked Docker redeploy:|CVE finding\(s\) (?:detected|remain)|Arcane security gate", combined, re.IGNORECASE):
        m_gate = re.search(r"((?:Blocked Docker redeploy|Docker containers updated, but)[^\n]*)", combined, re.IGNORECASE)
        return build(
            m_gate.group(1).strip() if m_gate else "Arcane CVE security gate flagged findings at or above the configured threshold.",
            "Inspect the affected container images in Arcane (Trivy vulnerabilities), patch or pin safe tags, or adjust ARCANE_BLOCK_ON in Settings.",
            severity="warn",
        )
    if re.search(r"Arcane rejected the API key|Could not reach Arcane Manager|Arcane.*not mapped", combined, re.IGNORECASE):
        first_arc = next((ln for ln in lines if "arcane" in ln.lower()), None)
        return build(
            first_arc or "Arcane Manager request failed.",
            "Open Settings → Arcane (Docker) to verify the Manager URL, scoped API key permissions, and target-to-agent mapping.",
        )

    # 8. Neutral exit 10 / no-op (e.g. node run where updated/checked targets all succeeded with 0 errors)
    has_hard_error = bool(specific_errors) or bool(re.search(r"UPDATE_FAILURE=true|SAFETY_FAILURE=true|status=failed|UPDATE_WARNING_REAL=true|Post-update status refresh failed", raw_stripped))
    if state == "skipped" or (
        state == "completed_with_warnings"
        and job_type == "update"
        and exit_code == 10
        and not has_hard_error
        and (
            bool(lines)
            or "UPDATE_FINAL_RC 0" in raw_stripped
            or "No package updates were needed" in msg
            or "no package mutation was required" in combined.lower()
        )
    ):
        updated_names = []
        for ln in lines:
            m_upd = re.match(r"^(?:🔄\s*)?Updating\s+(.+)$", ln)
            if m_upd:
                updated_names.append(m_upd.group(1).strip())
        summary = (
            msg
            if msg and "completed with warnings" not in msg.lower()
            else "All checked targets succeeded; one or more systems had no updates to install (exit 10)."
        )
        info_details = []
        if updated_names:
            preview = ", ".join(updated_names[:4])
            if len(updated_names) > 4:
                preview += f" (+{len(updated_names) - 4} more)"
            info_details.append(f"Checked/updated: {preview}")
        return build(
            summary,
            "No action is required — every target in this run completed without errors.",
            severity="info",
            details=info_details,
        )

    # 9. Correlate with failing targets in status.json for check/update warnings
    if isinstance(status_targets, list) and status_targets:
        node_scope = target[5:] if target.startswith("node-") else None
        failing = []
        for rec in status_targets:
            if not isinstance(rec, dict) or rec.get("skipped") is True:
                continue
            if rec.get("check_status") != "error" and not rec.get("error"):
                continue
            rec_id = str(rec.get("id") or "")
            rec_node = str(rec.get("node") or (rec_id[5:] if rec_id.startswith("host:") else ""))
            if target == "all-systems" or rec_id == target or (node_scope and rec_node.casefold() == node_scope.casefold()):
                err_obj = rec.get("error")
                err_text = ""
                if isinstance(err_obj, dict):
                    err_text = ": ".join(part for part in (err_obj.get("code"), err_obj.get("message")) if part)
                elif isinstance(err_obj, str):
                    err_text = err_obj
                name = rec.get("name") or rec_id
                label = f"{rec_id} ({name})" if rec.get("type") in {"lxc", "vm"} and name and name != rec_id else str(name)
                failing.append((label, err_text or "Check failed"))
        if failing:
            names = ", ".join(item[0] for item in failing[:4])
            if len(failing) > 4:
                names += f" (+{len(failing) - 4} more)"
            return build(
                f"{len(failing)} target{'s' if len(failing) != 1 else ''} reported errors: {names}.",
                "Open the affected target in Work Needed or click Fix to repair it, then re-run Check.",
                details=[f"{lbl}: {err}" for lbl, err in failing[:3]],
            )

    # 10. Generic fallback using state message or extracted log lines
    if picked_details:
        summary = msg if (msg and msg.lower() not in {"check completed with warnings", "node update completed with warnings"}) else picked_details[0]
        return build(
            summary,
            "Review the error details above or expand the full log, then run Repair or re-check the affected target.",
        )
    if msg:
        hint = (
            "No action is required if no updates were pending."
            if state == "skipped"
            else "Expand the full log for details, then re-run Check or Repair on the affected target."
        )
        return build(msg, hint)
    if state in {"failed", "interrupted"}:
        exit_part = f" (exit {exit_code})" if isinstance(exit_code, int) else ""
        return build(
            f"{job_type.capitalize()} job {state}{exit_part}.",
            "Open the full log to inspect the failing command, then run Repair or re-check the target.",
        )
    if state == "completed_with_warnings":
        return build(
            "Job finished with warnings.",
            "Open the full log or check Work Needed to review any target that requires attention.",
        )
    return None


class RemoteInteractiveConnection:
    """Adapt a controlled SSH subprocess to the broker's socket interface."""

    def __init__(self, process):
        self.process = process

    def recv(self, size):
        if self.process.stdout is None:
            return b""
        data = self.process.stdout.read(size)
        return data or b""

    def sendall(self, data):
        if self.process.stdin is None:
            raise OSError("remote input is unavailable")
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def shutdown(self, _how):
        if self.process.stdin is not None:
            try:
                self.process.stdin.close()
            except OSError:
                pass

    def close(self):
        for stream in (self.process.stdin, self.process.stdout):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
        if self.process.poll() is None:
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass


class InteractiveJobBroker:
    """Keep one authenticated WebUI connection to a job's PTY socket.

    The broker is deliberately only a byte bridge.  The job-pty-bridge remains
    the authority for the PTY and for the single-writer rule; this process only
    holds a socket open between short HTTP requests.  Journald remains the
    durable output source used by the existing job-log endpoint.
    """

    STREAM_GRACE_SECONDS = 15
    ATTACHMENT_ID_BYTES = 24
    ATTACHMENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{32,}$")

    def __init__(self, runtime_dir):
        self.runtime_dir = Path(runtime_dir)
        self.lock = threading.RLock()
        self.clients = {}
        self.max_replay_bytes = 1024 * 1024

    def socket_path(self, unit):
        digest = hashlib.sha256(unit.encode("utf-8")).hexdigest()[:16]
        return self.runtime_dir / digest / "control.sock"

    def _remove(self, unit, item):
        with self.lock:
            timer = item.get("grace_timer")
            if timer is not None:
                timer.cancel()
                item["grace_timer"] = None
            item["closed"] = True
            item["stream_id"] = None
            item["condition"].notify_all()
            if self.clients.get(unit) is item:
                self.clients.pop(unit, None)
        try:
            item["socket"].shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            item["socket"].close()
        except OSError:
            pass

    def _reader(self, unit, item):
        connection = item["socket"]
        try:
            while True:
                data = connection.recv(8192)
                if not data:
                    break
                with self.lock:
                    if not item["ready"].is_set():
                        if data.startswith(b"BUSY:"):
                            item["busy"] = True
                        item["ready"].set()
                    if not item["busy"]:
                        item["next_seq"] += 1
                        item["output"].append((item["next_seq"], bytes(data)))
                        item["output_bytes"] += len(data)
                        while item["output_bytes"] > self.max_replay_bytes and item["output"]:
                            old_seq, old_data = item["output"].popleft()
                            item["output_bytes"] -= len(old_data)
                            item["truncated_before"] = old_seq
                        item["condition"].notify_all()
        except OSError:
            pass
        finally:
            item["ready"].set()
            self._remove(unit, item)

    def _owned_item(self, unit, owner):
        item = self.clients.get(unit)
        if item is None or item["owner"] != owner:
            raise RuntimeError("This WebUI session is not attached to the job.")
        return item

    def _output_snapshot_locked(self, item, after_seq):
        chunks = [(seq, data) for seq, data in item["output"] if seq > after_seq]
        first_seq = item["output"][0][0] if item["output"] else item["next_seq"] + 1
        return {
            "chunks": chunks,
            "next_seq": item["next_seq"],
            "first_seq": first_seq,
            "truncated": after_seq < item["truncated_before"] or after_seq < first_seq - 1,
            "closed": item["closed"],
        }

    def output_since(self, unit, owner, after_seq=0):
        if not isinstance(after_seq, int) or isinstance(after_seq, bool) or after_seq < 0:
            raise ValueError("Output sequence is invalid.")
        with self.lock:
            item = self._owned_item(unit, owner)
            return self._output_snapshot_locked(item, after_seq)

    def wait_for_output(self, unit, owner, after_seq=0, timeout=30):
        if not isinstance(after_seq, int) or isinstance(after_seq, bool) or after_seq < 0:
            raise ValueError("Output sequence is invalid.")
        deadline = time.monotonic() + max(0, min(float(timeout), 60.0))
        with self.lock:
            item = self._owned_item(unit, owner)
            while item["next_seq"] <= after_seq and not item["closed"]:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                item["condition"].wait(remaining)
            return self._output_snapshot_locked(item, after_seq)

    @classmethod
    def valid_attachment_id(cls, attachment_id):
        return isinstance(attachment_id, str) and bool(cls.ATTACHMENT_ID_RE.fullmatch(attachment_id))

    def _attachment_item(self, unit, owner, attachment_id=None):
        item = self._owned_item(unit, owner)
        if attachment_id is not None and item["attachment_id"] != attachment_id:
            raise RuntimeError("This WebUI attachment is no longer valid.")
        return item

    def attach(self, unit, owner, socket_path, remote_command=None):
        with self.lock:
            existing = self.clients.get(unit)
            if existing is not None:
                if existing["owner"] == owner:
                    return "attached"
                raise RuntimeError("Another WebUI input client is already attached.")
        # A detached WebUI socket may take a short scheduling interval to be
        # observed by the bridge.  Retry that transient BUSY state briefly;
        # a genuinely attached CLI still receives a bounded BUSY response.
        for attempt in range(10):
            process = None
            connection = None
            try:
                if remote_command is not None:
                    process = subprocess.Popen(
                        remote_command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, bufsize=0,
                    )
                    connection = RemoteInteractiveConnection(process)
                else:
                    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    connection.settimeout(1.0)
                    connection.connect(str(socket_path))
                    connection.settimeout(None)
                # The compact input panel is not a full terminal emulator.
                # Give dialog/whiptail a stable usable size instead of the
                # PTY default until a future terminal UI can resize it.
                connection.sendall(b"\x00UU_RESIZE 24 80\n")
                if process is not None:
                    try:
                        process.wait(timeout=0.2)
                    except subprocess.TimeoutExpired:
                        pass
                    else:
                        raise RuntimeError("The remote interactive terminal could not be attached.")
            except (OSError, subprocess.SubprocessError) as error:
                if connection is not None:
                    connection.close()
                elif process is not None:
                    process.terminate()
                raise RuntimeError("The interactive job socket is unavailable.") from error
            except RuntimeError:
                if connection is not None:
                    connection.close()
                elif process is not None:
                    process.terminate()
                raise
            item = {
                "socket": connection, "owner": owner, "ready": threading.Event(), "busy": False,
                "output": deque(), "output_bytes": 0, "next_seq": 0,
                "truncated_before": 0, "closed": False,
                "attachment_id": secrets.token_urlsafe(self.ATTACHMENT_ID_BYTES),
                "stream_id": None, "grace_timer": None,
                "condition": threading.Condition(self.lock),
            }
            with self.lock:
                if unit in self.clients:
                    connection.close()
                    raise RuntimeError("Another WebUI input client is already attached.")
                self.clients[unit] = item
            threading.Thread(target=self._reader, args=(unit, item), daemon=True,
                             name=f"uu-web-attach-{unit[-12:]}").start()
            item["ready"].wait(0.5)
            if not item["busy"]:
                return item["attachment_id"]
            self._remove(unit, item)
            if attempt < 9:
                time.sleep(0.25)
        raise RuntimeError("Another input client is already attached.")

    def send(self, unit, owner, data, attachment_id=None):
        with self.lock:
            item = self._attachment_item(unit, owner, attachment_id)
            connection = item["socket"]
            try:
                connection.sendall(data)
            except OSError as error:
                self._remove(unit, item)
                raise RuntimeError("The interactive job connection was lost.") from error

    def resize(self, unit, owner, attachment_id, rows, cols):
        if not isinstance(rows, int) or isinstance(rows, bool) or not 2 <= rows <= 500:
            raise ValueError("Terminal rows are invalid.")
        if not isinstance(cols, int) or isinstance(cols, bool) or not 2 <= cols <= 500:
            raise ValueError("Terminal columns are invalid.")
        self.send(
            unit, owner, f"\x00UU_RESIZE {rows} {cols}\n".encode("ascii"), attachment_id,
        )

    def detach(self, unit, owner, attachment_id=None):
        with self.lock:
            item = self.clients.get(unit)
            if item is None:
                return False
            self._attachment_item(unit, owner, attachment_id)
        self._remove(unit, item)
        return True

    def stream_claim(self, unit, owner, attachment_id):
        with self.lock:
            item = self._attachment_item(unit, owner, attachment_id)
            if item["closed"]:
                raise RuntimeError("This WebUI attachment is closed.")
            timer = item.get("grace_timer")
            if timer is not None:
                timer.cancel()
                item["grace_timer"] = None
            stream_id = secrets.token_urlsafe(18)
            item["stream_id"] = stream_id
            return stream_id

    def stream_current(self, unit, owner, attachment_id, stream_id):
        with self.lock:
            try:
                item = self._attachment_item(unit, owner, attachment_id)
            except RuntimeError:
                return False
            return not item["closed"] and item.get("stream_id") == stream_id

    def _expire_stream_grace(self, unit, item, stream_id):
        with self.lock:
            if self.clients.get(unit) is not item or item.get("stream_id") is not None:
                return
            item["grace_timer"] = None
        self._remove(unit, item)

    def stream_release(self, unit, owner, attachment_id, stream_id):
        with self.lock:
            try:
                item = self._attachment_item(unit, owner, attachment_id)
            except RuntimeError:
                return
            if item.get("stream_id") != stream_id:
                return
            item["stream_id"] = None
            timer = threading.Timer(
                self.STREAM_GRACE_SECONDS,
                self._expire_stream_grace,
                args=(unit, item, stream_id),
            )
            timer.daemon = True
            item["grace_timer"] = timer
            timer.start()

    def stream_snapshot(self, unit, owner, attachment_id, after_seq=0):
        with self.lock:
            item = self._attachment_item(unit, owner, attachment_id)
            return self._output_snapshot_locked(item, after_seq)

    def stream_wait(self, unit, owner, attachment_id, after_seq=0, timeout=30):
        if not isinstance(after_seq, int) or isinstance(after_seq, bool) or after_seq < 0:
            raise ValueError("Output sequence is invalid.")
        deadline = time.monotonic() + max(0, min(float(timeout), 60.0))
        with self.lock:
            item = self._attachment_item(unit, owner, attachment_id)
            while item["next_seq"] <= after_seq and not item["closed"]:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                item["condition"].wait(remaining)
            return self._output_snapshot_locked(item, after_seq)

    def attached(self, unit):
        with self.lock:
            return unit in self.clients

    def close_all(self):
        with self.lock:
            items = list(self.clients.items())
        for unit, item in items:
            self._remove(unit, item)

    def detach_owner(self, owner):
        with self.lock:
            items = [(unit, item) for unit, item in self.clients.items() if item["owner"] == owner]
        for unit, item in items:
            self._remove(unit, item)


def parse_updater_version_output(output):
    """Parse the existing update.sh status table without duplicating its sources."""
    clean = strip_ansi(output)
    branch_match = re.search(r"Version overview \((master|beta|develop)\)", clean, re.IGNORECASE)
    branch = branch_match.group(1).lower() if branch_match else None
    installed_commit_match = re.search(r"^Installed commit:\s*(\S+)", clean, re.MULTILINE | re.IGNORECASE)
    available_commit_match = re.search(r"^Available commit:\s*(\S+)", clean, re.MULTILINE | re.IGNORECASE)
    installed_product_match = re.search(r"^Installed product version:\s*(\S+)", clean, re.MULTILINE | re.IGNORECASE)
    installed_beta_match = re.search(r"^Installed beta:\s*(\d+)", clean, re.MULTILINE | re.IGNORECASE)
    available_beta_match = re.search(r"^Available beta:\s*(\d+)", clean, re.MULTILINE | re.IGNORECASE)
    tag_match = re.search(r"^Installed tag:\s*(\S+)", clean, re.MULTILINE | re.IGNORECASE)
    installed_commit = installed_commit_match.group(1) if installed_commit_match else "unknown"
    available_commit = available_commit_match.group(1) if available_commit_match else "unknown"
    installed_tag = tag_match.group(1) if tag_match and tag_match.group(1) not in {"—", "-"} else None
    installed_beta = int(installed_beta_match.group(1)) if installed_beta_match else None
    available_beta = int(available_beta_match.group(1)) if available_beta_match else None
    components = []
    for line in clean.splitlines():
        match = re.match(r"^\s*(Updater|Extras|Config|Welcome|Check)\s+(\S+)\s+(\S+)\s*$", line)
        if match:
            components.append({"name": match.group(1), "local": match.group(2), "server": match.group(3),
                               "installed": match.group(2), "available": match.group(3)})
    updater = next((item for item in components if item["name"] == "Updater"), None)
    installed = updater["local"] if updater else None
    installed = installed_product_match.group(1) if installed_product_match else installed
    available = updater["server"] if updater else None
    numeric = lambda value: tuple(int(part) for part in value.split(".") if part.isdigit()) if value and re.fullmatch(r"\d+(?:\.\d+)*", value) else None
    local_numbers, remote_numbers = numeric(installed), numeric(available)
    version_update = bool(local_numbers is not None and remote_numbers is not None and remote_numbers > local_numbers)
    commit_update = bool(re.fullmatch(r"[0-9a-f]{40}", installed_commit) and
                         re.fullmatch(r"[0-9a-f]{40}", available_commit) and
                         installed_commit != available_commit)
    return {
        "state": "ok" if branch and updater and updater["server"] != "unavailable" else "unavailable",
        "branch": branch,
        "installed": installed,
        "available": available,
        "commit": installed_commit,
        "available_commit": available_commit,
        "tag": installed_tag,
        "beta": installed_beta,
        "available_beta": available_beta,
        "update_available": version_update or commit_update,
        "components": components,
    }


def parse_config_text(content):
    values = {}
    for line in content.splitlines():
        match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)(?:\s+#.*)?$", line)
        if not match or match.group(1) not in CONFIG_KEYS:
            continue
        raw = match.group(2).strip()
        try:
            parsed = shlex.split(raw, comments=False, posix=True)
        except ValueError:
            parsed = []
        values[match.group(1)] = parsed[0] if parsed else raw.strip("\"'")
    return values


def config_value_map(content):
    values = parse_config_text(content)
    result = {}
    for key in sorted(CONFIG_KEYS):
        value = values.get(key)
        if key in CONFIG_BOOLEAN_KEYS and value is not None:
            result[key] = value.lower() == "true"
        elif key == "APT_AUTO_REPAIR_DPKG":
            # Older installations do not contain the additive option yet;
            # the safe runtime and UI default is explicitly disabled.
            result[key] = False
        elif key in CONFIG_INTEGER_KEYS and value is not None and value.isdigit():
            result[key] = int(value)
        else:
            result[key] = value
    return result


EXTERNAL_SETTING_KEYS = ("ONLY_UPDATE_CHECK", "EXCLUDE_UPDATE_CHECK", "ONLY", "EXCLUDE")


def parse_internal_ssh_text(content):
    values = {}
    section = None
    for number, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "schema_version=1" and section is None:
            continue
        match = re.fullmatch(r"\[(node|vm|lxc):([A-Za-z0-9_.:-]+)\]", line)
        if match:
            section = f"{match.group(1)}:{match.group(2)}"
            if section in values:
                raise ValueError(f"duplicate section at line {number}")
            values[section] = {}
            continue
        if section is None or "=" not in line:
            raise ValueError(f"invalid internal SSH config line {number}")
        key, value = (part.strip() for part in line.split("=", 1))
        if key not in {"host", "user", "port", "identity_file", "enabled"} or key in values[section]:
            raise ValueError(f"unsupported or duplicate internal SSH key at line {number}")
        if "\n" in value or "\r" in value or len(value) > 1024:
            raise ValueError("invalid internal SSH value")
        if key == "host" and not HOST_RE.fullmatch(value):
            raise ValueError("invalid internal SSH host")
        if key == "user" and not USER_RE.fullmatch(value):
            raise ValueError("invalid internal SSH user")
        if key == "port" and (not value.isdigit() or not 1 <= int(value) <= 65535):
            raise ValueError("invalid internal SSH port")
        if key == "identity_file" and (not value.startswith("/") or "\n" in value):
            raise ValueError("identity_file must be an absolute path")
        if key == "enabled" and value not in {"true", "false"}:
            raise ValueError("invalid internal SSH enabled value")
        values[section][key] = value
    return values


def internal_ssh_text(values):
    lines = ["# Internal SSH overrides for Proxmox nodes and internal VMs.",
             "# This file is data, not a shell script.", "schema_version=1", ""]
    for section in sorted(values):
        lines.append(f"[{section}]")
        for key in ("host", "user", "port", "identity_file", "enabled"):
            if key in values[section]:
                lines.append(f"{key}={values[section][key]}")
        lines.append("")
    return "\n".join(lines)


def parse_external_config_text(content):
    values = {}
    schema = None
    for line in content.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "=" not in line:
            raise ValueError("invalid External config line")
        key, raw = line.split("=", 1)
        key = key.strip()
        if key == "schema_version":
            if schema is not None:
                raise ValueError("duplicate External schema")
            schema = raw.strip().strip("\"'")
            if schema != "1":
                raise ValueError("unsupported External config schema")
            continue
        if key not in EXTERNAL_SETTING_KEYS or key in values:
            raise ValueError("unsupported or duplicate External setting")
        if "\n" in raw or "\r" in raw or len(raw) > 513:
            raise ValueError("invalid External setting value")
        try:
            parsed = shlex.split(raw, comments=False, posix=True)
        except ValueError as error:
            raise ValueError("invalid External setting value") from error
        values[key] = parsed[0] if parsed else raw.strip("\"'")
    if schema != "1":
        raise ValueError("External config schema is missing")
    return {key: values.get(key, "") for key in EXTERNAL_SETTING_KEYS}


def validate_config_values(values):
    if not isinstance(values, dict) or not values:
        raise ValueError("No configuration values were supplied.")
    unknown = set(values) - CONFIG_KEYS
    if unknown:
        raise ValueError("Unsupported configuration key: " + sorted(unknown)[0])
    normalized = {}
    for key, value in values.items():
        if key in CONFIG_BOOLEAN_KEYS:
            if not isinstance(value, bool):
                raise ValueError(f"{key} must be boolean.")
            normalized[key] = "true" if value else "false"
        elif key in CONFIG_INTEGER_KEYS:
            minimum = 1 if key == "SSH_PORT" else 0
            maximum = 65535 if key == "SSH_PORT" else None
            if (isinstance(value, bool) or not isinstance(value, int) or value < minimum or
                    maximum is not None and value > maximum):
                if maximum is None:
                    raise ValueError(f"{key} must be a non-negative integer.")
                raise ValueError(f"{key} must be an integer between {minimum} and {maximum}.")
            normalized[key] = str(value)
        elif key in CONFIG_ENUMS:
            if not isinstance(value, str) or value not in CONFIG_ENUMS[key]:
                allowed = ", ".join(sorted(CONFIG_ENUMS[key]))
                raise ValueError(f"{key} must be one of: {allowed}.")
            normalized[key] = value
        else:
            if not isinstance(value, str) or "\n" in value or "\r" in value or len(value) > 512:
                raise ValueError(f"{key} must be a short single-line value.")
            if key == "BACKUP_STORAGE" and value and not re.fullmatch(r"[A-Za-z0-9_.-]+", value):
                raise ValueError("BACKUP_STORAGE contains unsupported characters.")
            normalized[key] = value
    return normalized


def update_config_text(content, normalized):
    lines = content.splitlines(keepends=True)
    found = set()
    output = []
    for line in lines:
        match = re.match(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(\"[^\"]*\"|'[^']*'|[^#\s]*)(.*?)(\r?\n)?$", line)
        if not match or match.group(2) not in normalized:
            output.append(line)
            continue
        key = match.group(2)
        found.add(key)
        tail = match.group(5) or ""
        output.append(f"{match.group(1)}{key}{match.group(3)}{json.dumps(normalized[key])}{tail}{match.group(6) or ''}")
    if output and not output[-1].endswith("\n"):
        output[-1] += "\n"
    for key in normalized:
        if key not in found:
            output.append(f"{key}={json.dumps(normalized[key])}\n")
    return "".join(output)


TARGET_SELECTION_STATES = {"only", "exclude"}
TARGET_SELECTION_SCOPES = ("check", "update")


def target_selection_default():
    return {"schema_version": 1, "check": {}, "update": {}}


def validate_target_selection(payload):
    if not isinstance(payload, dict):
        raise ValueError("Target selection must be an object.")
    result = target_selection_default()
    if payload.get("schema_version", 1) != 1:
        raise ValueError("Unsupported target selection schema.")
    for scope in TARGET_SELECTION_SCOPES:
        values = payload.get(scope, {})
        if not isinstance(values, dict):
            raise ValueError(f"{scope} selection must be an object.")
        for target_id, state in values.items():
            if not isinstance(target_id, str) or not re.fullmatch(r"(?:host:[A-Za-z0-9_.-]+|guest:[0-9]+|external:[A-Za-z0-9_.-]+|[0-9]+)", target_id):
                raise ValueError("Target selection contains an invalid target ID.")
            if state not in TARGET_SELECTION_STATES:
                raise ValueError("Target selection state must be only or exclude.")
            result[scope][target_id] = state
    return result


def read_target_selection(path):
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return validate_target_selection(payload)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        return target_selection_default()


def read_target_selection_for_api(path):
    """Read persisted selection strictly so the UI can show unavailable state."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    return validate_target_selection(payload)


def write_target_selection(path, payload):
    normalized = validate_target_selection(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as temporary:
        json.dump(normalized, temporary, indent=2, sort_keys=True)
        temporary.write("\n")
        temporary.flush()
        os.fsync(temporary.fileno())
        temporary_path = Path(temporary.name)
    os.chmod(temporary_path, 0o600)
    if os.geteuid() == 0:
        os.chown(temporary_path, 0, 0)
    os.replace(temporary_path, path)
    return normalized


def ensure_target_selection_file(path):
    """Create the empty persistent state once, never replacing user data."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = Path(str(path) + ".uu-lock")
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path.exists() or path.is_symlink():
            return False
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as temporary:
            json.dump(target_selection_default(), temporary, indent=2, sort_keys=True)
            temporary.write("\n")
            temporary.flush()
            os.fsync(temporary.fileno())
            temporary_path = Path(temporary.name)
        os.chmod(temporary_path, 0o600)
        if os.geteuid() == 0:
            os.chown(temporary_path, 0, 0)
        try:
            os.link(temporary_path, path)
        except FileExistsError:
            return False
        finally:
            temporary_path.unlink(missing_ok=True)
        directory_fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return True


def parse_inventory_text(content):
    sections = []
    current = None
    for line in content.splitlines(keepends=True):
        section_match = re.match(r"^\[([A-Za-z0-9_.-]+)\]\s*(?:#.*)?(?:\r?\n)?$", line)
        if section_match:
            current = {"id": section_match.group(1), "lines": [line], "values": {}}
            sections.append(current)
            continue
        if current is not None:
            current["lines"].append(line)
            key_match = re.match(r"^\s*(host|port|transport|user|identity_file)\s*=\s*([^#\r\n]*?)\s*(?:#.*)?(?:\r?\n)?$", line)
            if key_match:
                current["values"][key_match.group(1)] = key_match.group(2).strip()
    return sections


def inventory_payload(content):
    result = []
    for section in parse_inventory_text(content):
        values = section["values"]
        result.append({"id": section["id"], "host": values.get("host", ""),
                       "user": values.get("user", "root"),
                       "port": int(values.get("port", "22")),
                       "transport": values.get("transport", "ssh"),
                       "identity_file": values.get("identity_file", "")})
    return result


def project_active_status(payload, active_external_ids):
    """Keep historical status data out of the active Systems projection."""
    if not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
        raise ValueError("Status payload has no target list.")
    active_ids = set(active_external_ids)
    projected = dict(payload)
    projected["targets"] = [
        target for target in payload["targets"]
        if not isinstance(target, dict)
        or target.get("type") != "external"
        or target.get("id") in active_ids
    ]
    return projected


def derive_health_state(target):
    """Classify whether the projected target has enough current health data."""
    if not isinstance(target, dict):
        return "unknown"
    check_status = target.get("check_status")
    if check_status in {"error", "offline"}:
        return "attention"
    if check_status in {None, "", "unknown", "not_checked", "skipped", "stopped"}:
        return "unknown"
    if check_status not in {"ok", "updates_available"}:
        # Unsupported/other explicit states retain their existing neutral UI.
        return "known"
    if target.get("reachable") is False:
        return "attention"
    if target.get("reachable") is not True or not target.get("last_check"):
        return "unknown"
    updates = target.get("updates")
    if not isinstance(updates, dict) or type(updates.get("available")) is not int:
        return "unknown"
    split_supported = target.get("security_split_supported") is True
    if "security_split_supported" not in target:
        split_supported = (
            target.get("updater") == "apt"
            or "normal_updates" in target
            or "security_updates" in target
        )
    if split_supported and not all(
        type(target.get(key)) is int for key in ("normal_updates", "security_updates")
    ):
        return "unknown"
    return "known"


def annotate_health_state(payload):
    """Add transient health semantics to an API projection, never to status.json."""
    projected = dict(payload)
    projected["targets"] = []
    for target in payload.get("targets", []):
        item = dict(target) if isinstance(target, dict) else target
        if isinstance(item, dict):
            item["health_state"] = derive_health_state(item)
            item["os_display"] = normalize_os_display(item.get("os"), item.get("os_version"))
            item["os_detail_display"] = normalize_os_detail(item.get("os"), item.get("os_version"))
        projected["targets"].append(item)
    return projected


def external_backup_status(state_file, target, max_age=86400):
    """Read local, time-bound manual backup verification without contacting targets."""
    try:
        with Path(state_file).open(encoding="utf-8") as source:
            state = json.load(source)
        record = state.get(target, {}) if isinstance(state, dict) else {}
    except (OSError, UnicodeError, json.JSONDecodeError):
        record = {}
    result = {
        "status": "unknown",
        "verified_at": record.get("verified_at") if isinstance(record, dict) else None,
        "verified_by": record.get("verified_by") if isinstance(record, dict) else None,
        "reference": record.get("reference", "") if isinstance(record, dict) else "",
        "age_seconds": None,
    }
    if isinstance(result["verified_at"], str):
        try:
            verified = datetime.fromisoformat(result["verified_at"].replace("Z", "+00:00"))
            seconds = int((datetime.now(timezone.utc) - verified).total_seconds())
            result["age_seconds"] = max(0, seconds)
            result["status"] = "verified" if 0 <= seconds <= max_age else "expired"
        except ValueError:
            pass
    return result


def active_inventory_projection(payload, inventory):
    """Return the canonical active target set for status and filter preview."""
    active_external_ids = {
        item["id"] for item in inventory if item.get("transport") == "ssh"
    }
    projected = project_active_status(payload, active_external_ids)
    known_ids = {
        str(item.get("id", "")) for item in projected["targets"]
    }
    for item in inventory:
        if item.get("transport") != "ssh" or item["id"] in known_ids:
            continue
        projected["targets"].append({
            "id": item["id"],
            "type": "external",
            "transport": item["transport"],
            "name": item["id"],
            "reachable": None,
            "os": None,
            "updater": None,
            "updates": {"available": None},
            "reboot_required": None,
            "last_check": None,
            "check_status": "unknown",
            "error": None,
            "node": None,
        })
    return annotate_health_state(projected)


def proxmox_inventory_snapshot(runner=subprocess.run):
    """Read the local Proxmox inventory without contacting any guest target."""
    try:
        result = runner(
            ["pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        nodes = runner(
            ["pvesh", "get", "/cluster/resources", "--type", "node", "--output-format", "json"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if result.returncode or nodes.returncode:
            return None
        resources = json.loads(result.stdout)
        node_resources = json.loads(nodes.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if not isinstance(resources, list) or not isinstance(node_resources, list):
        return None
    return node_resources + resources


def proxmox_power_state_snapshot(runner=subprocess.run):
    """Read one current cluster resource snapshot for API power state."""
    try:
        result = runner(
            ["pvesh", "get", "/cluster/resources", "--output-format", "json"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if result.returncode:
            return None
        resources = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return resources if isinstance(resources, list) else None


def canonical_inventory(payload, inventory, proxmox_resources=None, backup_state_file=None):
    """Build the active inventory shared by Systems and Target Preview."""
    if proxmox_resources is None:
        return active_inventory_projection(payload, inventory)

    status_by_id = {
        str(item.get("id")): item for item in payload.get("targets", [])
        if isinstance(item, dict)
    }
    targets = []

    def merge(base, status):
        merged = dict(base)
        if isinstance(status, dict):
            merged.update(status)
        for key in ("id", "type", "name", "node"):
            if base.get(key) is not None:
                merged[key] = base[key]
        # The inventory only knows the default transport for Proxmox guests
        # (QGA).  A completed check record is authoritative for the transport
        # actually used, for example SSH for an explicitly configured
        # pfSense/FreeBSD VM.
        if not merged.get("transport"):
            merged["transport"] = base.get("transport")
        return merged

    nodes = {
        str(item.get("node")): item for item in proxmox_resources
        if isinstance(item, dict) and item.get("type") == "node" and item.get("node")
    }
    for node, resource in nodes.items():
        status = status_by_id.get(f"host:{node}")
        cluster_online = resource.get("status") == "online"
        base = {"id": f"host:{node}", "type": "host", "transport": "local",
                "name": node, "node": node,
                "status": resource.get("status"),
                "reachable": cluster_online,
                "check_status": "unknown" if cluster_online else "offline"}
        merged = merge(base, status)
        # Cluster membership is the authoritative current reachability signal
        # for Proxmox nodes.  A stale check record must not turn an online
        # cluster member into an Offline badge.  Preserve a real check error,
        # but represent an old offline observation without an error as unknown.
        merged["reachable"] = cluster_online
        if cluster_online and merged.get("check_status") == "offline":
            merged["check_status"] = "error" if merged.get("error") else "unknown"
        elif not cluster_online:
            merged["check_status"] = "offline"
        targets.append(merged)

    for resource in proxmox_resources:
        kind = resource.get("type")
        if kind not in {"lxc", "qemu"} or resource.get("template"):
            continue
        target_id = str(resource.get("vmid", ""))
        node = str(resource.get("node", ""))
        if not target_id or not node:
            continue
        status = status_by_id.get(target_id)
        node_status = nodes.get(node, {}).get("status")
        base = {"id": target_id, "type": "lxc" if kind == "lxc" else "vm",
                "transport": "pct" if kind == "lxc" else "qga",
                "name": resource.get("name") or target_id, "node": node,
                "status": resource.get("status"),
                "reachable": False if node_status == "offline" else None,
                "check_status": "offline" if node_status == "offline" else "unknown"}
        targets.append(merge(base, status))

    # A numeric external name must not shadow a current Proxmox resource in
    # the UI projection.  API actions perform the stricter identity check
    # below, but keeping the projection unique prevents an ambiguous row from
    # being presented as two manageable targets.
    proxmox_ids = {
        str(item.get("vmid", "")) for item in proxmox_resources
        if isinstance(item, dict) and item.get("type") in {"lxc", "qemu"} and item.get("vmid") is not None
    }
    active_external_ids = {
        item["id"] for item in inventory
        if item.get("transport") == "ssh" and str(item["id"]) not in proxmox_ids
    }
    for target_id in active_external_ids:
        status = status_by_id.get(target_id)
        inventory_item = next(item for item in inventory if item["id"] == target_id)
        base = {"id": target_id, "type": "external", "transport": "ssh",
                "name": target_id, "reachable": None, "check_status": "unknown",
                "os": None, "updater": None, "updates": {"available": None},
                "reboot_required": None, "last_check": None, "error": None, "node": None,
                "backup_status": external_backup_status(backup_state_file, target_id)
                if backup_state_file else None}
        targets.append(merge(base, status))

    projected = dict(payload)
    projected["targets"] = targets
    return annotate_health_state(projected)


def resolve_filter_ids(only, exclude, tag_filter, eligible_ids=None, scope="update"):
    """Resolve the existing Proxmox tag filter without contacting targets."""
    if not tag_filter.is_file():
        raise ValueError("The tag filter is unavailable.")
    script = (
        'source "$1"\n'
        'apply_only_exclude_tags ONLY EXCLUDE\n'
        'printf "%s\\n%s\\n" "$ONLY" "$EXCLUDE"\n'
    )
    environment = os.environ.copy()
    environment["ONLY"] = only
    environment["EXCLUDE"] = exclude
    environment["UU_FILTER_SCOPE"] = scope
    if eligible_ids is not None:
        environment["UU_FILTER_ELIGIBLE_IDS"] = " ".join(sorted(eligible_ids))
    result = subprocess.run(
        ["bash", "-c", script, "ultimate-updater-filter", str(tag_filter)],
        capture_output=True, text=True, timeout=10, env=environment, check=False,
    )
    if result.returncode:
        raise ValueError("The tag filter could not be evaluated.")
    lines = result.stdout.splitlines()
    return (lines[0].split() if lines else [], lines[1].split() if len(lines) > 1 else [])


def filter_tokens(value):
    return [token for token in re.split(r"[\s,;|]+", value.strip()) if token]


def preview_eligible_ids(targets, config, scope):
    """Mirror the runtime's type/state eligibility before tag filtering."""
    if scope == "check":
        enabled = {
            "lxc": config.get("CHECK_WITH_LXC", "true"),
            "vm": config.get("CHECK_WITH_VM", "true"),
        }
        states = {
            "lxc": {"running": config.get("CHECK_RUNNING_CONTAINER", "true"),
                    "stopped": config.get("CHECK_STOPPED_CONTAINER", "true")},
            "vm": {"running": config.get("CHECK_RUNNING_VM", "true"),
                   "stopped": config.get("CHECK_STOPPED_VM", "true"),
                   "paused": config.get("CHECK_PAUSED_VM", "true")},
        }
    else:
        enabled = {
            "lxc": config.get("WITH_LXC", "true"),
            "vm": config.get("WITH_VM", "true"),
        }
        states = {
            "lxc": {"running": config.get("RUNNING_CONTAINER", "true"),
                    "stopped": config.get("STOPPED_CONTAINER", "true")},
            "vm": {"running": config.get("RUNNING_VM", "true"),
                   "stopped": config.get("STOPPED_VM", "true")},
        }
    eligible = set()
    for item in targets:
        kind = str(item.get("type", "")).lower()
        if kind not in {"lxc", "vm"} or not str(item.get("id", "")).isdigit():
            continue
        if str(enabled[kind]).lower() != "true":
            continue
        state = str(item.get("status", "")).lower()
        if state and state in states[kind] and str(states[kind][state]).lower() != "true":
            continue
        if state in states[kind] or not state:
            eligible.add(str(item["id"]))
    return eligible


def _target_scope_key(item):
    kind = str(item.get("type", "")).lower()
    identifier = str(item.get("id", ""))
    if kind == "host":
        return identifier if identifier.startswith("host:") else f"host:{identifier}"
    if kind == "external":
        return identifier if identifier.startswith("external:") else f"external:{identifier}"
    return identifier


def _resolve_scope_membership(targets, config, tag_filter, inventory,
                              filter_keys=("ONLY_UPDATE_CHECK", "EXCLUDE_UPDATE_CHECK"),
                              internal_selection=None, allow_missing_tag_filter=False):
    only_key, exclude_key = filter_keys
    only = str(config.get(only_key) or "")
    exclude = str(config.get(exclude_key) or "")
    scope = "check" if filter_keys[0].startswith("ONLY_UPDATE") else "update"
    eligible_ids = preview_eligible_ids(targets, config, scope)
    host_enabled_key = "CHECK_WITH_HOST" if scope == "check" else "WITH_HOST"
    effective_candidates = [
        item for item in targets
        if (
            str(item.get("type", "")).lower() == "host" and
            str(config.get(host_enabled_key, "true")).lower() == "true"
        ) or (
            str(item.get("type", "")).lower() == "external"
        ) or str(item.get("id", "")) in eligible_ids
    ]
    internal_rules = (internal_selection or {}).get(scope, {})
    internal_enabled = config.get("USE_INTERNAL_TARGET_SELECTION") is True and isinstance(internal_rules, dict)

    if not internal_enabled and not only.strip() and not exclude.strip():
        if not allow_missing_tag_filter and not tag_filter.is_file():
            raise ValueError("The tag filter is unavailable.")
        resolved_only, resolved_exclude = [], []
    elif internal_enabled and allow_missing_tag_filter:
        resolved_only, resolved_exclude = [], []
    else:
        resolved_only, resolved_exclude = resolve_filter_ids(
            only, exclude, tag_filter, eligible_ids, scope,
        )

    selected_ids = set(resolved_only)
    excluded_ids = set(resolved_exclude)
    only_active = bool(selected_ids)
    external_ids = {str(item.get("id", "")).lower() for item in inventory
                    if item.get("transport") == "ssh"}
    only_external_ids = {token.lower() for token in filter_tokens(only)} & external_ids
    excluded_external_ids = {token.lower() for token in filter_tokens(exclude)} & external_ids
    filterable = lambda item: (
        str(item.get("type", "")).lower() in {"lxc", "vm"}
        and str(item.get("id", "")).isdigit()
    ) or str(item.get("type", "")).lower() == "external"

    def selected(item):
        item_id = str(item.get("id", ""))
        if str(item.get("type", "")).lower() in {"lxc", "vm"}:
            return ((not only_active) or item_id in selected_ids) and item_id not in excluded_ids
        item_id = item_id.lower()
        return ((not only_active) or item_id in only_external_ids) and item_id not in excluded_external_ids

    effective_internal_ids = {_target_scope_key(item) for item in effective_candidates}
    active_internal = False
    only_internal = set()
    if internal_enabled:
        only_internal = {
            key for key, value in internal_rules.items()
            if value == "only" and key in effective_internal_ids
        }
        exclude_internal = {
            key for key, value in internal_rules.items()
            if value == "exclude" and key in effective_internal_ids
        }
        active_internal = bool(only_internal)
        included = [
            item for item in effective_candidates
            if (not active_internal or _target_scope_key(item) in only_internal)
            and _target_scope_key(item) not in exclude_internal
        ]
        excluded = [item for item in effective_candidates if item not in included]
        mode = "internal-only" if active_internal else "internal-exclude" if exclude_internal else "internal-all"
    elif only_active:
        included = [item for item in effective_candidates if not filterable(item) or selected(item)]
        excluded = [item for item in effective_candidates if filterable(item) and not selected(item)]
        mode = "only"
    elif exclude:
        included = [item for item in effective_candidates if not filterable(item) or selected(item)]
        excluded = [item for item in effective_candidates if filterable(item) and not selected(item)]
        mode = "exclude"
    else:
        included, excluded, mode = effective_candidates, [], "none"

    return {
        "scope": scope,
        "only": only,
        "exclude": exclude,
        "eligible_ids": eligible_ids,
        "external_ids": external_ids,
        "internal_enabled": internal_enabled,
        "only_internal": only_internal,
        "active_internal": active_internal,
        "selected_ids": selected_ids,
        "only_active": only_active,
        "included": included,
        "excluded": excluded,
        "mode": mode,
    }


def annotate_target_scope(projected, config, tag_filter, inventory, internal_selection=None):
    """Annotate projected targets with check/update exclusion and skipped state."""
    if not isinstance(projected, dict) or not isinstance(projected.get("targets"), list):
        return projected
    targets = [dict(item) for item in projected["targets"] if isinstance(item, dict)]
    if not targets:
        return projected
    try:
        check_scope = _resolve_scope_membership(
            targets, config or {}, tag_filter, inventory or [],
            filter_keys=("ONLY_UPDATE_CHECK", "EXCLUDE_UPDATE_CHECK"),
            internal_selection=internal_selection,
            allow_missing_tag_filter=True,
        )
        update_scope = _resolve_scope_membership(
            targets, config or {}, tag_filter, inventory or [],
            filter_keys=("ONLY", "EXCLUDE"),
            internal_selection=internal_selection,
            allow_missing_tag_filter=True,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return projected

    check_included_keys = {_target_scope_key(item) for item in check_scope["included"]}
    update_included_keys = {_target_scope_key(item) for item in update_scope["included"]}

    annotated = dict(projected)
    annotated_targets = []
    for raw in projected["targets"]:
        if not isinstance(raw, dict):
            annotated_targets.append(raw)
            continue
        item = dict(raw)
        key = _target_scope_key(item)
        excluded_from_check = key not in check_included_keys
        excluded_from_update = key not in update_included_keys
        item["excluded_from_check"] = excluded_from_check
        item["excluded_from_update"] = excluded_from_update
        is_skipped = (excluded_from_check and excluded_from_update) or item.get("check_status") == "skipped"
        item["skipped"] = is_skipped
        if is_skipped:
            item["check_status"] = "skipped"
            item["health_state"] = "unknown"
            if not isinstance(item.get("skip_reason"), dict):
                item["skip_reason"] = {
                    "code": "EXCLUDED_BY_CONFIG",
                    "message": "Excluded from check and update in settings.",
                }
        annotated_targets.append(item)
    annotated["targets"] = annotated_targets
    return annotated


def target_preview(payload, config, tag_filter, inventory, proxmox_resources=None,
                   filter_keys=("ONLY_UPDATE_CHECK", "EXCLUDE_UPDATE_CHECK"),
                   internal_selection=None):
    projected = canonical_inventory(payload, inventory, proxmox_resources)
    targets = [dict(item) for item in projected["targets"]]
    known_ids = {str(item.get("id", "")) for item in targets}

    membership = _resolve_scope_membership(
        targets, config, tag_filter, inventory,
        filter_keys=filter_keys,
        internal_selection=internal_selection,
        allow_missing_tag_filter=False,
    )
    only = membership["only"]
    exclude = membership["exclude"]
    eligible_ids = membership["eligible_ids"]
    external_ids = membership["external_ids"]
    internal_enabled = membership["internal_enabled"]
    only_internal = membership["only_internal"]
    active_internal = membership["active_internal"]
    selected_ids = membership["selected_ids"]
    only_active = membership["only_active"]
    included = membership["included"]
    excluded = membership["excluded"]
    mode = membership["mode"]

    def public_item(item, excluded_flag=False):
        kind = str(item.get("type", "")).lower()
        label = item.get("name") if kind not in {"host", "external"} else item.get("name") or str(item.get("id", "")).removeprefix("host:")
        if kind in {"lxc", "vm"} and item.get("name"):
            label = f"{item.get('id')} · {item.get('name')}"
        if item.get("reachable") is False:
            label = f"{label} · offline"
        entry = {"id": str(item.get("id", "")), "label": label or str(item.get("id", "")), "type": kind}
        if excluded_flag:
            entry["status"] = "skipped"
        return entry

    raw_tokens = [(token, True) for token in filter_tokens(only)] + [(token, False) for token in filter_tokens(exclude)]
    def token_has_match(token, eligible_scope):
        if token.lower() in external_ids:
            return True
        if token.isdigit():
            return token in (eligible_scope if eligible_scope is not None else known_ids)
        token_only, _ = resolve_filter_ids(
            token, "", tag_filter, eligible_scope,
            "check" if filter_keys[0].startswith("ONLY_UPDATE") else "update",
        )
        return bool(token_only)

    only_unknown = [token for token, from_only in raw_tokens
                    if from_only and not token_has_match(token, eligible_ids)]
    exclude_unknown = [token for token, from_only in raw_tokens
                       if not from_only and not token_has_match(token, None)]
    return {
        "mode": mode,
        "only_configured": only,
        "only_matches": len(only_internal) if internal_enabled else len(selected_ids),
        "only_active": active_internal if internal_enabled else only_active,
        "effective_selection": "only-matches" if (active_internal if internal_enabled else only_active) else "all-eligible",
        "included": [public_item(item) for item in included],
        "excluded": [public_item(item, excluded_flag=True) for item in excluded],
        "effective_count": len(included),
        "unknown": only_unknown + exclude_unknown,
        "only_unknown": only_unknown,
        "exclude_unknown": exclude_unknown,
        "inventory_available": bool(targets),
        "generated_at": projected.get("generated_at"),
    }


def _parse_iso_utc(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def local_host_boot_time():
    """Return the local host's UTC boot timestamp from /proc/stat btime."""
    try:
        with open("/proc/stat", encoding="utf-8") as source:
            for line in source:
                if line.startswith("btime "):
                    epoch = int(line.split()[1])
                    return datetime.fromtimestamp(epoch, tz=timezone.utc)
    except (OSError, ValueError, IndexError):
        return None
    return None


def local_host_reboot_marker_present():
    return os.path.exists("/var/run/reboot-required") or os.path.exists("/var/run/reboot-required.pkgs")


def _target_has_zero_pending_updates(target):
    updates = target.get("updates")
    avail = updates.get("available") if isinstance(updates, dict) else None
    if isinstance(avail, int) and not isinstance(avail, bool) and avail == 0:
        return True
    normal = target.get("normal_updates")
    security = target.get("security_updates")
    return (
        isinstance(normal, int) and not isinstance(normal, bool) and normal == 0
        and isinstance(security, int) and not isinstance(security, bool) and security == 0
        and avail in (0, None)
    )


def reconcile_reboot_status(payload, jobs=None, local_node=None, boot_time=None, local_reboot_marker=None):
    """Clear stale reboot_required flags when a completed reboot job or a
    post-check reboot of the local host has already occurred.
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
        return payload
    if local_node is None:
        local_node = socket.gethostname().split(".", 1)[0]
    if boot_time is None:
        boot_time = local_host_boot_time()
    if local_reboot_marker is None:
        local_reboot_marker = local_host_reboot_marker_present()

    completed_reboots = []
    for job in jobs or []:
        if not isinstance(job, dict):
            continue
        if job.get("type") != "reboot" or job.get("state") != "completed":
            continue
        job_time = _parse_iso_utc(job.get("finished_at")) or _parse_iso_utc(job.get("started_at"))
        job_target = str(job.get("target") or "").strip()
        if job_target and job_time is not None:
            completed_reboots.append((job_target, job_target.casefold(), job_time))

    reconciled_targets = []
    for item in payload["targets"]:
        if not isinstance(item, dict) or item.get("reboot_required") is not True:
            reconciled_targets.append(item)
            continue

        item_id = str(item.get("id") or "")
        item_type = str(item.get("type") or "").lower()
        ref_time = _parse_iso_utc(item.get("last_check"))
        last_update = item.get("last_update") if isinstance(item.get("last_update"), dict) else None
        if last_update and last_update.get("reboot_required") is True:
            upd_time = _parse_iso_utc(last_update.get("timestamp"))
            if upd_time is not None and (ref_time is None or upd_time > ref_time):
                ref_time = upd_time

        cleared = False
        # 1. Completed reboot job recorded after the check/update that flagged reboot_required.
        match_keys = {item_id.casefold()}
        is_local_host = False
        if item_type == "host":
            node_name = item_id.removeprefix("host:")
            match_keys.add(node_name.casefold())
            match_keys.add(f"host:{node_name}".casefold())
            if local_node and node_name.casefold() == local_node.casefold():
                is_local_host = True
                match_keys.add("local-host")
        for _raw_target, key_lower, job_time in completed_reboots:
            if key_lower in match_keys and (ref_time is None or job_time >= ref_time):
                cleared = True
                break

        # 2. Target recorded a rebooted_at timestamp at or after the check that flagged reboot_required.
        if not cleared and last_update and last_update.get("rebooted_at"):
            rebooted_time = _parse_iso_utc(last_update.get("rebooted_at"))
            if rebooted_time is not None and (ref_time is None or rebooted_time >= ref_time):
                cleared = True

        # 3. Local Proxmox host booted at/after the check that flagged reboot_required and
        #    no longer has /var/run/reboot-required*.
        if not cleared and is_local_host and boot_time is not None and ref_time is not None:
            if boot_time >= ref_time and not local_reboot_marker:
                cleared = True

        if not cleared:
            reconciled_targets.append(item)
            continue

        updated = dict(item)
        updated["reboot_required"] = False
        if updated.get("check_status") == "updates_available" and _target_has_zero_pending_updates(updated):
            updated["check_status"] = "ok"
        if isinstance(updated.get("last_update"), dict) and updated["last_update"].get("reboot_required") is True:
            updated_last = dict(updated["last_update"])
            updated_last["reboot_required"] = False
            updated["last_update"] = updated_last
        updated["health_state"] = derive_health_state(updated)
        reconciled_targets.append(updated)

    return {**payload, "targets": reconciled_targets}


def validate_inventory_text(content, script):
    if not script.is_file():
        raise ValueError("Target inventory validator is not installed.")
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
        handle.write(content)
        candidate = Path(handle.name)
    try:
        result = subprocess.run(["bash", str(script), str(candidate)], capture_output=True,
                                text=True, timeout=15, check=False)
    finally:
        candidate.unlink(missing_ok=True)
    if result.returncode:
        message = (result.stderr or result.stdout).strip()
        raise ValueError(message or "Target inventory is invalid.")


def validate_target_payload(payload, current_id=None):
    if not isinstance(payload, dict):
        raise ValueError("Target data must be an object.")
    target_id = payload.get("id", current_id)
    host = payload.get("host")
    user = payload.get("user", "root")
    port = payload.get("port", 22)
    if not isinstance(target_id, str) or not TARGET_RE.fullmatch(target_id):
        raise ValueError("Target name is invalid.")
    if current_id is not None and target_id != current_id:
        raise ValueError("Target names cannot be changed; remove and add a new target.")
    if not isinstance(host, str) or not HOST_RE.fullmatch(host):
        raise ValueError("Host or IP is invalid.")
    if not isinstance(user, str) or not USER_RE.fullmatch(user):
        raise ValueError("SSH user is invalid.")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("SSH port must be between 1 and 65535.")
    identity_file = payload.get("identity_file", "")
    if not isinstance(identity_file, str) or "\n" in identity_file or "\r" in identity_file or len(identity_file) > 1024:
        raise ValueError("Identity file must be a single-line path.")
    if identity_file and (not identity_file.startswith("/") or not Path(identity_file).is_file() or not os.access(identity_file, os.R_OK)):
        raise ValueError("Identity file must be an existing readable absolute path.")
    return {"id": target_id, "host": host, "user": user, "port": port,
            "transport": "ssh", "identity_file": identity_file}


def ssh_failure_message(_output=None, returncode=255):
    """Map only structured subprocess state, never OpenSSH diagnostic text."""
    return "SSH connection failed." if returncode == 255 else "Remote command failed."


def update_inventory_text(content, target, current_id=None, delete=False):
    headers = list(re.finditer(r"(?m)^\[([A-Za-z0-9_.-]+)\]\s*(?:#.*)?(?:\r?\n|$)", content))
    wanted_id = current_id or target["id"]
    index = next((i for i, match in enumerate(headers) if match.group(1) == wanted_id), None)
    if index is None and not delete:
        if content and not content.endswith("\n"):
            content += "\n"
        content += (f"\n[{target['id']}]\n" if content else f"[{target['id']}]\n")
        content += f"host={target['host']}\ntransport=ssh\nuser={target['user']}\nport={target['port']}\n"
        if target.get("identity_file"):
            content += f"identity_file={target['identity_file']}\n"
        return content
    if index is None:
        raise KeyError("target not found")
    start = headers[index].start()
    end = headers[index + 1].start() if index + 1 < len(headers) else len(content)
    section_text = content[start:end]
    if delete:
        return content[:start] + content[end:]
    replacements = {"host": target["host"], "transport": "ssh", "user": target["user"], "port": str(target["port"])}
    if target.get("identity_file"):
        replacements["identity_file"] = target["identity_file"]
    found = set()
    new_lines = []
    for line in section_text.splitlines(keepends=True):
        match = re.match(r"^(\s*)(host|port|transport|user|identity_file)(\s*=\s*)([^#\r\n]*?)(\s*(?:#.*)?)?(\r?\n)?$", line)
        if match and match.group(2) == "identity_file" and not target.get("identity_file"):
            continue
        if match and match.group(2) in replacements:
            key = match.group(2); found.add(key)
            new_lines.append(f"{match.group(1)}{key}{match.group(3)}{replacements[key]}{match.group(5) or ''}{match.group(6) or ''}")
        else:
            new_lines.append(line)
    if new_lines and not new_lines[-1].endswith("\n"):
        new_lines[-1] += "\n"
    new_lines.extend(f"{key}={replacements[key]}\n" for key in replacements if key not in found)
    return content[:start] + "".join(new_lines) + content[end:]


def locked_atomic_update(path, updater):
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = Path(str(path) + ".uu-lock")
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        content = path.read_text(encoding="utf-8") if path.exists() else ""
        updated = updater(content)
        mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o640
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as temp:
            temp.write(updated)
            temp.flush()
            os.fsync(temp.fileno())
            temporary = Path(temp.name)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)


class ProxmoxAuthError(Exception):
    def __init__(self, message="Proxmox authentication failed.", tfa=False,
                 authentication_failure=False, operation="unknown",
                 failure_class="unknown", http_status=None, returncode=None,
                 exception_type=None):
        super().__init__(message)
        self.tfa = tfa
        self.authentication_failure = authentication_failure
        self.operation = operation
        self.failure_class = failure_class
        self.http_status = http_status
        self.returncode = returncode
        self.exception_type = exception_type


class AuthorizationUnavailableError(Exception):
    """The Proxmox RBAC revalidation could not be completed."""


class ProxmoxAuth:
    API_URL = "http://127.0.0.1:85/api2/json"
    # Proxmox may spend a little longer rejecting an invalid second factor
    # than it does completing a valid one. Keep a bounded timeout without
    # misclassifying that authentication result as service unavailability.
    TIMEOUT = 5
    # Local pvesh authorization lookups can take slightly longer on newer PVE
    # releases while remaining a bounded, read-only authentication step.
    PVESH_TIMEOUT = 15
    AUTHORIZATION_TTL = 5 * 60

    def __init__(self):
        self._opener = build_opener(ProxyHandler({}))
        self._realm_cache = None
        self._authorization_cache = {}
        self._administrator_privileges_cache = None
        self._authorization_lock = threading.Lock()

    @staticmethod
    def _operation_for_path(path):
        return {
            "/access/domains": "realm discovery",
            "/access/ticket": "ticket request",
        }.get(path, "authentication request")

    @staticmethod
    def _pvesh_operation(args):
        if "/access/permissions" in args:
            return "authorization permissions"
        if "/access/roles" in args:
            return "authorization roles"
        return "authorization pvesh"

    @staticmethod
    def _is_timeout(error):
        reason = getattr(error, "reason", None)
        return isinstance(error, (TimeoutError, socket.timeout)) or isinstance(reason, (TimeoutError, socket.timeout))

    @staticmethod
    def _raise_error(message="Proxmox authentication failed.", **details):
        error = ProxmoxAuthError(message, **details)
        log_proxmox_auth_failure(error)
        raise error

    def _request(self, path, fields=None, request_host=None, request_origin=None):
        operation = {
            "/access/domains": "realm discovery",
            "/access/ticket": "ticket request",
        }.get(path, "api request")
        data = urlencode(fields).encode("utf-8") if fields is not None else None
        request = Request(self.API_URL + path, data=data, method="POST" if data else "GET")
        if data:
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
        if request_host:
            request.add_header("Host", request_host)
        if request_origin:
            request.add_header("Origin", request_origin)
        operation = self._operation_for_path(path)
        try:
            with self._opener.open(request, timeout=self.TIMEOUT) as response:
                response_body = response.read(1024 * 1024)
        except HTTPError as error:
            http_status = error.code if isinstance(error.code, int) else None
            try:
                payload = json.loads(error.read(1024 * 1024).decode("utf-8"))
            except (OSError, UnicodeError, ValueError):
                self._raise_error(
                    operation=operation,
                    failure_class=("http authentication failure" if http_status in {401, 403}
                                   else "malformed response"),
                    http_status=http_status,
                    exception_type=type(error).__name__,
                    authentication_failure=http_status in {401, 403},
                )
            self._raise_error(
                "Proxmox authentication failed.", tfa=self._has_tfa(payload),
                authentication_failure=http_status in {401, 403}, operation=operation,
                failure_class=("http authentication failure" if http_status in {401, 403}
                               else "http error"),
                http_status=http_status, exception_type=type(error).__name__,
            )
        except (TimeoutError, socket.timeout) as error:
            self._raise_error(operation=operation, failure_class="transport/timeout",
                              exception_type=type(error).__name__)
        except URLError as error:
            self._raise_error(operation=operation,
                              failure_class=("transport/timeout" if self._is_timeout(error)
                                             else "transport"),
                              exception_type=type(error).__name__)
        except OSError as error:
            self._raise_error(operation=operation, failure_class="transport",
                              exception_type=type(error).__name__)
        except (UnicodeError, ValueError) as error:
            self._raise_error(operation=operation, failure_class="malformed response",
                              exception_type=type(error).__name__)
        try:
            payload = json.loads(response_body.decode("utf-8"))
        except (UnicodeError, ValueError) as error:
            self._raise_error(operation=operation, failure_class="malformed response",
                              exception_type=type(error).__name__)
        if not isinstance(payload, dict) or "data" not in payload:
            self._raise_error("Malformed Proxmox API response.", operation=operation,
                              failure_class="malformed response")
        return payload["data"]

    @staticmethod
    def _has_tfa(payload):
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data, dict):
            return False
        if any(data.get(key) for key in ("need_tfa", "NeedTFA", "tfa_challenge", "challenge")):
            return True
        return ProxmoxAuth._is_partial_ticket(data.get("ticket"))

    @staticmethod
    def _is_partial_ticket(ticket):
        return isinstance(ticket, str) and ticket.startswith("PVE:!tfa!")

    @staticmethod
    def _partial_challenge(ticket):
        if not ProxmoxAuth._is_partial_ticket(ticket):
            return None
        encoded = ticket.split("!tfa!", 1)[1]
        try:
            decoded = unquote(encoded)
            challenge, _end = json.JSONDecoder().raw_decode(decoded)
        except (TypeError, UnicodeError, ValueError):
            return None
        return challenge if isinstance(challenge, dict) else None

    @staticmethod
    def _challenge_methods(challenge, realm_data=None):
        challenge = challenge if isinstance(challenge, dict) else {}
        realm_data = realm_data if isinstance(realm_data, dict) else {}
        methods = []
        challenge_type = str(challenge.get("type", "")).lower()
        realm_tfa = str(realm_data.get("tfa", "")).lower()
        if challenge.get("yubico") or challenge_type in {"yubico", "yubikey"} or realm_tfa == "yubico":
            methods.append("yubico")
        if challenge_type in {"webauthn", "u2f"} or challenge.get("webauthn") or challenge.get("u2f"):
            methods.append("webauthn")
        if challenge.get("totp") or challenge_type in {"tfa", "totp", "oath"} or realm_tfa in {"oath", "totp"}:
            methods.append("totp")
        if challenge.get("recovery"):
            methods.append("recovery")
        return list(dict.fromkeys(methods))

    def realms(self):
        now = time.monotonic()
        if self._realm_cache and now - self._realm_cache[0] < 30:
            return self._realm_cache[1]
        try:
            data = self._request("/access/domains")
        except ProxmoxAuthError as error:
            log_proxmox_auth_failure(error)
            raise
        if not isinstance(data, list):
            self._raise_error("Malformed Proxmox realm response.", operation="realm discovery",
                              failure_class="malformed response")
        realms = []
        for item in data:
            if not isinstance(item, dict):
                self._raise_error("Malformed Proxmox realm response.", operation="realm discovery",
                                  failure_class="malformed response")
            realm = item.get("realm")
            if not isinstance(realm, str) or not REALM_RE.fullmatch(realm):
                self._raise_error("Malformed Proxmox realm response.", operation="realm discovery",
                                  failure_class="malformed response")
            comment = item.get("comment", "")
            if not isinstance(comment, str):
                self._raise_error("Malformed Proxmox realm response.", operation="realm discovery",
                                  failure_class="malformed response")
            realms.append({"realm": realm, "comment": comment, "type": str(item.get("type", "")),
                           "tfa": str(item.get("tfa", ""))})
        if not realms:
            self._raise_error("No Proxmox authentication realms are configured.",
                              operation="realm discovery", failure_class="configuration")
        default_realm = next((item["realm"] for item in realms if item["realm"] == "pam"), realms[0]["realm"])
        result = {"realms": realms, "default_realm": default_realm}
        self._realm_cache = (now, result)
        return result

    def _pvesh_json(self, args):
        command = ["pvesh", *args, "--output-format", "json"]
        operation = self._pvesh_operation(args)
        try:
            result = subprocess.run(command, capture_output=True, text=True,
                                    timeout=self.PVESH_TIMEOUT, check=False)
        except subprocess.TimeoutExpired as error:
            self._raise_error("Proxmox authorization is unavailable.", operation=operation,
                              failure_class="transport/timeout", exception_type=type(error).__name__)
        except OSError as error:
            self._raise_error("Proxmox authorization is unavailable.", operation=operation,
                              failure_class="pvesh failure", exception_type=type(error).__name__)
        if result.returncode:
            self._raise_error("Proxmox authorization is unavailable.", operation=operation,
                              failure_class="pvesh failure", returncode=result.returncode)
        try:
            return json.loads(result.stdout)
        except (TypeError, ValueError) as error:
            self._raise_error("Malformed Proxmox authorization response.", operation=operation,
                              failure_class="malformed response", exception_type=type(error).__name__)

    def _administrator_privileges(self, now):
        cached = self._administrator_privileges_cache
        if cached and cached[0] > now:
            return cached[1]
        try:
            roles = self._pvesh_json(["get", "/access/roles"])
        except ProxmoxAuthError as error:
            log_proxmox_auth_failure(error)
            raise
        if not isinstance(roles, list):
            self._raise_error("Malformed Proxmox role response.", operation="authorization roles",
                              failure_class="malformed response")
        administrator = next((item for item in roles
                              if isinstance(item, dict) and item.get("roleid") == "Administrator"), None)
        privileges = administrator.get("privs") if administrator else None
        if not isinstance(privileges, str) or not privileges:
            self._raise_error("Proxmox Administrator role is unavailable.",
                              operation="authorization roles", failure_class="malformed response")
        result = {privilege for privilege in privileges.split(",") if privilege}
        self._administrator_privileges_cache = (now + self.AUTHORIZATION_TTL, result)
        return result

    def authorized(self, userid):
        if (not isinstance(userid, str) or not 1 <= len(userid) <= 256
                or any(ord(character) < 0x20 or ord(character) == 0x7f for character in userid)):
            return False
        username, separator, realm = userid.rpartition("@")
        if not separator or not username or not REALM_RE.fullmatch(realm):
            return False
        now = time.monotonic()
        with self._authorization_lock:
            cached = self._authorization_cache.get(userid)
            if cached and cached[0] > now:
                return cached[1]
            try:
                permissions = self._pvesh_json(["get", "/access/permissions", "--path", "/",
                                                "--userid", userid])
            except ProxmoxAuthError as error:
                log_proxmox_auth_failure(error)
                raise
            if not isinstance(permissions, dict) or not isinstance(permissions.get("/"), dict):
                self._raise_error("Malformed Proxmox permission response.",
                                  operation="authorization permissions", failure_class="malformed response")
            effective = {key for key, value in permissions["/"].items() if value}
            result = self._administrator_privileges(now).issubset(effective)
            self._authorization_cache[userid] = (now + self.AUTHORIZATION_TTL, result)
            return result

    @staticmethod
    def _valid_username(username):
        return (isinstance(username, str) and 0 < len(username) <= 128
                and all(0x20 <= ord(character) != 0x7f for character in username))

    def authenticate(self, username, password, realm, request_host=None, request_origin=None):
        if not self._valid_username(username):
            return {"ok": False, "code": "LOGIN_FAILED", "message": "Invalid credentials."}
        if not isinstance(realm, str):
            return {"ok": False, "code": "LOGIN_FAILED", "message": "Invalid credentials."}
        try:
            available = self.realms()
            realm_data = next((item for item in available["realms"] if item["realm"] == realm), None)
            if realm_data is None:
                return {"ok": False, "code": "LOGIN_FAILED", "message": "Invalid credentials."}
            request_fields = {"username": username, "password": password, "realm": realm}
            if request_host is None and request_origin is None:
                data = self._request("/access/ticket", request_fields)
            else:
                data = self._request("/access/ticket", request_fields, request_host, request_origin)
            if self._has_tfa({"data": data}):
                ticket = data.get("ticket") if isinstance(data, dict) else None
                challenge = self._partial_challenge(ticket)
                if not challenge:
                    return {"ok": False, "code": "TFA_REQUIRED",
                            "message": "Two-factor authentication is required.", "challenge": None}
                return {"ok": False, "code": "TFA_REQUIRED",
                        "message": "Two-factor authentication is required.",
                        "challenge": {"username": data.get("username") or f"{username}@{realm}",
                                       "realm": realm, "partial_ticket": ticket,
                                       "methods": self._challenge_methods(challenge, realm_data),
                                       "public_challenge": challenge}}
            if not isinstance(data, dict) or not isinstance(data.get("ticket"), str) or not data["ticket"]:
                return {"ok": False, "code": "LOGIN_FAILED", "message": "Invalid credentials."}
            if self._is_partial_ticket(data["ticket"]):
                return {"ok": False, "code": "TFA_REQUIRED",
                        "message": "Two-factor authentication is required but not supported by this login flow."}
            userid = data.get("username")
            if not isinstance(userid, str):
                userid = f"{username}@{realm}"
            if not self.authorized(userid):
                return {"ok": False, "code": "LOGIN_UNAUTHORIZED", "message": "This Proxmox account is not authorized for Ultimate Updater."}
            return {"ok": True, "user": userid}
        except ProxmoxAuthError as error:
            log_proxmox_auth_failure(error)
            if error.tfa:
                return {"ok": False, "code": "TFA_REQUIRED",
                        "message": "Two-factor authentication is required.", "challenge": None}
            if error.authentication_failure:
                return {"ok": False, "code": "LOGIN_FAILED", "message": "Invalid credentials."}
            return {"ok": False, "code": "LOGIN_FAILED", "message": "Proxmox authentication is unavailable."}

    def complete_tfa(self, username, realm, partial_ticket, factor, response,
                     request_host=None, request_origin=None):
        if not self._valid_username(username) or not isinstance(realm, str):
            return {"ok": False, "code": "LOGIN_FAILED", "message": "Invalid credentials."}
        if factor not in {"totp", "recovery", "yubico", "webauthn"} or not isinstance(response, str) or not response:
            return {"ok": False, "code": "TFA_UNSUPPORTED", "message": "That two-factor method is unavailable."}
        if factor == "webauthn":
            if not isinstance(request_origin, str) or not request_origin.lower().startswith("https://"):
                return {"ok": False, "code": "TFA_UNSUPPORTED", "message": "WebAuthn requires a secure HTTPS login origin."}
            try:
                assertion = json.loads(response)
            except (TypeError, ValueError):
                assertion = None
            if (not isinstance(assertion, dict) or
                    not all(isinstance(assertion.get(key), str) and assertion[key] for key in
                            ("id", "type", "challenge", "rawId")) or
                    not isinstance(assertion.get("response"), dict) or
                    not all(isinstance(assertion["response"].get(key), str) and assertion["response"][key]
                            for key in ("authenticatorData", "clientDataJSON", "signature"))):
                return {"ok": False, "code": "TFA_FAILED", "message": "The WebAuthn response was invalid."}
        if not self._is_partial_ticket(partial_ticket):
            return {"ok": False, "code": "TFA_EXPIRED", "message": "The two-factor login challenge is invalid or expired."}
        try:
            request_fields = {
                "username": username,
                "password": f"{factor}:{response}",
                "realm": realm,
                "tfa-challenge": partial_ticket,
            }
            if request_host is None and request_origin is None:
                data = self._request("/access/ticket", request_fields)
            else:
                data = self._request("/access/ticket", request_fields, request_host, request_origin)
            if not isinstance(data, dict) or not isinstance(data.get("ticket"), str) or not data["ticket"]:
                return {"ok": False, "code": "TFA_FAILED", "message": "The two-factor response was rejected."}
            if self._is_partial_ticket(data["ticket"]) or self._has_tfa({"data": data}):
                return {"ok": False, "code": "TFA_FAILED", "message": "The two-factor response was rejected."}
            userid = data.get("username") or f"{username}@{realm}"
            if not self.authorized(userid):
                return {"ok": False, "code": "LOGIN_UNAUTHORIZED", "message": "This Proxmox account is not authorized for Ultimate Updater."}
            return {"ok": True, "user": userid}
        except ProxmoxAuthError as error:
            log_proxmox_auth_failure(error)
            if error.tfa:
                return {"ok": False, "code": "TFA_FAILED", "message": "The two-factor response was rejected."}
            if error.authentication_failure:
                return {"ok": False, "code": "TFA_FAILED", "message": "The two-factor response was rejected."}
            return {"ok": False, "code": "LOGIN_FAILED", "message": "Proxmox authentication is unavailable."}


class AuthStore:
    SESSION_SECONDS = 8 * 60 * 60
    TFA_SECONDS = 5 * 60
    TFA_MAX_ATTEMPTS = 5
    TFA_MAX_ACTIVE = 64
    TFA_MAX_ACTIVE_PER_USER = 2
    TFA_MAX_ACTIVE_PER_CLIENT = 4
    TFA_START_WINDOW = 60
    TFA_MAX_STARTS_PER_USER = 5
    TFA_MAX_STARTS_PER_CLIENT = 20
    TFA_MAX_STARTS_GLOBAL = 128

    def __init__(self, path):
        self.path = path
        self.sessions = {}
        self.failed_logins = {}
        self.tfa_challenges = {}
        self.tfa_starts = {"user": {}, "client": {}}
        self.tfa_start_events = []
        self.tfa_lock = threading.Lock()
        configured_backend = os.environ.get("UU_AUTH_BACKEND", "").strip().lower()
        self.backend = configured_backend or "proxmox"
        self.proxmox = ProxmoxAuth()
        configured_user = os.environ.get("WEB_UI_PAM_USER")
        if configured_user is None:
            self.pam_user = "root"
        elif USER_RE.fullmatch(configured_user):
            self.pam_user = configured_user
        else:
            self.pam_user = None

    @property
    def configured(self):
        if self.backend == "proxmox":
            try:
                self.proxmox.realms()
                return True
            except ProxmoxAuthError as error:
                log_proxmox_auth_failure(error)
                return False
        if self.backend == "pam":
            return (self.pam_user is not None and pam_authenticate is not None
                    and Path("/etc/pam.d/login").is_file())
        if self.backend != "internal":
            return False
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return isinstance(data, dict) and bool(data.get("username")) and bool(data.get("password_hash"))
        except (OSError, ValueError, TypeError):
            return False

    def realms(self):
        if self.backend == "proxmox":
            return self.proxmox.realms()
        if self.backend == "internal":
            return {"realms": [{"realm": "internal", "comment": "Ultimate Updater internal authentication", "type": "internal"}],
                    "default_realm": "internal"}
        if self.backend == "pam":
            return {"realms": [{"realm": "pam", "comment": "Linux PAM standard authentication", "type": "pam"}],
                    "default_realm": "pam"}
        raise ProxmoxAuthError("Unsupported authentication backend.")

    def verify(self, username, password):
        if self.backend == "proxmox":
            return False
        if self.backend == "pam":
            return (self.pam_user is not None and username == self.pam_user
                    and pam_authenticate is not None
                    and pam_authenticate(username, password))
        if self.backend != "internal":
            return False
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not hmac.compare_digest(str(data.get("username", "")), username):
                return False
            salt = base64.b64decode(data["salt"])
            expected = base64.b64decode(data["password_hash"])
            actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                                         int(data.get("iterations", 210000)))
            return hmac.compare_digest(actual, expected)
        except (OSError, ValueError, TypeError, KeyError):
            return False

    def login(self, username, password, realm, client, request_host=None, request_origin=None):
        now = time.time()
        attempts, window = self.failed_logins.get(client, (0, now))
        if now - window >= 60:
            attempts, window = 0, now
        if attempts >= 5:
            return {"ok": False, "code": "LOGIN_RATE_LIMITED", "message": "Too many login attempts."}
        if self.backend == "proxmox":
            result = self.proxmox.authenticate(username, password, realm, request_host, request_origin)
            if result.get("code") == "TFA_REQUIRED" and result.get("challenge"):
                challenge = result["challenge"]
                methods = [method for method in challenge["methods"]
                           if method in {"totp", "recovery", "yubico", "webauthn"}]
                if not isinstance(request_origin, str) or not request_origin.lower().startswith("https://"):
                    methods = [method for method in methods if method != "webauthn"]
                if not methods:
                    return {"ok": False, "code": "TFA_UNSUPPORTED",
                            "message": "This Proxmox two-factor method is not supported by this Web UI."}
                now = time.time()
                user_key = f"{challenge['realm']}:{challenge['username']}"
                client_key = str(client or "unknown")
                with self.tfa_lock:
                    self._purge_tfa(now)
                    user_active = sum(item["userid"] == challenge["username"]
                                      for item in self.tfa_challenges.values())
                    client_active = sum(item["client"] == client_key
                                        for item in self.tfa_challenges.values())
                    if (len(self.tfa_challenges) >= self.TFA_MAX_ACTIVE
                            or user_active >= self.TFA_MAX_ACTIVE_PER_USER
                            or client_active >= self.TFA_MAX_ACTIVE_PER_CLIENT
                            or len(self.tfa_start_events) >= self.TFA_MAX_STARTS_GLOBAL
                            or not self._tfa_start_allowed("user", user_key)
                            or not self._tfa_start_allowed("client", client_key)):
                        return {"ok": False, "code": "TFA_RATE_LIMITED",
                                "message": "Too many pending two-factor login attempts."}
                    self._record_tfa_start("user", user_key, now)
                    self._record_tfa_start("client", client_key, now)
                    self.tfa_start_events.append(now)
                    challenge_id = secrets.token_urlsafe(32)
                    binding = secrets.token_urlsafe(24)
                    self.tfa_challenges[challenge_id] = {
                        "username": challenge["username"].split("@", 1)[0],
                        "userid": challenge["username"],
                        "realm": challenge["realm"],
                        "client": client_key,
                        "partial_ticket": challenge["partial_ticket"],
                        "methods": tuple(methods),
                        "public_challenge": challenge.get("public_challenge", {}),
                        "binding": binding,
                        "created": now,
                        "expires": now + self.TFA_SECONDS,
                        "attempts": 0,
                        "busy": False,
                    }
                return {"ok": False, "code": "TFA_REQUIRED", "message": result["message"],
                        "challenge_id": challenge_id, "methods": methods,
                        "public_challenge": challenge.get("public_challenge", {}),
                        "expires_at": int((now + self.TFA_SECONDS) * 1000),
                        "_tfa_binding": binding}
            if not result.get("ok"):
                self.failed_logins[client] = (attempts + 1, window)
                return result
            authenticated_user = result["user"]
        else:
            authenticated_user = username
            try:
                if realm not in {item["realm"] for item in self.realms()["realms"]}:
                    self.failed_logins[client] = (attempts + 1, window)
                    return {"ok": False, "code": "LOGIN_FAILED", "message": "Invalid credentials."}
            except ProxmoxAuthError:
                self.failed_logins[client] = (attempts + 1, window)
                return {"ok": False, "code": "LOGIN_FAILED", "message": "Authentication configuration is unavailable."}
            if not self.verify(username, password):
                self.failed_logins[client] = (attempts + 1, window)
                return {"ok": False, "code": "LOGIN_FAILED", "message": "Invalid credentials."}
        self.failed_logins.pop(client, None)
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        self.sessions[token] = {"user": authenticated_user, "csrf": csrf,
                                "expires": time.time() + self.SESSION_SECONDS}
        return {"ok": True, "token": token, "csrf": csrf, "user": authenticated_user}

    def _purge_tfa(self, now=None):
        now = time.time() if now is None else now
        for challenge_id, challenge in list(self.tfa_challenges.items()):
            if challenge["expires"] <= now:
                self.tfa_challenges.pop(challenge_id, None)
        cutoff = now - self.TFA_START_WINDOW
        for scope in self.tfa_starts.values():
            for key, timestamps in list(scope.items()):
                current = [stamp for stamp in timestamps if stamp > cutoff]
                if current:
                    scope[key] = current
                else:
                    scope.pop(key, None)
        self.tfa_start_events[:] = [stamp for stamp in self.tfa_start_events if stamp > cutoff]

    def _tfa_start_allowed(self, scope_name, key):
        timestamps = self.tfa_starts[scope_name].get(key, [])
        return len(timestamps) < (self.TFA_MAX_STARTS_PER_USER if scope_name == "user"
                                  else self.TFA_MAX_STARTS_PER_CLIENT)

    def _record_tfa_start(self, scope_name, key, now):
        self.tfa_starts[scope_name].setdefault(key, []).append(now)

    def cancel_tfa(self, challenge_id, binding):
        if not isinstance(challenge_id, str):
            return
        with self.tfa_lock:
            challenge = self.tfa_challenges.get(challenge_id)
            if challenge and hmac.compare_digest(challenge["binding"], str(binding or "")):
                self.tfa_challenges.pop(challenge_id, None)

    def complete_tfa(self, challenge_id, factor, response, binding,
                     request_host=None, request_origin=None):
        now = time.time()
        with self.tfa_lock:
            self._purge_tfa(now)
            challenge = self.tfa_challenges.get(challenge_id)
            if not challenge or not isinstance(binding, str) or not hmac.compare_digest(challenge["binding"], binding):
                return {"ok": False, "code": "TFA_EXPIRED", "message": "The two-factor login challenge is invalid or expired."}
            if challenge["busy"]:
                return {"ok": False, "code": "TFA_BUSY", "message": "That two-factor login attempt is already in progress."}
            if factor not in challenge["methods"]:
                return {"ok": False, "code": "TFA_UNSUPPORTED", "message": "That two-factor method is unavailable."}
            challenge["busy"] = True
            challenge["attempts"] += 1

        result = {"ok": False, "code": "TFA_FAILED", "message": "The two-factor response was rejected."}
        accepted = False
        try:
            result = self.proxmox.complete_tfa(challenge["username"], challenge["realm"],
                                               challenge["partial_ticket"], factor, response,
                                               request_host, request_origin)
        finally:
            with self.tfa_lock:
                current = self.tfa_challenges.get(challenge_id)
                if current:
                    current["busy"] = False
                    accepted = result.get("ok") and current["expires"] > time.time()
                    if result.get("ok") or current["attempts"] >= self.TFA_MAX_ATTEMPTS:
                        self.tfa_challenges.pop(challenge_id, None)

        if not result.get("ok"):
            return result
        if not accepted:
            return {"ok": False, "code": "TFA_EXPIRED", "message": "The two-factor login challenge is invalid or expired."}
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        self.sessions[token] = {"user": result["user"], "csrf": csrf,
                                "expires": time.time() + self.SESSION_SECONDS}
        return {"ok": True, "token": token, "csrf": csrf, "user": result["user"]}

    def trusted_proxy_session(self, identity):
        """Create a short-lived WebUI session for an already authenticated gateway identity."""
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        self.sessions[token] = {
            "user": identity,
            "csrf": csrf,
            "expires": time.time() + self.SESSION_SECONDS,
            "auth_method": "trusted-proxy",
            "proxy_identity": identity,
        }
        return {"ok": True, "token": token, "csrf": csrf, "user": identity}

    def session(self, token):
        item = self.sessions.get(token)
        if not item:
            return None
        if item["expires"] <= time.time():
            self.sessions.pop(token, None)
            return None
        if self.backend == "proxmox" and item.get("auth_method") != "trusted-proxy":
            try:
                if not self.proxmox.authorized(item["user"]):
                    self.sessions.pop(token, None)
                    return None
            except ProxmoxAuthError as error:
                log_proxmox_auth_failure(error)
                raise AuthorizationUnavailableError from error
        item["expires"] = time.time() + self.SESSION_SECONDS
        return item

    def logout(self, token):
        self.sessions.pop(token, None)


FRESHNESS_CLOCK_SKEW_SECONDS = 300
PACKAGE_FRESHNESS_DEFAULT_MAX_AGE_SECONDS = 86400
PACKAGE_FRESHNESS_MIN_MAX_AGE_SECONDS = 60
PACKAGE_FRESHNESS_MAX_MAX_AGE_SECONDS = 604800
def bounded_package_freshness_max_age(value):
    """Return a bounded package-freshness TTL without raising on bad config."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return PACKAGE_FRESHNESS_DEFAULT_MAX_AGE_SECONDS
    if not PACKAGE_FRESHNESS_MIN_MAX_AGE_SECONDS <= parsed <= PACKAGE_FRESHNESS_MAX_MAX_AGE_SECONDS:
        return PACKAGE_FRESHNESS_DEFAULT_MAX_AGE_SECONDS
    return parsed


def parse_aware_timestamp(value):
    """Parse only explicit, timezone-aware ISO timestamps as UTC."""
    if not isinstance(value, str) or not value:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if stamp.tzinfo is None:
        return None
    return stamp.astimezone(timezone.utc)


def timestamp_age_seconds(value, now=None):
    """Return a non-negative age, or None for invalid/far-future timestamps."""
    stamp = parse_aware_timestamp(value)
    current = now if now is not None else datetime.now(timezone.utc)
    if stamp is None or current.tzinfo is None:
        return None
    current = current.astimezone(timezone.utc)
    age = (current - stamp).total_seconds()
    if age < -FRESHNESS_CLOCK_SKEW_SECONDS:
        return None
    return max(0.0, age)


def classify_timestamp(value, max_age_seconds, now=None):
    age = timestamp_age_seconds(value, now=now)
    if age is None:
        return "unknown", None
    return ("current" if age <= max_age_seconds else "stale"), int(age + 0.999999)


def package_data_is_valid(target):
    updates = target.get("updates") if isinstance(target, dict) else None
    available = updates.get("available") if isinstance(updates, dict) else None
    return type(available) is int and available >= 0


def package_freshness(target, max_age_seconds=PACKAGE_FRESHNESS_DEFAULT_MAX_AGE_SECONDS, now=None):
    """Classify proven package data independently from document freshness."""
    if not isinstance(target, dict):
        return {"state": "unknown", "checked_at": None, "age_seconds": None}

    check_status = target.get("check_status")
    checked_value = target.get("package_checked_at")
    checked_stamp = parse_aware_timestamp(checked_value)
    checked_age = timestamp_age_seconds(checked_value, now=now) if checked_stamp else None
    if checked_value is not None and checked_stamp is None:
        return {"state": "unknown", "checked_at": None, "age_seconds": None}

    if checked_stamp is None:
        neutral_status = (
            check_status is None
            or (isinstance(check_status, str)
                and check_status in {"", "unknown", "not_checked", "skipped", "stopped", "history_only"})
        )
        state = "not_checked" if neutral_status else "unknown"
        return {"state": state, "checked_at": None, "age_seconds": None}

    data_valid = package_data_is_valid(target)
    if "package_data_invalidated" in target and type(target.get("package_data_invalidated")) is not bool:
        return {"state": "unknown", "checked_at": None, "age_seconds": None}
    if "package_mutation_generation" not in target:
        return {"state": "unknown", "checked_at": None, "age_seconds": None}
    if type(target.get("package_mutation_generation")) is not int or target.get("package_mutation_generation") < 0:
        return {"state": "unknown", "checked_at": None, "age_seconds": None}
    if "package_mutation_in_progress" in target and type(target.get("package_mutation_in_progress")) is not bool:
        return {"state": "unknown", "checked_at": None, "age_seconds": None}
    has_invalidation_marker = "package_data_invalidated" in target
    invalidated = target.get("package_data_invalidated") is True
    if target.get("package_mutation_in_progress") is True:
        invalidated = True
    provenance_unknown = False
    neutral_check = (
        check_status is None
        or (isinstance(check_status, str)
            and check_status in {"", "not_checked", "skipped", "stopped"})
    )
    # A reachable=false observation is compatible with a retained neutral
    # skip.  For an actual non-neutral check it is contradictory provenance.
    if target.get("reachable") is not True and not neutral_check:
        provenance_unknown = True

    last_update = target.get("last_update")
    if (not has_invalidation_marker and isinstance(last_update, dict) and
            str(last_update.get("status") or "unknown").lower() not in {"", "unknown", "pending"}):
        update_stamp = parse_aware_timestamp(last_update.get("timestamp"))
        if update_stamp is None:
            provenance_unknown = True
        elif update_stamp >= checked_stamp:
            invalidated = True

    last_check = parse_aware_timestamp(target.get("last_check"))
    if isinstance(check_status, str) and check_status in {"error", "offline"}:
        if last_check is None:
            provenance_unknown = True
        elif last_check > checked_stamp:
            invalidated = True
        else:
            # Equal timestamps have only second precision in legacy records;
            # they cannot prove whether the error followed the package check.
            provenance_unknown = True

    if not data_valid or provenance_unknown:
        state = "unknown"
    elif invalidated:
        state = "stale"
    elif checked_age is None:
        state = "unknown"
    else:
        state = "current" if checked_age <= max_age_seconds else "stale"
    return {
        "state": state,
        "checked_at": checked_stamp.isoformat().replace("+00:00", "Z"),
        "age_seconds": int(checked_age + 0.999999) if checked_age is not None else None,
    }


class StatusSummaryDataError(ValueError):
    """The persisted status document cannot safely be summarized."""


def build_status_summary(payload, max_age_seconds=86400, now=None, package_max_age_seconds=None):
    """Return bounded aggregate observability, never target inventory or control URLs."""
    if (not isinstance(payload, dict) or type(payload.get("schema_version")) is not int
            or payload.get("schema_version") != 1 or not isinstance(payload.get("targets"), list)):
        raise StatusSummaryDataError("invalid status payload")
    targets = payload["targets"]
    if len(targets) > 10000 or any(not isinstance(item, dict) for item in targets):
        raise StatusSummaryDataError("invalid status target list")
    if package_max_age_seconds is None:
        package_max_age_seconds = PACKAGE_FRESHNESS_DEFAULT_MAX_AGE_SECONDS
    current = now if now is not None else datetime.now(timezone.utc)
    document_state, document_age = classify_timestamp(payload.get("generated_at"), max_age_seconds, now=current)

    successful_statuses = {"ok", "updates_available"}
    failed_statuses = {"error", "offline"}
    reachable = sum(item.get("reachable") is True for item in targets)
    unreachable = sum(item.get("reachable") is False for item in targets)
    successfully_checked = sum(
        item.get("reachable") is True and isinstance(item.get("check_status"), str)
        and item.get("check_status") in successful_statuses
        for item in targets
    )
    failed = sum(
        isinstance(item.get("check_status"), str)
        and item.get("check_status") in failed_statuses
        for item in targets
    )
    unknown = sum(
        item.get("reachable") not in (True, False)
        or not isinstance(item.get("check_status"), str)
        or item.get("check_status") not in successful_statuses | failed_statuses
        for item in targets
    )
    unknown_updates = 0
    known_updates = 0
    unknown_reboot = 0
    required_reboot = 0
    package_counts = {"current": 0, "stale": 0, "not_checked": 0, "unknown": 0}
    for item in targets:
        available = item.get("updates")
        available = available.get("available") if isinstance(available, dict) else None
        observation_known = (
            item.get("reachable") is True and isinstance(item.get("check_status"), str)
            and item.get("check_status") in successful_statuses
        )
        if observation_known and type(available) is int and available >= 0:
            known_updates += available
        else:
            unknown_updates += 1
        reboot = item.get("reboot_required")
        if observation_known and reboot is True:
            required_reboot += 1
        elif observation_known and reboot is False:
            pass
        else:
            unknown_reboot += 1
        package_state = package_freshness(item, package_max_age_seconds, now=current)["state"]
        package_counts[package_state] += 1

    return {
        "schema_version": 1,
        "state": document_state,
        "generated_at": payload.get("generated_at") if isinstance(payload.get("generated_at"), str) else None,
        "age_seconds": document_age,
        "targets": {
            "total": len(targets),
            "reachable": reachable,
            "unreachable": unreachable,
            "checked": successfully_checked,
            "unknown": unknown,
            "failed": failed,
            "unknown_updates": unknown_updates,
            "unknown_reboot": unknown_reboot,
        },
        "package_freshness": package_counts,
        "updates_available": (
            known_updates if document_state == "current" and targets and not unknown_updates else None
        ),
        "reboot_required": (
            required_reboot if document_state == "current" and targets and not unknown_reboot else None
        ),
    }


class StatusHandler(BaseHTTPRequestHandler):
    server_version = "UltimateUpdaterUI/1"
    protocol_version = "HTTP/1.1"

    def handle_one_request(self):
        """Keep authentication and response state scoped to one HTTP request."""
        for name in (
            "_current_session",
            "_trusted_proxy_error",
            "_response_cookies",
        ):
            self.__dict__.pop(name, None)
        return super().handle_one_request()

    def _request_cookie(self, name):
        prefix = f"{name}="
        return next((part.strip()[len(prefix):] for part in self.headers.get("Cookie", "").split(";")
                     if part.strip().startswith(prefix)), "")

    def _proxy_header_values(self, name):
        values = self.headers.get_all(name)
        return values if isinstance(values, list) else ([] if values is None else [values])

    def _trusted_proxy_identity(self):
        """Validate the gateway proof on every request using only the TCP peer."""
        config = getattr(self.server, "trusted_proxy_auth", None)
        if not isinstance(config, dict) or not config.get("enabled"):
            return None
        identity_header = config["identity_header"]
        assertion_header = config["assertion_header"]
        identity_values = self._proxy_header_values(identity_header)
        assertion_values = self._proxy_header_values(assertion_header)
        if not identity_values and not assertion_values:
            return None
        try:
            peer = ipaddress.ip_address(self.client_address[0])
        except (IndexError, ValueError):
            self._trusted_proxy_error = "trusted proxy peer is invalid"
            return None
        if not any(peer in network for network in getattr(self.server, "trusted_proxy_networks", ())):
            self._trusted_proxy_error = "trusted proxy peer is not allowed"
            return None
        if len(identity_values) != 1 or len(assertion_values) != 1:
            self._trusted_proxy_error = "trusted proxy credentials are ambiguous"
            return None
        identity = identity_values[0]
        assertion = assertion_values[0]
        if not isinstance(identity, str) or not PROXY_IDENTITY_RE.fullmatch(identity):
            self._trusted_proxy_error = "trusted proxy identity is invalid"
            return None
        if identity not in config["identities"]:
            self._trusted_proxy_error = "trusted proxy identity is not allowed"
            return None
        if not isinstance(assertion, str) or not PROXY_ASSERTION_RE.fullmatch(assertion):
            self._trusted_proxy_error = "trusted proxy assertion is invalid"
            return None
        try:
            expected = _read_gateway_assertion(config["assertion_file"])
        except TrustedProxyAuthError:
            self._trusted_proxy_error = "trusted proxy assertion is unavailable"
            return None
        if not hmac.compare_digest(assertion, expected):
            self._trusted_proxy_error = "trusted proxy assertion is invalid"
            return None
        self._trusted_proxy_error = None
        return identity

    def current_session(self):
        if hasattr(self, "_current_session"):
            return self._current_session
        token = self._request_cookie("UU_SESSION")
        try:
            session = self.server.auth.session(token) if token else None
        except AuthorizationUnavailableError:
            raise
        proxy_identity = self._trusted_proxy_identity()
        if proxy_identity is not None:
            if session:
                if (session.get("auth_method") != "trusted-proxy"
                        or not hmac.compare_digest(str(session.get("proxy_identity", "")), proxy_identity)):
                    if token:
                        self.server.auth.logout(token)
                    self._current_session = None
                    return None
                self._current_session = session
                return session
            created = self.server.auth.trusted_proxy_session(proxy_identity)
            self._response_cookies = getattr(self, "_response_cookies", [])
            secure = "; Secure" if self.request_is_secure() else ""
            self._response_cookies.append(
                f"UU_SESSION={created['token']}; Path=/; Max-Age={AuthStore.SESSION_SECONDS}; HttpOnly; SameSite=Lax{secure}"
            )
            self._current_session = self.server.auth.session(created["token"])
            return self._current_session
        if getattr(self, "_trusted_proxy_error", None):
            if session and session.get("auth_method") == "trusted-proxy" and token:
                self.server.auth.logout(token)
            self._current_session = None
            return None
        if session and session.get("auth_method") == "trusted-proxy":
            if token:
                self.server.auth.logout(token)
            self._current_session = None
            return None
        self._current_session = session
        return session

    def authorization_unavailable(self):
        self.send_json(error_payload(
            "AUTHORIZATION_UNAVAILABLE", "Proxmox authorization is temporarily unavailable."
        ), HTTPStatus.SERVICE_UNAVAILABLE)
        return False

    def auth_error(self, message="Authentication required.", status=HTTPStatus.UNAUTHORIZED):
        self.send_json(error_payload("AUTH_REQUIRED", message), status)
        return False

    def authenticated(self):
        try:
            session = self.current_session()
        except AuthorizationUnavailableError:
            return self.authorization_unavailable()
        if session:
            return True
        if getattr(self, "_trusted_proxy_error", None):
            return self.auth_error("Trusted proxy authentication was rejected.")
        if not self.server.auth.configured:
            return self.auth_error("Web authentication is not configured.", HTTPStatus.SERVICE_UNAVAILABLE)
        return self.auth_error()

    def status_api_authorized(self):
        """Keep the original unversioned endpoint on the same token boundary."""
        return self.api_token_authorized("read", legacy=True) is not None

    def api_token_authorized(self, permission="read", legacy=False):
        """Authenticate a machine request without touching WebUI sessions."""
        if not self.request_is_secure():
            self.send_json(error_payload("HTTPS_REQUIRED", "Machine API access requires HTTPS."), HTTPStatus.SERVICE_UNAVAILABLE)
            return None
        token_file = getattr(self.server, "api_token_file", None)
        if token_file is None:
            token_file = getattr(self.server, "status_api_token_file", None)
        if token_file is None:
            self.send_json(error_payload("API_DISABLED", "The integration API is disabled."), HTTPStatus.SERVICE_UNAVAILABLE)
            return None
        if not isinstance(token_file, Path) or not token_file.is_absolute():
            self.send_json(error_payload("API_CONFIG_INVALID", "The machine token configuration is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return None
        try:
            config = load_api_token_config(token_file)
        except TokenConfigError:
            self.send_json(error_payload("API_CONFIG_INVALID", "The machine token configuration is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return None
        if not config.get("enabled"):
            self.send_json(error_payload("API_DISABLED", "The integration API is disabled."), HTTPStatus.SERVICE_UNAVAILABLE)
            return None
        if any(part.strip().startswith("UU_SESSION=") for part in self.headers.get("Cookie", "").split(";")):
            self.send_json(error_payload("AUTH_REQUIRED", "Use a bearer token for machine API access."), HTTPStatus.UNAUTHORIZED)
            return None
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1 or not isinstance(headers[0], str):
            self.send_json(error_payload("AUTH_REQUIRED", "A bearer token is required."), HTTPStatus.UNAUTHORIZED)
            return None
        match = re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})", headers[0])
        if not match:
            self.send_json(error_payload("AUTH_REQUIRED", "A bearer token is required."), HTTPStatus.UNAUTHORIZED)
            return None
        try:
            identity = authenticate_api_token(token_file, match.group(1))
        except TokenConfigError:
            self.send_json(error_payload("API_CONFIG_INVALID", "The machine token configuration is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return None
        if not identity:
            self.send_json(error_payload("AUTH_REQUIRED", "The bearer token is invalid, expired, or revoked."), HTTPStatus.UNAUTHORIZED)
            return None
        permissions = set(identity.get("permissions", []))
        required = {"read", "logs"} if permission == "logs" else {permission}
        if not required.issubset(permissions):
            self.send_json(error_payload("API_PERMISSION_REQUIRED", "The token lacks the required permission."), HTTPStatus.FORBIDDEN)
            return None
        return identity

    def handle_status_summary(self):
        # This compatibility endpoint is a pure projection of status.json.
        # It must not start reconciliation, a job, or any guest/lifecycle
        # action merely because a monitor polls it.
        try:
            with self.server.status_file.open("rb") as source:
                raw = source.read(4 * 1024 * 1024 + 1)
            if len(raw) > 4 * 1024 * 1024:
                raise ValueError("oversized status file")
            payload = json.loads(raw)
            summary = build_status_summary(
                payload,
                max_age_seconds=self.server.status_api_max_age_seconds,
                package_max_age_seconds=getattr(
                    self.server, "package_freshness_max_age_seconds", PACKAGE_FRESHNESS_DEFAULT_MAX_AGE_SECONDS
                ),
            )
        except FileNotFoundError:
            self.send_json(error_payload("STATUS_NOT_FOUND", "No status file is available yet."), HTTPStatus.NOT_FOUND)
        except (OSError, UnicodeError, ValueError, TypeError):
            self.send_json(error_payload("STATUS_INVALID", "The status file is invalid."), HTTPStatus.UNPROCESSABLE_ENTITY)
        else:
            self.send_json(summary)

    def _header_values(self, name):
        getter = getattr(self.headers, "get_all", None)
        if getter is not None:
            return list(getter(name, []) or [])
        value = self.headers.get(name)
        return [] if value is None else [value]

    def _trusted_proxy_request(self):
        networks = getattr(self.server, "trusted_proxy_networks", ())
        try:
            address = ipaddress.ip_address(self.client_address[0])
        except (AttributeError, IndexError, ValueError):
            return False
        return any(address in network for network in networks)

    def _forwarded_origin_descriptor(self):
        """Return one unambiguous forwarded origin from a trusted proxy only."""
        values = self._header_values("Forwarded")
        x_forwarded_host = self._header_values("X-Forwarded-Host")
        x_forwarded_proto = self._header_values("X-Forwarded-Proto")
        if not values and not x_forwarded_host and not x_forwarded_proto:
            return None
        if not self._trusted_proxy_request():
            # Forwarded headers from a direct client are deliberately ignored.
            return None
        if values and (x_forwarded_host or x_forwarded_proto):
            raise ProxyConfigurationError("multiple forwarded origin formats are not allowed")
        if values:
            if len(values) != 1:
                raise ProxyConfigurationError("duplicate Forwarded headers are not allowed")
            raw = values[0].strip()
            if not raw or "," in raw or any(ord(character) < 0x21 or ord(character) == 0x7f for character in raw):
                raise ProxyConfigurationError("Forwarded header is invalid")
            fields = {}
            for part in raw.split(";"):
                if "=" not in part:
                    raise ProxyConfigurationError("Forwarded header is invalid")
                key, value = (item.strip().lower() for item in part.split("=", 1))
                if key not in {"by", "for", "host", "proto"} or not value or key in fields:
                    raise ProxyConfigurationError("Forwarded header is invalid")
                if any(character in value for character in '\"\\'):
                    raise ProxyConfigurationError("Forwarded header is invalid")
                fields[key] = value
            if "host" not in fields or "proto" not in fields:
                raise ProxyConfigurationError("Forwarded header must contain host and proto")
            host = fields["host"]
            proto = fields["proto"].lower()
        else:
            if len(x_forwarded_host) != 1 or len(x_forwarded_proto) != 1:
                raise ProxyConfigurationError("duplicate or incomplete forwarded headers are not allowed")
            host = x_forwarded_host[0].strip()
            proto = x_forwarded_proto[0].strip().lower()
            if not host or "," in host or not proto or "," in proto:
                raise ProxyConfigurationError("forwarded headers are invalid")
        if proto not in {"http", "https"}:
            raise ProxyConfigurationError("forwarded protocol is invalid")
        try:
            authority, _, _ = _parse_host_authority(host)
            return _origin_descriptor(f"{proto}://{authority}")
        except ProxyConfigurationError:
            raise ProxyConfigurationError("forwarded host is invalid")

    def _effective_origin_descriptor(self):
        """Resolve the origin used for CSRF and Proxmox browser-context checks."""
        public_value = getattr(self.server, "public_origin", None)
        try:
            public = _origin_descriptor(public_value) if public_value else None
            forwarded = self._forwarded_origin_descriptor()
        except ProxyConfigurationError:
            return None
        if public:
            # An explicit public origin is authoritative, but only a configured
            # trusted proxy may use it.  This prevents a direct client from
            # spoofing the public browser origin on an internal Host header.
            if not self._trusted_proxy_request():
                return None
            if forwarded and forwarded["key"] != public["key"]:
                return None
            return public
        if forwarded:
            return forwarded
        host_values = self._header_values("Host")
        if len(host_values) != 1:
            return None
        try:
            authority, _, _ = _parse_host_authority(host_values[0])
            scheme = "https" if getattr(self.server, "tls_enabled", False) else "http"
            return _origin_descriptor(f"{scheme}://{authority}")
        except ProxyConfigurationError:
            return None

    def same_origin(self):
        origins = self._header_values("Origin")
        if len(origins) > 1:
            return False
        expected = self._effective_origin_descriptor()
        if expected is None:
            return False
        if not origins:
            return True
        try:
            return _origin_descriptor(origins[0])["key"] == expected["key"]
        except ProxyConfigurationError:
            return False

    def proxmox_request_context(self):
        """Return a validated browser host/origin pair for Proxmox WebAuthn."""
        if not self.same_origin():
            return None
        expected = self._effective_origin_descriptor()
        if expected is None:
            return None
        return expected["authority"], expected["canonical"] if self._header_values("Origin") else None

    def request_is_secure(self):
        expected = self._effective_origin_descriptor()
        return bool(expected and expected["scheme"] == "https")

    def write_allowed(self):
        try:
            session = self.current_session()
        except AuthorizationUnavailableError:
            return self.authorization_unavailable()
        if not session:
            return self.auth_error()
        if not self.same_origin():
            self.send_json(error_payload("ORIGIN_REJECTED", "The request origin is not allowed."), HTTPStatus.FORBIDDEN)
            return False
        if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), session["csrf"]):
            self.send_json(error_payload("CSRF_REJECTED", "A valid CSRF token is required."), HTTPStatus.FORBIDDEN)
            return False
        return True

    def logout_allowed(self):
        """Validate logout without re-running remote Proxmox RBAC checks."""
        token = self._request_cookie("UU_SESSION")
        session = self.server.auth.sessions.get(token) if token else None
        if session and session.get("auth_method") == "trusted-proxy":
            session = self.current_session()
        if not session or session["expires"] <= time.time():
            self.auth_error()
            return None
        if not self.same_origin():
            self.send_json(error_payload("ORIGIN_REJECTED", "The request origin is not allowed."), HTTPStatus.FORBIDDEN)
            return None
        if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), session["csrf"]):
            self.send_json(error_payload("CSRF_REJECTED", "A valid CSRF token is required."), HTTPStatus.FORBIDDEN)
            return None
        return token

    def send_bytes(self, body, content_type, status=HTTPStatus.OK):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for cookie in getattr(self, "_response_cookies", []):
            self.send_header("Set-Cookie", cookie)
        self._response_cookies = []
        self.end_headers()
        self.wfile.write(body)

    def send_attachment(self, body, filename, content_type="text/plain; charset=utf-8"):
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, payload, status=HTTPStatus.OK):
        self.send_bytes(json.dumps(payload, ensure_ascii=False).encode(), "application/json; charset=utf-8", status)

    def send_json_with_cookie(self, payload, cookie, status=HTTPStatus.OK):
        self.send_json_with_cookies(payload, [cookie], status)

    def send_json_with_cookies(self, payload, cookies, status=HTTPStatus.OK):
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for cookie in getattr(self, "_response_cookies", []):
            self.send_header("Set-Cookie", cookie)
        self._response_cookies = []
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def request_cookie(self, name):
        prefix = f"{name}="
        return next((part.strip()[len(prefix):] for part in self.headers.get("Cookie", "").split(";")
                     if part.strip().startswith(prefix)), "")

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("invalid content length")
        if length > 4096:
            raise OverflowError("request body is too large")
        if length and not self.headers.get("Content-Type", "").split(";", 1)[0].lower() == "application/json":
            raise ValueError("JSON content type is required")
        if not length:
            return {}
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as error:
            raise ValueError("JSON body is invalid") from error
        return payload

    def run_command(self, args, timeout=300, extra_env=None, encoding=None):
        environment = {**os.environ, "UU_JOB_STATE_DIR": str(self.server.jobs_dir)}
        if extra_env:
            environment.update(extra_env)
        options = {
            "stdin": subprocess.DEVNULL,
            "capture_output": True,
            "text": True,
            "timeout": timeout,
            "check": False,
            "env": environment,
        }
        if encoding:
            options.update(encoding=encoding, errors="replace")
        return subprocess.run(args, **options)

    @staticmethod
    def _api_v1_target_aliases(record):
        """Return only safe, persisted aliases for one managed target."""
        if not isinstance(record, dict):
            return set()
        target_id = str(record.get("id") or "")
        target_type = str(record.get("type") or "").lower()
        if not target_id:
            return set()
        aliases = {target_id}
        if target_type in {"lxc", "vm"}:
            guest_id = target_id.removeprefix("guest:")
            aliases.update({guest_id, f"guest:{guest_id}"})
        elif target_type == "host":
            node = str(record.get("node") or target_id.removeprefix("host:"))
            aliases.update({node, f"host:{node}"})
        return aliases

    @classmethod
    def _api_v1_target_matches(cls, reference, record):
        if not isinstance(reference, str) or not isinstance(record, dict):
            return False
        aliases = cls._api_v1_target_aliases(record)
        if reference in aliases:
            return True
        # Node names are case-insensitive in the existing identity contract;
        # guest and external IDs remain exact to avoid cross-target matches.
        if str(record.get("type") or "").lower() == "host":
            return reference.casefold() in {alias.casefold() for alias in aliases}
        return False

    def _api_v1_managed_target_for_filter(self, target):
        if not isinstance(target, str) or len(target) > 160 or not API_TARGET_ID_RE.fullmatch(target):
            raise ValueError("invalid target filter")
        payload = self._api_v1_status_file(self.server.status_file)
        matches = [record for record in payload["targets"]
                   if self._api_v1_target_matches(target, record)]
        if len(matches) != 1:
            raise LookupError("target is not managed")
        return matches[0]

    @staticmethod
    def _api_v1_job_target_filter(query):
        if not query:
            return None
        try:
            pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=16)
        except ValueError as error:
            raise ValueError("invalid job query") from error
        values = [value for key, value in pairs if key == "target"]
        if len(values) > 1:
            raise ValueError("target must be specified once")
        return values[0] if values else None

    def jobs(self, reconcile=True, target_record=None):
        runner = self.server.job_runner
        if not runner.is_file() or not runner.stat().st_mode & 0o111:
            raise RuntimeError("job runner is not available")
        # The HTTP job list must never wait for one SSH round-trip per remote
        # reference.  The runner's normal ``list`` command intentionally
        # performs reconciliation and remains available to the CLI; the
        # cached mode only reads local state and the last persisted remote
        # snapshot.
        result = self.run_command([str(runner), "list", "--cached"], timeout=5)
        if result.returncode:
            raise RuntimeError("job state could not be read")
        rows = [parse_state_line(line) for line in result.stdout.splitlines()]
        rows = [row for row in rows if row and JOB_RE.fullmatch(row["unit"])]
        if target_record is not None:
            rows = [row for row in rows
                    if self._api_v1_target_matches(row.get("target"), target_record)]
        # Keep the API response bounded. Running jobs are always retained; the
        # remaining slots contain the newest terminal jobs by metadata time.
        def sort_key(row):
            value = row.get("started_at") or ""
            return value
        rows.sort(key=sort_key, reverse=True)
        running = [row for row in rows if row.get("state") in {"running", "pending", "starting"}]
        finished = [row for row in rows if row.get("state") not in {"running", "pending", "starting"}]
        selected = running + finished[:max(0, VISIBLE_JOB_LIMIT - len(running))]
        selected.sort(key=sort_key, reverse=True)
        read_progress = getattr(self, "read_job_progress", None)
        read_diagnostic = getattr(self, "read_job_diagnostic", None)
        status_targets = None
        if callable(read_diagnostic) and any(
            row.get("state") in {"failed", "interrupted", "completed_with_warnings"}
            for row in selected
        ):
            try:
                status_payload = self.read_status_data()
                if isinstance(status_payload, dict) and isinstance(status_payload.get("targets"), list):
                    status_targets = status_payload["targets"]
            except Exception:
                status_targets = None
        for row in selected:
            if row.get("interactive"):
                row["attached"] = self.server.interactive_broker.attached(row["unit"])
            progress = read_progress(row["unit"]) if callable(read_progress) else None
            if progress is not None:
                row["progress"] = progress
            if callable(read_diagnostic) and row.get("state") in {"failed", "interrupted", "completed_with_warnings", "skipped"}:
                diag = read_diagnostic(row, status_targets=status_targets)
                if diag is not None:
                    row["diagnostic"] = diag
        if reconcile:
            schedule_reconciliation = getattr(self, "schedule_remote_reconciliation", None)
            if schedule_reconciliation is not None:
                schedule_reconciliation()
        return selected

    def read_job_state_message(self, job):
        """Read the optional message= field from a local or cached remote job state file."""
        unit = job.get("unit") if isinstance(job, dict) else ""
        if not unit or not JOB_RE.fullmatch(unit):
            return ""
        jobs_dir = getattr(self.server, "jobs_dir", None)
        if not jobs_dir:
            return ""
        candidates = [jobs_dir / f"{unit}.state", jobs_dir / "remote" / f"{unit}.cache"]
        for path in candidates:
            try:
                raw = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in raw.splitlines():
                if line.startswith("message="):
                    value = line.partition("=")[2].strip()
                    if value:
                        return value
        return ""

    def read_job_diagnostic(self, job, status_targets=None):
        """Return a cached diagnostic summary + fix hint for a terminal failed/warning job."""
        if not isinstance(job, dict):
            return None
        unit = job.get("unit") or ""
        state = job.get("state") or ""
        if not JOB_RE.fullmatch(unit) or state not in {"failed", "interrupted", "completed_with_warnings", "skipped"}:
            return None
        error_fingerprint = ""
        if status_targets and state == "completed_with_warnings":
            err_ids = sorted(
                str(t.get("id") or "")
                for t in status_targets
                if isinstance(t, dict) and not t.get("skipped") and (t.get("check_status") == "error" or t.get("error"))
            )
            error_fingerprint = ",".join(err_ids[:20])
        cache_key = (unit, state, job.get("finished_at"), job.get("exit_code"), error_fingerprint)
        if cache_key in _JOB_DIAGNOSTIC_CACHE:
            return _JOB_DIAGNOSTIC_CACHE[cache_key]
        state_message = self.read_job_state_message(job)
        log_text = self.read_local_job_log(unit, tail_lines=400)
        if not log_text and not job.get("remote"):
            try:
                res = self.run_command(["journalctl", "-u", unit, "-n", "120", "--no-pager", "-o", "cat"], timeout=2, encoding="utf-8")
                if res.returncode == 0 and res.stdout:
                    log_text = res.stdout
            except Exception:
                log_text = ""
        diag = extract_job_diagnostic(job, state_message=state_message, log_text=log_text, status_targets=status_targets)
        if len(_JOB_DIAGNOSTIC_CACHE) > 128:
            _JOB_DIAGNOSTIC_CACHE.clear()
        _JOB_DIAGNOSTIC_CACHE[cache_key] = diag
        return diag

    def read_job_progress(self, unit):
        """Read optional sidecar progress metadata for a local job unit."""
        if not JOB_RE.fullmatch(unit):
            return None
        jobs_dir = getattr(self.server, "jobs_dir", None)
        if not jobs_dir:
            return None
        progress_path = jobs_dir / f"{unit}.progress"
        try:
            raw = progress_path.read_text(encoding="utf-8")
        except OSError:
            return None
        values = {}
        for line in raw.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                values[key.strip()] = value.strip()
        if not values:
            return None
        try:
            completed = max(0, int(values.get("completed", "0")))
        except ValueError:
            completed = 0
        try:
            total = max(0, int(values.get("total", "0")))
        except ValueError:
            total = 0
        try:
            percent = max(0, min(100, int(values.get("percent", "0"))))
        except ValueError:
            percent = 0
        label = values.get("label", "")[:200]
        return {
            "completed": completed,
            "total": total,
            "percent": percent,
            "label": label,
        }

    def read_local_job_log(self, unit, tail_lines=None):
        """Read a locally persisted job log file (e.g. captured remote SSH output)."""
        if not JOB_RE.fullmatch(unit):
            return ""
        jobs_dir = getattr(self.server, "jobs_dir", None)
        if not jobs_dir:
            return ""
        log_path = jobs_dir / f"{unit}.log"
        try:
            text = log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        if not text:
            return ""
        if tail_lines is not None and tail_lines > 0:
            lines = text.splitlines()
            if len(lines) > tail_lines:
                return "\n".join(lines[-tail_lines:]) + "\n"
        return text

    def find_parent_cluster_job(self, job):
        """Locate the spanning local all-systems parent unit for a remote node job."""
        if not isinstance(job, dict) or not job.get("remote"):
            return None
        unit = job.get("unit") or ""
        jobs_dir = getattr(self.server, "jobs_dir", None)
        if jobs_dir and JOB_RE.fullmatch(unit):
            ref_path = jobs_dir / "remote" / f"{unit}.ref"
            try:
                for line in ref_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("parent_unit="):
                        candidate = line.partition("=")[2].strip()
                        if JOB_RE.fullmatch(candidate):
                            return candidate
            except OSError:
                pass
        job_started = parse_aware_timestamp(job.get("started_at"))
        job_type = job.get("type") or "update"
        try:
            candidates = self.jobs(reconcile=False)
        except Exception:
            return None
        best_unit = None
        best_delta = None
        for row in candidates:
            if row.get("remote") or row.get("target") != "all-systems":
                continue
            if (row.get("type") or "update") != job_type:
                continue
            p_start = parse_aware_timestamp(row.get("started_at"))
            if job_started is None or p_start is None:
                continue
            p_end = parse_aware_timestamp(row.get("finished_at"))
            start_delta = (job_started - p_start).total_seconds()
            if start_delta < -120:
                continue
            if p_end is not None and (job_started - p_end).total_seconds() > 120:
                continue
            if p_end is None and start_delta > 21600:
                continue
            if best_delta is None or abs(start_delta) < best_delta:
                best_delta = abs(start_delta)
                best_unit = row.get("unit")
        return best_unit

    @staticmethod
    def _api_v1_public_value(value, kind=None, maximum=2048):
        if value is None:
            return None
        if kind == "int":
            return value if isinstance(value, int) and not isinstance(value, bool) else None
        if kind == "bool":
            return value if isinstance(value, bool) else None
        return value[:maximum] if isinstance(value, str) else None

    @classmethod
    def _api_v1_last_update(cls, value):
        if not isinstance(value, dict):
            return None
        allowed = {
            "status", "timestamp", "exit_code", "pending_before", "result_code",
            "reboot_required", "processed", "message", "job_id", "guest_job_id",
            "hresult", "started_at", "finished_at",
        }
        result = {}
        for key in allowed & value.keys():
            item = value[key]
            if isinstance(item, (bool, int)):
                result[key] = item
            elif isinstance(item, str):
                result[key] = item[:2048]
        return result or None

    @classmethod
    def _api_v1_windows_update(cls, value):
        if not isinstance(value, dict):
            return None
        result = {}
        for key in ("source", "queried_at"):
            if isinstance(value.get(key), str):
                result[key] = value[key][:256]
        if isinstance(value.get("post_reboot_verified"), bool):
            result["post_reboot_verified"] = value["post_reboot_verified"]
        if isinstance(value.get("history"), list):
            result["history"] = []
            for item in value["history"][:20]:
                if not isinstance(item, dict):
                    continue
                public = {}
                for key in ("date", "title", "kb", "operation", "result", "result_code", "hresult"):
                    if isinstance(item.get(key), str):
                        public[key] = item[key][:2048]
                    elif isinstance(item.get(key), int) and not isinstance(item.get(key), bool):
                        public[key] = item[key]
                result["history"].append(public)
        return result or None

    @classmethod
    def _api_v1_skip_reason(cls, value):
        """Project only bounded, structured neutral-check metadata."""
        if not isinstance(value, dict):
            return None
        code = value.get("code")
        if not isinstance(code, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", code):
            return None
        message = value.get("message")
        if message is not None and not isinstance(message, str):
            message = None
        return {
            "code": code,
            "message": message[:2048] if isinstance(message, str) else None,
        }

    @classmethod
    def _api_v1_error(cls, value):
        """Project errors without exposing status-file diagnostics."""
        if not isinstance(value, dict):
            return None
        code = value.get("code")
        message = value.get("message")
        if code is None and message is None:
            return None
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", code):
            code = "STATUS_ERROR"
        messages = {
            "APT_COUNT_UNAVAILABLE": "APT update counts were unavailable.",
            "CHECK_COMMAND_FAILED": "The check command failed.",
            "CHECK_STATE": "The target state is not supported for this check.",
            "GUEST_COMMAND_FAILED": "The guest check command failed.",
            "LIFECYCLE_RESTORE_FAILED": "The guest state could not be restored.",
            "LIFECYCLE_START_FAILED": "The guest could not be started for checking.",
            "PACKAGE_COUNT_FAILED": "Package counts could not be determined.",
            "PACKAGE_COUNT_INVALID": "Package count data was invalid.",
            "PACKAGE_COUNT_UNAVAILABLE": "Package counts were unavailable.",
            "QGA_NOT_READY": "The QEMU Guest Agent was not ready.",
            "QGA_TRANSPORT": "The QEMU Guest Agent transport failed.",
            "REMOTE_CHECK_FAILED": "The remote check failed.",
            "REMOTE_STATUS_IMPORT_FAILED": "The remote status could not be imported.",
            "REMOTE_STATUS_MISSING": "The remote status was unavailable.",
            "RPM_COUNT_UNAVAILABLE": "Package counts were unavailable.",
            "SSH_CONFIG_INVALID": "The SSH configuration is invalid.",
            "SSH_UNREACHABLE": "The target could not be reached over SSH.",
            "UNSUPPORTED_OS": "No supported updater was detected.",
            "WINDOWS_HISTORY_INVALID": "Windows Update history was invalid.",
            "WINDOWS_HISTORY_UNAVAILABLE": "Windows Update history was unavailable.",
            "WINDOWS_HELPER_MISSING": "The Windows update helper is unavailable.",
            "WINDOWS_UPDATE_CHECK": "The Windows update check failed.",
            "STATUS_ERROR": "The target check failed.",
        }
        return {"code": code, "message": messages.get(code, messages["STATUS_ERROR"])}

    @classmethod
    def _api_v1_packages(cls, record, freshness):
        """Expose only a bounded package result from the current check epoch."""
        if (not isinstance(record, dict) or record.get("check_status") not in {"ok", "updates_available"}
                or not isinstance(freshness, dict) or freshness.get("state") != "current"):
            return None
        updates = record.get("updates") if isinstance(record.get("updates"), dict) else {}
        available = updates.get("available")
        if type(available) is not int or available < 0:
            return None
        packages = record.get("packages")
        if not isinstance(packages, list) or len(packages) != available or len(packages) > 10000:
            return None
        result = []
        for package in packages:
            if not isinstance(package, dict) or set(package) != {"name", "old_version", "new_version"}:
                return None
            public = {}
            for key in ("name", "old_version", "new_version"):
                value = package.get(key)
                if (not isinstance(value, str) or not value or len(value) > 512 or
                        any(ord(char) < 32 for char in value)):
                    return None
                public[key] = value
            result.append(public)
        return result

    @classmethod
    def _api_v1_target(cls, record, package_max_age_seconds=PACKAGE_FRESHNESS_DEFAULT_MAX_AGE_SECONDS, now=None):
        if not isinstance(record, dict):
            return None
        updates = record.get("updates") if isinstance(record.get("updates"), dict) else {}
        neutral_status = record.get("check_status") in ("not_checked", "skipped", "stopped")
        error = cls._api_v1_error(record.get("error"))
        package_state = package_freshness(record, package_max_age_seconds, now=now)
        skip_reason = (
            cls._api_v1_skip_reason(record.get("skip_reason"))
            if neutral_status and error is None else None
        )
        target = {
            "id": cls._api_v1_public_value(record.get("id"), maximum=256),
            "name": cls._api_v1_public_value(record.get("name")),
            "type": cls._api_v1_public_value(record.get("type"), maximum=32),
            "node": cls._api_v1_public_value(record.get("node"), maximum=256),
            "transport": cls._api_v1_public_value(record.get("transport"), maximum=32),
            "reachable": cls._api_v1_public_value(record.get("reachable"), "bool"),
            "os": cls._api_v1_public_value(record.get("os")),
            "os_display": cls._api_v1_public_value(
                normalize_os_display(record.get("os"), record.get("os_version")), maximum=256
            ),
            "updater": cls._api_v1_public_value(record.get("updater"), maximum=64),
            "check_status": cls._api_v1_public_value(record.get("check_status"), maximum=64),
            "error": error,
            "last_check": cls._api_v1_public_value(record.get("last_check"), maximum=128),
            "updates": {"available": cls._api_v1_public_value(updates.get("available"), "int")},
            "normal_updates": cls._api_v1_public_value(record.get("normal_updates"), "int"),
            "security_updates": cls._api_v1_public_value(record.get("security_updates"), "int"),
            "security_split_supported": cls._api_v1_public_value(record.get("security_split_supported"), "bool"),
            "reboot_required": cls._api_v1_public_value(record.get("reboot_required"), "bool"),
            "last_update": cls._api_v1_last_update(record.get("last_update")),
            "skip_reason": skip_reason,
            "package_freshness": package_state,
            "packages": cls._api_v1_packages(record, package_state),
        }
        windows_update = cls._api_v1_windows_update(record.get("windows_update"))
        if windows_update is not None:
            target["windows_update"] = windows_update
        docker_info = cls._api_v1_docker(record.get("docker"))
        if docker_info is not None:
            target["docker"] = docker_info
        return target

    @classmethod
    def _api_v1_docker(cls, docker):
        if not isinstance(docker, dict):
            return None
        cves = docker.get("cve_counts") if isinstance(docker.get("cve_counts"), dict) else {}
        last_upd = docker.get("last_update") if isinstance(docker.get("last_update"), dict) else None
        gate = docker.get("security_gate") if isinstance(docker.get("security_gate"), dict) else None
        return {
            "agent_id": cls._api_v1_public_value(docker.get("agent_id"), maximum=128),
            "agent_name": cls._api_v1_public_value(docker.get("agent_name"), maximum=128),
            "status": cls._api_v1_public_value(docker.get("status"), maximum=32),
            "containers_total": cls._api_v1_public_value(docker.get("containers_total"), "int"),
            "containers_running": cls._api_v1_public_value(docker.get("containers_running"), "int"),
            "updates_available": cls._api_v1_public_value(docker.get("updates_available"), "int"),
            "worst_cve": cls._api_v1_public_value(docker.get("worst_cve"), maximum=32),
            "critical_cves": cls._api_v1_public_value(cves.get("critical"), "int") or 0,
            "high_cves": cls._api_v1_public_value(cves.get("high"), "int") or 0,
            "medium_cves": cls._api_v1_public_value(cves.get("medium"), "int") or 0,
            "low_cves": cls._api_v1_public_value(cves.get("low"), "int") or 0,
            "checked_at": cls._api_v1_public_value(docker.get("checked_at"), maximum=128),
            "last_update": {
                "status": cls._api_v1_public_value(last_upd.get("status"), maximum=64),
                "timestamp": cls._api_v1_public_value(last_upd.get("timestamp"), maximum=128),
                "blocked_by_security_gate": bool(last_upd.get("blocked_by_security_gate")),
            } if last_upd else None,
            "security_gate": {
                "policy": cls._api_v1_public_value(gate.get("policy"), maximum=32),
                "mode": cls._api_v1_public_value(gate.get("mode"), maximum=32),
                "blocked": bool(gate.get("blocked")),
            } if gate else None,
        }

    @staticmethod
    def _api_v1_status_file(path):
        try:
            if path.stat().st_size > API_STATUS_MAX_BYTES:
                raise OverflowError
            payload = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise ValueError("status data is invalid") from error
        if not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
            raise ValueError("status data is invalid")
        return payload

    @staticmethod
    def _api_v1_power_state_value(resource):
        if not isinstance(resource, dict):
            return None
        value = resource.get("status")
        resource_type = resource.get("type")
        allowed = {"online", "offline"} if resource_type == "node" else {
            "running", "stopped", "paused"
        } if resource_type in {"lxc", "qemu"} else set()
        return value if isinstance(value, str) and value in allowed else None

    @classmethod
    def _api_v1_power_state_resources(cls, resources, target):
        if not isinstance(target, dict):
            return None
        target_type = str(target.get("type") or "").lower()
        target_node = str(target.get("node") or "")
        if target_type == "external" or not target_node:
            return None
        matches = []
        if target_type == "host":
            for resource in resources:
                if (isinstance(resource, dict) and resource.get("type") == "node"
                        and str(resource.get("node") or "").casefold() == target_node.casefold()):
                    matches.append(resource)
        elif target_type in {"lxc", "vm"}:
            target_id = str(target.get("id") or "").removeprefix("guest:")
            expected_type = "lxc" if target_type == "lxc" else "qemu"
            for resource in resources:
                if not isinstance(resource, dict) or resource.get("type") != expected_type:
                    continue
                raw_id = resource.get("vmid", resource.get("id"))
                if isinstance(raw_id, str) and "/" in raw_id:
                    raw_id = raw_id.rsplit("/", 1)[-1]
                if (str(raw_id) == target_id
                        and str(resource.get("node") or "").casefold() == target_node.casefold()):
                    matches.append(resource)
        if len(matches) != 1:
            return None
        return cls._api_v1_power_state_value(matches[0])

    def _api_v1_power_states(self, targets):
        """Return one current, non-persistent Proxmox power-state projection."""
        provider = getattr(self.server, "proxmox_power_state_provider", None)
        if not callable(provider):
            # The existing provider hook keeps isolated API tests deterministic;
            # production uses one read-only cluster/resources request below.
            provider = getattr(self.server, "proxmox_inventory_provider", None)
        try:
            resources = provider() if callable(provider) else proxmox_power_state_snapshot()
        except (OSError, RuntimeError, ValueError, UnicodeError, json.JSONDecodeError,
                subprocess.TimeoutExpired):
            resources = None
        observed_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z") \
            if isinstance(resources, list) else None
        result = []
        for target in targets:
            value = self._api_v1_power_state_resources(resources, target) if isinstance(resources, list) else None
            result.append(
                {"value": value, "source": "proxmox", "observed_at": observed_at}
                if value is not None else None
            )
        return result

    @staticmethod
    def _api_v1_status_include(query):
        if not query:
            return False
        try:
            pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=16)
        except ValueError as error:
            raise ValueError("invalid status include") from error
        values = [value for key, value in pairs if key == "include"]
        if len(values) > 1 or (values and values[0] != "power_state"):
            raise ValueError("invalid status include")
        return bool(values)

    def _api_v1_status(self, include_power_state=False):
        # Status polling is also a reconciliation trigger. Remote workers
        # publish their terminal artifact asynchronously, so a status request
        # must give the single-flight reconciler an opportunity to import it
        # before projecting the central status model.
        self.schedule_remote_reconciliation()
        payload = self._api_v1_status_file(self.server.status_file)
        current = datetime.now(timezone.utc)
        state, age = classify_timestamp(
            payload.get("generated_at"), self.server.status_api_max_age_seconds, now=current
        )
        generated_at = payload.get("generated_at") if isinstance(payload.get("generated_at"), str) else None
        power_states = self._api_v1_power_states(payload["targets"]) if include_power_state else []
        targets = []
        for index, record in enumerate(payload["targets"]):
            item = self._api_v1_target(
                record,
                getattr(self.server, "package_freshness_max_age_seconds", PACKAGE_FRESHNESS_DEFAULT_MAX_AGE_SECONDS),
                now=current,
            )
            if item is not None:
                if include_power_state:
                    item["power_state"] = power_states[index]
                targets.append(item)
        return {
            "api_version": 1,
            "schema_version": 1,
            "generated_at": generated_at,
            "state": state,
            "stale": state == "stale" if state != "unknown" else None,
            "age_seconds": int(age) if age is not None else None,
            "targets": targets,
        }

    def _api_v1_status_summary(self):
        # The summary is intentionally a pure status-model projection.  The
        # target-level status route retains its existing reconciliation
        # behavior; this aggregate endpoint never starts a job or remote
        # handoff while being polled.
        try:
            payload = self._api_v1_status_file(self.server.status_file)
        except ValueError as error:
            raise StatusSummaryDataError("invalid status payload") from error
        summary = build_status_summary(
            payload,
            max_age_seconds=self.server.status_api_max_age_seconds,
            package_max_age_seconds=getattr(
                self.server, "package_freshness_max_age_seconds", PACKAGE_FRESHNESS_DEFAULT_MAX_AGE_SECONDS
            ),
        )
        counts = dict(summary["targets"])
        counts["targets"] = counts.pop("total")
        docker_targets = {}
        docker_updates_total = 0
        docker_critical_total = 0
        docker_high_total = 0
        docker_agents_online = 0
        for rec in payload.get("targets", []):
            if not isinstance(rec, dict) or not isinstance(rec.get("docker"), dict):
                continue
            d_clean = self._api_v1_docker(rec.get("docker"))
            if not d_clean:
                continue
            slug = re.sub(r"[^a-z0-9]+", "_", str(rec.get("name") or rec.get("id") or "").lower()).strip("_") or str(rec.get("id") or "")
            upd_cnt = d_clean.get("updates_available") or 0
            crit_cnt = d_clean.get("critical_cves") or 0
            high_cnt = d_clean.get("high_cves") or 0
            docker_updates_total += upd_cnt
            docker_critical_total += crit_cnt
            docker_high_total += high_cnt
            if d_clean.get("status") == "online":
                docker_agents_online += 1
            docker_targets[slug] = {
                "target_id": self._api_v1_public_value(rec.get("id"), maximum=128),
                "docker_updates": upd_cnt,
                "docker_critical_cves": crit_cnt,
                "docker_high_cves": high_cnt,
                "worst_cve": d_clean.get("worst_cve") or "none",
                "status": d_clean.get("status") or "unknown",
            }
        response_summary = {
            "api_version": 1,
            "schema_version": 1,
            "generated_at": summary.get("generated_at"),
            "state": summary["state"],
            "stale": summary["state"] == "stale" if summary["state"] != "unknown" else None,
            "age_seconds": summary.get("age_seconds"),
            "summary": counts,
            "package_freshness": summary["package_freshness"],
            "updates_available": summary["updates_available"],
            "reboot_required": summary["reboot_required"],
        }
        if docker_targets:
            response_summary["docker"] = {
                "mapped_targets": len(docker_targets),
                "agents_online": docker_agents_online,
                "updates_available": docker_updates_total,
                "critical_cves": docker_critical_total,
                "high_cves": docker_high_total,
                "targets": docker_targets,
            }
        return response_summary

    @staticmethod
    def _api_v1_job(row):
        return {key: row.get(key) for key in ("unit", "target", "type", "state", "started_at", "finished_at", "exit_code")}

    def _api_v1_find_job(self, unit):
        row = next((item for item in self.jobs(reconcile=False) if item.get("unit") == unit), None)
        return row if row else self.direct_job_record(unit)

    def _api_v1_version(self):
        local = self.local_version()
        cached = getattr(self.server, "version_last_data", None)
        if isinstance(cached, dict) and cached.get("state") == "ok":
            local.update({key: cached.get(key) for key in (
                "available", "available_commit", "available_beta", "update_available", "components",
            ) if key in cached})
            local["update_state"] = "available" if cached.get("update_available") else "up_to_date"
        else:
            local["update_state"] = "unknown"
        return {"api_version": 1, "schema_version": 1, **local}

    @staticmethod
    def _api_v1_config_bool(values, key):
        value = values.get(key)
        if value is None:
            return None
        value = str(value).strip().lower()
        if value == "true":
            return True
        if value == "false":
            return False
        return None

    @staticmethod
    def _api_v1_capability_behavior(enabled, enabled_behavior):
        if enabled is True:
            return enabled_behavior
        if enabled is False:
            return "skipped"
        return "unknown"

    def _api_v1_capabilities(self):
        values = parse_config_text(self.config_content())

        def lifecycle_capability(check_key, update_key):
            check_enabled = self._api_v1_config_bool(values, check_key)
            update_enabled = self._api_v1_config_bool(values, update_key)
            return {
                "check": {
                    "configured": check_enabled,
                    "normal_behavior": self._api_v1_capability_behavior(check_enabled, "lifecycle_check"),
                    "initial_inventory_behavior": "read_only_skip",
                },
                "update": {
                    "configured": update_enabled,
                    "behavior": self._api_v1_capability_behavior(update_enabled, "lifecycle_update"),
                },
            }

        paused_check = self._api_v1_config_bool(values, "CHECK_PAUSED_VM")
        arcane_cap = {"enabled": False, "configured": False, "block_on": "none", "block_mode": "warn"}
        try:
            acfg = arcane_mod.load_config(self._arcane_config_path())
            arcane_cap = {
                "enabled": bool(acfg.get("enabled")),
                "configured": bool(acfg.get("url") and acfg.get("api_key")),
                "block_on": str(acfg.get("block_on") or "none"),
                "block_mode": str(acfg.get("block_mode") or "warn"),
            }
        except (OSError, ValueError, arcane_mod.ArcaneConfigError):
            pass
        return {
            "api_version": 1,
            "schema_version": API_SCHEMA_VERSION,
            "capabilities": {
                "api": {
                    "status": True,
                    "status_summary": True,
                    "jobs": True,
                    "capabilities": True,
                    "actions": "permission_gated",
                },
                "arcane": arcane_cap,
                "stopped_container": lifecycle_capability(
                    "CHECK_STOPPED_CONTAINER", "STOPPED_CONTAINER"
                ),
                "stopped_vm": lifecycle_capability("CHECK_STOPPED_VM", "STOPPED_VM"),
                "paused_vm": {
                    "check": {
                        "configured": paused_check,
                        "normal_behavior": self._api_v1_capability_behavior(paused_check, "lifecycle_check"),
                        "initial_inventory_behavior": "read_only_skip",
                    },
                    "update": {
                        "configured": None,
                        "behavior": "not_configurable",
                    },
                },
            },
        }

    def _api_token_path(self):
        """Return the configured token path without accepting unsafe overrides."""
        token_file = getattr(self.server, "api_token_file", None)
        if not isinstance(token_file, Path) or not token_file.is_absolute():
            raise TokenConfigError("The machine token configuration is unavailable.")
        return token_file

    def _api_management_endpoint(self):
        """Return the current public API base without exposing local config."""
        try:
            origin = self._effective_origin_descriptor()
        except ProxyConfigurationError:
            return None
        return f"{origin['canonical']}/api/v1" if origin else None

    def _api_management_payload(self):
        """Build a browser-safe API administration snapshot."""
        try:
            config = load_api_token_config(self._api_token_path())
        except (OSError, TokenConfigError, ValueError):
            config = None
        if config is None:
            api_state = {
                "state": "invalid",
                "enabled": None,
                "message": "The API token configuration is unavailable or invalid.",
            }
            tokens = []
        else:
            enabled = config.get("enabled") is True
            api_state = {
                "state": "enabled" if enabled else "disabled",
                "enabled": enabled,
                "message": None,
            }
            tokens = [
                {
                    "id": record.get("id"),
                    "name": record.get("name"),
                    "permissions": list(record.get("permissions", [])),
                    "expires_at": record.get("expires_at"),
                    "revoked": record.get("revoked") is True,
                }
                for record in config.get("tokens", [])
            ]
        return {
            "api_version": 1,
            "schema_version": API_SCHEMA_VERSION,
            "api": {
                **api_state,
                "https_required": True,
                "endpoint": self._api_management_endpoint(),
            },
            "permissions": ["read", "logs", "check", "update", "reboot", "cancel"],
            "tokens": tokens,
        }

    def handle_api_management_get(self):
        self.send_json(self._api_management_payload())

    def handle_api_token_create(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("The token request is invalid.")
        name = payload.get("name")
        permissions = payload.get("permissions")
        expires_at = payload.get("expires_at")
        if not isinstance(name, str) or not isinstance(permissions, list):
            raise ValueError("Token name and permissions are required.")
        if expires_at == "":
            expires_at = None
        if expires_at is not None and not isinstance(expires_at, str):
            raise ValueError("Token expiry is invalid.")
        token_id, token = create_api_token(self._api_token_path(), name, permissions, expires_at)
        self.send_json({
            "api_version": 1,
            "schema_version": API_SCHEMA_VERSION,
            "token_id": token_id,
            "token": token,
            "message": "Token created. Store the secret now; it will not be displayed again.",
            "metadata": {
                "id": token_id,
                "name": name,
                "permissions": list(permissions),
                "expires_at": expires_at,
                "revoked": False,
            },
        }, HTTPStatus.CREATED)

    def handle_api_token_revoke(self, token_id):
        revoke_api_token(self._api_token_path(), token_id)
        self.send_json({"message": "Token revoked."})

    def api_v1(self, path, query=""):
        parts = [unquote(part) for part in path.split("/") if part]
        needs_logs = len(parts) == 5 and parts[:3] == ["api", "v1", "jobs"] and parts[4] == "log"
        if self.api_token_authorized("logs" if needs_logs else "read") is None:
            return
        try:
            if path == "/api/v1/status-summary":
                self.send_json(self._api_v1_status_summary())
            elif path == "/api/v1/status":
                self.send_json(self._api_v1_status(include_power_state=self._api_v1_status_include(query)))
            elif path == "/api/v1/jobs":
                target_filter = self._api_v1_job_target_filter(query)
                target_record = None
                if target_filter is not None:
                    try:
                        target_record = self._api_v1_managed_target_for_filter(target_filter)
                    except LookupError:
                        self.send_json(error_payload("TARGET_NOT_FOUND", "That target is not managed."), HTTPStatus.NOT_FOUND)
                        return
                rows = self.jobs(reconcile=False, target_record=target_record)[:VISIBLE_JOB_LIMIT]
                self.send_json({"api_version": 1, "schema_version": 1,
                                "jobs": [self._api_v1_job(row) for row in rows]})
            elif len(parts) == 4 and parts[:3] == ["api", "v1", "jobs"]:
                unit = parts[3]
                if not API_JOB_RE.fullmatch(unit):
                    self.send_json(error_payload("INVALID_JOB_ID", "Invalid job ID."), HTTPStatus.BAD_REQUEST)
                    return
                row = self._api_v1_find_job(unit)
                if not row:
                    self.send_json(error_payload("JOB_NOT_FOUND", "That job does not exist."), HTTPStatus.NOT_FOUND)
                else:
                    self.send_json({"api_version": 1, "schema_version": 1, "job": self._api_v1_job(row)})
            elif needs_logs:
                unit = parts[3]
                if not API_JOB_RE.fullmatch(unit):
                    self.send_json(error_payload("INVALID_JOB_ID", "Invalid job ID."), HTTPStatus.BAD_REQUEST)
                    return
                row = self._api_v1_find_job(unit)
                if not row:
                    self.send_json(error_payload("JOB_NOT_FOUND", "That job does not exist."), HTTPStatus.NOT_FOUND)
                    return
                command = ([str(self.server.job_runner), "remote-log", unit]
                           if row.get("remote") else
                           ["journalctl", "-u", unit, "-n", "200", "--no-pager", "-o", "cat"])
                result = self.run_command(command, timeout=15, encoding="utf-8")
                if result.returncode:
                    raise RuntimeError("job log unavailable")
                self.send_json({"api_version": 1, "schema_version": 1, "unit": unit,
                                "log": strip_ansi(result.stdout or "")[-API_LOG_MAX_BYTES:]})
            elif path == "/api/v1/updater-version":
                self.send_json(self._api_v1_version())
            elif path == "/api/v1/capabilities":
                self.send_json(self._api_v1_capabilities())
            else:
                self.send_json(error_payload("NOT_FOUND", "Not found."), HTTPStatus.NOT_FOUND)
        except LookupError:
            self.send_json(error_payload("TARGET_NOT_FOUND", "That target is not managed."), HTTPStatus.NOT_FOUND)
        except ValueError as error:
            if str(error) == "invalid status include":
                self.send_json(error_payload("INVALID_STATUS_INCLUDE", "The status include parameter is invalid."), HTTPStatus.BAD_REQUEST)
            elif isinstance(error, StatusSummaryDataError):
                self.send_json(error_payload("STATUS_INVALID", "The status file is invalid."), HTTPStatus.UNPROCESSABLE_ENTITY)
            elif str(error) in {"invalid target filter", "target must be specified once", "invalid job query"}:
                self.send_json(error_payload("INVALID_TARGET_FILTER", "The target filter is invalid."), HTTPStatus.BAD_REQUEST)
            else:
                self.send_json(error_payload("API_DATA_UNAVAILABLE", "The requested data is temporarily unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
        except FileNotFoundError:
            self.send_json(error_payload("STATUS_NOT_FOUND", "No status data is available."), HTTPStatus.NOT_FOUND)
        except OverflowError:
            self.send_json(error_payload("STATUS_TOO_LARGE", "Status data is too large."), HTTPStatus.SERVICE_UNAVAILABLE)
        except (OSError, RuntimeError, UnicodeError, json.JSONDecodeError, subprocess.TimeoutExpired):
            self.send_json(error_payload("API_DATA_UNAVAILABLE", "The requested data is temporarily unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)

    def api_target_record(self, target):
        """Return one exact target from the persisted managed inventory."""
        if not isinstance(target, str) or len(target) > 160 or not API_TARGET_ID_RE.fullmatch(target):
            return None
        payload = self._api_v1_status_file(self.server.status_file)
        record = next((item for item in payload["targets"]
                       if isinstance(item, dict) and str(item.get("id")) == target), None)
        if record is not None:
            return record
        if target.startswith("guest:"):
            guest_id = target.removeprefix("guest:")
            return next((item for item in payload["targets"]
                         if isinstance(item, dict) and str(item.get("id")) == guest_id
                         and item.get("type") in {"vm", "lxc"}), None)
        return None

    def _api_current_inventory(self):
        """Read the current Proxmox inventory for an API identity decision.

        The persisted status file is deliberately not used as a source of
        current target identity.  Tests may provide a local provider on the
        HTTP server; production uses the read-only pvesh snapshot helper.
        """
        provider = getattr(self.server, "proxmox_inventory_provider", None)
        resources = provider() if callable(provider) else proxmox_inventory_snapshot()
        if not isinstance(resources, list):
            raise RuntimeError("current Proxmox inventory is unavailable")
        return resources

    @staticmethod
    def _api_status_records_for_target(payload, target):
        canonical = target.removeprefix("guest:")
        return [
            item for item in payload.get("targets", [])
            if isinstance(item, dict)
            and str(item.get("id", "")).removeprefix("guest:") == canonical
        ]

    @classmethod
    def _api_status_record_for_target(cls, payload, target):
        matches = cls._api_status_records_for_target(payload, target)
        return matches[0] if len(matches) == 1 else None

    @staticmethod
    def _api_identity_error(status, code, message):
        return {"status": status, "code": code, "message": message}

    def _api_identity_failure(self, result):
        self.send_json(error_payload(result["code"], result["message"]), HTTPStatus(result["status"]))

    def _api_validate_target_identity(self, target):
        """Return ``(record, identity)`` only for one current managed target.

        Proxmox resources are authoritative for Proxmox guests and nodes.
        targets.conf is authoritative for external targets.  The status file
        is required as the managed-scope record, but never selects the target
        kind or owner on its own.
        """
        if target.startswith("host:"):
            # Preserve the dedicated node-action response for a host passed
            # to a guest endpoint, while applying current-node identity
            # validation before that response is returned.
            return self._api_validate_node_identity(target)
        canonical = target.removeprefix("guest:")
        try:
            payload = self._api_v1_status_file(self.server.status_file)
            resources = self._api_current_inventory()
            external = self.inventory_data()
        except FileNotFoundError:
            return None, None, self._api_identity_error(404, "TARGET_NOT_FOUND", "That target is not part of the managed inventory.")
        except (OSError, UnicodeError, ValueError, RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired):
            return None, None, self._api_identity_error(503, "API_TARGET_INVENTORY_UNAVAILABLE", "Current target inventory is unavailable.")

        status_records = self._api_status_records_for_target(payload, target)
        if len(status_records) > 1:
            return None, None, self._api_identity_error(
                409, "API_TARGET_IDENTITY_AMBIGUOUS",
                "The managed status identity is ambiguous.",
            )
        record = status_records[0] if status_records else None
        if record is None:
            # Even when Proxmox currently reports the guest (for example VM
            # 986 after a stale status file), API actions remain fail-closed:
            # a refresh must first establish managed status for the target.
            return None, None, self._api_identity_error(404, "TARGET_NOT_FOUND", "That target is not part of the managed inventory.")

        proxmox_matches = []
        if canonical.isdigit():
            for item in resources:
                if not isinstance(item, dict) or item.get("type") not in {"lxc", "qemu"}:
                    continue
                raw_id = item.get("vmid", item.get("id"))
                if isinstance(raw_id, str) and "/" in raw_id:
                    raw_id = raw_id.rsplit("/", 1)[-1]
                if str(raw_id) == canonical:
                    proxmox_matches.append(item)

        if len(proxmox_matches) > 1:
            return None, None, self._api_identity_error(
                409, "API_TARGET_IDENTITY_AMBIGUOUS",
                "The target ID is ambiguous in the current Proxmox inventory.",
            )
        if len(proxmox_matches) == 1:
            current = proxmox_matches[0]
            kind = "lxc" if current.get("type") == "lxc" else "vm"
            node = str(current.get("node") or "")
            status_kind = str(record.get("type") or "").lower()
            status_node = str(record.get("node") or "")
            if not node or status_kind != kind or not status_node or status_node.casefold() != node.casefold():
                return None, None, self._api_identity_error(
                    409, "API_TARGET_IDENTITY_MISMATCH",
                    "The managed status identity does not match the current Proxmox target.",
                )
            local_node = str(getattr(self.server, "api_local_node", socket.gethostname().split(".", 1)[0]))
            identity = {
                "id": canonical,
                "kind": kind,
                "node": node,
                "local": node.casefold() == local_node.casefold(),
            }
            return record, identity, None

        external_matches = [item for item in external if str(item.get("id")) == canonical]
        if len(external_matches) > 1:
            return None, None, self._api_identity_error(
                409, "API_TARGET_IDENTITY_AMBIGUOUS",
                "The external target identity is ambiguous.",
            )
        if len(external_matches) == 1:
            current = external_matches[0]
            status_kind = str(record.get("type") or "").lower()
            status_node = record.get("node")
            if status_kind != "external" or status_node not in (None, ""):
                return None, None, self._api_identity_error(
                    409, "API_TARGET_IDENTITY_MISMATCH",
                    "The managed status identity does not match the current external target.",
                )
            return record, {
                "id": canonical,
                "kind": "external",
                "node": "",
                "local": False,
                "host": str(current.get("host") or ""),
                "port": str(current.get("port") or "22"),
                "user": str(current.get("user") or "root"),
                "identity_file": str(current.get("identity_file") or ""),
            }, None

        return None, None, self._api_identity_error(404, "TARGET_NOT_FOUND", "That target does not exist in the current managed inventory.")

    def _api_validate_node_identity(self, node):
        """Return the canonical current node and its managed host record."""
        requested = node.removeprefix("host:")
        if requested == "local-host":
            requested = socket.gethostname().split(".", 1)[0]
        try:
            payload = self._api_v1_status_file(self.server.status_file)
            resources = self._api_current_inventory()
        except (FileNotFoundError, OSError, UnicodeError, ValueError, RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired):
            return None, None, self._api_identity_error(503, "API_TARGET_INVENTORY_UNAVAILABLE", "Current target inventory is unavailable.")
        nodes = [item for item in resources if isinstance(item, dict) and item.get("type") == "node"
                 and str(item.get("node") or "").casefold() == requested.casefold()]
        if len(nodes) > 1:
            return None, None, self._api_identity_error(409, "API_TARGET_IDENTITY_AMBIGUOUS", "The Proxmox node identity is ambiguous.")
        if not nodes:
            return None, None, self._api_identity_error(404, "NODE_NOT_FOUND", "The requested Proxmox node is not known.")
        canonical = str(nodes[0].get("node") or "")
        records = [item for item in payload.get("targets", []) if isinstance(item, dict)
                   and str(item.get("id", "")).removeprefix("host:").casefold() == canonical.casefold()]
        if len(records) != 1:
            return None, None, self._api_identity_error(404, "NODE_NOT_FOUND", "The requested Proxmox node is not part of the managed inventory.")
        record = records[0]
        if str(record.get("type") or "").lower() != "host" or str(record.get("node") or "").casefold() != canonical.casefold():
            return None, None, self._api_identity_error(409, "API_TARGET_IDENTITY_MISMATCH", "The managed status identity does not match the current Proxmox node.")
        local_node = str(getattr(self.server, "api_local_node", socket.gethostname().split(".", 1)[0]))
        return record, {"id": f"host:{canonical}", "kind": "host", "node": canonical,
                        "local": canonical.casefold() == local_node.casefold()}, None

    @staticmethod
    def _api_identity_env(identity, action):
        env = {
            "UU_API_ACTION": action,
            "UU_API_EXPECTED_TARGET_ID": identity["id"],
            "UU_API_EXPECTED_TARGET_KIND": identity["kind"],
            "UU_API_EXPECTED_TARGET_NODE": identity["node"],
            "UU_API_EXPECTED_TARGET_LOCAL": "true" if identity["local"] else "false",
        }
        if action == "check":
            env.update({"UU_JOB_SOURCE": "initial-inventory", "UU_NONINTERACTIVE": "true"})
        elif action == "update":
            env.update({"UU_NONINTERACTIVE": "true", "UU_API_REBOOT_ALLOWED": "false"})
        else:
            env.update({"UU_NONINTERACTIVE": "true", "UU_API_REBOOT_ALLOWED": "true"})
        for key in ("host", "port", "user", "identity_file"):
            if key in identity:
                env[f"UU_API_EXPECTED_EXTERNAL_{key.upper()}"] = identity[key]
        return env

    def api_update_script_preflight(self, record):
        """Reject locally provable API script paths before job creation.

        Guest-side capability checks remain in update.sh because a persisted
        inventory record cannot prove what is installed inside a guest. The
        HTTP preflight covers the deterministic local script-only/custom
        cases; the runtime guard fails closed for anything it cannot classify.
        """
        if not isinstance(record, dict):
            return None
        target = str(record.get("id", ""))
        scripts = self.server.config_file.parent / "scripts.d" / target
        config = config_value_map(self.config_content())
        if (scripts / ".script-only").is_file():
            return "script-only updates are not enabled for API actions"
        try:
            custom_scripts = any(
                item.is_file() and item.name != ".script-only"
                for item in scripts.iterdir()
            ) if scripts.is_dir() else False
        except OSError:
            return "custom script path could not be inspected safely"
        if custom_scripts and config.get("EXTRA_GLOBAL") is True:
            return "custom update scripts are not enabled for API actions"
        return None

    def _api_start_job(self, command, target, job_type, extra_env=None, timeout=30):
        """Start an existing UU job and return its validated unit via HTTP."""
        try:
            result = self.run_command(command, timeout=timeout, extra_env=extra_env or {})
        except subprocess.TimeoutExpired:
            self.send_json(error_payload("JOB_START_TIMEOUT", "The job start timed out."), HTTPStatus.GATEWAY_TIMEOUT)
            return
        except OSError:
            self.send_json(error_payload("JOB_START_FAILED", "The job could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        unit = match.group(1) if match else ""
        expected_prefix = f"ultimate-updater-{job_type}-"
        if result.returncode == 3:
            self.send_json(error_payload("JOB_CONFLICT", "A conflicting Ultimate Updater job is already running."), HTTPStatus.CONFLICT)
            return
        if result.returncode:
            if result.returncode == 41:
                self.send_json(error_payload("BACKUP_REQUIRED", "The existing backup safety requirement was not met."), HTTPStatus.CONFLICT)
                return
            self.send_json(error_payload("JOB_START_FAILED", update_start_failure_message(result, "The job could not be started.")), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not match or not API_JOB_RE.fullmatch(unit) or not unit.startswith(expected_prefix):
            self.send_json(error_payload("INVALID_JOB_RESPONSE", "The updater returned no valid job ID."), HTTPStatus.BAD_GATEWAY)
            return
        self.send_json({
            "api_version": 1,
            "schema_version": API_SCHEMA_VERSION,
            "job": unit,
            "target": target,
            "type": job_type,
            "state": "running",
        }, HTTPStatus.ACCEPTED)

    @staticmethod
    def _api_confirmed(payload):
        return isinstance(payload, dict) and payload == {"confirm": True}

    def api_v1_post(self, parts):
        """Dispatch explicitly scoped, token-authorized API-2 actions."""
        route = None
        permission = None
        if parts == ["api", "v1", "check-all"]:
            route, permission = "check-all", "check"
        elif len(parts) == 4 and parts[:3] == ["api", "v1", "check"]:
            route, permission = "check", "check"
        elif len(parts) == 4 and parts[:3] == ["api", "v1", "check-node"]:
            route, permission = "check-node", "check"
        elif len(parts) == 4 and parts[:3] == ["api", "v1", "update"]:
            route, permission = "update", "update"
        elif len(parts) == 4 and parts[:3] == ["api", "v1", "update-node"]:
            route, permission = "update-node", "update"
        elif len(parts) == 4 and parts[:3] == ["api", "v1", "reboot"]:
            route, permission = "reboot", "reboot"
        elif len(parts) == 5 and parts[:3] == ["api", "v1", "jobs"] and parts[4] == "cancel":
            route, permission = "cancel", "cancel"
        else:
            self.send_json(error_payload("METHOD_NOT_ALLOWED", "That API v1 endpoint does not accept POST."), HTTPStatus.METHOD_NOT_ALLOWED)
            return

        if self.api_token_authorized(permission) is None:
            return
        try:
            payload = self.read_body()
        except OverflowError as error:
            self.send_json(error_payload("REQUEST_TOO_LARGE", str(error)), HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        except ValueError as error:
            self.send_json(error_payload("BAD_REQUEST", str(error)), HTTPStatus.BAD_REQUEST)
            return

        if route in {"update", "update-node", "reboot"} and not self._api_confirmed(payload):
            self.send_json(error_payload("CONFIRMATION_REQUIRED", "This action requires JSON {\"confirm\": true}."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if route in {"check", "check-node", "check-all"} and payload != {}:
            self.send_json(error_payload("INVALID_ACTION_BODY", "Check actions do not accept request fields."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return

        try:
            if route == "check-all":
                self._api_start_job(
                    [str(self.server.job_runner), "start-check", "all-systems", str(self.server.cli), "all"],
                    "all-systems", "check",
                    {"UU_API_ACTION": "check-all", "UU_JOB_SOURCE": "initial-inventory", "UU_NONINTERACTIVE": "true"},
                )
            elif route == "check":
                target = parts[3]
                if not API_TARGET_ID_RE.fullmatch(target):
                    self.send_json(error_payload("INVALID_TARGET", "The target identifier is invalid."), HTTPStatus.BAD_REQUEST)
                    return
                record, identity, identity_error = self._api_validate_target_identity(target)
                if identity_error:
                    self._api_identity_failure(identity_error)
                    return
                if identity["kind"] == "host":
                    self.send_json(error_payload("USE_NODE_ACTION", "Use the node check endpoint for Proxmox hosts."), HTTPStatus.UNPROCESSABLE_ENTITY)
                    return
                target = identity["id"]
                self._api_start_job(
                    [str(self.server.job_runner), "start-check", target, str(self.server.cli), "target"],
                    target, "check",
                    self._api_identity_env(identity, "check"),
                )
            elif route == "check-node":
                node = parts[3]
                if not HOST_RE.fullmatch(node):
                    self.send_json(error_payload("INVALID_NODE", "The node identifier is invalid."), HTTPStatus.BAD_REQUEST)
                    return
                record, identity, identity_error = self._api_validate_node_identity(node)
                if identity_error:
                    self._api_identity_failure(identity_error)
                    return
                self._api_start_job(
                    [str(self.server.job_runner), "start-check", self.node_action_target(identity["node"]), str(self.server.cli), "node"],
                    node, "check",
                    self._api_identity_env(identity, "check"),
                )
            elif route == "update":
                target = parts[3]
                if not API_TARGET_ID_RE.fullmatch(target):
                    self.send_json(error_payload("INVALID_TARGET", "The target identifier is invalid."), HTTPStatus.BAD_REQUEST)
                    return
                record, identity, identity_error = self._api_validate_target_identity(target)
                if identity_error:
                    self._api_identity_failure(identity_error)
                    return
                if identity["kind"] == "host":
                    self.send_json(error_payload("USE_NODE_ACTION", "Use the node update endpoint for Proxmox hosts."), HTTPStatus.UNPROCESSABLE_ENTITY)
                    return
                unsafe_path = self.api_update_script_preflight(record)
                if unsafe_path:
                    self.send_json(error_payload("API_UNSAFE_SCRIPT_PATH", unsafe_path), HTTPStatus.CONFLICT)
                    return
                target = identity["id"]
                # Deliberately omit --without-verified-backup. API actions
                # inherit the normal update safety gates.
                self._api_start_job(
                    [str(self.server.cli), "update", target], target, "update",
                    self._api_identity_env(identity, "update"),
                )
            elif route == "update-node":
                node = parts[3]
                if not HOST_RE.fullmatch(node):
                    self.send_json(error_payload("INVALID_NODE", "The node identifier is invalid."), HTTPStatus.BAD_REQUEST)
                    return
                record, identity, identity_error = self._api_validate_node_identity(node)
                if identity_error:
                    self._api_identity_failure(identity_error)
                    return
                self._api_start_job(
                    [str(self.server.cli), "update-node", self.node_action_target(identity["node"])],
                    node, "update", {
                        **self._api_identity_env(identity, "update"),
                    },
                )
            elif route == "reboot":
                if not API_TARGET_ID_RE.fullmatch(parts[3]):
                    self.send_json(error_payload("INVALID_TARGET", "The target identifier is invalid."), HTTPStatus.BAD_REQUEST)
                    return
                record, identity, identity_error = self._api_validate_target_identity(parts[3])
                if identity_error:
                    self._api_identity_failure(identity_error)
                    return
                self._api_action_response = True
                self._api_action_target_record = record
                self._api_action_identity = identity
                try:
                    self.action_reboot(str(record.get("id")))
                finally:
                    self._api_action_response = False
                    self._api_action_target_record = None
                    self._api_action_identity = None
            else:
                self.handle_job_cancel(parts[3], api=True)
        except (OSError, RuntimeError, UnicodeError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired):
            self.send_json(error_payload("API_ACTION_UNAVAILABLE", "The requested action is temporarily unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)

    def schedule_remote_reconciliation(self):
        """Reconcile pending remote references outside the HTTP request.

        The worker is deliberately single-flight and bounded.  It only reads
        remote job state and imports terminal status; it never starts a new
        update job.  A controller restart simply causes the next request to
        schedule another reconciliation.
        """
        lock = getattr(self.server, "remote_reconcile_lock", None)
        if lock is None or not self.server.jobs_dir.is_dir():
            return
        remote_dir = self.server.jobs_dir / "remote"
        try:
            refs = list(remote_dir.glob("*.ref"))
        except OSError:
            return
        pending = False
        for reference in refs:
            try:
                values = reference.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError):
                continue
            if any(line == "status_refresh=pending" for line in values):
                pending = True
                break
        if not pending or not lock.acquire(blocking=False):
            return

        def reconcile():
            try:
                environment = {**os.environ, "UU_JOB_STATE_DIR": str(self.server.jobs_dir)}
                subprocess.run(
                    [str(self.server.job_runner), "reconcile-remote-all"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=120,
                    check=False,
                    env=environment,
                    start_new_session=True,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
            finally:
                lock.release()

        threading.Thread(target=reconcile, name="remote-job-reconcile", daemon=True).start()

    def local_version(self):
        """Return harmless installed build metadata without network access."""
        branch = "master"
        installed = None
        commit = "unknown"
        tag = None
        beta = None
        version = None
        try:
            config = self.config_content()
            match = re.search(r'^USED_BRANCH="(master|beta|develop)"', config, re.MULTILINE)
            if match:
                branch = match.group(1)
            if self.server.update_script.is_file():
                match = re.search(r'^VERSION="([^"]+)"', self.server.update_script.read_text(encoding="utf-8"), re.MULTILINE)
                installed = match.group(1) if match else None
                version = installed
            metadata = self.server.update_script.parent / "build-metadata"
            if metadata.is_file():
                content = metadata.read_text(encoding="utf-8")
                match = re.search(r'^commit="([0-9a-f]{40})"', content, re.MULTILINE)
                if match:
                    commit = match.group(1)
                match = re.search(r'^tag="([A-Za-z0-9._/-]+)"', content, re.MULTILINE)
                if match:
                    tag = match.group(1)
                match = re.search(r'^version="([0-9]+(?:\.[0-9]+)*)"', content, re.MULTILINE)
                if match:
                    version = match.group(1)
                match = re.search(r'^beta="([0-9]+)"', content, re.MULTILINE)
                if match:
                    beta = int(match.group(1))
        except (OSError, UnicodeError):
            pass
        return {
            "state": "local", "branch": branch, "installed": version or installed,
            "available": None, "commit": commit, "available_commit": "unknown",
            "tag": tag, "beta": beta, "available_beta": None,
            "update_available": None, "components": [],
            "update_state": "checking",
        }

    def _refresh_updater_version(self):
        try:
            data = self.updater_version(force=True)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            data = {"state": "unavailable", "branch": None, "installed": None,
                    "available": None, "commit": "unknown", "available_commit": "unknown",
                    "tag": None, "update_available": False, "components": []}
        data["update_state"] = "available" if data.get("update_available") else (
            "up_to_date" if data.get("state") == "ok" else "unavailable")
        self.server.version_last_data = data
        with self.server.version_refresh_lock:
            self.server.version_refresh_running = False

    def start_version_refresh(self):
        with self.server.version_refresh_lock:
            if self.server.version_refresh_running:
                return
            self.server.version_refresh_running = True
        threading.Thread(target=self._refresh_updater_version, daemon=True).start()

    def public_version(self):
        local = self.local_version()
        cached = getattr(self.server, "version_last_data", None)
        if cached:
            if cached.get("state") == "ok":
                result = {**local, **cached}
            else:
                result = {**local, "update_state": "unavailable"}
            result["update_state"] = "available" if cached.get("update_available") else (
                "up_to_date" if cached.get("state") == "ok" else "unavailable")
            return result
        self.start_version_refresh()
        return local

    def updater_version(self, force=False):
        now = time.monotonic()
        cached = getattr(self.server, "version_cache", None)
        if not force and cached and now - cached["at"] < 300:
            return cached["data"]
        try:
            if not self.server.update_script.is_file() or not self.server.update_script.stat().st_mode & 0o111:
                raise OSError("update script is unavailable")
            result = self.run_command(
                [str(self.server.update_script), "status"], timeout=45,
                extra_env={"TERM": "dumb", "UU_NONINTERACTIVE": "true"},
            )
            data = parse_updater_version_output(f"{result.stdout}\n{result.stderr}")
        except (OSError, subprocess.TimeoutExpired):
            data = {"state": "unavailable", "branch": None, "installed": None,
                    "available": None, "commit": "unknown", "available_commit": "unknown",
                    "tag": None, "update_available": False, "components": []}
        data["checked_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        # Do not retain transient network/rate-limit failures for the normal
        # success-cache TTL. The UI performs one deliberately delayed retry.
        self.server.version_cache = {"at": now, "data": data} if data.get("state") == "ok" else None
        return data

    def valid_target(self, target):
        return bool(TARGET_RE.fullmatch(target))

    def valid_job(self, unit):
        if not JOB_RE.fullmatch(unit):
            return False
        return any(row["unit"] == unit for row in self.jobs())

    def job_record(self, unit):
        if not JOB_RE.fullmatch(unit):
            return None
        return next((row for row in self.jobs() if row["unit"] == unit), None)

    def direct_job_record(self, unit):
        """Read one local job state without refreshing the complete job list."""
        if not JOB_RE.fullmatch(unit):
            return None
        state_file = self.server.jobs_dir / f"{unit}.state"
        try:
            values = {}
            for line in state_file.read_text(encoding="utf-8").splitlines():
                key, separator, value = line.partition("=")
                if separator:
                    values[key] = value
        except OSError:
            values = None
        if values is not None and values.get("unit") == unit:
            exit_code = values.get("exit_code", "")
            record = {
                "unit": unit,
                "target": values.get("target", ""),
                "state": values.get("state", ""),
                "started_at": values.get("started_at") or None,
                "finished_at": values.get("finished_at") or None,
                "exit_code": int(exit_code) if exit_code.lstrip("-").isdigit() else None,
                "type": values.get("type") if values.get("type") in {"check", "update", "reboot", "selfupdate"} else "update",
                "source": values.get("source") or None,
                "owner_node": values.get("owner_node") or None,
                "remote": bool(values.get("owner_node")),
                "interactive": values.get("interactive", "false").lower() == "true",
                "socket_available": False,
            }
            read_progress = getattr(self, "read_job_progress", None)
            progress = read_progress(unit) if callable(read_progress) else None
            if progress is not None:
                record["progress"] = progress
            return record
        try:
            result = self.run_command([str(self.server.job_runner), "show", unit], timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode:
            return None
        for line in result.stdout.splitlines():
            row = parse_state_line(line)
            if row and row.get("unit") == unit and row.get("remote"):
                return row
        return None

    def handle_job_cancel(self, unit, api=False):
        """Request cancellation of one running job.

        The client supplies only the job identifier.  The runner validates
        the identifier, reads its state, records the cancellation request,
        and stops the corresponding transient unit; no client-supplied unit
        name or PID is ever passed to systemd.
        """
        if not JOB_RE.fullmatch(unit):
            self.send_json(error_payload("INVALID_JOB_ID", "Invalid job ID."), HTTPStatus.BAD_REQUEST)
            return
        job = self.direct_job_record(unit)
        if not job:
            self.send_json(error_payload("JOB_NOT_FOUND", "That job does not exist."), HTTPStatus.NOT_FOUND)
            return
        if job.get("state") not in {"running", "pending", "starting", "unresolved"}:
            self.send_json(error_payload("JOB_ALREADY_FINISHED", "That job is no longer running."), HTTPStatus.CONFLICT)
            return
        try:
            result = self.run_command([str(self.server.job_runner), "cancel", unit], timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(error_payload("JOB_CANCEL_FAILED", "The job could not be stopped."), HTTPStatus.BAD_GATEWAY)
            return
        if result.returncode in (0, 6):
            response = {"unit": unit, "state": "stopping", "already_requested": result.returncode == 6}
            if api:
                response.update({"api_version": 1, "schema_version": API_SCHEMA_VERSION})
            self.send_json(response, HTTPStatus.ACCEPTED)
            return
        if result.returncode == 3:
            self.send_json(error_payload("JOB_ALREADY_FINISHED", "That job is no longer running."), HTTPStatus.CONFLICT)
            return
        if result.returncode == 4:
            self.send_json(error_payload("JOB_NOT_FOUND", "That job does not exist."), HTTPStatus.NOT_FOUND)
            return
        if result.returncode == 5:
            self.send_json(error_payload("JOB_NOT_CANCELLABLE", "That job cannot be stopped."), HTTPStatus.CONFLICT)
            return
        self.send_json(error_payload("JOB_CANCEL_FAILED", "The job could not be stopped."), HTTPStatus.BAD_GATEWAY)

    def handle_jobs_clear(self, payload=None):
        """Clear finished jobs from the queue, optionally stopping active jobs first."""
        include_running = isinstance(payload, dict) and payload.get("include_running") is True
        cmd = [str(self.server.job_runner), "clear"]
        if include_running:
            cmd.append("--include-running")
        try:
            result = self.run_command(cmd, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(error_payload("JOB_CLEAR_FAILED", "The job queue could not be cleared."), HTTPStatus.BAD_GATEWAY)
            return
        if result.returncode != 0:
            self.send_json(error_payload("JOB_CLEAR_FAILED", "The job queue could not be cleared."), HTTPStatus.BAD_GATEWAY)
            return
        parsed = {}
        for line in (result.stdout or "").splitlines():
            key, sep, value = line.partition("=")
            if sep and key in {"cleared", "stopped", "remaining"}:
                try:
                    parsed[key] = int(value.strip())
                except ValueError:
                    parsed[key] = 0
        cleared = parsed.get("cleared", 0)
        stopped = parsed.get("stopped", 0)
        remaining = parsed.get("remaining", 0)
        if stopped and cleared:
            message = f"Stopped {stopped} running job{'s' if stopped != 1 else ''} and cleared {cleared} job{'s' if cleared != 1 else ''} from the queue."
        elif cleared:
            message = f"Cleared {cleared} job{'s' if cleared != 1 else ''} from the queue."
        else:
            message = "No jobs to clear."
        self.send_json({
            "cleared": cleared,
            "stopped": stopped,
            "remaining": remaining,
            "message": message,
        })

    def handle_status_clear_errors(self, payload=None):
        """Clear recorded error states in status.json for one target or all error targets."""
        target_id = None
        if isinstance(payload, dict) and payload.get("target_id") is not None:
            raw_target = payload.get("target_id")
            if not isinstance(raw_target, str) or not raw_target.strip() or len(raw_target) > 128:
                self.send_json(error_payload("INVALID_TARGET_ID", "Invalid target ID."), HTTPStatus.BAD_REQUEST)
                return
            target_id = raw_target.strip()
        status_path = self.server.status_file
        if not status_path.is_file():
            self.send_json({"cleared": 0, "target_id": target_id, "message": "No status file found."})
            return
        lock_path = Path(f"{status_path}.lock")
        cleared = 0
        try:
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            with lock_path.open("a+", encoding="utf-8") as lock_file:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                with status_path.open(encoding="utf-8") as source:
                    data = json.load(source)
                if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
                    raise ValueError("Invalid status structure")
                for target in data["targets"]:
                    if not isinstance(target, dict):
                        continue
                    if target_id is not None and str(target.get("id") or "") != target_id:
                        continue
                    has_err = (
                        target.get("check_status") == "error"
                        or bool(target.get("error"))
                        or bool(target.get("error_code"))
                        or bool(target.get("error_message"))
                    )
                    if not has_err:
                        continue
                    target["error"] = None
                    target.pop("error_code", None)
                    target.pop("error_message", None)
                    if target.get("check_status") == "error":
                        target["check_status"] = "not_checked"
                    cleared += 1
                remaining_errors = sum(
                    1
                    for target in data["targets"]
                    if isinstance(target, dict)
                    and (
                        target.get("check_status") == "error"
                        or bool(target.get("error"))
                        or bool(target.get("error_code"))
                        or bool(target.get("error_message"))
                    )
                )
                if cleared > 0:
                    fd, tmp_name = tempfile.mkstemp(prefix=".status-clear-", dir=str(status_path.parent))
                    try:
                        with os.fdopen(fd, "w", encoding="utf-8") as handle:
                            json.dump(data, handle, indent=2)
                            handle.write("\n")
                        os.chmod(tmp_name, 0o644)
                        os.replace(tmp_name, status_path)
                    except BaseException:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                        raise
        except (OSError, ValueError, json.JSONDecodeError):
            self.send_json(error_payload("CLEAR_ERRORS_FAILED", "Target errors could not be cleared."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if cleared:
            if target_id:
                message = f"Cleared error for {target_id}."
            else:
                message = f"Cleared errors on {cleared} target{'s' if cleared != 1 else ''}."
        else:
            message = "No target errors to clear."
        self.send_json({
            "cleared": cleared,
            "remaining_errors": remaining_errors,
            "target_id": target_id,
            "message": message,
        })

    def session_owner(self):
        cookie = self.headers.get("Cookie", "")
        return next((part.strip().split("=", 1)[1] for part in cookie.split(";")
                     if part.strip().startswith("UU_SESSION=")), "")

    def interactive_job_context(self, unit):
        if not JOB_RE.fullmatch(unit):
            raise ValueError("Invalid job ID.")
        # Attach/input requests already carry the complete unit ID.  Avoid the
        # global runner list here: it refreshes every state file and performs
        # one systemctl query per job, which can exceed the HTTP timeout while
        # the requested local job is otherwise healthy.
        job = self.direct_job_record(unit)
        if not job:
            raise KeyError("Job not found.")
        if job.get("state") != "running":
            if job.get("remote") and job.get("state") == "remote_unavailable":
                raise RuntimeError("The remote job state is unavailable.")
            raise RuntimeError("The job is no longer running.")
        if not job.get("interactive"):
            raise RuntimeError("The job does not accept interactive input.")
        if job.get("remote"):
            return job, None
        socket_path = self.server.interactive_broker.socket_path(unit)
        state_file = self.server.jobs_dir / f"{unit}.state"
        try:
            state_values = {}
            for line in state_file.read_text(encoding="utf-8").splitlines():
                key, separator, value = line.partition("=")
                if separator:
                    state_values[key] = value
        except OSError as error:
            raise RuntimeError("The interactive job state is unavailable.") from error
        # Never accept a socket path supplied by the request.  The state file
        # must agree with the deterministic path derived from the validated ID.
        if state_values.get("socket_path") != str(socket_path) or not socket_path.is_socket():
            raise RuntimeError("The interactive job socket is unavailable.")
        return job, socket_path

    def handle_interactive_attach(self, unit):
        job = None
        try:
            job, socket_path = self.interactive_job_context(unit)
            remote_command = None
            if job.get("remote"):
                remote_command = [str(self.server.job_runner), "remote-attach", unit]
            attachment_id = self.server.interactive_broker.attach(
                unit, self.session_owner(), socket_path, remote_command=remote_command,
            )
        except KeyError:
            self.send_json(error_payload("JOB_NOT_FOUND", "That job does not exist."), HTTPStatus.NOT_FOUND)
            return
        except ValueError as error:
            self.send_json(error_payload("INVALID_JOB_ID", str(error)), HTTPStatus.BAD_REQUEST)
            return
        except RuntimeError as error:
            message = str(error)
            if job and job.get("remote") and "remote job state" in message.lower():
                self.send_json(error_payload("REMOTE_RUNTIME_UNAVAILABLE", message), HTTPStatus.BAD_GATEWAY)
                return
            if job and job.get("remote") and "remote interactive terminal" in message.lower():
                self.send_json(error_payload("REMOTE_ATTACH_FAILED", message), HTTPStatus.BAD_GATEWAY)
                return
            code = "JOB_INPUT_BUSY" if "already attached" in message else "JOB_INPUT_UNAVAILABLE"
            status = HTTPStatus.CONFLICT if code == "JOB_INPUT_BUSY" else HTTPStatus.UNPROCESSABLE_ENTITY
            self.send_json(error_payload(code, message), status)
            return
        self.send_json({"unit": unit, "attached": True, "interactive": True,
                        "attachment_id": attachment_id,
                        "message": "Interactive input attached."}, HTTPStatus.OK)

    def handle_interactive_input(self, unit, payload):
        attachment_id = payload.get("attachment_id") if isinstance(payload, dict) else None
        if not self.server.interactive_broker.valid_attachment_id(attachment_id):
            self.send_json(error_payload("INVALID_ATTACHMENT", "A valid attachment ID is required."), HTTPStatus.BAD_REQUEST)
            return
        encoded = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(encoded, str) or not encoded or len(encoded) > 8192:
            self.send_json(error_payload("INVALID_JOB_INPUT", "Input data is invalid."), HTTPStatus.BAD_REQUEST)
            return
        try:
            data = base64.b64decode(encoded.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            self.send_json(error_payload("INVALID_JOB_INPUT", "Input data is invalid."), HTTPStatus.BAD_REQUEST)
            return
        if not data or len(data) > 4096:
            self.send_json(error_payload("INVALID_JOB_INPUT", "Input data is invalid."), HTTPStatus.BAD_REQUEST)
            return
        try:
            self.interactive_job_context(unit)
            self.server.interactive_broker.send(unit, self.session_owner(), data, attachment_id)
        except (KeyError, ValueError):
            self.send_json(error_payload("JOB_NOT_FOUND", "That job does not exist."), HTTPStatus.NOT_FOUND)
            return
        except RuntimeError as error:
            self.send_json(error_payload("JOB_INPUT_UNAVAILABLE", str(error)), HTTPStatus.CONFLICT)
            return
        self.send_json({"unit": unit, "accepted": len(data)})

    def handle_interactive_resize(self, unit, payload):
        attachment_id = payload.get("attachment_id") if isinstance(payload, dict) else None
        if not self.server.interactive_broker.valid_attachment_id(attachment_id):
            self.send_json(error_payload("INVALID_ATTACHMENT", "A valid attachment ID is required."), HTTPStatus.BAD_REQUEST)
            return
        rows = payload.get("rows") if isinstance(payload, dict) else None
        cols = payload.get("cols") if isinstance(payload, dict) else None
        if isinstance(rows, bool) or not isinstance(rows, int) or isinstance(cols, bool) or not isinstance(cols, int):
            self.send_json(error_payload("INVALID_TERMINAL_SIZE", "Terminal rows and columns must be integers."), HTTPStatus.BAD_REQUEST)
            return
        try:
            self.interactive_job_context(unit)
            self.server.interactive_broker.resize(unit, self.session_owner(), attachment_id, rows, cols)
        except (KeyError, ValueError) as error:
            code = "JOB_NOT_FOUND" if isinstance(error, KeyError) else "INVALID_TERMINAL_SIZE"
            status = HTTPStatus.NOT_FOUND if isinstance(error, KeyError) else HTTPStatus.BAD_REQUEST
            self.send_json(error_payload(code, str(error) or "Terminal size is invalid."), status)
            return
        except RuntimeError as error:
            self.send_json(error_payload("JOB_INPUT_UNAVAILABLE", str(error)), HTTPStatus.CONFLICT)
            return
        self.send_json({"unit": unit, "resized": True, "rows": rows, "cols": cols})

    def handle_interactive_detach(self, unit, payload):
        attachment_id = payload.get("attachment_id") if isinstance(payload, dict) else None
        if not self.server.interactive_broker.valid_attachment_id(attachment_id):
            self.send_json(error_payload("INVALID_ATTACHMENT", "A valid attachment ID is required."), HTTPStatus.BAD_REQUEST)
            return
        try:
            self.server.interactive_broker.detach(unit, self.session_owner(), attachment_id)
        except RuntimeError as error:
            self.send_json(error_payload("JOB_INPUT_UNAVAILABLE", str(error)), HTTPStatus.CONFLICT)
            return
        self.send_json({"unit": unit, "attached": False})

    def send_sse(self, event, data="", event_id=None):
        if event_id is not None:
            self.wfile.write(f"id: {event_id}\n".encode("ascii"))
        self.wfile.write(f"event: {event}\n".encode("ascii"))
        for line in str(data).splitlines() or [""]:
            self.wfile.write(f"data: {line}\n".encode("utf-8"))
        self.wfile.write(b"\n")
        self.wfile.flush()

    @staticmethod
    def journal_output_record(line):
        try:
            record = json.loads(line.decode("utf-8", "replace"))
        except (TypeError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(record, dict):
            return None
        cursor = record.get("__CURSOR")
        if not isinstance(cursor, str) or not cursor or "\n" in cursor or "\r" in cursor:
            return None
        message = record.get("MESSAGE", "")
        if isinstance(message, list):
            try:
                message = bytes(message).decode("utf-8", "replace")
            except (TypeError, ValueError):
                message = ""
        if not isinstance(message, str):
            message = str(message)
        # Journal records are rendered by a real terminal with convertEol
        # disabled.  Normalize only the record line endings so every record
        # starts at column zero without changing ANSI/control bytes.
        message = message.replace("\r\n", "\n").rstrip("\n")
        message = message.replace("\n", "\r\n")
        return cursor, (message + "\r\n").encode("utf-8", "replace")

    def handle_journal_output_stream(self, unit):
        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        last_event = self.headers.get("Last-Event-ID", "")
        if len(last_event) > 1024 or "\n" in last_event or "\r" in last_event:
            self.send_json(error_payload("INVALID_JOURNAL_CURSOR", "The journal cursor is invalid."), HTTPStatus.BAD_REQUEST)
            return
        try:
            job = self.direct_job_record(unit)
        except (OSError, ValueError):
            job = None
        if not JOB_RE.fullmatch(unit) or not job:
            self.send_json(error_payload("JOB_NOT_FOUND", "That job does not exist."), HTTPStatus.NOT_FOUND)
            return
        if job.get("interactive"):
            self.send_json(error_payload("JOB_STREAM_UNAVAILABLE", "Interactive jobs use the terminal stream."), HTTPStatus.CONFLICT)
            return
        if job.get("state") != "running":
            self.send_json(error_payload("JOB_STREAM_UNAVAILABLE", "The job is no longer running."), HTTPStatus.CONFLICT)
            return
        if job.get("remote"):
            command = [str(self.server.job_runner), "remote-log-follow", unit]
            if last_event:
                command.append(last_event)
        else:
            command = [
                "journalctl", "--unit", unit, "--output=json", "--no-pager", "--follow",
            ]
            if last_event:
                command.extend(["--after-cursor", last_event])
            else:
                command.extend(["--lines", "200"])
        try:
            process = subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                bufsize=0,
            )
        except OSError:
            self.send_json(error_payload("JOB_STREAM_UNAVAILABLE", "The live job output is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        def stop_process():
            if process.poll() is not None:
                return b""
            try:
                process.terminate()
                trailing, _ = process.communicate(timeout=2)
                return trailing or b""
            except subprocess.TimeoutExpired:
                process.kill()
                trailing, _ = process.communicate()
                return trailing or b""

        def send_record(line):
            record = self.journal_output_record(line)
            if record is None:
                return
            cursor, data = record
            self.send_sse("output", base64.b64encode(data).decode("ascii"), cursor)

        try:
            self.send_sse("attached", json.dumps({"unit": unit}, separators=(",", ":")))
            while process.stdout is not None:
                ready, _, _ = select.select([process.stdout], [], [], 0.5)
                if ready:
                    line = process.stdout.readline()
                    if line:
                        send_record(line)
                        continue
                    if process.poll() is not None:
                        break
                current = self.direct_job_record(unit)
                if not current or current.get("state") != "running":
                    for line in stop_process().splitlines():
                        send_record(line)
                    self.send_sse("closed", json.dumps({"unit": unit}, separators=(",", ":")))
                    return
                self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()
            self.send_sse("closed", json.dumps({"unit": unit}, separators=(",", ":")))
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            stop_process()
        finally:
            if process.poll() is None:
                stop_process()

    def handle_interactive_stream(self, unit):
        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        attachment_id = query.get("attachment_id", [""])[0]
        last_event = self.headers.get("Last-Event-ID", "")
        try:
            after_seq = int(last_event) if last_event else int(query.get("from", ["0"])[0])
        except (TypeError, ValueError):
            self.send_json(error_payload("INVALID_OUTPUT_SEQUENCE", "The output sequence is invalid."), HTTPStatus.BAD_REQUEST)
            return
        if after_seq < 0:
            self.send_json(error_payload("INVALID_OUTPUT_SEQUENCE", "The output sequence is invalid."), HTTPStatus.BAD_REQUEST)
            return
        if not self.server.interactive_broker.valid_attachment_id(attachment_id):
            self.send_json(error_payload("INVALID_ATTACHMENT", "A valid attachment ID is required."), HTTPStatus.BAD_REQUEST)
            return
        try:
            self.interactive_job_context(unit)
            stream_id = self.server.interactive_broker.stream_claim(unit, self.session_owner(), attachment_id)
        except (KeyError, ValueError):
            self.send_json(error_payload("JOB_NOT_FOUND", "That job does not exist."), HTTPStatus.NOT_FOUND)
            return
        except RuntimeError as error:
            self.send_json(error_payload("JOB_STREAM_UNAVAILABLE", str(error)), HTTPStatus.CONFLICT)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            snapshot = self.server.interactive_broker.stream_snapshot(
                unit, self.session_owner(), attachment_id, after_seq,
            )
            self.send_sse("attached", json.dumps({"unit": unit, "next_seq": snapshot["next_seq"]}, separators=(",", ":")))
            if snapshot["truncated"]:
                self.send_sse("truncated", json.dumps({
                    "after": after_seq, "first_available": snapshot["first_seq"],
                }, separators=(",", ":")))
            for sequence, data in snapshot["chunks"]:
                self.send_sse("output", base64.b64encode(data).decode("ascii"), sequence)
                after_seq = sequence
            while True:
                try:
                    snapshot = self.server.interactive_broker.stream_wait(
                        unit, self.session_owner(), attachment_id, after_seq, timeout=15,
                    )
                except RuntimeError:
                    self.send_sse("closed", json.dumps({"unit": unit}, separators=(",", ":")))
                    break
                if snapshot["closed"]:
                    self.send_sse("closed", json.dumps({"unit": unit}, separators=(",", ":")))
                    break
                if not self.server.interactive_broker.stream_current(unit, self.session_owner(), attachment_id, stream_id):
                    break
                for sequence, data in snapshot["chunks"]:
                    self.send_sse("output", base64.b64encode(data).decode("ascii"), sequence)
                    after_seq = sequence
                self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.server.interactive_broker.stream_release(
                unit, self.session_owner(), attachment_id, stream_id,
            )

    def config_content(self):
        return self.server.config_file.read_text(encoding="utf-8") if self.server.config_file.exists() else ""

    def inventory_content(self):
        return self.server.inventory_file.read_text(encoding="utf-8") if self.server.inventory_file.exists() else ""

    def inventory_data(self):
        content = self.inventory_content()
        validate_inventory_text(content, self.server.inventory_script)
        return [item for item in inventory_payload(content) if item["transport"] == "ssh"]

    def internal_ssh_values(self):
        if not self.server.internal_ssh_file.exists():
            return {}
        return parse_internal_ssh_text(self.server.internal_ssh_file.read_text(encoding="utf-8"))

    def internal_ssh_catalog(self):
        overrides = self.internal_ssh_values()
        resources = proxmox_inventory_snapshot() or []
        nodes = [str(item.get("node")) for item in resources
                 if isinstance(item, dict) and item.get("type") == "node" and item.get("node")]
        local_node = subprocess.run(["hostname", "-s"], capture_output=True, text=True,
                                    timeout=3, check=False).stdout.strip()
        corosync = Path("/etc/pve/corosync.conf")
        node_hosts = {}
        if corosync.exists():
            text = corosync.read_text(encoding="utf-8", errors="replace")
            for block in re.findall(r"node\s*\{(.*?)\}", text, re.S):
                name = re.search(r"\bname\s*:\s*([^\s}]+)", block)
                addr = re.search(r"\bring0_addr\s*:\s*([^\s}]+)", block)
                if name and addr:
                    node_hosts[name.group(1)] = addr.group(1)
        result = []
        available = []
        for node in sorted(set(nodes)):
            section = f"node:{node}"
            override = overrides.get(section, {})
            result.append({"kind": "node", "id": node, "name": node,
                           "local": node == local_node,
                           "host": override.get("host", node_hosts.get(node, node)),
                           "user": override.get("user", "root"),
                           "port": int(override.get("port", "22")),
                           "identity_file": override.get("identity_file", ""),
                           "enabled": override.get("enabled", "true") == "true",
                           "source": "Internal SSH override" if override else "Cluster/default",
                           "override": bool(override), "has_legacy_profile": False})
        vm_profiles = self.server.config_file.parent / "VMs"
        vm_ids = {str(item.get("vmid", item.get("id", ""))).split("/")[-1]: item
                  for item in resources if isinstance(item, dict) and item.get("type") in {"qemu", "lxc"}}
        for vmid in sorted(vm_ids, key=lambda value: (not value.isdigit(), value)):
            kind = "lxc" if vm_ids[vmid].get("type") == "lxc" else "vm"
            section = f"{kind}:{vmid}"; override = overrides.get(section, {})
            defaults = {}
            profile = vm_profiles / vmid
            if profile.is_file():
                for line in profile.read_text(encoding="utf-8", errors="replace").splitlines():
                    if "=" in line:
                        key, value = line.split("=", 1); defaults[key.strip()] = value.strip().strip('"')
            host = override.get("host", defaults.get("IP", ""))
            user = override.get("user", defaults.get("USER", "root"))
            port = override.get("port", defaults.get("SSH_VM_PORT", "22"))
            target = {"kind": kind, "id": vmid, "name": vm_ids[vmid].get("name", vmid),
                      "node": vm_ids[vmid].get("node"), "host": host, "user": user,
                      "port": int(port) if str(port).isdigit() else 22,
                      "identity_file": override.get("identity_file", ""),
                      "enabled": override.get("enabled", "true") == "true",
                      "source": "Internal SSH override" if override else ("Existing SSH profile (legacy format)" if defaults else "QGA/default"),
                      "override": bool(override), "has_legacy_profile": profile.is_file()}
            if override or defaults:
                result.append(target)
            else:
                target["unconfigured"] = True
                available.append(target)
        return result, available

    def internal_ssh_targets(self):
        return self.internal_ssh_catalog()[0]

    def internal_ssh_available_targets(self):
        return self.internal_ssh_catalog()[1]

    def handle_internal_ssh_get(self):
        self.send_json({"path": str(self.server.internal_ssh_file),
                        "source_of_truth": "local internal SSH override; defaults remain automatic",
                        "targets": self.internal_ssh_targets(),
                        "available": self.internal_ssh_available_targets()})

    def internal_ssh_section(self, kind, target_id):
        if kind not in {"node", "vm", "lxc"} or not INTERNAL_ID_RE.fullmatch(target_id):
            raise ValueError("Invalid internal SSH target.")
        target = next((item for item in self.internal_ssh_targets()
                       if item["kind"] == kind and item["id"] == target_id), None)
        if not target:
            target = next((item for item in self.internal_ssh_available_targets()
                           if item["kind"] == kind and item["id"] == target_id), None)
        if not target:
            raise KeyError("Internal SSH target not found.")
        return f"{kind}:{target_id}", target

    def handle_internal_ssh_update(self, kind, target_id, payload):
        section, _ = self.internal_ssh_section(kind, target_id)
        if not isinstance(payload, dict):
            raise ValueError("Internal SSH settings are invalid.")
        allowed = {"host", "user", "port", "identity_file", "enabled"}
        values = payload.get("values")
        if not isinstance(values, dict) or set(values) - allowed:
            raise ValueError("Unsupported internal SSH setting.")
        clean = {}
        for key, value in values.items():
            if key == "host" and (not isinstance(value, str) or not HOST_RE.fullmatch(value)):
                raise ValueError("Host or IP is invalid.")
            if key == "user" and (not isinstance(value, str) or not USER_RE.fullmatch(value)):
                raise ValueError("SSH user is invalid.")
            if key == "port" and (isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535):
                raise ValueError("SSH port must be between 1 and 65535.")
            if key == "identity_file":
                if not isinstance(value, str) or not value.startswith("/") or not Path(value).is_file():
                    raise ValueError("Identity file must be an existing absolute path.")
            if key == "enabled" and not isinstance(value, bool):
                raise ValueError("Enabled must be boolean.")
            clean[key] = str(value).lower() if isinstance(value, bool) else str(value)
        def update(_content):
            data = parse_internal_ssh_text(_content) if _content.strip() else {}
            data[section] = clean
            return internal_ssh_text(data)
        locked_atomic_update(self.server.internal_ssh_file, update)
        self.send_json({"message": "Internal SSH override saved.", "target": target_id})

    def handle_internal_ssh_delete(self, kind, target_id):
        section, _ = self.internal_ssh_section(kind, target_id)
        def update(_content):
            data = parse_internal_ssh_text(_content) if _content.strip() else {}
            data.pop(section, None)
            return internal_ssh_text(data)
        locked_atomic_update(self.server.internal_ssh_file, update)
        self.send_json({"message": "Internal SSH override removed; automatic/default resolution restored.", "target": target_id})

    @staticmethod
    def ssh_command(target, remote_command="true"):
        args = ["ssh", "-q", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]
        if target.get("identity_file"):
            args += ["-o", "IdentitiesOnly=yes", "-i", target["identity_file"]]
        args += ["-p", str(target.get("port", 22)),
                 f"{target.get('user', 'root')}@{target['host']}", remote_command]
        return args

    def run_ssh_connection_test(self, target, remote_command="true", timeout=8):
        if not target.get("host"):
            raise ValueError("No SSH configuration is available for this target.")
        try:
            result = subprocess.run(self.ssh_command(target, remote_command),
                                    stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            return None, "Connection timed out."
        except OSError:
            return None, "Connection test could not be started."
        if result.returncode:
            return result, ssh_failure_message(result.stderr, result.returncode)
        return result, None

    def external_connection_diagnostics(self, target):
        """Run read-only, staged diagnostics for an unsaved or saved SSH target."""
        diagnostics = {
            "host_reachable": False,
            "ssh_port_reachable": False,
            "ssh_authenticated": False,
            "remote_command": False,
            "os": None,
        }
        try:
            ping = subprocess.run(
                ["ping", "-c", "1", "-W", "1", target["host"]],
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=3, check=False,
            )
            diagnostics["host_reachable"] = ping.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            diagnostics["host_reachable"] = False

        try:
            with socket.create_connection((target["host"], target["port"]), timeout=3):
                diagnostics["ssh_port_reachable"] = True
        except (OSError, TimeoutError):
            diagnostics["ssh_port_reachable"] = False

        if not diagnostics["ssh_port_reachable"]:
            message = ("Host unreachable" if not diagnostics["host_reachable"]
                       else "SSH port unreachable")
            return diagnostics, f"{message}."

        # A successful TCP connect is sufficient to continue even when ICMP
        # is filtered.  Ping is diagnostic context, never the success gate.
        _, auth_error = self.run_ssh_connection_test(target, "exit", timeout=8)
        if auth_error:
            diagnostics["ssh_authenticated"] = False
            host_context = "Host reachable · " if diagnostics["host_reachable"] else ""
            return diagnostics, f"{host_context}{auth_error}"
        diagnostics["ssh_authenticated"] = True

        result, command_error = self.run_ssh_connection_test(target, "uname -s", timeout=8)
        if command_error:
            host_context = "Host reachable · " if diagnostics["host_reachable"] else ""
            return diagnostics, f"{host_context}Remote command failed."
        diagnostics["remote_command"] = True
        diagnostics["os"] = (result.stdout or "").strip().splitlines()[0] if result and result.stdout.strip() else None
        return diagnostics, None

    def owner_node_for_guest(self, target_id):
        """Resolve a guest through the same cluster resolver as runtime jobs."""
        script = getattr(self.server, "cluster_target_script", DEFAULT_CLUSTER_TARGET_SCRIPT)
        if not script.is_file():
            raise RuntimeError("Owner-node resolver is unavailable.")
        result = self.run_command([str(script), "resolve", target_id], timeout=15)
        if result.returncode:
            raise RuntimeError("The guest owner node could not be resolved.")
        fields = result.stdout.strip().split("\t")
        if len(fields) != 6 or fields[0] != target_id:
            raise RuntimeError("The guest owner node response is invalid.")
        return {"id": fields[0], "kind": fields[1], "node": fields[2],
                "name": fields[3], "host": fields[4], "local": fields[5] == "true"}

    def owner_node_target(self, owner):
        nodes, _ = self.internal_ssh_catalog()
        node = next((item for item in nodes
                     if item["kind"] == "node" and item["id"] == owner["node"]), None)
        if node is None:
            node = {"kind": "node", "id": owner["node"], "host": owner["host"],
                    "user": "root", "port": 22, "identity_file": "", "enabled": True}
        if not node.get("enabled", True):
            raise ValueError("The owner-node SSH connection is disabled.")
        return node

    def run_owner_guest_connection_test(self, target):
        owner = self.owner_node_for_guest(target["id"])
        if owner["local"]:
            return self.run_ssh_connection_test(target)
        if not target.get("host"):
            return None, "No SSH configuration is available for this guest."
        owner_target = self.owner_node_target(owner)
        if not owner_target.get("host"):
            return None, "The owner node has no SSH configuration."
        # The inner command runs on the owner node, matching the execution
        # context used by check/update for guests on remote Proxmox nodes.
        inner = shlex.join(self.ssh_command(target, "true"))
        outer = self.ssh_command(owner_target, f"exec {inner}")
        try:
            result = subprocess.run(outer, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=12,
                                    check=False)
        except subprocess.TimeoutExpired:
            return None, "Owner node connection timed out."
        except OSError:
            return None, "Owner-node connection test could not be started."
        if result.returncode:
            return result, ssh_failure_message(result.stderr, result.returncode)
        return result, None

    def handle_internal_ssh_test(self, kind, target_id):
        _, target = self.internal_ssh_section(kind, target_id)
        if target.get("local"):
            self.send_json({"message": "Local node does not require an SSH test."})
            return
        if not target.get("host"):
            self.send_json(error_payload("SSH_NOT_CONFIGURED", "No SSH configuration is available for this target."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        try:
            result, message = (self.run_owner_guest_connection_test(target)
                                if kind in {"vm", "lxc"} and target_id.isdigit()
                                else self.run_ssh_connection_test(target))
        except (RuntimeError, ValueError) as error:
            self.send_json(error_payload("SSH_TEST_FAILED", str(error)), HTTPStatus.BAD_GATEWAY)
            return
        if message:
            self.send_json(error_payload("SSH_TEST_FAILED", message), HTTPStatus.BAD_GATEWAY)
            return
        self.send_json({"message": "Connection successful."})

    def external_target_known(self, target):
        return any(item["id"] == target for item in self.inventory_data())

    def handle_external_settings_get(self, target):
        if not self.valid_target(target) or not self.external_target_known(target):
            self.send_json(error_payload("TARGET_NOT_FOUND", "That external target does not exist."), HTTPStatus.NOT_FOUND)
            return
        try:
            result = self.run_command([str(self.server.cli), "external", "settings-get", target], timeout=135)
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(error_payload("EXTERNAL_SETTINGS_UNAVAILABLE", "External settings are unavailable."), HTTPStatus.BAD_GATEWAY)
            return
        if result.returncode:
            code = "EXTERNAL_SETTINGS_INVALID" if result.returncode == 11 else "EXTERNAL_SETTINGS_UNAVAILABLE"
            status = HTTPStatus.UNPROCESSABLE_ENTITY if result.returncode == 11 else HTTPStatus.BAD_GATEWAY
            self.send_json(error_payload(code, "External settings are invalid." if result.returncode == 11 else "External settings unavailable; target may be offline."), status)
            return
        try:
            values = parse_external_config_text(result.stdout)
        except ValueError:
            self.send_json(error_payload("EXTERNAL_SETTINGS_INVALID", "External settings are invalid."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({"target": target, "source": "external-local", "values": values})

    def handle_external_settings_update(self, target, payload):
        if not self.valid_target(target) or not self.external_target_known(target):
            self.send_json(error_payload("TARGET_NOT_FOUND", "That external target does not exist."), HTTPStatus.NOT_FOUND)
            return
        values = payload.get("values") if isinstance(payload, dict) else None
        if not isinstance(values, dict) or set(values) != set(EXTERNAL_SETTING_KEYS):
            self.send_json(error_payload("INVALID_EXTERNAL_SETTINGS", "All External filter settings are required."), HTTPStatus.BAD_REQUEST)
            return
        for key in EXTERNAL_SETTING_KEYS:
            value = values[key]
            if not isinstance(value, str) or "\n" in value or "\r" in value or len(value) > 512:
                self.send_json(error_payload("INVALID_EXTERNAL_SETTINGS", "External filter values must be short single-line text."), HTTPStatus.BAD_REQUEST)
                return
        args = [str(self.server.cli), "external", "settings-set", target]
        args.extend(f"{key}={values[key]}" for key in EXTERNAL_SETTING_KEYS)
        try:
            result = self.run_command(args, timeout=135)
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(error_payload("EXTERNAL_SETTINGS_SAVE_FAILED", "External settings could not be saved."), HTTPStatus.BAD_GATEWAY)
            return
        if result.returncode:
            self.send_json(error_payload("EXTERNAL_SETTINGS_SAVE_FAILED", "External settings could not be saved; target may be offline or the write was denied."), HTTPStatus.BAD_GATEWAY)
            return
        self.send_json({"target": target, "source": "external-local", "message": "External settings saved."})

    def handle_config_update(self, payload):
        normalized = validate_config_values(payload.get("values") if isinstance(payload, dict) else None)
        current_config = config_value_map(self.config_content())
        if (normalized.get("REBOOT_IF_NEEDED") == "true" and
                current_config.get("REBOOT_IF_NEEDED") is not True and
                not (isinstance(payload, dict) and payload.get("confirm_reboot_if_needed") is True)):
            self.send_json(error_payload(
                "REBOOT_CONFIRMATION_REQUIRED",
                "Enabling automatic reboots requires explicit confirmation.",
            ), HTTPStatus.CONFLICT)
            return
        if normalized.get("USE_INTERNAL_TARGET_SELECTION") == "true" or current_config.get("USE_INTERNAL_TARGET_SELECTION") is True:
            try:
                ensure_target_selection_file(self.server.target_selection_file)
            except OSError as error:
                self.send_json(error_payload("TARGET_SELECTION_INIT_FAILED", f"Target selection state could not be initialized: {error}"), HTTPStatus.INTERNAL_SERVER_ERROR)
                return
        locked_atomic_update(self.server.config_file,
                             lambda content: update_config_text(content, normalized))
        self.send_json({"message": "Configuration saved.", "config": config_value_map(self.config_content())})

    def handle_target_selection_get(self):
        config = config_value_map(self.config_content())
        self.send_json({"path": str(self.server.target_selection_file),
                        "enabled": config.get("USE_INTERNAL_TARGET_SELECTION") is True,
                        "selection": read_target_selection_for_api(self.server.target_selection_file)})

    def handle_target_selection_update(self, payload):
        selection = payload.get("selection") if isinstance(payload, dict) else None
        normalized = write_target_selection(self.server.target_selection_file, selection)
        config = config_value_map(self.config_content())
        self.send_json({"message": "Target selection saved.", "enabled": config.get("USE_INTERNAL_TARGET_SELECTION") is True,
                        "selection": normalized})

    def handle_config_preview(self, query):
        if not self.server.status_file.exists():
            self.send_json({"available": False, "message": "Target preview unavailable until the initial inventory has completed."})
            return
        with self.server.status_file.open(encoding="utf-8") as source:
            payload = json.load(source)
        only = query.get("only", [None])[0]
        exclude = query.get("exclude", [None])[0]
        scope = query.get("scope", ["check"])[0]
        if scope not in {"check", "update"}:
            self.send_json(error_payload("INVALID_PREVIEW_SCOPE", "Unsupported preview scope."), HTTPStatus.BAD_REQUEST)
            return
        filter_keys = ("ONLY", "EXCLUDE") if scope == "update" else ("ONLY_UPDATE_CHECK", "EXCLUDE_UPDATE_CHECK")
        config = config_value_map(self.config_content())
        if only is not None:
            config[filter_keys[0]] = only
        if exclude is not None:
            config[filter_keys[1]] = exclude
        inventory = self.inventory_data()
        preview = target_preview(
            payload, config, self.server.tag_filter_script, inventory,
            proxmox_inventory_snapshot(),
            filter_keys,
            read_target_selection(self.server.target_selection_file),
        )
        self.send_json({"available": True, "scope": scope, "preview": preview})

    def handle_target_add(self, payload):
        target = validate_target_payload(payload)
        content = self.inventory_content()
        validate_inventory_text(content, self.server.inventory_script)
        if any(item["id"] == target["id"] for item in inventory_payload(content)):
            self.send_json(error_payload("TARGET_EXISTS", "That external target already exists."), HTTPStatus.CONFLICT)
            return
        updated = update_inventory_text(content, target)
        validate_inventory_text(updated, self.server.inventory_script)
        locked_atomic_update(self.server.inventory_file, lambda _: updated)
        self.send_json({"message": "External target added.", "target": target}, HTTPStatus.CREATED)

    def handle_target_update(self, target_id, payload):
        current = validate_target_payload({"id": target_id, **(payload if isinstance(payload, dict) else {})}, target_id)
        content = self.inventory_content()
        validate_inventory_text(content, self.server.inventory_script)
        existing = next((item for item in inventory_payload(content) if item["id"] == target_id), None)
        if not existing:
            self.send_json(error_payload("TARGET_NOT_FOUND", "That external target does not exist."), HTTPStatus.NOT_FOUND)
            return
        if existing["transport"] != "ssh":
            raise ValueError("Only external SSH targets can be managed in the web UI.")
        updated = update_inventory_text(content, current, target_id)
        validate_inventory_text(updated, self.server.inventory_script)
        locked_atomic_update(self.server.inventory_file, lambda _: updated)
        self.send_json({"message": "External target saved.", "target": current})

    def handle_target_delete(self, target_id):
        content = self.inventory_content()
        validate_inventory_text(content, self.server.inventory_script)
        existing = next((item for item in inventory_payload(content) if item["id"] == target_id), None)
        if not existing:
            self.send_json(error_payload("TARGET_NOT_FOUND", "That external target does not exist."), HTTPStatus.NOT_FOUND)
            return
        if existing["transport"] != "ssh":
            raise ValueError("Only external SSH targets can be managed in the web UI.")
        updated = update_inventory_text(content, {"id": target_id}, target_id, delete=True)
        validate_inventory_text(updated, self.server.inventory_script)
        locked_atomic_update(self.server.inventory_file, lambda _: updated)
        self.send_json({"message": "External target removed.", "target": target_id})

    def handle_target_test(self, target_id, payload=None):
        if not self.valid_target(target_id):
            self.send_json(error_payload("INVALID_TARGET", "The target name is invalid."), HTTPStatus.BAD_REQUEST)
            return
        try:
            if payload is None or payload == {}:
                target = next((item for item in self.inventory_data() if item["id"] == target_id), None)
                if target is None:
                    self.send_json(error_payload("TARGET_NOT_FOUND", "That external target does not exist."), HTTPStatus.NOT_FOUND)
                    return
            else:
                candidate = dict(payload)
                candidate["id"] = target_id
                target = validate_target_payload(candidate, target_id)
            diagnostics, message = self.external_connection_diagnostics(target)
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            self.send_json(error_payload("CONNECTION_TEST_FAILED", str(error) or "The connection test failed."), HTTPStatus.BAD_REQUEST)
            return
        if message:
            response = error_payload("CONNECTION_TEST_FAILED", message)
            response["diagnostics"] = diagnostics
            self.send_json(response, HTTPStatus.BAD_GATEWAY)
            return
        os_name = diagnostics["os"] or "OS unknown"
        self.send_json({"message": "Connection successful.",
                        "target": {"id": target_id, "os": os_name},
                        "diagnostics": diagnostics})

    def scheduler_systemctl(self, *arguments, timeout=15):
        result = self.run_command(["systemctl", *arguments], timeout=timeout)
        if result.returncode:
            detail = (result.stderr or result.stdout or "").strip().replace("\n", " ")[:300]
            raise RuntimeError(detail or "systemd scheduler operation failed")
        return result

    def scheduler_read(self):
        return scheduler_load(self.server.scheduler_file)

    def scheduler_target_catalog(self):
        """Return the current canonical inventory for the scheduler picker."""
        with self.server.status_file.open(encoding="utf-8") as source:
            payload = json.load(source)
        if not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
            raise ValueError("Status inventory is invalid")
        inventory = self.inventory_data()
        projected = canonical_inventory(
            payload, inventory, proxmox_inventory_snapshot(), self.server.backup_state_file,
        )
        result = []
        type_labels = {"host": "Proxmox Node", "vm": "Virtual Machine",
                       "lxc": "LXC Container", "external": "External System"}
        for item in projected["targets"]:
            if not isinstance(item, dict):
                continue
            target_id = str(item.get("id") or "")
            target_type = str(item.get("type") or "").lower()
            if not target_id or target_type not in type_labels:
                continue
            result.append({"id": target_id, "node": item.get("node") or "-",
                           "status": item.get("status") or item.get("check_status") or "unknown",
                           "name": item.get("name") or target_id,
                           "type": target_type, "type_label": type_labels[target_type]})
        order = {"host": 0, "vm": 1, "lxc": 2, "external": 3}
        return sorted(result, key=lambda item: (order[item["type"]], str(item["node"]),
                                                int(item["id"]) if item["id"].isdigit() else item["id"]))

    def scheduler_write_units(self, schedule):
        unit, service, timer, service_text, timer_text = scheduler_unit_files(
            schedule, self.server.scheduler_unit_dir, self.server.cli,
        )
        self.server.scheduler_unit_dir.mkdir(parents=True, exist_ok=True)
        for path, content in ((service, service_text), (timer, timer_text)):
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as temporary:
                temporary.write(content)
                temporary.flush()
                os.fsync(temporary.fileno())
                temporary_path = Path(temporary.name)
            os.chmod(temporary_path, 0o644)
            os.replace(temporary_path, path)
        self.scheduler_systemctl("daemon-reload")
        if schedule["enabled"]:
            self.scheduler_systemctl("enable", "--now", f"{unit}.timer")
        elif (self.server.scheduler_unit_dir / f"{unit}.timer").exists():
            try:
                self.scheduler_systemctl("disable", "--now", f"{unit}.timer")
            except RuntimeError:
                pass
        return unit

    def scheduler_remove_unit(self, schedule_id):
        unit = scheduler_unit_name(schedule_id)
        try:
            self.scheduler_systemctl("disable", "--now", f"{unit}.timer")
        except RuntimeError:
            pass
        for suffix in ("timer", "service"):
            (self.server.scheduler_unit_dir / f"{unit}.{suffix}").unlink(missing_ok=True)
        self.scheduler_systemctl("daemon-reload")

    def scheduler_next_run(self, schedule):
        if not schedule["enabled"]:
            return None
        unit = scheduler_unit_name(schedule["id"])
        try:
            result = self.scheduler_systemctl("show", f"{unit}.timer", "--property=NextElapseUSecRealtime", "--value")
            return scheduler_next_run_value(result.stdout)
        except (RuntimeError, ValueError, OSError, OverflowError):
            return None

    def scheduler_last_run(self, schedule):
        try:
            jobs = self.jobs()
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            return None
        expected_type = "check" if schedule["type"].startswith("check") else "update"
        allowed_sources = {"scheduler"}
        if expected_type == "check":
            # Read-only scheduled checks use the initial-inventory source so
            # that the existing lifecycle-safe check engine is selected.
            allowed_sources.add("initial-inventory")
        matches = [job for job in jobs if job.get("source") in allowed_sources
                   and job.get("type") == expected_type]
        if not matches:
            return None
        job = sorted(matches, key=lambda item: item.get("started_at") or "", reverse=True)[0]
        return {"timestamp": job.get("started_at"), "result": job.get("state"), "job": job.get("unit")}

    def scheduler_projection(self, schedule):
        item = dict(schedule)
        item["next_run"] = self.scheduler_next_run(schedule)
        item["last_run"] = self.scheduler_last_run(schedule)
        return item

    def handle_scheduler_get(self):
        schedules = [self.scheduler_projection(item) for item in self.scheduler_read()]
        timezone_name = datetime.now().astimezone().tzname() or "system local time"
        self.send_json({"timezone": timezone_name, "schedules": schedules})

    def handle_scheduler_targets_get(self):
        self.send_json({"targets": self.scheduler_target_catalog()})

    def handle_scheduler_create(self, payload):
        schedule_id = secrets.token_hex(6)
        schedule = scheduler_validate(payload, schedule_id)
        schedules = self.scheduler_read()
        schedules.append(schedule)
        try:
            self.scheduler_write_units(schedule)
            scheduler_save(self.server.scheduler_file, schedules)
        except (OSError, RuntimeError, ValueError):
            try:
                self.scheduler_remove_unit(schedule_id)
            except (OSError, RuntimeError, ValueError):
                pass
            raise
        self.send_json({"schedule": self.scheduler_projection(schedule)}, HTTPStatus.CREATED)

    def handle_scheduler_update(self, schedule_id, payload):
        schedules = self.scheduler_read()
        current = next((item for item in schedules if item["id"] == schedule_id), None)
        if current is None:
            raise KeyError(schedule_id)
        schedule = scheduler_validate({**current, **(payload if isinstance(payload, dict) else {})}, schedule_id)
        updated = [schedule if item["id"] == schedule_id else item for item in schedules]
        try:
            self.scheduler_write_units(schedule)
            scheduler_save(self.server.scheduler_file, updated)
        except (OSError, RuntimeError, ValueError):
            try:
                self.scheduler_write_units(current)
                scheduler_save(self.server.scheduler_file, schedules)
            except (OSError, RuntimeError, ValueError):
                pass
            raise
        self.send_json({"schedule": self.scheduler_projection(schedule)})

    def handle_scheduler_run(self, schedule_id):
        schedule = next((item for item in self.scheduler_read() if item["id"] == schedule_id), None)
        if schedule is None:
            raise KeyError(schedule_id)
        started, errors = [], []
        for command in scheduler_commands(schedule, self.server.cli):
            result = self.run_command(command, timeout=30, extra_env=scheduler_execution_env(schedule))
            output = f"{result.stdout}\n{result.stderr}"
            job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
            if result.returncode == 3:
                errors.append(f"{command[-1] if len(command) > 2 else command[1]} is already running")
            elif result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
                errors.append(command[-1] if len(command) > 2 else command[1])
            else:
                started.append(job_match.group(1))
        if not started:
            raise RuntimeError("No scheduled target job could be started: " + ", ".join(errors))
        response = {"jobs": started, "state": "running"}
        if errors:
            response["skipped"] = errors
        self.send_json(response, HTTPStatus.ACCEPTED)

    def do_GET(self):  # noqa: N802 - stdlib handler API
        request = urlsplit(self.path)
        path = request.path
        if path == "/api/v1" or path.startswith("/api/v1/"):
            self.api_v1(path, request.query)
            return
        if path in ("/", "/overview", "/settings", "/scheduler", "/api", "/arcane"):
            self.send_bytes(PAGE.encode(), "text/html; charset=utf-8")
            return
        if path in UI_ASSETS:
            filename, content_type = UI_ASSETS[path]
            try:
                self.send_bytes((self.server.asset_dir / filename).read_bytes(), content_type)
            except (OSError, UnicodeError):
                self.send_json(error_payload("ASSET_NOT_FOUND", "The requested UI asset is unavailable."), HTTPStatus.NOT_FOUND)
            return
        if path == "/api/status-summary":
            if self.status_api_authorized():
                self.handle_status_summary()
            return
        if path == "/api/public-version":
            try:
                self.send_json(self.public_version())
            except (OSError, UnicodeError, RuntimeError):
                self.send_json({"state": "local", "branch": None, "installed": None,
                                "available": None, "commit": "unknown", "available_commit": "unknown",
                                "tag": None, "update_available": None, "components": [],
                                "update_state": "unavailable"})
            return
        if path == "/api/auth/realms":
            try:
                self.send_json(self.server.auth.realms())
            except ProxmoxAuthError as error:
                log_proxmox_auth_failure(error)
                self.send_json(error_payload("AUTH_REALMS_UNAVAILABLE", "Proxmox authentication realms are unavailable."),
                               HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/session":
            try:
                session = self.current_session()
            except AuthorizationUnavailableError:
                self.authorization_unavailable()
                return
            if getattr(self, "_trusted_proxy_error", None):
                self.auth_error("Trusted proxy authentication was rejected.")
            elif not session and not self.server.auth.configured:
                self.send_json(error_payload("AUTH_NOT_CONFIGURED", "Run the local web-auth setup before using the UI."), HTTPStatus.SERVICE_UNAVAILABLE)
            elif not session:
                self.send_json(error_payload("AUTH_REQUIRED", "Authentication required."), HTTPStatus.UNAUTHORIZED)
            else:
                self.send_json({"authenticated": True, "username": session["user"], "csrf": session["csrf"]})
            return
        if not self.authenticated():
            return
        if path == "/api/api-management":
            try:
                self.handle_api_management_get()
            except (OSError, ValueError, TokenConfigError):
                self.send_json(error_payload("API_CONFIG_INVALID", "The API token configuration is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/schedules":
            try:
                self.handle_scheduler_get()
            except (OSError, ValueError, RuntimeError):
                self.send_json(error_payload("SCHEDULER_UNAVAILABLE", "Scheduler data is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/scheduler-targets":
            try:
                self.handle_scheduler_targets_get()
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                self.send_json(error_payload("SCHEDULER_TARGETS_UNAVAILABLE", "Scheduler targets are unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/config":
            try:
                self.send_json({"config": config_value_map(self.config_content()), "editable": sorted(CONFIG_KEYS)})
            except (OSError, UnicodeError):
                self.send_json(error_payload("CONFIG_UNAVAILABLE", "Configuration is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/target-selection":
            try:
                self.handle_target_selection_get()
            except (OSError, ValueError):
                self.send_json(error_payload("TARGET_SELECTION_UNAVAILABLE", "Target selection is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/config-preview":
            try:
                self.handle_config_preview(parse_qs(urlsplit(self.path).query, keep_blank_values=True))
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("CONFIG_PREVIEW_UNAVAILABLE", "Target preview is currently unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/targets":
            try:
                self.send_json({"targets": self.inventory_data()})
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("TARGETS_INVALID", "External target inventory is invalid or unavailable."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if path == "/api/internal-ssh":
            try:
                self.handle_internal_ssh_get()
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("INTERNAL_SSH_UNAVAILABLE", "Internal SSH configuration is invalid or unavailable."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len([part for part in path.split("/") if part]) == 5 and path.startswith("/api/internal-ssh/") and path.endswith("/test"):
            parts = [unquote(part) for part in path.split("/") if part]
            try:
                self.handle_internal_ssh_test(parts[2], parts[3])
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                self.send_json(error_payload("SSH_TEST_FAILED", "The connection test could not be completed."), HTTPStatus.BAD_GATEWAY)
            return
        if len([part for part in path.split("/") if part]) == 3 and path.startswith("/api/external-settings/"):
            target_id = unquote(path.rsplit("/", 1)[-1])
            try:
                self.handle_external_settings_get(target_id)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("EXTERNAL_SETTINGS_UNAVAILABLE", "External settings are unavailable."), HTTPStatus.BAD_GATEWAY)
            return
        if len([part for part in path.split("/") if part]) == 3 and path.startswith("/api/external-backup/"):
            target_id = unquote(path.rsplit("/", 1)[-1])
            try:
                if not any(item["id"] == target_id for item in self.inventory_data()):
                    self.send_json(error_payload("TARGET_NOT_FOUND", "That external target does not exist."), HTTPStatus.NOT_FOUND)
                    return
                self.send_json(external_backup_status(self.server.backup_state_file, target_id))
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("BACKUP_STATUS_UNAVAILABLE", "Backup verification status is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/arcane/config":
            try:
                self.handle_arcane_config_get()
            except Exception as error:
                self.send_json(error_payload("ARCANE_CONFIG_INVALID", str(error) or "Arcane configuration is invalid."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/arcane/summary":
            try:
                force = parse_qs(urlsplit(self.path).query).get("force", ["0"])[0] == "1"
                self.handle_arcane_summary_get(force=force)
            except Exception as error:
                self.send_json({
                    "enabled": True,
                    "configured": True,
                    "agents": [],
                    "targets": {},
                    "totals": {},
                    "error": str(error) or "Arcane summary is unavailable.",
                })
            return
        if path == "/api/arcane/jobs":
            try:
                self.handle_arcane_jobs_list()
            except Exception as error:
                self.send_json(error_payload("ARCANE_JOBS_UNAVAILABLE", str(error) or "Arcane jobs are unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if len([part for part in path.split("/") if part]) == 5 and path.startswith("/api/arcane/jobs/") and path.endswith("/log"):
            parts = [unquote(part) for part in path.split("/") if part]
            self.handle_arcane_job_log(parts[3])
            return
        if len([part for part in path.split("/") if part]) == 5 and path.startswith("/api/arcane/jobs/") and path.endswith("/download"):
            parts = [unquote(part) for part in path.split("/") if part]
            self.handle_arcane_job_download(parts[3])
            return
        if path == "/api/status":
            try:
                # Remote VM updates finish their guest-side capture on the
                # owning node.  Refresh the central import before reading the
                # status file so a completed remote job cannot leave the UI
                # showing pre-update values while its ref remains pending.
                recent_jobs = []
                try:
                    recent_jobs = self.jobs()
                except (OSError, RuntimeError, subprocess.TimeoutExpired):
                    # Status remains readable if the best-effort job refresh
                    # is temporarily unavailable; the next request retries.
                    pass
                with self.server.status_file.open(encoding="utf-8") as source:
                    payload = json.load(source)
                if not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
                    raise ValueError
                inventory = self.inventory_data()
                payload = canonical_inventory(
                    payload, inventory, proxmox_inventory_snapshot(), self.server.backup_state_file,
                )
                payload = reconcile_reboot_status(payload, jobs=recent_jobs)
                try:
                    status_config = config_value_map(self.config_content())
                    payload = annotate_target_scope(
                        payload,
                        status_config,
                        self.server.tag_filter_script,
                        inventory,
                        read_target_selection(self.server.target_selection_file),
                    )
                except (OSError, UnicodeError, ValueError, subprocess.TimeoutExpired):
                    pass
            except FileNotFoundError:
                self.send_json(error_payload("STATUS_NOT_FOUND", "No status file is available yet."), HTTPStatus.NOT_FOUND)
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
                self.send_json(error_payload("STATUS_INVALID", "The status file is missing or invalid."), HTTPStatus.UNPROCESSABLE_ENTITY)
            else:
                self.send_json(payload)
            return
        if path == "/api/jobs":
            try:
                self.send_json({"jobs": self.jobs()})
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                self.send_json(error_payload("JOBS_UNAVAILABLE", "Update job state is unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/updater-version":
            try:
                force = parse_qs(urlsplit(self.path).query).get("force", ["0"])[0] == "1"
                self.send_json(self.updater_version(force=force))
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                self.send_json({"state": "unavailable", "branch": None, "installed": None,
                                "available": None, "commit": "unknown", "available_commit": "unknown",
                                "tag": None, "update_available": False, "components": []})
            return
        parts = [unquote(part) for part in path.split("/") if part]
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "output-stream":
            if not self.same_origin():
                self.send_json(error_payload("ORIGIN_REJECTED", "The request origin is not allowed."), HTTPStatus.FORBIDDEN)
                return
            self.handle_journal_output_stream(parts[2])
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "stream":
            if not self.same_origin():
                self.send_json(error_payload("ORIGIN_REJECTED", "The request origin is not allowed."), HTTPStatus.FORBIDDEN)
                return
            self.handle_interactive_stream(parts[2])
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "log":
            unit = parts[2]
            try:
                job = self.job_record(unit)
                if not job:
                    raise ValueError
                if job.get("remote"):
                    result = self.run_command([str(self.server.job_runner), "remote-log", unit], timeout=15, encoding="utf-8")
                    log_text = strip_ansi(result.stdout) if result.returncode == 0 else ""
                    parent_unit = None
                    if not log_text.strip():
                        local_log = self.read_local_job_log(unit, tail_lines=200)
                        if local_log.strip():
                            log_text = strip_ansi(local_log)
                        else:
                            parent_unit = self.find_parent_cluster_job(job)
                            if parent_unit:
                                parent_res = self.run_command(["journalctl", "-u", parent_unit, "-n", "200", "--no-pager", "-o", "cat"], timeout=15, encoding="utf-8")
                                if parent_res.returncode == 0 and parent_res.stdout.strip():
                                    log_text = f"[Showing parent cluster job log: {parent_unit}]\n\n" + strip_ansi(parent_res.stdout)
                    if not log_text.strip() and result.returncode:
                        raise RuntimeError
                    if not log_text.strip():
                        owner = job.get("owner_node") or "the remote node"
                        log_text = (
                            f"No separate journal output was recorded on {owner} for {unit}.\n"
                            "This node update ran inside a cluster job; view the corresponding all-systems job log for full output."
                        )
                    payload = {"unit": unit, "log": log_text}
                    if parent_unit:
                        payload["parent_unit"] = parent_unit
                    self.send_json(payload)
                else:
                    result = self.run_command(["journalctl", "-u", unit, "-n", "200", "--no-pager", "-o", "cat"], timeout=15, encoding="utf-8")
                    if result.returncode:
                        raise RuntimeError
                    self.send_json({"unit": unit, "log": strip_ansi(result.stdout)})
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("JOB_LOG_UNAVAILABLE", "The requested job log is not available."), HTTPStatus.NOT_FOUND)
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "download":
            unit = parts[2]
            try:
                if not JOB_RE.fullmatch(unit):
                    raise ValueError
                job = self.job_record(unit)
                if not job:
                    raise ValueError
                if job.get("remote"):
                    result = self.run_command([str(self.server.job_runner), "remote-log-full", unit], timeout=60, encoding="utf-8")
                    raw_output = result.stdout if result.returncode == 0 else ""
                    if not raw_output.strip():
                        local_log = self.read_local_job_log(unit, tail_lines=None)
                        if local_log.strip():
                            raw_output = local_log
                        else:
                            parent_unit = self.find_parent_cluster_job(job)
                            if parent_unit:
                                parent_res = self.run_command(["journalctl", "-u", parent_unit, "--no-pager", "-o", "cat"], timeout=60, encoding="utf-8")
                                if parent_res.returncode == 0 and parent_res.stdout.strip():
                                    raw_output = f"[Showing parent cluster job log: {parent_unit}]\n\n" + parent_res.stdout
                    if not raw_output:
                        raise RuntimeError
                    filename = f"ultimate-updater-{unit}.log"
                    self.send_attachment(strip_ansi(raw_output).encode("utf-8"), filename)
                else:
                    result = self.run_command(["journalctl", "-u", unit, "--no-pager", "-o", "cat"], timeout=60, encoding="utf-8")
                    if result.returncode or not result.stdout:
                        raise RuntimeError
                    filename = f"ultimate-updater-{unit}.log"
                    self.send_attachment(strip_ansi(result.stdout).encode("utf-8"), filename)
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("JOB_LOG_UNAVAILABLE", "Full log is no longer available."), HTTPStatus.NOT_FOUND)
            return
        self.send_json(error_payload("NOT_FOUND", "Not found."), HTTPStatus.NOT_FOUND)

    def do_POST(self):  # noqa: N802 - stdlib handler API
        parts = [unquote(part) for part in urlsplit(self.path).path.split("/") if part]
        if parts[:2] == ["api", "v1"]:
            self.api_v1_post(parts)
            return
        try:
            payload = self.read_body()
        except OverflowError as error:
            self.send_json(error_payload("REQUEST_TOO_LARGE", str(error)), HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        except ValueError as error:
            self.send_json(error_payload("BAD_REQUEST", str(error)), HTTPStatus.BAD_REQUEST)
            return
        if parts == ["api", "login"]:
            if not self.same_origin():
                self.send_json(error_payload("ORIGIN_REJECTED", "The request origin is not allowed."), HTTPStatus.FORBIDDEN)
                return
            request_context = self.proxmox_request_context()
            if request_context is None:
                self.send_json(error_payload("ORIGIN_REJECTED", "The request origin is not allowed."), HTTPStatus.FORBIDDEN)
                return
            if not self.server.auth.configured:
                self.send_json(error_payload("AUTH_NOT_CONFIGURED", "Run the local web-auth setup before using the UI."), HTTPStatus.SERVICE_UNAVAILABLE)
                return
            username = payload.get("username") if isinstance(payload, dict) else None
            password = payload.get("password") if isinstance(payload, dict) else None
            realm = payload.get("realm") if isinstance(payload, dict) else None
            if (not isinstance(username, str) or not isinstance(password, str) or not isinstance(realm, str)
                    or len(username) > 128 or len(password) > 1024 or len(realm) > 64):
                self.send_json(error_payload("LOGIN_FAILED", "Invalid credentials."), HTTPStatus.UNAUTHORIZED)
                return
            login = self.server.auth.login(username, password, realm, self.client_address[0], *request_context)
            if login.get("code") == "TFA_REQUIRED" and login.get("challenge_id"):
                binding = login.pop("_tfa_binding")
                secure = "; Secure" if self.request_is_secure() else ""
                cookie = f"UU_TFA={binding}; Path=/; Max-Age={AuthStore.TFA_SECONDS}; HttpOnly; SameSite=Strict{secure}"
                self.send_json_with_cookie({key: value for key, value in login.items()
                                            if key not in {"ok", "_tfa_binding"}}, cookie)
                return
            if not login.get("ok"):
                self.send_json(error_payload(login.get("code", "LOGIN_FAILED"), login.get("message", "Login failed.")),
                               HTTPStatus.UNAUTHORIZED)
                return
            token, csrf = login["token"], login["csrf"]
            secure = "; Secure" if self.request_is_secure() else ""
            cookie = f"UU_SESSION={token}; Path=/; Max-Age={AuthStore.SESSION_SECONDS}; HttpOnly; SameSite=Lax{secure}"
            self.send_json_with_cookie({"authenticated": True, "username": username, "csrf": csrf}, cookie)
            return
        if parts == ["api", "login", "tfa"]:
            if not self.same_origin():
                self.send_json(error_payload("ORIGIN_REJECTED", "The request origin is not allowed."), HTTPStatus.FORBIDDEN)
                return
            request_context = self.proxmox_request_context()
            if request_context is None:
                self.send_json(error_payload("ORIGIN_REJECTED", "The request origin is not allowed."), HTTPStatus.FORBIDDEN)
                return
            challenge_id = payload.get("challenge_id") if isinstance(payload, dict) else None
            factor = payload.get("type") if isinstance(payload, dict) else None
            response = payload.get("response") if isinstance(payload, dict) else None
            if (not isinstance(challenge_id, str) or len(challenge_id) > 256
                    or not isinstance(factor, str) or len(factor) > 32
                    or not isinstance(response, str) or not 1 <= len(response) <= 4096):
                self.send_json(error_payload("TFA_FAILED", "Invalid two-factor response."), HTTPStatus.UNAUTHORIZED)
                return
            login = self.server.auth.complete_tfa(challenge_id, factor, response, self.request_cookie("UU_TFA"),
                                                  *request_context)
            if not login.get("ok"):
                status = HTTPStatus.GONE if login.get("code") == "TFA_EXPIRED" else HTTPStatus.UNAUTHORIZED
                self.send_json(error_payload(login.get("code", "TFA_FAILED"), login.get("message", "Two-factor authentication failed.")), status)
                return
            token, csrf = login["token"], login["csrf"]
            secure = "; Secure" if self.request_is_secure() else ""
            cookie = f"UU_SESSION={token}; Path=/; Max-Age={AuthStore.SESSION_SECONDS}; HttpOnly; SameSite=Lax{secure}"
            clear_tfa = "UU_TFA=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
            self.send_json_with_cookies({"authenticated": True, "username": login["user"], "csrf": csrf}, [cookie, clear_tfa])
            return
        if parts == ["api", "login", "tfa", "cancel"]:
            if not self.same_origin():
                self.send_json(error_payload("ORIGIN_REJECTED", "The request origin is not allowed."), HTTPStatus.FORBIDDEN)
                return
            challenge_id = payload.get("challenge_id") if isinstance(payload, dict) else None
            self.server.auth.cancel_tfa(challenge_id, self.request_cookie("UU_TFA"))
            self.send_json({"cancelled": True})
            return
        if parts == ["api", "logout"]:
            token = self.logout_allowed()
            if not token:
                return
            self.server.interactive_broker.detach_owner(token)
            self.server.auth.logout(token)
            self.send_json_with_cookie({"authenticated": False}, "UU_SESSION=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
            return
        if not self.write_allowed():
            return
        if parts == ["api", "api-tokens"]:
            try:
                self.handle_api_token_create(payload)
            except (OSError, TokenConfigError, ValueError):
                self.send_json(error_payload("API_TOKEN_NOT_CREATED", "The API token request was rejected."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 4 and parts[:2] == ["api", "windows-history"] and parts[3] == "refresh":
            self.action_windows_history(parts[2])
            return
        if parts == ["api", "status", "clear-errors"]:
            self.handle_status_clear_errors(payload)
            return
        if parts == ["api", "jobs", "clear"]:
            self.handle_jobs_clear(payload)
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "cancel":
            self.handle_job_cancel(parts[2])
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "attach":
            self.handle_interactive_attach(parts[2])
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "input":
            self.handle_interactive_input(parts[2], payload)
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "resize":
            self.handle_interactive_resize(parts[2], payload)
            return
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "detach":
            self.handle_interactive_detach(parts[2], payload)
            return
        if parts == ["api", "schedules"]:
            try:
                self.handle_scheduler_create(payload)
            except (OSError, RuntimeError, ValueError) as error:
                self.send_json(error_payload("SCHEDULE_NOT_SAVED", str(error) or "Schedule was rejected."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 4 and parts[:2] == ["api", "schedules"] and parts[3] == "run":
            try:
                self.handle_scheduler_run(parts[2])
            except KeyError:
                self.send_json(error_payload("SCHEDULE_NOT_FOUND", "That schedule does not exist."), HTTPStatus.NOT_FOUND)
            except (OSError, RuntimeError, ValueError) as error:
                status = HTTPStatus.CONFLICT if "conflicting" in str(error).lower() else HTTPStatus.UNPROCESSABLE_ENTITY
                self.send_json(error_payload("SCHEDULE_RUN_FAILED", str(error) or "Schedule could not be started."), status)
            return
        if parts == ["api", "check-all"]:
            self.action_check_all(remote_trace=isinstance(payload, dict) and payload.get("remote_trace") is True)
            return
        if parts == ["api", "update-all"]:
            self.action_update_all()
            return
        if len(parts) == 3 and parts[:2] == ["api", "external-backup"]:
            target_id = parts[2]
            reference = payload.get("reference", "") if isinstance(payload, dict) else ""
            if not isinstance(reference, str):
                self.send_json(error_payload("INVALID_BACKUP_REFERENCE", "Backup reference must be text."), HTTPStatus.BAD_REQUEST)
                return
            try:
                result = self.run_command([str(self.server.cli), "external", "verify-backup", target_id, reference], timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                self.send_json(error_payload("BACKUP_VERIFY_FAILED", "Backup verification could not be recorded."), HTTPStatus.BAD_GATEWAY)
                return
            if result.returncode:
                self.send_json(error_payload("BACKUP_VERIFY_FAILED", "Backup verification could not be recorded."), HTTPStatus.UNPROCESSABLE_ENTITY)
                return
            self.send_json({"message": "Backup verified for this external target.",
                            "status": external_backup_status(self.server.backup_state_file, target_id)})
            return
        if urlsplit(self.path).path == "/api/config":
            try:
                self.handle_config_update(payload)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("CONFIG_NOT_SAVED", "Configuration was rejected and not changed."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if urlsplit(self.path).path == "/api/target-selection":
            try:
                self.handle_target_selection_update(payload)
            except (OSError, ValueError):
                self.send_json(error_payload("TARGET_SELECTION_NOT_SAVED", "Target selection was rejected and not changed."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 3 and parts[:2] == ["api", "external-settings"]:
            try:
                self.handle_external_settings_update(parts[2], payload)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("EXTERNAL_SETTINGS_SAVE_FAILED", "External settings could not be saved."), HTTPStatus.BAD_GATEWAY)
            return
        if len(parts) == 5 and parts[:2] == ["api", "internal-ssh"] and parts[4] == "test":
            try:
                self.handle_internal_ssh_test(parts[2], parts[3])
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                self.send_json(error_payload("SSH_TEST_FAILED", "The connection test could not be completed."), HTTPStatus.BAD_GATEWAY)
            return
        if len(parts) == 4 and parts[:2] == ["api", "internal-ssh"]:
            try:
                self.handle_internal_ssh_update(parts[2], parts[3], payload)
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
                self.send_json(error_payload("INTERNAL_SSH_SAVE_FAILED", str(error) or "Internal SSH settings were rejected."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parts == ["api", "targets"]:
            try:
                self.handle_target_add(payload)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self.send_json(error_payload("TARGET_NOT_SAVED", "External target was rejected and not changed."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 4 and parts[:2] == ["api", "targets"] and parts[3] == "test":
            self.handle_target_test(parts[2], payload)
            return
        if len(parts) == 4 and parts[:2] == ["api", "targets"] and parts[3] == "reboot":
            self.action_reboot(parts[2])
            return
        if len(parts) == 4 and parts[:2] == ["api", "targets"] and parts[3] == "repair":
            self.action_repair(parts[2], payload)
            return
        if len(parts) == 3 and parts[:2] == ["api", "check"]:
            self.action_check(parts[2])
            return
        if len(parts) == 3 and parts[:2] == ["api", "update"]:
            self.action_update(parts[2], payload)
            return
        if len(parts) == 3 and parts[:2] == ["api", "check-node"]:
            self.action_check_node(parts[2])
            return
        if len(parts) == 3 and parts[:2] == ["api", "update-node"]:
            self.action_update_node(parts[2])
            return
        if parts == ["api", "arcane", "config"]:
            try:
                self.handle_arcane_config_save(payload)
            except Exception as error:
                self.send_json(error_payload("ARCANE_CONFIG_REJECTED", str(error) or "Arcane configuration was rejected."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parts == ["api", "arcane", "test"]:
            try:
                self.handle_arcane_test(payload)
            except Exception as error:
                code = getattr(error, "code", "ARCANE_TEST_FAILED")
                self.send_json(error_payload(code, str(error) or "Arcane connection test failed."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 4 and parts[:3] == ["api", "arcane", "check"]:
            try:
                self.handle_arcane_check_target(parts[3])
            except Exception as error:
                code = getattr(error, "code", "ARCANE_CHECK_FAILED")
                self.send_json(error_payload(code, str(error) or "Arcane check failed."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 4 and parts[:3] == ["api", "arcane", "update"]:
            self.action_arcane_update(parts[3], payload)
            return
        if parts == ["api", "arcane", "jobs", "run"]:
            try:
                self.handle_arcane_job_run(payload)
            except Exception as error:
                code = getattr(error, "code", "ARCANE_JOB_START_FAILED")
                self.send_json(error_payload(code, str(error) or "Could not start Arcane job."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parts == ["api", "arcane", "jobs", "clear"]:
            try:
                self.handle_arcane_jobs_clear(payload)
            except Exception as error:
                self.send_json(error_payload("ARCANE_JOBS_CLEAR_FAILED", str(error) or "Could not clear Arcane jobs."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 5 and parts[:3] == ["api", "arcane", "jobs"] and parts[4] == "cancel":
            try:
                self.handle_arcane_job_cancel(parts[3])
            except Exception as error:
                self.send_json(error_payload("ARCANE_JOB_CANCEL_FAILED", str(error) or "Could not stop Arcane job."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parts == ["api", "arcane", "enroll", "token"]:
            try:
                self.handle_arcane_enroll_token(payload)
            except Exception as error:
                code = getattr(error, "code", "ARCANE_ENROLL_TOKEN_FAILED")
                self.send_json(error_payload(code, str(error) or "Could not generate Arcane enrollment token."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parts == ["api", "arcane", "enroll"]:
            try:
                self.handle_arcane_enroll(payload)
            except Exception as error:
                code = getattr(error, "code", "ARCANE_ENROLL_FAILED")
                self.send_json(error_payload(code, str(error) or "Could not start Arcane agent enrollment."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if parts == ["api", "arcane", "agents", "remove"]:
            try:
                self.handle_arcane_agent_remove(payload)
            except Exception as error:
                code = getattr(error, "code", "ARCANE_AGENT_REMOVE_FAILED")
                http_status = HTTPStatus.UNPROCESSABLE_ENTITY
                if code == "ARCANE_AGENT_ONLINE":
                    http_status = HTTPStatus.CONFLICT
                elif code == "ARCANE_AUTH_FAILED":
                    http_status = HTTPStatus.FORBIDDEN
                elif code in ("ARCANE_LOCAL_AGENT_PROTECTED", "BAD_REQUEST"):
                    http_status = HTTPStatus.BAD_REQUEST
                self.send_json(error_payload(code, str(error) or "Could not remove Arcane agent."), http_status)
            return
        if parts == ["api", "updater-update"]:
            self.action_updater_update(payload)
            return
        self.send_json(error_payload("UNSUPPORTED_ACTION", "Unsupported API action."), HTTPStatus.METHOD_NOT_ALLOWED)

    def action_check(self, target):
        if not self.valid_target(target):
            self.send_json(error_payload("INVALID_TARGET", "The target name is invalid."), HTTPStatus.BAD_REQUEST)
            return
        try:
            result = self.run_command([str(self.server.job_runner), "start-check", target,
                                       str(self.server.cli), "target"], timeout=15,
                                      extra_env={"UU_JOB_INTERACTIVE": "true"})
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(error_payload("CHECK_START_FAILED", "The check job could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(error_payload("JOB_ALREADY_RUNNING", "A job is already running for this target."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(error_payload("CHECK_START_FAILED", "The check job could not be started."), HTTPStatus.CONFLICT if result.returncode == 3 else HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({"target": target, "job": job_match.group(1), "type": "check",
                        "state": "running", "message": "Check job started."}, HTTPStatus.ACCEPTED)

    def action_windows_history(self, target):
        if not target.isdigit() or not self.valid_target(target):
            self.send_json(error_payload("INVALID_TARGET", "The Windows VM target is invalid."), HTTPStatus.BAD_REQUEST)
            return
        try:
            with self.server.status_file.open(encoding="utf-8") as source:
                payload = json.load(source)
            record = next((item for item in payload.get("targets", [])
                           if isinstance(item, dict) and str(item.get("id")) == target), None)
            if not record or record.get("type") != "vm" or not re.search(
                    r"windows", str(record.get("os") or record.get("os_detail_display") or ""), re.IGNORECASE):
                self.send_json(error_payload("WINDOWS_TARGET_REQUIRED", "Windows Update history is only available for Windows VMs."), HTTPStatus.BAD_REQUEST)
                return
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            self.send_json(error_payload("STATUS_UNAVAILABLE", "The target status is currently unavailable."), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        now = time.monotonic()
        with self.server.windows_history_refresh_lock:
            active_until = self.server.windows_history_refreshes.get(target, 0)
            if active_until > now:
                self.send_json({"target": target, "state": "running", "message": "Windows Update history refresh is already running."}, HTTPStatus.ACCEPTED)
                return
            self.server.windows_history_refreshes[target] = now + 300
        try:
            result = self.run_command(
                [str(self.server.job_runner), "start-check", target, str(self.server.cli), "target"],
                timeout=15,
                extra_env={"UU_JOB_INTERACTIVE": "true", "UU_WINDOWS_HISTORY_ONLY": "true"},
            )
        except (OSError, subprocess.TimeoutExpired):
            with self.server.windows_history_refresh_lock:
                self.server.windows_history_refreshes.pop(target, None)
            self.send_json(error_payload("WINDOWS_HISTORY_START_FAILED", "The Windows Update history refresh could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Check job started\nTarget:\s*\S+\nJob:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            with self.server.windows_history_refresh_lock:
                self.server.windows_history_refreshes.pop(target, None)
            self.send_json(error_payload("JOB_ALREADY_RUNNING", "Another job is already running for this target."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            with self.server.windows_history_refresh_lock:
                self.server.windows_history_refreshes.pop(target, None)
            self.send_json(error_payload("WINDOWS_HISTORY_START_FAILED", "The Windows Update history refresh could not be started."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({"target": target, "job": job_match.group(1), "type": "windows-history",
                        "state": "running", "message": "Windows Update history refresh started."}, HTTPStatus.ACCEPTED)

    def action_update(self, target, payload=None):
        if not self.valid_target(target):
            self.send_json(error_payload("INVALID_TARGET", "The target name is invalid."), HTTPStatus.BAD_REQUEST)
            return
        allow_without_backup = isinstance(payload, dict) and payload.get("allow_without_backup") is True
        try:
            is_external = any(item["id"] == target and item["transport"] == "ssh"
                              for item in self.inventory_data())
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.send_json(error_payload("TARGETS_INVALID", "External target inventory is invalid or unavailable."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        command = [str(self.server.cli), "update", target]
        if is_external and allow_without_backup:
            command.append("--without-verified-backup")
        try:
            result = self.run_command(command, timeout=30, extra_env={"UU_JOB_INTERACTIVE": "true"})
        except subprocess.TimeoutExpired:
            self.send_json(error_payload("UPDATE_START_FAILED", "Job start timed out."), HTTPStatus.GATEWAY_TIMEOUT)
            return
        except OSError:
            self.send_json(error_payload("UPDATE_START_FAILED", "The update job could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode != 0:
            if result.returncode == 41:
                self.send_json(error_payload(
                    "EXTERNAL_BACKUP_REQUIRED",
                    "No recent backup is verified for this external target.",
                ), HTTPStatus.CONFLICT)
                return
            code = "JOB_ALREADY_RUNNING" if result.returncode == 3 else "UPDATE_START_FAILED"
            message = ("An update job is already running for this target." if result.returncode == 3 else
                       update_start_failure_message(result, "The update job could not be started."))
            self.send_json(error_payload(code, message), HTTPStatus.CONFLICT if result.returncode == 3 else HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(error_payload("INVALID_JOB_RESPONSE", "The updater returned no valid job ID."), HTTPStatus.BAD_GATEWAY)
            return
        self.send_json({"target": target, "job": job_match.group(1), "state": "running", "message": "Update job started."}, HTTPStatus.ACCEPTED)

    def known_node(self, node):
        if not isinstance(node, str) or not HOST_RE.fullmatch(node):
            return False
        node = node.removeprefix("host:")
        if node == "local-host":
            node = socket.gethostname().split(".", 1)[0]
        try:
            status = json.loads(self.server.status_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        return any(isinstance(item, dict) and item.get("type") == "host" and
                   str(item.get("id", "")).removeprefix("host:") == node
                   for item in status.get("targets", []))

    def node_action_target(self, node):
        """Map the canonical host key to the CLI's stable local alias."""
        node = node.removeprefix("host:")
        local_node = socket.gethostname().split(".", 1)[0]
        if node == "local-host" or node.casefold() == local_node.casefold():
            return "local-host"
        return node

    def action_check_all(self, remote_trace=False):
        extra_env = {"UU_JOB_INTERACTIVE": "true"}
        if remote_trace is True:
            extra_env["UU_REMOTE_TRACE"] = "true"
        try:
            result = self.run_command([str(self.server.job_runner), "start-check", "all-systems",
                                       str(self.server.cli), "all"], timeout=15, extra_env=extra_env)
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(error_payload("CHECK_START_FAILED", "The full check could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(error_payload("CHECK_ALREADY_RUNNING", "A full check is already running."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(error_payload(
                "CHECK_START_FAILED",
                update_start_failure_message(result, "The full check could not be started.", "check-all"),
            ), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({"state": "running", "job": job_match.group(1), "type": "check", "target": "all-systems",
                        "message": "Full check job started."}, HTTPStatus.ACCEPTED)

    def action_update_all(self):
        try:
            result = self.run_command([str(self.server.cli), "update-all"], timeout=30,
                                      extra_env={"UU_JOB_INTERACTIVE": "true"})
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(error_payload("UPDATE_START_FAILED", "The full update job could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(error_payload("JOB_ALREADY_RUNNING", "A full update is already running."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(error_payload(
                "UPDATE_START_FAILED",
                update_start_failure_message(result, "The full update job could not be started.", "update-all"),
            ), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({"job": job_match.group(1), "target": "all-systems", "state": "running", "message": "Full update job started."}, HTTPStatus.ACCEPTED)

    def action_updater_update(self, payload):
        branch = payload.get("branch") if isinstance(payload, dict) else None
        if branch not in {"master", "beta", "develop"}:
            self.send_json(error_payload("INVALID_BRANCH", "The installed updater branch is unavailable."), HTTPStatus.BAD_REQUEST)
            return
        try:
            result = self.run_command([str(self.server.job_runner), "start-selfupdate",
                                       str(self.server.update_script), branch], timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(error_payload("SELFUPDATE_START_FAILED", "The updater self-update job could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(error_payload("SELFUPDATE_ALREADY_RUNNING", "An updater self-update is already running."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(error_payload("SELFUPDATE_START_FAILED", "The updater self-update job could not be started."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({"job": job_match.group(1), "target": "selfupdate", "type": "selfupdate",
                        "state": "running", "message": "Updater self-update job started."}, HTTPStatus.ACCEPTED)

    def action_check_node(self, node):
        if not self.known_node(node):
            self.send_json(error_payload("INVALID_NODE", "The requested Proxmox node is not known."), HTTPStatus.NOT_FOUND)
            return
        try:
            action_target = self.node_action_target(node)
            result = self.run_command([str(self.server.job_runner), "start-check", action_target,
                                       str(self.server.cli), "node"], timeout=15,
                                      extra_env={"UU_JOB_INTERACTIVE": "true"})
        except (OSError, subprocess.TimeoutExpired):
            self.send_json(error_payload("CHECK_START_FAILED", "The node check job could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(error_payload("JOB_ALREADY_RUNNING", "A job is already running for this node."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(error_payload("CHECK_START_FAILED", "The node check job could not be started."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({"node": node, "job": job_match.group(1), "type": "check",
                        "state": "running", "message": "Node check job started."}, HTTPStatus.ACCEPTED)

    def action_update_node(self, node):
        if not self.known_node(node):
            self.send_json(error_payload("INVALID_NODE", "The requested Proxmox node is not known."), HTTPStatus.NOT_FOUND)
            return
        try:
            action_target = self.node_action_target(node)
            result = self.run_command([str(self.server.cli), "update-node", action_target], timeout=30,
                                      extra_env={"UU_JOB_INTERACTIVE": "true"})
        except subprocess.TimeoutExpired:
            self.send_json(error_payload("UPDATE_START_FAILED", "Job start timed out."), HTTPStatus.GATEWAY_TIMEOUT)
            return
        except OSError:
            self.send_json(error_payload("UPDATE_START_FAILED", "The node update job could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(error_payload("JOB_ALREADY_RUNNING", "An update job is already running for this node."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            message = update_start_failure_message(result, "The node update job could not be started.")
            self.send_json(error_payload("UPDATE_START_FAILED", message), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        job_unit = job_match.group(1)
        try:
            registered = self.job_record(job_unit)
        except RuntimeError:
            registered = None
        if not registered:
            self.send_json(error_payload(
                "UPDATE_NOT_REGISTERED",
                "The node update started remotely but was not registered in the central job list.",
            ), HTTPStatus.BAD_GATEWAY)
            return
        self.send_json({"node": node, "job": job_unit, "state": "running", "message": "Node update job started."}, HTTPStatus.ACCEPTED)

    def reboot_target_record(self, target_id):
        if not isinstance(target_id, str) or not target_id:
            return None
        try:
            recent_jobs = []
            try:
                recent_jobs = self.jobs(reconcile=False)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                pass
            payload = json.loads(self.server.status_file.read_text(encoding="utf-8"))
            projected = canonical_inventory(
                payload, self.inventory_data(), proxmox_inventory_snapshot(), self.server.backup_state_file,
            )
            projected = reconcile_reboot_status(projected, jobs=recent_jobs)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            return None
        return next((item for item in projected.get("targets", [])
                     if isinstance(item, dict) and str(item.get("id")) == target_id), None)

    def action_reboot(self, target_id):
        target_record = getattr(self, "_api_action_target_record", None)
        api_identity = getattr(self, "_api_action_identity", None)
        target = target_record if isinstance(target_record, dict) else self.reboot_target_record(target_id)
        if not target:
            self.send_json(error_payload("TARGET_NOT_FOUND", "That target is not available."), HTTPStatus.NOT_FOUND)
            return
        kind = str(target.get("type", ""))
        if kind not in {"host", "lxc", "vm", "external"}:
            self.send_json(error_payload("REBOOT_UNSUPPORTED", "This target does not support a WebUI reboot."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        os_hint = " ".join(str(target.get(key) or "") for key in ("os", "os_display", "os_detail_display", "updater"))
        if kind == "external" and re.search(r"windows", os_hint, re.IGNORECASE):
            self.send_json(error_payload("REBOOT_UNSUPPORTED", "This external target does not support a WebUI reboot."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if target.get("reboot_required") is not True:
            self.send_json(error_payload("REBOOT_NOT_REQUIRED", "This target is not currently marked as requiring a reboot."), HTTPStatus.CONFLICT)
            return
        if target.get("reachable") is not True or target.get("check_status") == "offline":
            self.send_json(error_payload("TARGET_OFFLINE", "The target is not reachable."), HTTPStatus.CONFLICT)
            return
        action_target = self.node_action_target(target_id) if kind == "host" else target_id
        try:
            if kind == "external":
                ext_entry = next((item for item in self.inventory_data() if item.get("id") == target_id), None)
                if not ext_entry or not ext_entry.get("host"):
                    raise ValueError("The external target's SSH configuration is unavailable.")
                node_config = ext_entry
                local_target = False
            else:
                nodes, _ = self.internal_ssh_catalog()
                local_node = socket.gethostname().split(".", 1)[0]
                owner_node = target.get("node") if kind != "host" else str(target.get("name") or target_id).removeprefix("host:")
                node_config = next((item for item in nodes if item.get("id") == owner_node), None)
                if kind == "host" and owner_node.casefold() == local_node.casefold():
                    node_config = {"host": "", "user": "root", "port": 22, "identity_file": "", "local": True}
                if not node_config or not node_config.get("enabled", True):
                    raise ValueError("The target's reboot transport is unavailable.")
                local_target = bool(node_config.get("local"))
            reboot_env = {}
            if api_identity:
                reboot_env = self._api_identity_env(api_identity, "reboot")
            result = self.run_command([
                str(self.server.job_runner), "start-reboot", action_target, kind,
                str(node_config.get("host", "")), str(node_config.get("user", "root")),
                str(node_config.get("port", 22)), str(node_config.get("identity_file", "")),
                "true" if local_target else "false",
            ], timeout=15, extra_env=reboot_env)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            self.send_json(error_payload("REBOOT_START_FAILED", str(error) or "The reboot job could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(error_payload("JOB_ALREADY_RUNNING", "A job is already running for this target."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(error_payload("REBOOT_START_FAILED", "The reboot job could not be started."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        response = {"target": target_id, "job": job_match.group(1), "type": "reboot",
                    "state": "running", "message": "Reboot job started."}
        if getattr(self, "_api_action_response", False):
            response.update({"api_version": 1, "schema_version": API_SCHEMA_VERSION})
        self.send_json(response, HTTPStatus.ACCEPTED)

    def action_repair(self, target_id, payload):
        action = payload.get("action") if isinstance(payload, dict) else None
        if not isinstance(action, str) or action not in REPAIR_ACTIONS:
            self.send_json(error_payload("INVALID_REPAIR_ACTION", "Unsupported repair action."), HTTPStatus.BAD_REQUEST)
            return
        target = self.reboot_target_record(target_id)
        if not target:
            self.send_json(error_payload("TARGET_NOT_FOUND", "That target is not available."), HTTPStatus.NOT_FOUND)
            return
        kind = str(target.get("type", ""))
        if kind not in {"host", "lxc", "vm", "external"}:
            self.send_json(error_payload("REPAIR_UNSUPPORTED", "This target does not support WebUI repair actions."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        os_hint = " ".join(str(target.get(key) or "") for key in ("os", "os_display", "os_detail_display", "updater"))
        if re.search(r"windows", os_hint, re.IGNORECASE):
            self.send_json(error_payload("REPAIR_UNSUPPORTED", "APT/dpkg repair actions are only supported on Debian/Ubuntu Linux systems."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if kind in {"host", "external"} and target.get("check_status") == "offline":
            self.send_json(error_payload("TARGET_OFFLINE", "The target is currently offline."), HTTPStatus.CONFLICT)
            return
        try:
            if kind == "external":
                ext_entry = next((item for item in self.inventory_data() if item.get("id") == target_id), None)
                if not ext_entry or not ext_entry.get("host"):
                    raise ValueError("The external target's SSH configuration is unavailable.")
                action_target = target_id
                runner_kind = "external"
                conn = ext_entry
                local_target = False
            else:
                catalog, _ = self.internal_ssh_catalog()
                local_node = socket.gethostname().split(".", 1)[0]
                if kind == "vm":
                    vm_ssh = next((item for item in catalog
                                   if item.get("kind") == "vm" and str(item.get("id")) == target_id
                                   and item.get("enabled", True) and item.get("host")), None)
                else:
                    vm_ssh = None
                if vm_ssh:
                    action_target = target_id
                    runner_kind = "vm-ssh"
                    conn = vm_ssh
                    local_target = False
                else:
                    action_target = self.node_action_target(target_id) if kind == "host" else target_id
                    runner_kind = kind
                    owner_node = str(target.get("node") or "") if kind != "host" else str(target.get("name") or target_id).removeprefix("host:")
                    node_config = next((item for item in catalog if item.get("kind") == "node" and item.get("id") == owner_node), None)
                    if kind == "host" and owner_node and owner_node.casefold() == local_node.casefold():
                        node_config = {"host": "", "user": "root", "port": 22, "identity_file": "", "local": True}
                    elif owner_node and owner_node.casefold() == local_node.casefold() and not node_config:
                        node_config = {"host": "", "user": "root", "port": 22, "identity_file": "", "local": True}
                    if not node_config or not node_config.get("enabled", True):
                        raise ValueError("The target's repair transport is unavailable.")
                    conn = node_config
                    local_target = bool(node_config.get("local"))
            result = self.run_command([
                str(self.server.job_runner), "start-repair", action_target, runner_kind, action,
                str(conn.get("host", "")), str(conn.get("user", "root")),
                str(conn.get("port", 22)), str(conn.get("identity_file", "")),
                "true" if local_target else "false",
            ], timeout=15)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            self.send_json(error_payload("REPAIR_START_FAILED", str(error) or "The repair job could not be started."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(error_payload("JOB_ALREADY_RUNNING", "A job is already running for this target."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(error_payload("REPAIR_START_FAILED", "The repair job could not be started."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({
            "target": target_id,
            "action": action,
            "job": job_match.group(1),
            "type": "repair",
            "state": "running",
            "message": f"{REPAIR_ACTIONS[action]} started.",
        }, HTTPStatus.ACCEPTED)

    def _arcane_config_path(self):
        path = getattr(self.server, "arcane_config_file", None)
        if path is None:
            env_path = os.environ.get("UU_ARCANE_CONFIG_FILE", "").strip()
            path = Path(env_path) if env_path else (getattr(self.server, "config_file", DEFAULT_CONFIG_FILE).parent / "arcane.conf")
        return Path(path)

    def _arcane_status_targets(self):
        try:
            with self.server.status_file.open(encoding="utf-8") as source:
                data = json.load(source)
            return data.get("targets") if isinstance(data, dict) and isinstance(data.get("targets"), list) else []
        except (OSError, UnicodeError, json.JSONDecodeError):
            return []

    def handle_arcane_config_get(self):
        cfg = arcane_mod.load_config(self._arcane_config_path())
        view = arcane_mod.public_config_view(cfg)
        resources = proxmox_inventory_snapshot() or []
        status_targets = self._arcane_status_targets()
        available_targets = []
        seen = set()
        for res in resources:
            if not isinstance(res, dict):
                continue
            rtype = str(res.get("type") or "")
            if rtype in {"lxc", "qemu"} and not res.get("template") and res.get("vmid") is not None:
                tid = str(res["vmid"])
                if tid not in seen:
                    seen.add(tid)
                    available_targets.append({
                        "id": tid,
                        "name": str(res.get("name") or tid),
                        "type": "lxc" if rtype == "lxc" else "vm",
                        "node": str(res.get("node") or ""),
                    })
            elif rtype == "node" and res.get("node"):
                tid = f"host:{res['node']}"
                if tid not in seen:
                    seen.add(tid)
                    available_targets.append({
                        "id": tid,
                        "name": str(res["node"]),
                        "type": "host",
                        "node": str(res["node"]),
                    })
        for rec in status_targets:
            if not isinstance(rec, dict):
                continue
            tid = str(rec.get("id") or "")
            if tid and tid not in seen:
                seen.add(tid)
                available_targets.append({
                    "id": tid,
                    "name": str(rec.get("name") or tid),
                    "type": str(rec.get("type") or "unknown"),
                    "node": str(rec.get("node") or ""),
                })
        view["available_targets"] = available_targets
        self.send_json(view)

    def handle_arcane_config_save(self, payload):
        if not isinstance(payload, dict):
            raise arcane_mod.ArcaneConfigError("Invalid Arcane configuration payload.")
        saved = arcane_mod.save_config(self._arcane_config_path(), payload)
        view = arcane_mod.public_config_view(saved)
        view["message"] = "Arcane configuration saved (mode 0600)."
        self.send_json(view)

    def handle_arcane_test(self, payload):
        cfg = arcane_mod.load_config(self._arcane_config_path())
        test_url = str((payload or {}).get("url") or cfg.get("url") or "").strip()
        test_port = (
            payload.get("port")
            if isinstance(payload, dict) and "port" in payload
            else cfg.get("port")
        )
        test_key = str((payload or {}).get("api_key") or "").strip() or str(cfg.get("api_key") or "")
        verify_tls = (
            arcane_mod._parse_bool(payload.get("verify_tls"), True)
            if isinstance(payload, dict) and "verify_tls" in payload
            else bool(cfg.get("verify_tls", True))
        )
        client = arcane_mod.ArcaneClient(test_url, test_key, verify_tls=verify_tls, port=test_port)
        agents = client.list_agents(force=True)
        try:
            permissions = client.get_permissions(force=True)
        except arcane_mod.ArcaneAPIError:
            permissions = []
        resources = proxmox_inventory_snapshot() or []
        suggestions = arcane_mod.suggest_agent_mappings(agents, resources, self._arcane_status_targets())
        self.send_json({
            "ok": True,
            "url": client.base_url,
            "api_mode": client._resource_prefix,
            "agents_count": len(agents),
            "agents": suggestions,
            "permissions": permissions,
            "message": f"Connected to Arcane Manager at {client.base_url} ({len(agents)} agent{'s' if len(agents) != 1 else ''} discovered).",
        })

    def _arcane_job_manager(self):
        manager = getattr(self.server, "arcane_jobs", None)
        if manager is None:
            jobs_dir = Path(getattr(self.server, "jobs_dir", DEFAULT_JOBS_DIR))
            manager = arcane_mod.ArcaneJobManager(jobs_dir / "arcane")
            self.server.arcane_jobs = manager
        return manager

    def handle_arcane_summary_get(self, force=False):
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json({"enabled": False, "configured": False, "agents": [], "targets": {}, "totals": {}})
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json({
                "enabled": True,
                "configured": False,
                "agents": [],
                "targets": {},
                "totals": {},
                "error": "Arcane Manager URL and API key must be configured above.",
            })
            return
        client = arcane_mod.ArcaneClient.from_config(cfg)
        try:
            summary = client.summarize_mapped_targets(cfg, force=force)
        except Exception as error:
            self.send_json({
                "enabled": True,
                "configured": True,
                "url": client.base_url,
                "agents": [],
                "targets": {},
                "totals": {},
                "error": str(error) or "Could not reach Arcane Manager.",
            })
            return
        # Keep status.json docker blocks fresh for API v1 / Home Assistant & notifications
        for tid, info in summary.get("targets", {}).items():
            try:
                arcane_mod.record_docker_status(self.server.status_file, tid, info)
            except OSError:
                pass
        self.send_json(summary)

    def handle_arcane_check_target(self, target_id):
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        canonical = str(target_id).removeprefix("guest:")
        agent_id = (cfg.get("mappings") or {}).get(canonical)
        if not agent_id:
            self.send_json(error_payload("ARCANE_NOT_MAPPED", "That target is not mapped to an Arcane agent."), HTTPStatus.NOT_FOUND)
            return
        session = self.current_session()
        initiator = session.get("user", "webui") if isinstance(session, dict) else "webui"
        client = arcane_mod.ArcaneClient.from_config(cfg)
        agents = {str(a.get("id")): a for a in client.list_agents(force=True)}
        check_res = client.check_agent_updates(agent_id, initiator=initiator)
        summary = client.summarize_agent(agent_id, agents.get(agent_id), force=True)
        arcane_mod.record_docker_status(self.server.status_file, canonical, summary)
        self.send_json({
            "target": canonical,
            "docker": summary,
            "check": check_res,
            "message": f"Docker image check completed ({summary['updates_available']} update(s) available).",
        })

    def handle_arcane_jobs_list(self):
        manager = self._arcane_job_manager()
        jobs = list(manager.list_jobs(limit=40))
        try:
            systemd_jobs = self.jobs()
        except Exception:
            systemd_jobs = []
        for item in systemd_jobs:
            if item.get("type") != "arcane":
                continue
            unit = str(item.get("unit") or "")
            if not unit:
                continue
            jobs.append({
                "id": unit,
                "unit": unit,
                "type": "arcane",
                "action": "os_docker",
                "action_label": "Update OS + Docker",
                "source": "systemd",
                "state": str(item.get("state") or "unknown"),
                "target_summary": str(item.get("target") or "Proxmox target"),
                "agent_ids": [],
                "agent_names": {},
                "started_at": item.get("started_at"),
                "finished_at": item.get("finished_at"),
                "exit_code": item.get("exit_code"),
                "progress": item.get("progress") or {},
                "summary": (item.get("diagnostic") or {}).get("summary", "") if isinstance(item.get("diagnostic"), dict) else "",
                "diagnostic": item.get("diagnostic"),
                "results": {},
                "warnings": [],
                "errors": [],
            })
        jobs.sort(key=lambda item: str(item.get("started_at") or ""), reverse=True)
        self.send_json({"jobs": jobs[:40]})

    def handle_arcane_job_run(self, payload):
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json(error_payload("ARCANE_NOT_CONFIGURED", "Configure Arcane Manager URL and API key first."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not isinstance(payload, dict):
            self.send_json(error_payload("BAD_REQUEST", "Request body must be a JSON object."), HTTPStatus.BAD_REQUEST)
            return
        action = str(payload.get("action") or "").strip().lower()
        if action not in arcane_mod.ARCANE_JOB_ACTIONS:
            self.send_json(error_payload("INVALID_ACTION", "Action must be check, update, scan, or patch."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        raw_agents = payload.get("agent_ids")
        agent_names = payload.get("agent_names") if isinstance(payload.get("agent_names"), dict) else {}
        if raw_agents == "all" or raw_agents is None or (isinstance(raw_agents, list) and not raw_agents):
            client = arcane_mod.ArcaneClient.from_config(cfg)
            discovered = client.list_agents(force=True)
            agent_ids = [str(a.get("id")) for a in discovered if a.get("id") is not None]
            for a in discovered:
                aid = str(a.get("id") or "")
                if aid and aid not in agent_names:
                    agent_names[aid] = str(a.get("name") or aid)
        elif isinstance(raw_agents, list):
            agent_ids = []
            seen = set()
            for item in raw_agents:
                aid = str(item or "").strip()
                if aid and aid not in seen:
                    seen.add(aid)
                    agent_ids.append(aid)
        else:
            self.send_json(error_payload("INVALID_AGENTS", "agent_ids must be a list of Arcane agent IDs or 'all'."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not agent_ids:
            self.send_json(error_payload("NO_ARCANE_AGENTS", "No Arcane agents were found to run this action on."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        project_backup = payload.get("project_backup", "auto")
        if not isinstance(project_backup, bool):
            project_backup = "auto"
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"
        manager = self._arcane_job_manager()
        job = manager.start_job(
            cfg,
            action=action,
            agent_ids=agent_ids,
            agent_names=agent_names,
            initiator=initiator,
            project_backup=project_backup,
            status_file=self.server.status_file,
        )
        self.send_json({
            "job": job,
            "message": f"Started Arcane {job.get('action_label', action)} for {job.get('target_summary', f'{len(agent_ids)} agent(s)')}.",
        }, HTTPStatus.ACCEPTED)

    def handle_arcane_job_log(self, job_id):
        manager = self._arcane_job_manager()
        if arcane_mod.ARCANE_JOB_ID_RE.fullmatch(job_id):
            text = manager.read_log(job_id, tail_lines=500)
            if text is None:
                self.send_json(error_payload("JOB_LOG_UNAVAILABLE", "The requested Arcane job log is not available."), HTTPStatus.NOT_FOUND)
                return
            self.send_json({"id": job_id, "unit": job_id, "log": strip_ansi(text)})
            return
        if JOB_RE.fullmatch(job_id) and "arcane" in job_id:
            try:
                local_log = self.read_local_job_log(job_id, tail_lines=500)
                if local_log.strip():
                    self.send_json({"id": job_id, "unit": job_id, "log": strip_ansi(local_log)})
                    return
                result = self.run_command(["journalctl", "-u", job_id, "-n", "500", "--no-pager", "-o", "cat"], timeout=15, encoding="utf-8")
                if result.returncode == 0 and result.stdout:
                    self.send_json({"id": job_id, "unit": job_id, "log": strip_ansi(result.stdout)})
                    return
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                pass
        self.send_json(error_payload("JOB_LOG_UNAVAILABLE", "The requested Arcane job log is not available."), HTTPStatus.NOT_FOUND)

    def handle_arcane_job_download(self, job_id):
        manager = self._arcane_job_manager()
        if arcane_mod.ARCANE_JOB_ID_RE.fullmatch(job_id):
            text = manager.read_log(job_id, tail_lines=None)
            if text is None:
                self.send_json(error_payload("JOB_LOG_UNAVAILABLE", "Full log is no longer available."), HTTPStatus.NOT_FOUND)
                return
            self.send_attachment(strip_ansi(text).encode("utf-8"), f"porkmox-{job_id}.log")
            return
        if JOB_RE.fullmatch(job_id) and "arcane" in job_id:
            try:
                local_log = self.read_local_job_log(job_id, tail_lines=None)
                if local_log.strip():
                    self.send_attachment(strip_ansi(local_log).encode("utf-8"), f"ultimate-updater-{job_id}.log")
                    return
                result = self.run_command(["journalctl", "-u", job_id, "--no-pager", "-o", "cat"], timeout=60, encoding="utf-8")
                if result.returncode == 0 and result.stdout:
                    self.send_attachment(strip_ansi(result.stdout).encode("utf-8"), f"ultimate-updater-{job_id}.log")
                    return
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                pass
        self.send_json(error_payload("JOB_LOG_UNAVAILABLE", "Full log is no longer available."), HTTPStatus.NOT_FOUND)

    def handle_arcane_job_cancel(self, job_id):
        manager = self._arcane_job_manager()
        if arcane_mod.ARCANE_JOB_ID_RE.fullmatch(job_id):
            job = manager.cancel_job(job_id)
            if not job:
                self.send_json(error_payload("JOB_NOT_FOUND", "That Arcane job does not exist."), HTTPStatus.NOT_FOUND)
                return
            self.send_json({"job": job, "message": f"Cancellation requested for {job_id}."})
            return
        if JOB_RE.fullmatch(job_id) and "arcane" in job_id:
            result = self.run_command([str(self.server.job_runner), "cancel", job_id], timeout=15)
            if result.returncode == 0:
                self.send_json({"id": job_id, "message": f"Stopped {job_id}."})
                return
        self.send_json(error_payload("JOB_NOT_FOUND", "That Arcane job does not exist."), HTTPStatus.NOT_FOUND)

    def handle_arcane_jobs_clear(self, payload):
        include_running = bool(isinstance(payload, dict) and payload.get("include_running") is True)
        manager = self._arcane_job_manager()
        result = manager.clear_jobs(include_running=include_running)
        self.send_json(result)

    def _resolve_arcane_target_transport(self, target_id):
        canonical = str(target_id or "").strip().removeprefix("guest:")
        if not canonical:
            raise ValueError("Select a Proxmox container, VM, host, or external target first.")
        target = self.reboot_target_record(canonical)
        if not target:
            for res in (proxmox_inventory_snapshot() or []):
                if not isinstance(res, dict):
                    continue
                rtype = str(res.get("type") or "")
                if rtype in {"lxc", "qemu"} and not res.get("template") and str(res.get("vmid") or "") == canonical:
                    target = {
                        "id": canonical,
                        "name": str(res.get("name") or canonical),
                        "type": "lxc" if rtype == "lxc" else "vm",
                        "node": str(res.get("node") or ""),
                    }
                    break
                if rtype == "node" and f"host:{res.get('node')}" == canonical:
                    target = {
                        "id": canonical,
                        "name": str(res.get("node") or canonical),
                        "type": "host",
                        "node": str(res.get("node") or ""),
                    }
                    break
        if not target:
            raise ValueError(f"Target '{canonical}' was not found in Proxmox or External inventory.")
        kind = str(target.get("type") or "")
        if kind not in {"host", "lxc", "vm", "external"}:
            raise ValueError("Automated Arcane agent installation is only supported on Linux LXCs, VMs, hosts, and external targets.")
        os_hint = " ".join(str(target.get(key) or "") for key in ("os", "os_display", "os_detail_display", "updater"))
        if re.search(r"windows", os_hint, re.IGNORECASE):
            raise ValueError("Automated Arcane agent installation requires a Linux Docker target. Use the Manual / Custom Host tab for Windows.")
        tname = str(target.get("name") or canonical)
        display_name = f"{canonical} ({tname})" if tname and tname != canonical else canonical
        if kind == "external":
            ext_entry = next((item for item in self.inventory_data() if item.get("id") == canonical), None)
            if not ext_entry or not ext_entry.get("host"):
                raise ValueError("The external target's SSH configuration is unavailable.")
            return {
                "canonical_id": canonical,
                "target_id": canonical,
                "display_name": display_name,
                "runner_kind": "external",
                "host": str(ext_entry.get("host") or ""),
                "user": str(ext_entry.get("user") or "root"),
                "port": int(ext_entry.get("port") or 22),
                "identity_file": str(ext_entry.get("identity_file") or ""),
                "local_target": False,
            }
        catalog, _ = self.internal_ssh_catalog()
        local_node = socket.gethostname().split(".", 1)[0]
        vm_ssh = None
        if kind == "vm":
            vm_ssh = next((
                item for item in catalog
                if item.get("kind") == "vm" and str(item.get("id")) == canonical
                and item.get("enabled", True) and item.get("host")
            ), None)
        if vm_ssh:
            return {
                "canonical_id": canonical,
                "target_id": canonical,
                "display_name": display_name,
                "runner_kind": "vm-ssh",
                "host": str(vm_ssh.get("host") or ""),
                "user": str(vm_ssh.get("user") or "root"),
                "port": int(vm_ssh.get("port") or 22),
                "identity_file": str(vm_ssh.get("identity_file") or ""),
                "local_target": False,
            }
        owner_node = str(target.get("node") or "") if kind != "host" else str(target.get("name") or canonical).removeprefix("host:")
        node_config = next((item for item in catalog if item.get("kind") == "node" and item.get("id") == owner_node), None)
        if owner_node and owner_node.casefold() == local_node.casefold() and not node_config:
            node_config = {"host": "", "user": "root", "port": 22, "identity_file": "", "local": True}
        elif kind == "host" and owner_node and owner_node.casefold() == local_node.casefold():
            node_config = {"host": "", "user": "root", "port": 22, "identity_file": "", "local": True}
        if not node_config or not node_config.get("enabled", True):
            raise ValueError(f"Could not resolve Proxmox node SSH transport for {display_name}.")
        return {
            "canonical_id": canonical,
            "target_id": self.node_action_target(canonical) if kind == "host" else canonical,
            "display_name": display_name,
            "runner_kind": kind,
            "host": str(node_config.get("host") or ""),
            "user": str(node_config.get("user") or "root"),
            "port": int(node_config.get("port") or 22),
            "identity_file": str(node_config.get("identity_file") or ""),
            "local_target": bool(node_config.get("local")),
        }

    def handle_arcane_enroll_token(self, payload):
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json(error_payload("ARCANE_NOT_CONFIGURED", "Configure Arcane Manager URL and API key first."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not isinstance(payload, dict):
            self.send_json(error_payload("BAD_REQUEST", "Request body must be a JSON object."), HTTPStatus.BAD_REQUEST)
            return
        agent_name = arcane_mod.validate_agent_name(payload.get("agent_name") or "")
        transport = arcane_mod.validate_agent_transport(payload.get("transport") or "auto")
        raw_mgr_url = str(payload.get("manager_url") or "").strip()
        manager_url = (
            arcane_mod.validate_arcane_url(raw_mgr_url)
            if raw_mgr_url
            else arcane_mod.resolve_arcane_base_url(str(cfg.get("url") or ""), cfg.get("port"))
        )
        manual_token = str(payload.get("enrollment_token") or "").strip()
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"
        agent_id = ""
        if manual_token:
            token = arcane_mod.validate_enrollment_token(manual_token)
        else:
            client = arcane_mod.ArcaneClient.from_config(cfg)
            token_info = client.create_enrollment_token(agent_name, manager_url=manager_url, initiator=initiator)
            token = token_info["token"]
            agent_id = str(token_info.get("agent_id") or "")
        artifacts = arcane_mod.build_agent_install_artifacts(
            manager_url,
            token,
            agent_name=agent_name,
            transport=transport,
        )
        self.send_json({
            "agent_name": agent_name,
            "agent_id": agent_id,
            "manager_url": manager_url,
            "transport": transport,
            "docker_compose_yaml": artifacts["docker_compose_yaml"],
            "docker_run_cmd": artifacts["docker_run_cmd"],
            "message": f"Generated Arcane agent install commands for '{agent_name}'.",
        })

    def handle_arcane_enroll(self, payload):
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json(error_payload("ARCANE_NOT_CONFIGURED", "Configure Arcane Manager URL and API key first."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not isinstance(payload, dict):
            self.send_json(error_payload("BAD_REQUEST", "Request body must be a JSON object."), HTTPStatus.BAD_REQUEST)
            return
        target_id = str(payload.get("target_id") or "").strip()
        target_spec = self._resolve_arcane_target_transport(target_id)
        default_name = re.sub(r"[^A-Za-z0-9._-]+", "-", str(target_spec.get("display_name") or target_id).split("(", 1)[-1].rstrip(")")).strip("-.") or f"agent-{target_id}"
        agent_name = arcane_mod.validate_agent_name(payload.get("agent_name") or default_name)
        transport = arcane_mod.validate_agent_transport(payload.get("transport") or "auto")
        manager_url = str(payload.get("manager_url") or "").strip()
        enrollment_token = str(payload.get("enrollment_token") or "").strip()
        install_docker = bool(payload.get("install_docker") is True)
        replace_existing = bool(payload.get("replace_existing", True))
        auto_map = bool(payload.get("auto_map", True))
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"

        manager = self._arcane_job_manager()
        job = manager.start_enroll_job(
            cfg,
            target_spec,
            agent_name=agent_name,
            manager_url=manager_url,
            enrollment_token=enrollment_token,
            transport=transport,
            install_docker=install_docker,
            replace_existing=replace_existing,
            auto_map=auto_map,
            config_path=self._arcane_config_path(),
            status_file=self.server.status_file,
            initiator=initiator,
        )
        self.send_json({
            "job": job,
            "message": f"Started Arcane agent installation on {target_spec['display_name']} (connecting as '{agent_name}').",
        }, HTTPStatus.ACCEPTED)

    def handle_arcane_agent_remove(self, payload):
        cfg = arcane_mod.load_config(self._arcane_config_path())
        if not cfg.get("enabled"):
            self.send_json(error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        if not cfg.get("url") or not cfg.get("api_key"):
            self.send_json(error_payload("ARCANE_NOT_CONFIGURED", "Configure Arcane Manager URL and API key first."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if not isinstance(payload, dict):
            self.send_json(error_payload("BAD_REQUEST", "Request body must be a JSON object."), HTTPStatus.BAD_REQUEST)
            return
        raw_id = str(payload.get("agent_id") or "").strip()
        if not raw_id:
            self.send_json(error_payload("BAD_REQUEST", "agent_id is required."), HTTPStatus.BAD_REQUEST)
            return
        allow_online = bool(payload.get("allow_online") is True)
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"
        client = arcane_mod.ArcaneClient.from_config(cfg)
        result = client.delete_offline_agent(
            raw_id,
            allow_online=allow_online,
            config_path=self._arcane_config_path(),
            initiator=initiator,
        )
        self.send_json(result)

    def action_arcane_update(self, target_id, payload):
        try:
            cfg = arcane_mod.load_config(self._arcane_config_path())
        except arcane_mod.ArcaneConfigError as error:
            self.send_json(error_payload("ARCANE_CONFIG_INVALID", str(error)), HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if not cfg.get("enabled"):
            self.send_json(error_payload("ARCANE_DISABLED", "Arcane integration is disabled."), HTTPStatus.CONFLICT)
            return
        canonical = str(target_id).removeprefix("guest:")
        agent_id = (cfg.get("mappings") or {}).get(canonical)
        if not agent_id:
            self.send_json(error_payload("ARCANE_NOT_MAPPED", "That target is not mapped to an Arcane agent."), HTTPStatus.NOT_FOUND)
            return
        target = self.reboot_target_record(canonical) or {"id": canonical, "type": "lxc", "node": ""}
        kind = str(target.get("type") or "lxc")
        if kind not in {"host", "lxc", "vm", "external"}:
            kind = "external"
        session = self.current_session()
        initiator = re.sub(r"[^A-Za-z0-9_.@-]", "", str((session or {}).get("user") or "webui")) or "webui"
        with_guest_os = "true" if isinstance(payload, dict) and payload.get("with_guest_os") is True else "false"
        raw_backup = payload.get("project_backup") if isinstance(payload, dict) else None
        project_backup = "true" if raw_backup is True else "false" if raw_backup is False else "auto"

        conn = {"host": "", "user": "root", "port": 22, "identity_file": ""}
        local_target = True
        try:
            if kind in {"lxc", "vm"}:
                catalog, _ = self.internal_ssh_catalog()
                local_node = socket.gethostname().split(".", 1)[0]
                owner_node = str(target.get("node") or "")
                node_config = next((item for item in catalog if item.get("kind") == "node" and item.get("id") == owner_node), None)
                if owner_node and owner_node.casefold() != local_node.casefold() and node_config and node_config.get("host"):
                    conn = node_config
                    local_target = bool(node_config.get("local"))
            result = self.run_command([
                str(self.server.job_runner), "start-arcane-update", canonical, kind,
                str(conn.get("host", "")), str(conn.get("user", "root")),
                str(conn.get("port", 22)), str(conn.get("identity_file", "")),
                "true" if local_target else "false", initiator, with_guest_os, project_backup,
                str(getattr(self.server, "update_script", DEFAULT_UPDATE_SCRIPT)),
            ], timeout=15, extra_env={
                "UU_ARCANE_CONFIG_FILE": str(self._arcane_config_path()),
                "UU_STATUS_MODEL_FILE": str(self.server.status_file),
                "UU_UPDATE_CONFIG_FILE": str(self.server.config_file),
            })
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            self.send_json(error_payload("ARCANE_START_FAILED", str(error) or "Could not start Arcane update job."), HTTPStatus.BAD_GATEWAY)
            return
        output = f"{result.stdout}\n{result.stderr}"
        job_match = re.search(r"^Job:\s*(\S+)", output, re.MULTILINE)
        if result.returncode == 3:
            self.send_json(error_payload("JOB_ALREADY_RUNNING", "A job is already running for this target."), HTTPStatus.CONFLICT)
            return
        if result.returncode or not job_match or not JOB_RE.fullmatch(job_match.group(1)):
            self.send_json(error_payload("ARCANE_START_FAILED", "The Arcane update job could not be started."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json({
            "target": canonical,
            "agent_id": agent_id,
            "job": job_match.group(1),
            "type": "arcane",
            "state": "running",
            "message": f"Arcane Docker update started for {canonical}.",
        }, HTTPStatus.ACCEPTED)

    def do_PUT(self):  # noqa: N802
        if not self.write_allowed():
            return
        try:
            payload = self.read_body()
        except (OverflowError, ValueError) as error:
            self.send_json(error_payload("BAD_REQUEST", str(error)), HTTPStatus.BAD_REQUEST)
            return
        parts = [unquote(part) for part in urlsplit(self.path).path.split("/") if part]
        if len(parts) == 3 and parts[:2] == ["api", "schedules"]:
            try:
                self.handle_scheduler_update(parts[2], payload)
            except KeyError:
                self.send_json(error_payload("SCHEDULE_NOT_FOUND", "That schedule does not exist."), HTTPStatus.NOT_FOUND)
            except (OSError, RuntimeError, ValueError) as error:
                self.send_json(error_payload("SCHEDULE_NOT_SAVED", str(error) or "Schedule was rejected."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 3 and parts[:2] == ["api", "targets"]:
            try:
                self.handle_target_update(parts[2], payload)
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                self.send_json(error_payload("TARGET_NOT_SAVED", "External target was rejected and not changed."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json(error_payload("METHOD_NOT_ALLOWED", "Only defined configuration actions are available."), HTTPStatus.METHOD_NOT_ALLOWED)

    def do_DELETE(self):  # noqa: N802
        if not self.write_allowed():
            return
        parts = [unquote(part) for part in urlsplit(self.path).path.split("/") if part]
        if len(parts) == 3 and parts[:2] == ["api", "api-tokens"]:
            try:
                self.handle_api_token_revoke(parts[2])
            except KeyError:
                self.send_json(error_payload("API_TOKEN_NOT_FOUND", "That API token does not exist."), HTTPStatus.NOT_FOUND)
            except (OSError, TokenConfigError, ValueError):
                self.send_json(error_payload("API_TOKEN_NOT_REVOKED", "The API token could not be revoked."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 3 and parts[:2] == ["api", "schedules"]:
            schedules = self.scheduler_read()
            current = next((item for item in schedules if item["id"] == parts[2]), None)
            if current is None:
                self.send_json(error_payload("SCHEDULE_NOT_FOUND", "That schedule does not exist."), HTTPStatus.NOT_FOUND)
                return
            remaining = [item for item in schedules if item["id"] != parts[2]]
            try:
                scheduler_save(self.server.scheduler_file, remaining)
                self.scheduler_remove_unit(parts[2])
            except (OSError, RuntimeError, ValueError) as error:
                try:
                    scheduler_save(self.server.scheduler_file, schedules)
                    self.scheduler_write_units(current)
                except (OSError, RuntimeError, ValueError):
                    pass
                self.send_json(error_payload("SCHEDULE_NOT_REMOVED", str(error) or "Schedule could not be removed."), HTTPStatus.UNPROCESSABLE_ENTITY)
                return
            self.send_json({"message": "Schedule removed."})
            return
        if len(parts) == 4 and parts[:2] == ["api", "internal-ssh"]:
            try:
                self.handle_internal_ssh_delete(parts[2], parts[3])
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
                self.send_json(error_payload("INTERNAL_SSH_REMOVE_FAILED", str(error) or "Internal SSH override was not removed."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        if len(parts) == 3 and parts[:2] == ["api", "targets"]:
            try:
                self.handle_target_delete(parts[2])
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                self.send_json(error_payload("TARGET_NOT_REMOVED", "External target was not removed."), HTTPStatus.UNPROCESSABLE_ENTITY)
            return
        self.send_json(error_payload("METHOD_NOT_ALLOWED", "Only defined target actions are available."), HTTPStatus.METHOD_NOT_ALLOWED)

    do_PATCH = do_PUT

    def log_message(self, format_string, *args):
        return


def parse_args():
    parser = argparse.ArgumentParser(description="Serve the Ultimate Updater status and action preview.")
    parser.add_argument("--status-file", type=Path, default=DEFAULT_STATUS_FILE)
    parser.add_argument("--config-file", type=Path, default=DEFAULT_CONFIG_FILE)
    parser.add_argument("--inventory-file", type=Path, default=DEFAULT_INVENTORY_FILE)
    parser.add_argument("--inventory-script", type=Path, default=DEFAULT_INVENTORY_SCRIPT)
    parser.add_argument("--external-script", type=Path, default=DEFAULT_EXTERNAL_SCRIPT)
    parser.add_argument("--cluster-target-script", type=Path, default=DEFAULT_CLUSTER_TARGET_SCRIPT)
    parser.add_argument("--asset-dir", type=Path, default=DEFAULT_ASSET_DIR)
    parser.add_argument("--cli", type=Path, default=DEFAULT_CLI, help="ultimate-updater CLI path")
    parser.add_argument("--job-runner", type=Path, default=DEFAULT_JOB_RUNNER)
    parser.add_argument("--jobs-dir", type=Path, default=DEFAULT_JOBS_DIR)
    parser.add_argument("--scheduler-file", type=Path, default=DEFAULT_SCHEDULER_FILE)
    parser.add_argument("--scheduler-unit-dir", type=Path, default=DEFAULT_SCHEDULER_UNIT_DIR)
    parser.add_argument("--auth-file", type=Path, default=DEFAULT_AUTH_FILE)
    parser.add_argument("--api-token-file", type=Path, default=DEFAULT_API_TOKEN_FILE)
    parser.add_argument("--arcane-config-file", type=Path, default=None)
    parser.add_argument("--migrate-scheduler", action="store_true",
                        help="safely refresh existing generated scheduler units and exit")
    parser.add_argument("--bind", default=DEFAULT_BIND, help="bind address (default: localhost)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    return parser.parse_args()


def main():
    args = parse_args()
    if not 1 <= args.port <= 65535:
        raise SystemExit("port must be between 1 and 65535")
    if args.migrate_scheduler:
        try:
            changed = scheduler_migrate_units(
                args.scheduler_file, args.scheduler_unit_dir, args.cli, reload_systemd=True
            )
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
            print(f"Scheduler migration failed: {error}", flush=True)
            raise SystemExit(1)
        if changed:
            print(f"Scheduler units checked; {len(changed)} updated.", flush=True)
        return
    try:
        tls_context, tls_source, tls_cert, tls_fallback_reason = build_tls_context()
    except TLSConfigurationError as error:
        print(f"WebUI TLS configuration error: {error}", flush=True)
        raise SystemExit(78)
    try:
        public_origin, trusted_proxy_networks = load_proxy_configuration()
        trusted_proxy_auth = load_trusted_proxy_auth_configuration(trusted_proxy_networks)
    except ProxyConfigurationError as error:
        print(f"WebUI reverse-proxy configuration error: {error}", flush=True)
        raise SystemExit(78)
    server = ThreadingHTTPServer((args.bind, args.port), StatusHandler)
    server.tls_enabled = tls_context is not None
    server.public_origin = public_origin
    server.trusted_proxy_networks = trusted_proxy_networks
    server.trusted_proxy_auth = trusted_proxy_auth
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    server.status_file, server.cli = args.status_file, args.cli
    token_file = os.environ.get("UU_STATUS_API_TOKEN_FILE", "").strip()
    server.api_token_file = args.api_token_file if not token_file else Path(token_file)
    server.status_api_token_file = server.api_token_file
    arcane_env = os.environ.get("UU_ARCANE_CONFIG_FILE", "").strip()
    server.arcane_config_file = (
        args.arcane_config_file
        if args.arcane_config_file is not None
        else Path(arcane_env) if arcane_env else (args.config_file.parent / "arcane.conf")
    )
    try:
        server.status_api_max_age_seconds = int(os.environ.get("UU_STATUS_API_MAX_AGE_SECONDS", "86400"))
        if not 60 <= server.status_api_max_age_seconds <= 604800:
            raise ValueError
    except ValueError:
        raise SystemExit("UU_STATUS_API_MAX_AGE_SECONDS must be between 60 and 604800")
    package_ttl_value = os.environ.get("UU_API_PACKAGE_FRESHNESS_MAX_AGE_SECONDS", "86400")
    package_ttl = bounded_package_freshness_max_age(package_ttl_value)
    try:
        package_ttl_value_as_int = int(package_ttl_value)
    except (TypeError, ValueError):
        package_ttl_value_as_int = None
    if package_ttl_value_as_int is None:
        print(
            "Invalid UU_API_PACKAGE_FRESHNESS_MAX_AGE_SECONDS; using the bounded default.",
            file=sys.stderr,
        )
    elif package_ttl_value_as_int != package_ttl:
        print(
            "UU_API_PACKAGE_FRESHNESS_MAX_AGE_SECONDS is outside the allowed range; using the bounded default.",
            file=sys.stderr,
        )
    server.package_freshness_max_age_seconds = package_ttl
    server.config_file, server.inventory_file = args.config_file, args.inventory_file
    server.target_selection_file = args.config_file.parent / "target-selection.json"
    server.internal_ssh_file = args.config_file.parent / "internal-ssh.conf"
    server.backup_state_file = DEFAULT_BACKUP_STATE_FILE
    server.inventory_script, server.external_script = args.inventory_script, args.external_script
    server.cluster_target_script = args.cluster_target_script
    server.tag_filter_script = args.config_file.parent / "tag-filter.sh"
    server.asset_dir = args.asset_dir
    server.job_runner, server.jobs_dir = args.job_runner, args.jobs_dir
    server.arcane_jobs = arcane_mod.ArcaneJobManager(args.jobs_dir / "arcane")
    server.remote_reconcile_lock = threading.Lock()
    server.windows_history_refresh_lock = threading.Lock()
    server.windows_history_refreshes = {}
    server.interactive_broker = InteractiveJobBroker(
        Path(os.environ.get("UU_INTERACTIVE_RUNTIME_DIR", DEFAULT_INTERACTIVE_RUNTIME_DIR))
    )
    server.scheduler_file, server.scheduler_unit_dir = args.scheduler_file, args.scheduler_unit_dir
    server.update_script = args.config_file.parent / "update.sh"
    server.version_cache = None
    server.version_last_data = None
    server.version_refresh_lock = threading.Lock()
    server.version_refresh_running = False
    server.auth = AuthStore(args.auth_file)
    if tls_context is not None:
        print(f"HTTPS enabled; certificate source: {tls_source}; certificate: {tls_cert}", flush=True)
        protocol = "https"
    else:
        print(f"HTTPS unavailable; using HTTP fallback: {tls_fallback_reason}", flush=True)
        protocol = "http"
    print(f"Ultimate Updater UI: {protocol}://{args.bind}:{args.port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.interactive_broker.close_all()
        server.server_close()


if __name__ == "__main__":
    main()
