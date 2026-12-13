#!/usr/bin/env python3
"""Allowlisted, stdlib-only Arcane v3.x API client and root-only config store.

PorkMox talks exclusively to the Arcane Manager REST API using a scoped API key
stored in ``/etc/ultimate-updater/arcane.conf`` (mode 0600, root-owned).  It
never talks directly to a Docker socket or Arcane agent, and never proxies
arbitrary paths or interactive/exec endpoints.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, OpenerDirector, Request, build_opener, HTTPSHandler, HTTPHandler


DEFAULT_ARCANE_CONFIG_FILE = Path("/etc/ultimate-updater/arcane.conf")
DEFAULT_CACHE_TTL_SECONDS = 45.0
MIN_CACHE_TTL_SECONDS = 30.0
MAX_CACHE_TTL_SECONDS = 60.0
DEFAULT_TIMEOUT_SECONDS = 12.0
MAX_CONFIG_BYTES = 128 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024

TARGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
PROJECT_OR_IMAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,191}$")
SEVERITY_ORDER = ("none", "unknown", "low", "medium", "high", "critical")
BLOCK_ON_VALUES = frozenset({"none", "critical", "high"})
BLOCK_MODE_VALUES = frozenset({"warn", "enforce"})

PHASE_PERMISSIONS = {
    "phase1_readonly": [
        "agents:read",
        "containers:list",
        "containers:read",
        "projects:read",
        "images:read",
        "updater:read",
        "vulnerabilities:read",
    ],
    "phase2_updates": [
        "containers:update",
        "containers:redeploy",
        "images:pull",
        "projects:deploy",
        "projects:backup",
        "updater:run",
    ],
    "phase3_security": [
        "vulnerabilities:read",
        "vulnerabilities:scan",
    ],
}

# Strict server-side allowlist of Arcane Manager API routes (v3.x /api/agents
# and legacy v1/v2 /api/environments). Explicitly excludes container exec,
# terminal, attach, user/role/API-key admin, and generic proxying.
_AGENT_SEG = r"(?:agents|environments)"
_AGENT_ID = r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}"

ALLOWED_GET_PATTERNS = (
    re.compile(rf"^/api/{_AGENT_SEG}$"),
    re.compile(r"^/api/roles/permissions$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/containers$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/updates/summary$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/system/health$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/version$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/overview$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/status$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/history$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/vulnerabilities/summaries$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/vulnerabilities/all$"),
)

ALLOWED_POST_PATTERNS = (
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/updates/check$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/run$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/check$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/backups$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/(?P<image>[A-Za-z0-9%][A-Za-z0-9%_.:-]{{0,191}})/vulnerabilities/scan$"),
)


class ArcaneConfigError(ValueError):
    """Arcane configuration is unsafe, invalid, or malformed."""


class ArcaneAPIError(RuntimeError):
    """Arcane Manager API call failed or was rejected by policy."""

    def __init__(self, message: str, status_code: int | None = None, code: str = "ARCANE_API_ERROR"):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class _SameOriginRedirectHandler(HTTPRedirectHandler):
    """Block cross-origin redirects so API keys can never be forwarded elsewhere."""

    def __init__(self, allowed_origin: tuple[str, str]):
        self._allowed_origin = allowed_origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        target_origin = (parsed.scheme.lower(), parsed.netloc.lower())
        if target_origin != self._allowed_origin:
            raise ArcaneAPIError("Refused cross-origin redirect from Arcane Manager.", code="ARCANE_REDIRECT_BLOCKED")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def validate_arcane_port(port: Any) -> int | None:
    """Validate an optional TCP port override (1..65535)."""
    if port is None or port == "":
        return None
    if isinstance(port, bool):
        raise ArcaneConfigError("ARCANE_PORT must be a number between 1 and 65535.")
    raw = str(port).strip()
    if not raw:
        return None
    if not raw.isdigit():
        raise ArcaneConfigError("ARCANE_PORT must be a number between 1 and 65535.")
    value = int(raw)
    if not (1 <= value <= 65535):
        raise ArcaneConfigError("ARCANE_PORT must be between 1 and 65535.")
    return value


def validate_arcane_url(url: str) -> str:
    """Validate and normalize the Arcane Manager base URL."""
    if not isinstance(url, str):
        raise ArcaneConfigError("ARCANE_URL must be a string.")
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        return ""
    if len(cleaned) > 512 or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in cleaned):
        raise ArcaneConfigError("ARCANE_URL contains invalid characters.")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ArcaneConfigError("ARCANE_URL must be an http:// or https:// URL with a valid host.")
    if parsed.username or parsed.password:
        raise ArcaneConfigError("ARCANE_URL must not contain embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ArcaneConfigError("ARCANE_URL must not contain query parameters or fragments.")
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise ArcaneConfigError("ARCANE_URL port is out of range.")
    return cleaned


def resolve_arcane_base_url(url: str, port: Any = None) -> str:
    """Apply an optional explicit port override to a validated Arcane URL."""
    clean_url = validate_arcane_url(url)
    clean_port = validate_arcane_port(port)
    if not clean_url or clean_port is None:
        return clean_url
    parsed = urlsplit(clean_url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{clean_port}"
    return urlunsplit((parsed.scheme.lower(), netloc, parsed.path.rstrip("/"), "", "")).rstrip("/")


def validate_agent_id(agent_id: str) -> str:
    if not isinstance(agent_id, str) or not AGENT_ID_RE.fullmatch(agent_id.strip()):
        raise ArcaneConfigError("Invalid Arcane agent ID.")
    return agent_id.strip()


def validate_target_id(target_id: str) -> str:
    if not isinstance(target_id, str) or not TARGET_ID_RE.fullmatch(target_id.strip()):
        raise ArcaneConfigError("Invalid Proxmox target ID.")
    return target_id.strip()


def mask_api_key(key: str) -> str:
    if not key:
        return ""
    if len(key) <= 10:
        return "••••"
    return f"{key[:6]}…{key[-4:]}"


def _parse_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return True
        if lowered in {"false", "0", "no", "off"}:
            return False
    return default


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        inner = value[1:-1]
        if value[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner
    return value


def _quote(value: str) -> str:
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _check_config_file(path: Path):
    """Fail-closed file check mirroring web-ui/api_tokens.py (0600, owned by euid, no symlink)."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ArcaneConfigError("Arcane configuration file cannot be inspected.") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ArcaneConfigError("Arcane configuration must be a regular file (not a symlink).")
    if info.st_uid != os.geteuid() or (info.st_mode & 0o077):
        raise ArcaneConfigError("Arcane configuration must be owned by root with mode 0600.")
    if info.st_size > MAX_CONFIG_BYTES:
        raise ArcaneConfigError("Arcane configuration file is too large.")
    return info


def default_config() -> dict[str, Any]:
    return {
        "enabled": False,
        "url": "",
        "port": None,
        "api_key": "",
        "verify_tls": True,
        "block_on": "none",
        "block_mode": "warn",
        "project_backup": False,
        "update_with_guest": False,
        "cache_ttl": int(DEFAULT_CACHE_TTL_SECONDS),
        "mappings": {},
        "target_options": {},
    }


def load_config(path: Path | str = DEFAULT_ARCANE_CONFIG_FILE) -> dict[str, Any]:
    """Load and validate ``arcane.conf``. Missing file means integration disabled."""
    conf_path = Path(path)
    cfg = default_config()
    if _check_config_file(conf_path) is None:
        return cfg
    try:
        raw_text = conf_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ArcaneConfigError("Arcane configuration could not be read.") from error

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        val = _unquote(raw_val)
        if key == "USE_ARCANE":
            cfg["enabled"] = _parse_bool(val, False)
        elif key == "ARCANE_URL":
            cfg["url"] = validate_arcane_url(val)
        elif key == "ARCANE_PORT":
            cfg["port"] = validate_arcane_port(val)
        elif key == "ARCANE_API_KEY":
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val) or len(val) > 512:
                raise ArcaneConfigError("ARCANE_API_KEY contains invalid characters.")
            cfg["api_key"] = val.strip()
        elif key == "ARCANE_VERIFY_TLS":
            cfg["verify_tls"] = _parse_bool(val, True)
        elif key == "ARCANE_BLOCK_ON":
            lowered = val.strip().lower() or "none"
            if lowered not in BLOCK_ON_VALUES:
                raise ArcaneConfigError("ARCANE_BLOCK_ON must be critical, high, or none.")
            cfg["block_on"] = lowered
        elif key == "ARCANE_BLOCK_MODE":
            lowered = val.strip().lower() or "warn"
            if lowered not in BLOCK_MODE_VALUES:
                raise ArcaneConfigError("ARCANE_BLOCK_MODE must be warn or enforce.")
            cfg["block_mode"] = lowered
        elif key == "ARCANE_PROJECT_BACKUP":
            cfg["project_backup"] = _parse_bool(val, False)
        elif key == "ARCANE_UPDATE_WITH_GUEST":
            cfg["update_with_guest"] = _parse_bool(val, False)
        elif key == "ARCANE_CACHE_TTL":
            try:
                ttl = int(val)
            except ValueError as error:
                raise ArcaneConfigError("ARCANE_CACHE_TTL must be an integer.") from error
            cfg["cache_ttl"] = max(int(MIN_CACHE_TTL_SECONDS), min(int(MAX_CACHE_TTL_SECONDS), ttl))
        elif key.startswith("MAP_UPDATE_WITH_GUEST."):
            tid = validate_target_id(key.split(".", 1)[1])
            cfg["target_options"].setdefault(tid, {})["update_with_guest"] = _parse_bool(val, False)
        elif key.startswith("MAP_PROJECT_BACKUP."):
            tid = validate_target_id(key.split(".", 1)[1])
            cfg["target_options"].setdefault(tid, {})["project_backup"] = _parse_bool(val, False)
        elif key.startswith("MAP_AGENT_NAME."):
            tid = validate_target_id(key.split(".", 1)[1])
            cfg["target_options"].setdefault(tid, {})["agent_name"] = val[:128]
        elif key.startswith("MAP."):
            tid = validate_target_id(key.split(".", 1)[1])
            if val.strip():
                cfg["mappings"][tid] = validate_agent_id(val)
        elif TARGET_ID_RE.fullmatch(key) and not key.startswith("ARCANE_"):
            # Supports concise `vmid=agent-uuid` mapping lines directly
            tid = validate_target_id(key)
            if val.strip():
                cfg["mappings"][tid] = validate_agent_id(val)
    return cfg


def public_config_view(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return a browser-safe representation of Arcane config (NEVER includes raw API key)."""
    mappings_list = []
    target_opts = cfg.get("target_options") or {}
    for target_id, agent_id in sorted((cfg.get("mappings") or {}).items()):
        opts = target_opts.get(target_id) if isinstance(target_opts, dict) else {}
        opts = opts if isinstance(opts, dict) else {}
        mappings_list.append({
            "target_id": target_id,
            "agent_id": agent_id,
            "agent_name": opts.get("agent_name") or "",
            "update_with_guest": opts.get("update_with_guest", cfg.get("update_with_guest", False)),
            "project_backup": opts.get("project_backup", cfg.get("project_backup", False)),
        })
    key = str(cfg.get("api_key") or "")
    port = validate_arcane_port(cfg.get("port"))
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "configured": bool(cfg.get("url") and key),
        "url": cfg.get("url") or "",
        "port": port,
        "effective_url": resolve_arcane_base_url(cfg.get("url") or "", port) if cfg.get("url") else "",
        "api_key_configured": bool(key),
        "api_key_hint": mask_api_key(key),
        "verify_tls": bool(cfg.get("verify_tls", True)),
        "block_on": cfg.get("block_on") or "none",
        "block_mode": cfg.get("block_mode") or "warn",
        "project_backup": bool(cfg.get("project_backup", False)),
        "update_with_guest": bool(cfg.get("update_with_guest", False)),
        "cache_ttl": int(cfg.get("cache_ttl") or DEFAULT_CACHE_TTL_SECONDS),
        "mappings": mappings_list,
        "permissions": PHASE_PERMISSIONS,
    }


def save_config(path: Path | str, updates: dict[str, Any]) -> dict[str, Any]:
    """Validate and atomically write ``arcane.conf`` with mode 0600."""
    conf_path = Path(path)
    existing = load_config(conf_path) if conf_path.exists() else default_config()
    if conf_path.exists() or conf_path.is_symlink():
        _check_config_file(conf_path)

    if not isinstance(updates, dict):
        raise ArcaneConfigError("Arcane configuration payload must be an object.")

    merged = dict(existing)
    if "enabled" in updates:
        merged["enabled"] = _parse_bool(updates["enabled"], False)
    if "url" in updates:
        merged["url"] = validate_arcane_url(str(updates["url"] or ""))
    if "port" in updates:
        merged["port"] = validate_arcane_port(updates["port"])
    if updates.get("clear_api_key") is True:
        merged["api_key"] = ""
    elif "api_key" in updates and str(updates["api_key"] or "").strip():
        raw_key = str(updates["api_key"]).strip()
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_key) or len(raw_key) > 512:
            raise ArcaneConfigError("API key contains invalid characters.")
        merged["api_key"] = raw_key
    if "verify_tls" in updates:
        merged["verify_tls"] = _parse_bool(updates["verify_tls"], True)
    if "block_on" in updates:
        block_on = str(updates["block_on"] or "none").strip().lower()
        if block_on not in BLOCK_ON_VALUES:
            raise ArcaneConfigError("ARCANE_BLOCK_ON must be critical, high, or none.")
        merged["block_on"] = block_on
    if "block_mode" in updates:
        block_mode = str(updates["block_mode"] or "warn").strip().lower()
        if block_mode not in BLOCK_MODE_VALUES:
            raise ArcaneConfigError("ARCANE_BLOCK_MODE must be warn or enforce.")
        merged["block_mode"] = block_mode
    if "project_backup" in updates:
        merged["project_backup"] = _parse_bool(updates["project_backup"], False)
    if "update_with_guest" in updates:
        merged["update_with_guest"] = _parse_bool(updates["update_with_guest"], False)
    if "cache_ttl" in updates:
        try:
            ttl = int(updates["cache_ttl"])
        except (TypeError, ValueError) as error:
            raise ArcaneConfigError("Cache TTL must be a number between 30 and 60.") from error
        merged["cache_ttl"] = max(int(MIN_CACHE_TTL_SECONDS), min(int(MAX_CACHE_TTL_SECONDS), ttl))

    if "mappings" in updates:
        raw_mappings = updates["mappings"]
        new_mappings: dict[str, str] = {}
        new_opts: dict[str, dict[str, Any]] = {}
        if isinstance(raw_mappings, dict):
            for tid, aid in raw_mappings.items():
                if not str(aid or "").strip():
                    continue
                clean_tid = validate_target_id(str(tid))
                new_mappings[clean_tid] = validate_agent_id(str(aid))
        elif isinstance(raw_mappings, list):
            for entry in raw_mappings:
                if not isinstance(entry, dict):
                    raise ArcaneConfigError("Each mapping entry must be an object.")
                raw_tid = str(entry.get("target_id") or "").strip()
                raw_aid = str(entry.get("agent_id") or "").strip()
                if not raw_tid or not raw_aid:
                    continue
                clean_tid = validate_target_id(raw_tid)
                clean_aid = validate_agent_id(raw_aid)
                new_mappings[clean_tid] = clean_aid
                opts: dict[str, Any] = {}
                if "update_with_guest" in entry:
                    opts["update_with_guest"] = _parse_bool(entry["update_with_guest"], False)
                if "project_backup" in entry:
                    opts["project_backup"] = _parse_bool(entry["project_backup"], False)
                if entry.get("agent_name"):
                    name_clean = re.sub(r"[\r\n\t]+", " ", str(entry["agent_name"])).strip()[:128]
                    if name_clean:
                        opts["agent_name"] = name_clean
                if opts:
                    new_opts[clean_tid] = opts
        else:
            raise ArcaneConfigError("Mappings must be a list or dictionary.")
        merged["mappings"] = new_mappings
        merged["target_options"] = new_opts

    if merged["enabled"] and not merged["url"]:
        raise ArcaneConfigError("ARCANE_URL is required when Arcane integration is enabled.")

    lines = [
        "# PorkMox x Arcane integration configuration (root-only, mode 0600)",
        f'USE_ARCANE={"true" if merged["enabled"] else "false"}',
        f'ARCANE_URL={_quote(merged["url"])}',
        f'ARCANE_PORT={_quote("" if merged.get("port") is None else str(merged["port"]))}',
        f'ARCANE_API_KEY={_quote(merged["api_key"])}',
        f'ARCANE_VERIFY_TLS={"true" if merged["verify_tls"] else "false"}',
        f'ARCANE_BLOCK_ON={_quote(merged["block_on"])}',
        f'ARCANE_BLOCK_MODE={_quote(merged["block_mode"])}',
        f'ARCANE_PROJECT_BACKUP={"true" if merged["project_backup"] else "false"}',
        f'ARCANE_UPDATE_WITH_GUEST={"true" if merged["update_with_guest"] else "false"}',
        f'ARCANE_CACHE_TTL={int(merged["cache_ttl"])}',
        "",
        "# Target-to-Arcane-agent mappings (vmid=agent-uuid)",
    ]
    for tid, aid in sorted(merged["mappings"].items()):
        lines.append(f"{tid}={aid}")
        opts = (merged.get("target_options") or {}).get(tid) or {}
        if "update_with_guest" in opts:
            lines.append(f'MAP_UPDATE_WITH_GUEST.{tid}={"true" if opts["update_with_guest"] else "false"}')
        if "project_backup" in opts:
            lines.append(f'MAP_PROJECT_BACKUP.{tid}={"true" if opts["project_backup"] else "false"}')
        if opts.get("agent_name"):
            lines.append(f'MAP_AGENT_NAME.{tid}={_quote(opts["agent_name"])}')

    encoded = ("\n".join(lines) + "\n").encode("utf-8")
    conf_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{conf_path.name}.", dir=conf_path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = None
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, conf_path)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    invalidate_cache()
    return merged


def is_allowed_request(method: str, path: str) -> bool:
    """Enforce the strict server-side allowlist of Arcane methods and paths."""
    if not isinstance(method, str) or not isinstance(path, str):
        return False
    if "?" in path or "#" in path or ".." in path or "\\" in path or "\n" in path or "\r" in path:
        return False
    upper = method.upper()
    if upper == "GET":
        return any(pattern.fullmatch(path) for pattern in ALLOWED_GET_PATTERNS)
    if upper == "POST":
        return any(pattern.fullmatch(path) for pattern in ALLOWED_POST_PATTERNS)
    return False


_CACHE_LOCK = threading.Lock()
_RESPONSE_CACHE: dict[tuple[str, str], tuple[float, Any]] = {}


def invalidate_cache() -> None:
    with _CACHE_LOCK:
        _RESPONSE_CACHE.clear()


def severity_rank(severity: str | None) -> int:
    if not severity:
        return 0
    lowered = str(severity).strip().lower()
    if lowered in SEVERITY_ORDER:
        return SEVERITY_ORDER.index(lowered)
    return 1


def worst_severity(severities: list[str]) -> str:
    best = "none"
    best_rank = 0
    for sev in severities:
        rank = severity_rank(sev)
        if rank > best_rank:
            best_rank = rank
            best = SEVERITY_ORDER[rank]
    return best


def _extract_list(payload: Any, keys: tuple[str, ...]) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            val = payload.get(key)
            if isinstance(val, list):
                return val
        data = payload.get("data")
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in keys:
                val = data.get(key)
                if isinstance(val, list):
                    return val
    return []


def _extract_dict(payload: Any) -> dict[str, Any]:
    if isinstance(payload, dict):
        data = payload.get("data")
        if isinstance(data, dict):
            return data
        return payload
    return {}


def _parse_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def summarize_vulnerabilities(payload: Any) -> dict[str, Any]:
    """Normalize Arcane vulnerability summary payloads across v3.x shapes."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    severities: list[str] = []

    def add_counts(obj: dict[str, Any]) -> None:
        summary = obj.get("summary") if isinstance(obj.get("summary"), dict) else obj
        matched = False
        for key in ("critical", "high", "medium", "low", "unknown"):
            for variant in (key, key.upper(), key.capitalize(), f"{key}Count", f"{key}_count"):
                if variant in summary and not isinstance(summary[variant], bool):
                    val = _parse_int(summary[variant], 0)
                    counts[key] += val
                    if val > 0:
                        severities.append(key)
                    matched = True
                    break
        if not matched and isinstance(obj.get("severity"), str):
            sev = obj["severity"].strip().lower()
            if sev in counts:
                counts[sev] += 1
                severities.append(sev)

    items = _extract_list(payload, ("summaries", "images", "vulnerabilities", "items", "results"))
    if items:
        for entry in items:
            if isinstance(entry, dict):
                add_counts(entry)
    elif isinstance(payload, dict):
        add_counts(_extract_dict(payload))

    return {
        "counts": counts,
        "total": sum(counts.values()),
        "worst": worst_severity(severities),
    }


def summarize_image_updates(payload: Any) -> dict[str, Any]:
    """Normalize `/images/updates/summary` response across Arcane v3.x shapes."""
    data = _extract_dict(payload)
    for key in ("updatesAvailable", "updates_available", "available", "outdated", "outdatedCount", "hasUpdateCount"):
        if key in data:
            available = _parse_int(data.get(key), 0)
            total = _parse_int(data.get("total") or data.get("totalImages") or data.get("total_images"), 0)
            return {"available": available, "total": total}
    items = _extract_list(payload, ("images", "updates", "items"))
    if items:
        available = sum(
            1 for item in items
            if isinstance(item, dict) and (item.get("hasUpdate") or item.get("updateAvailable") or item.get("update_available"))
        )
        return {"available": available, "total": len(items)}
    return {"available": 0, "total": 0}


def agent_deep_link(base_url: str, agent_id: str, resource_prefix: str = "agents") -> str:
    """Return a validated deep link into Arcane's Containers view for an agent."""
    clean_base = validate_arcane_url(base_url)
    clean_agent = validate_agent_id(agent_id)
    prefix = "environments" if resource_prefix == "environments" else "agents"
    if not clean_base:
        return ""
    return f"{clean_base}/{prefix}/{quote(clean_agent, safe='')}/containers"


def suggest_agent_mappings(
    agents: list[dict[str, Any]],
    proxmox_resources: list[dict[str, Any]] | None = None,
    status_targets: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Auto-suggest Proxmox target <-> Arcane agent mappings by matching names/hostnames."""
    candidates: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    for res in proxmox_resources or []:
        if not isinstance(res, dict):
            continue
        rtype = str(res.get("type") or "")
        if rtype in {"lxc", "qemu"} and not res.get("template") and res.get("vmid") is not None:
            tid = str(res["vmid"])
            if tid not in seen_ids:
                seen_ids.add(tid)
                candidates.append({
                    "target_id": tid,
                    "name": str(res.get("name") or tid),
                    "type": "lxc" if rtype == "lxc" else "vm",
                    "node": str(res.get("node") or ""),
                })
        elif rtype == "node" and res.get("node"):
            tid = f"host:{res['node']}"
            if tid not in seen_ids:
                seen_ids.add(tid)
                candidates.append({
                    "target_id": tid,
                    "name": str(res["node"]),
                    "type": "host",
                    "node": str(res["node"]),
                })

    for target in status_targets or []:
        if not isinstance(target, dict):
            continue
        tid = str(target.get("id") or "")
        if not tid or tid in seen_ids:
            continue
        seen_ids.add(tid)
        candidates.append({
            "target_id": tid,
            "name": str(target.get("name") or tid),
            "type": str(target.get("type") or "unknown"),
            "node": str(target.get("node") or ""),
        })

    def norm(value: str) -> str:
        return re.sub(r"[^a-z0-9]+", "", value.lower())

    suggestions = []
    for agent in agents:
        if not isinstance(agent, dict):
            continue
        aid = str(agent.get("id") or "")
        if not aid or not AGENT_ID_RE.fullmatch(aid):
            continue
        agent_names = [
            str(agent.get(field) or "").strip()
            for field in ("name", "hostname", "host", "label")
            if agent.get(field)
        ]
        agent_norms = {norm(n.split(".", 1)[0]) for n in agent_names if norm(n)}
        best_match = None
        best_score = 0
        for cand in candidates:
            cname = cand["name"]
            cnorm = norm(cname.split(".", 1)[0])
            if not cnorm:
                continue
            score = 0
            if cnorm in agent_norms:
                score = 100
            elif any(cnorm in an or an in cnorm for an in agent_norms if len(an) >= 3 and len(cnorm) >= 3):
                score = 70
            if score > best_score:
                best_score = score
                best_match = cand
        suggestions.append({
            "agent_id": aid,
            "agent_name": agent_names[0] if agent_names else aid,
            "hostname": str(agent.get("hostname") or ""),
            "status": str(agent.get("status") or ("online" if agent.get("online") else "unknown")).lower(),
            "suggested_target_id": best_match["target_id"] if best_match else None,
            "suggested_target_name": best_match["name"] if best_match else None,
            "suggested_target_type": best_match["type"] if best_match else None,
            "confidence": best_score,
        })
    return suggestions


class ArcaneClient:
    """Allowlisted HTTP client for Arcane Manager (v3.x /api/agents & v1/v2 /api/environments)."""

    def __init__(
        self,
        url: str,
        api_key: str,
        verify_tls: bool = True,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        cache_ttl: float = DEFAULT_CACHE_TTL_SECONDS,
        opener: OpenerDirector | None = None,
        port: Any = None,
    ):
        self.base_url = resolve_arcane_base_url(url, port)
        if not self.base_url:
            raise ArcaneConfigError("ARCANE_URL is not configured.")
        self.api_key = str(api_key or "").strip()
        if not self.api_key:
            raise ArcaneConfigError("ARCANE_API_KEY is not configured.")
        self.verify_tls = bool(verify_tls)
        self.timeout = max(2.0, min(60.0, float(timeout)))
        self.cache_ttl = max(MIN_CACHE_TTL_SECONDS, min(MAX_CACHE_TTL_SECONDS, float(cache_ttl)))
        self._resource_prefix = "agents"
        parsed = urlsplit(self.base_url)
        self._origin = (parsed.scheme.lower(), parsed.netloc.lower())
        if opener is not None:
            self._opener = opener
        else:
            ssl_ctx = ssl.create_default_context() if self.verify_tls else ssl._create_unverified_context()
            self._opener = build_opener(
                HTTPHandler(),
                HTTPSHandler(context=ssl_ctx),
                _SameOriginRedirectHandler(self._origin),
            )

    @classmethod
    def from_config(cls, cfg: dict[str, Any], **kwargs) -> "ArcaneClient":
        return cls(
            url=cfg.get("url") or "",
            api_key=cfg.get("api_key") or "",
            verify_tls=bool(cfg.get("verify_tls", True)),
            cache_ttl=float(cfg.get("cache_ttl") or DEFAULT_CACHE_TTL_SECONDS),
            port=cfg.get("port"),
            **kwargs,
        )

    def _agent_path(self, agent_id: str, suffix: str = "") -> str:
        prefix = "environments" if self._resource_prefix == "environments" else "agents"
        if suffix:
            return f"/api/{prefix}/{agent_id}/{suffix.lstrip('/')}"
        return f"/api/{prefix}/{agent_id}"

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        use_cache: bool = True,
        initiator: str | None = None,
        job_unit: str | None = None,
    ) -> Any:
        upper = method.upper()
        if not is_allowed_request(upper, path):
            raise ArcaneAPIError(f"Arcane path is not on the server-side allowlist: {upper} {path}", code="ARCANE_PATH_BLOCKED")

        cache_key = (self.base_url, path)
        if upper == "GET" and use_cache:
            now = time.monotonic()
            with _CACHE_LOCK:
                cached = _RESPONSE_CACHE.get(cache_key)
                if cached and (now - cached[0]) < self.cache_ttl:
                    return cached[1]

        headers = {
            "Accept": "application/json",
            "X-API-Key": self.api_key,
            "User-Agent": "PorkMox-Updater/ArcaneClient",
        }
        encoded_body = None
        if upper == "POST":
            headers["Content-Type"] = "application/json"
            headers["X-Arcane-Update-Initiator"] = "porkmox"
            if initiator:
                headers["X-Arcane-Update-Initiator-User"] = re.sub(r"[\r\n]+", "", str(initiator))[:80]
            if job_unit:
                headers["X-Arcane-Update-Initiator-Job"] = re.sub(r"[\r\n]+", "", str(job_unit))[:128]
            encoded_body = json.dumps(body if body is not None else {}).encode("utf-8")

        req = Request(f"{self.base_url}{path}", data=encoded_body, headers=headers, method=upper)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise ArcaneAPIError("Arcane response exceeded safety size limit.", code="ARCANE_RESPONSE_TOO_LARGE")
                if not raw:
                    parsed: Any = {}
                else:
                    stripped = raw.lstrip()
                    if stripped.startswith((b"<!DOCTYPE", b"<!doctype", b"<html", b"<HTML")):
                        raise ArcaneAPIError(
                            f"Arcane Manager returned an HTML page instead of JSON at {self.base_url}{path}. "
                            "Check the URL scheme (http:// vs https://), port (Arcane default is 3552), and reverse proxy rules.",
                            code="ARCANE_HTML_RESPONSE",
                        )
                    try:
                        parsed = json.loads(raw.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as error:
                        raise ArcaneAPIError(
                            f"Arcane Manager returned non-JSON data at {self.base_url}{path}. "
                            "Verify the URL and port point to Arcane Manager.",
                            code="ARCANE_INVALID_JSON",
                        ) from error
        except HTTPError as error:
            detail = ""
            try:
                err_body = error.read(4096).decode("utf-8", errors="replace")
                err_json = json.loads(err_body)
                detail = str(err_json.get("error") or err_json.get("message") or "").strip()
            except Exception:
                detail = ""
            if error.code in (401, 403):
                msg = detail or "Arcane rejected the API key or required role permission."
                raise ArcaneAPIError(msg, status_code=error.code, code="ARCANE_AUTH_FAILED") from error
            raise ArcaneAPIError(
                detail or f"Arcane API returned HTTP {error.code} for {path}.",
                status_code=error.code,
                code="ARCANE_HTTP_ERROR",
            ) from error
        except URLError as error:
            reason = error.reason
            reason_str = str(reason)
            if isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in reason_str:
                raise ArcaneAPIError(
                    f"TLS certificate verification failed for {self.base_url}. "
                    "If Arcane uses a self-signed certificate or IP address, uncheck 'Verify Arcane Manager TLS certificate'.",
                    code="ARCANE_TLS_ERROR",
                ) from error
            if isinstance(reason, ssl.SSLError) or "WRONG_VERSION_NUMBER" in reason_str or "SSLEOF" in reason_str:
                raise ArcaneAPIError(
                    f"TLS handshake failed connecting to {self.base_url} ({reason_str}). "
                    "Arcane may be serving plain HTTP (try http:// instead of https://) or using a different port (default 3552).",
                    code="ARCANE_TLS_ERROR",
                ) from error
            if isinstance(reason, ConnectionRefusedError) or "Connection refused" in reason_str or "Errno 111" in reason_str:
                parsed_url = urlsplit(self.base_url)
                if parsed_url.port is None:
                    scheme = parsed_url.scheme.lower()
                    default_port = 443 if scheme == "https" else 80
                    host_only = parsed_url.hostname or ""
                    if ":" in host_only and not host_only.startswith("["):
                        host_only = f"[{host_only}]"
                    if scheme == "https":
                        raise ArcaneAPIError(
                            f"Could not reach Arcane Manager at {self.base_url} (port {default_port}: connection refused). "
                            f"Arcane's container listens on plain HTTP port 3552 by default — try http://{host_only} with Port 3552, "
                            "or use your reverse-proxy HTTPS URL.",
                            code="ARCANE_UNREACHABLE",
                        ) from error
                    raise ArcaneAPIError(
                        f"Could not reach Arcane Manager at {self.base_url} (port {default_port}: connection refused). "
                        f"Arcane listens on port 3552 by default — set Port to 3552 (or use http://{host_only}:3552).",
                        code="ARCANE_UNREACHABLE",
                    ) from error
                raise ArcaneAPIError(
                    f"Could not reach Arcane Manager at {self.base_url} (port {parsed_url.port}: connection refused). "
                    f"Verify Arcane is running and port {parsed_url.port} is reachable from the PorkMox host.",
                    code="ARCANE_UNREACHABLE",
                ) from error
            raise ArcaneAPIError(
                f"Could not reach Arcane Manager at {self.base_url}: {reason_str}",
                code="ARCANE_UNREACHABLE",
            ) from error
        except HTTPException as error:
            raise ArcaneAPIError(
                f"HTTP protocol error talking to {self.base_url}: {error}. "
                "Verify http:// vs https:// and the Arcane port (default 3552).",
                code="ARCANE_PROTOCOL_ERROR",
            ) from error
        except TimeoutError as error:
            raise ArcaneAPIError(f"Timed out connecting to Arcane Manager at {self.base_url}.", code="ARCANE_TIMEOUT") from error
        except OSError as error:
            raise ArcaneAPIError(f"Network error talking to {self.base_url}: {error}", code="ARCANE_UNREACHABLE") from error

        if upper == "GET":
            with _CACHE_LOCK:
                _RESPONSE_CACHE[cache_key] = (time.monotonic(), parsed)
        elif upper == "POST":
            invalidate_cache()
        return parsed

    def list_agents(self, *, force: bool = False) -> list[dict[str, Any]]:
        try:
            payload = self.request("GET", f"/api/{self._resource_prefix}", use_cache=not force)
            return [item for item in _extract_list(payload, ("agents", "environments", "items")) if isinstance(item, dict)]
        except ArcaneAPIError as error:
            # Automatically fall back from v3.x /api/agents to legacy /api/environments
            if self._resource_prefix == "agents" and (
                error.status_code == 404 or error.code in {"ARCANE_HTML_RESPONSE", "ARCANE_HTTP_ERROR"}
            ):
                try:
                    payload = self.request("GET", "/api/environments", use_cache=not force)
                    self._resource_prefix = "environments"
                    return [item for item in _extract_list(payload, ("environments", "agents", "items")) if isinstance(item, dict)]
                except ArcaneAPIError:
                    raise error
            raise

    def get_permissions(self, *, force: bool = False) -> list[str]:
        payload = self.request("GET", "/api/roles/permissions", use_cache=not force)
        items = _extract_list(payload, ("permissions", "items"))
        result = []
        for item in items:
            if isinstance(item, str):
                result.append(item)
            elif isinstance(item, dict) and item.get("name"):
                result.append(str(item["name"]))
        return result

    def summarize_agent(self, agent_id: str, agent_meta: dict[str, Any] | None = None, *, force: bool = False) -> dict[str, Any]:
        """Collect read-only Phase 1 inventory, update summary, and CVE summary for one agent."""
        aid = validate_agent_id(agent_id)
        meta = agent_meta if isinstance(agent_meta, dict) else {}
        agent_name = str(meta.get("name") or meta.get("hostname") or aid)
        raw_status = str(meta.get("status") or "").strip().lower()
        if not raw_status:
            if meta.get("online") is True:
                raw_status = "online"
            elif meta.get("online") is False:
                raw_status = "offline"
            else:
                raw_status = "unknown"

        health_err = None
        if raw_status == "unknown":
            try:
                health = _extract_dict(self.request("GET", self._agent_path(aid, "system/health"), use_cache=not force))
                if str(health.get("status") or "").lower() in {"ok", "healthy", "online"} or health.get("healthy") is True:
                    raw_status = "online"
                elif health:
                    raw_status = str(health.get("status") or "unknown").lower()
            except ArcaneAPIError as error:
                health_err = str(error)
                raw_status = "offline"

        containers_total = 0
        containers_running = 0
        updates_available = 0
        vuln_summary = {"counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}, "total": 0, "worst": "none"}
        errors: list[str] = []
        if health_err:
            errors.append(health_err)

        if raw_status != "offline":
            try:
                containers = _extract_list(
                    self.request("GET", self._agent_path(aid, "containers"), use_cache=not force),
                    ("containers", "items"),
                )
                containers_total = len(containers)
                containers_running = sum(
                    1 for c in containers
                    if isinstance(c, dict) and str(c.get("state") or c.get("status") or "").lower().startswith(("running", "up"))
                )
            except ArcaneAPIError as error:
                errors.append(str(error))

            try:
                upd_payload = self.request("GET", self._agent_path(aid, "images/updates/summary"), use_cache=not force)
                updates_available = summarize_image_updates(upd_payload)["available"]
            except ArcaneAPIError as error:
                errors.append(str(error))

            try:
                vuln_payload = self.request("GET", self._agent_path(aid, "images/vulnerabilities/summaries"), use_cache=not force)
                vuln_summary = summarize_vulnerabilities(vuln_payload)
            except ArcaneAPIError as error:
                errors.append(str(error))

        return {
            "agent_id": aid,
            "agent_name": agent_name,
            "status": raw_status,
            "containers_total": containers_total,
            "containers_running": containers_running,
            "updates_available": updates_available,
            "worst_cve": vuln_summary["worst"],
            "cve_counts": vuln_summary["counts"],
            "cve_total": vuln_summary["total"],
            "deep_link": agent_deep_link(self.base_url, aid, self._resource_prefix),
            "checked_at": _utc_now_iso(),
            "error": errors[0] if errors else None,
        }

    def summarize_mapped_targets(self, cfg: dict[str, Any], *, force: bool = False) -> dict[str, Any]:
        """Build the merged per-guest summary served by ``GET /api/arcane/summary``."""
        mappings = cfg.get("mappings") or {}
        if not cfg.get("enabled"):
            return {"enabled": False, "configured": False, "targets": {}, "totals": {}}
        agents = self.list_agents(force=force)
        agents_by_id = {str(item.get("id")): item for item in agents if item.get("id") is not None}

        targets_summary: dict[str, dict[str, Any]] = {}
        total_updates = 0
        total_critical = 0
        total_high = 0
        online_count = 0

        for target_id, agent_id in sorted(mappings.items()):
            summary = self.summarize_agent(agent_id, agents_by_id.get(agent_id), force=force)
            opts = (cfg.get("target_options") or {}).get(target_id) or {}
            summary["update_with_guest"] = bool(opts.get("update_with_guest", cfg.get("update_with_guest", False)))
            summary["project_backup"] = bool(opts.get("project_backup", cfg.get("project_backup", False)))
            targets_summary[target_id] = summary
            if summary["status"] == "online":
                online_count += 1
            total_updates += int(summary["updates_available"])
            total_critical += int(summary["cve_counts"].get("critical", 0))
            total_high += int(summary["cve_counts"].get("high", 0))

        return {
            "enabled": True,
            "configured": True,
            "url": self.base_url,
            "block_on": cfg.get("block_on") or "none",
            "block_mode": cfg.get("block_mode") or "warn",
            "checked_at": _utc_now_iso(),
            "targets": targets_summary,
            "totals": {
                "mapped_targets": len(targets_summary),
                "agents_online": online_count,
                "updates_available": total_updates,
                "critical_cves": total_critical,
                "high_cves": total_high,
            },
        }

    def run_coordinated_update(
        self,
        agent_id: str,
        *,
        project_backup: bool = False,
        block_on: str = "none",
        block_mode: str = "warn",
        initiator: str = "porkmox",
        job_unit: str = "",
        poll_interval: float = 2.0,
        poll_timeout: float = 600.0,
        log_fn=None,
    ) -> dict[str, Any]:
        """Execute Arcane Phase 2 + Phase 3 update & CVE gate workflow for one agent."""
        aid = validate_agent_id(agent_id)
        log = log_fn or (lambda msg: print(msg, flush=True))
        result: dict[str, Any] = {
            "agent_id": aid,
            "status": "success",
            "warning": False,
            "blocked_by_security_gate": False,
            "backups_created": 0,
            "updates_before": 0,
            "updates_after": 0,
            "worst_cve": "none",
            "cve_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0},
            "new_cves_above_threshold": 0,
            "message": "",
            "timestamp": _utc_now_iso(),
        }

        # Detect API resource prefix (v3.x /api/agents vs legacy /api/environments)
        try:
            self.list_agents(force=False)
        except ArcaneAPIError:
            pass

        # 1. Optional Arcane project backup before mutating stacks
        if project_backup:
            log(f"[Arcane] Backing up projects on agent {aid}...")
            projects = _extract_list(
                self.request("GET", self._agent_path(aid, "projects"), use_cache=False),
                ("projects", "items"),
            )
            for proj in projects:
                if not isinstance(proj, dict):
                    continue
                pid = str(proj.get("id") or "").strip()
                if not pid or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", pid):
                    continue
                pname = str(proj.get("name") or pid)
                log(f"[Arcane] Creating backup for project {pname} ({pid})...")
                self.request(
                    "POST",
                    self._agent_path(aid, f"projects/{pid}/backups"),
                    {},
                    initiator=initiator,
                    job_unit=job_unit,
                )
                result["backups_created"] += 1

        # 2. Check image updates
        log(f"[Arcane] Checking Docker image updates on agent {aid}...")
        self.request(
            "POST",
            self._agent_path(aid, "images/updates/check"),
            {},
            initiator=initiator,
            job_unit=job_unit,
        )
        before_upd = summarize_image_updates(
            self.request("GET", self._agent_path(aid, "images/updates/summary"), use_cache=False)
        )
        result["updates_before"] = before_upd["available"]
        log(f"[Arcane] Image updates available: {before_upd['available']}")

        # 3. Baseline CVE counts before pulling / redeploying
        baseline_vuln = {"counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}, "worst": "none", "total": 0}
        try:
            baseline_vuln = summarize_vulnerabilities(
                self.request("GET", self._agent_path(aid, "images/vulnerabilities/summaries"), use_cache=False)
            )
        except ArcaneAPIError as error:
            log(f"[Arcane] Baseline vulnerability summary unavailable (continuing): {error}")

        threshold = block_on if block_on in BLOCK_ON_VALUES else "none"
        mode = block_mode if block_mode in BLOCK_MODE_VALUES else "warn"

        def count_at_or_above(counts: dict[str, int], level: str) -> int:
            if level == "critical":
                return int(counts.get("critical", 0))
            if level == "high":
                return int(counts.get("critical", 0)) + int(counts.get("high", 0))
            return 0

        # Pre-redeploy security gate check when enforce mode is enabled
        if threshold != "none" and mode == "enforce" and before_upd["available"] > 0:
            log(f"[Arcane] Running pre-redeploy Trivy vulnerability scan (policy: block on {threshold})...")
            self._scan_agent_images(aid, initiator=initiator, job_unit=job_unit, log_fn=log)
            pre_vuln = summarize_vulnerabilities(
                self.request("GET", self._agent_path(aid, "images/vulnerabilities/summaries"), use_cache=False)
            )
            result["worst_cve"] = pre_vuln["worst"]
            result["cve_counts"] = pre_vuln["counts"]
            found_severe = count_at_or_above(pre_vuln["counts"], threshold)
            if found_severe > 0:
                result["blocked_by_security_gate"] = True
                result["warning"] = True
                result["status"] = "completed_with_warnings"
                result["new_cves_above_threshold"] = found_severe
                result["updates_after"] = before_upd["available"]
                result["message"] = (
                    f"Blocked Docker redeploy: {found_severe} {threshold}+ CVE finding(s) detected. "
                    "Existing containers were left running."
                )
                log(f"[Arcane] WARNING: {result['message']}")
                return result

        # 4. Run Arcane updater & poll status
        if before_upd["available"] == 0:
            log(f"[Arcane] All Docker images on agent {aid} are already up to date.")
            result["updates_after"] = 0
            result["worst_cve"] = baseline_vuln["worst"]
            result["cve_counts"] = baseline_vuln["counts"]
            result["message"] = "No Docker image updates were needed."
            return result

        log(f"[Arcane] Triggering Arcane updater run on agent {aid}...")
        self.request(
            "POST",
            self._agent_path(aid, "updater/run"),
            {},
            initiator=initiator,
            job_unit=job_unit,
        )

        deadline = time.monotonic() + max(5.0, poll_timeout)
        last_state = "running"
        while time.monotonic() < deadline:
            status_data = _extract_dict(
                self.request("GET", self._agent_path(aid, "updater/status"), use_cache=False)
            )
            running_flag = status_data.get("running")
            state_str = str(status_data.get("status") or status_data.get("state") or "").strip().lower()
            if running_flag is False or state_str in {"idle", "completed", "done", "succeeded", "success", "failed", "error"}:
                last_state = state_str or "completed"
                if last_state in {"failed", "error"}:
                    err_msg = str(status_data.get("error") or status_data.get("message") or "Arcane updater reported failure.")
                    raise ArcaneAPIError(err_msg, code="ARCANE_UPDATER_FAILED")
                break
            time.sleep(max(0.1, poll_interval))
        else:
            raise ArcaneAPIError("Timed out waiting for Arcane updater run to finish.", code="ARCANE_UPDATER_TIMEOUT")

        log(f"[Arcane] Updater finished ({last_state}).")

        # 5. Post-update vulnerability scan & gate evaluation (Phase 3)
        post_vuln = baseline_vuln
        if threshold != "none":
            log(f"[Arcane] Running post-update Trivy vulnerability scan (policy: {threshold}, mode: {mode})...")
            self._scan_agent_images(aid, initiator=initiator, job_unit=job_unit, log_fn=log)
        try:
            post_vuln = summarize_vulnerabilities(
                self.request("GET", self._agent_path(aid, "images/vulnerabilities/summaries"), use_cache=False)
            )
        except ArcaneAPIError as error:
            log(f"[Arcane] Post-update vulnerability summary unavailable: {error}")

        result["worst_cve"] = post_vuln["worst"]
        result["cve_counts"] = post_vuln["counts"]

        if threshold != "none":
            before_severe = count_at_or_above(baseline_vuln["counts"], threshold)
            after_severe = count_at_or_above(post_vuln["counts"], threshold)
            added = max(0, after_severe - before_severe)
            if after_severe > 0 and (added > 0 or mode == "warn"):
                result["warning"] = True
                result["status"] = "completed_with_warnings"
                result["new_cves_above_threshold"] = added if added > 0 else after_severe
                result["message"] = (
                    f"Docker containers updated, but {after_severe} {threshold}+ CVE finding(s) remain"
                    + (f" ({added} new)." if added > 0 else ".")
                )
                log(f"[Arcane] WARNING: {result['message']}")

        # 6. Refresh remaining updates count
        try:
            after_upd = summarize_image_updates(
                self.request("GET", self._agent_path(aid, "images/updates/summary"), use_cache=False)
            )
            result["updates_after"] = after_upd["available"]
        except ArcaneAPIError:
            result["updates_after"] = 0

        if not result["message"]:
            result["message"] = f"Docker container update completed ({before_upd['available']} image update(s) processed)."
        return result

    def _scan_agent_images(self, agent_id: str, *, initiator: str, job_unit: str, log_fn) -> int:
        scanned = 0
        try:
            images = _extract_list(
                self.request("GET", self._agent_path(agent_id, "images"), use_cache=False),
                ("images", "items"),
            )
        except ArcaneAPIError as error:
            log_fn(f"[Arcane] Could not list images for Trivy scan: {error}")
            return 0
        for img in images[:50]:
            if not isinstance(img, dict):
                continue
            raw_id = str(img.get("id") or img.get("imageId") or "").strip()
            if not raw_id or not PROJECT_OR_IMAGE_ID_RE.fullmatch(raw_id):
                continue
            encoded_id = quote(raw_id, safe=":")
            try:
                self.request(
                    "POST",
                    self._agent_path(agent_id, f"images/{encoded_id}/vulnerabilities/scan"),
                    {},
                    initiator=initiator,
                    job_unit=job_unit,
                )
                scanned += 1
            except ArcaneAPIError as error:
                log_fn(f"[Arcane] Scan skipped for image {raw_id[:24]}: {error}")
        return scanned


def record_docker_status(status_file: Path | str, target_id: str, docker_block: dict[str, Any]) -> bool:
    """Atomically record a target's ``docker`` block into ``status.json``."""
    path = Path(status_file)
    if not path.exists():
        return False
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    if not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
        return False

    canonical = str(target_id).removeprefix("guest:")
    updated = False
    for record in payload["targets"]:
        if not isinstance(record, dict):
            continue
        rid = str(record.get("id") or "").removeprefix("guest:")
        if rid == canonical:
            record["docker"] = docker_block
            updated = True
            break
    if not updated:
        return False

    encoded = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
            os.fchmod(descriptor, mode)
        except OSError:
            os.fchmod(descriptor, 0o644)
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = None
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    return True


def _cli() -> int:
    parser = argparse.ArgumentParser(description="PorkMox Arcane integration CLI helper.")
    parser.add_argument("--config", type=Path, default=Path(os.environ.get("UU_ARCANE_CONFIG_FILE", str(DEFAULT_ARCANE_CONFIG_FILE))))
    sub = parser.add_subparsers(dest="command", required=True)

    p_lookup = sub.add_parser("target-mapping", help="Print JSON mapping & options for a target")
    p_lookup.add_argument("target_id")

    p_check = sub.add_parser("check-target", help="Check Docker updates & CVEs for one mapped target")
    p_check.add_argument("target_id")
    p_check.add_argument("--status-file", type=Path, default=None)
    p_check.add_argument("--initiator", default="porkmox")

    p_upd = sub.add_parser("run-update", help="Run coordinated Arcane update + CVE gate for one mapped target")
    p_upd.add_argument("target_id")
    p_upd.add_argument("--status-file", type=Path, default=None)
    p_upd.add_argument("--initiator", default="porkmox")
    p_upd.add_argument("--job-unit", default="")
    p_upd.add_argument("--project-backup", choices=("auto", "true", "false"), default="auto")
    p_upd.add_argument("--only-if-with-guest", action="store_true")

    args = parser.parse_args()
    try:
        cfg = load_config(args.config)
    except ArcaneConfigError as error:
        print(f"[Arcane] Configuration error: {error}", file=sys.stderr)
        return 2

    if args.command == "target-mapping":
        tid = str(args.target_id).removeprefix("guest:")
        aid = (cfg.get("mappings") or {}).get(tid)
        opts = (cfg.get("target_options") or {}).get(tid) or {}
        print(json.dumps({
            "enabled": bool(cfg.get("enabled")),
            "mapped": bool(aid),
            "target_id": tid,
            "agent_id": aid,
            "update_with_guest": bool(opts.get("update_with_guest", cfg.get("update_with_guest", False))),
            "project_backup": bool(opts.get("project_backup", cfg.get("project_backup", False))),
            "block_on": cfg.get("block_on") or "none",
            "block_mode": cfg.get("block_mode") or "warn",
        }))
        return 0

    if not cfg.get("enabled"):
        if args.command == "run-update" and args.only_if_with_guest:
            return 0
        print("[Arcane] Integration is disabled in arcane.conf.", file=sys.stderr)
        return 2

    tid = str(args.target_id).removeprefix("guest:")
    aid = (cfg.get("mappings") or {}).get(tid)
    if not aid:
        if args.command == "run-update" and args.only_if_with_guest:
            return 0
        print(f"[Arcane] Target {tid} is not mapped to an Arcane agent.", file=sys.stderr)
        return 2

    opts = (cfg.get("target_options") or {}).get(tid) or {}
    if args.command == "run-update" and args.only_if_with_guest:
        if not bool(opts.get("update_with_guest", cfg.get("update_with_guest", False))):
            return 0

    try:
        client = ArcaneClient.from_config(cfg)
        if args.command == "check-target":
            agents = {str(a.get("id")): a for a in client.list_agents(force=True)}
            client.request("POST", client._agent_path(aid, "images/updates/check"), {}, initiator=args.initiator)
            summary = client.summarize_agent(aid, agents.get(aid), force=True)
            if args.status_file:
                record_docker_status(args.status_file, tid, summary)
            print(json.dumps(summary))
            return 0

        if args.command == "run-update":
            if args.project_backup == "auto":
                do_backup = bool(opts.get("project_backup", cfg.get("project_backup", False)))
            else:
                do_backup = args.project_backup == "true"
            outcome = client.run_coordinated_update(
                aid,
                project_backup=do_backup,
                block_on=str(cfg.get("block_on") or "none"),
                block_mode=str(cfg.get("block_mode") or "warn"),
                initiator=args.initiator,
                job_unit=args.job_unit,
            )
            try:
                agents = {str(a.get("id")): a for a in client.list_agents(force=True)}
                summary = client.summarize_agent(aid, agents.get(aid), force=True)
            except ArcaneAPIError:
                summary = {
                    "agent_id": aid,
                    "agent_name": opts.get("agent_name") or aid,
                    "status": "online",
                    "containers_total": 0,
                    "containers_running": 0,
                    "updates_available": outcome["updates_after"],
                    "worst_cve": outcome["worst_cve"],
                    "cve_counts": outcome["cve_counts"],
                    "cve_total": sum(outcome["cve_counts"].values()),
                    "deep_link": agent_deep_link(client.base_url, aid, client._resource_prefix),
                    "checked_at": _utc_now_iso(),
                }
            summary["last_update"] = {
                "status": outcome["status"],
                "timestamp": outcome["timestamp"],
                "updates_processed": outcome["updates_before"],
                "backups_created": outcome["backups_created"],
                "blocked_by_security_gate": outcome["blocked_by_security_gate"],
                "message": outcome["message"],
            }
            summary["security_gate"] = {
                "policy": cfg.get("block_on") or "none",
                "mode": cfg.get("block_mode") or "warn",
                "blocked": outcome["blocked_by_security_gate"],
            }
            if args.status_file:
                record_docker_status(args.status_file, tid, summary)
            if outcome["warning"]:
                return 10
            return 0
    except (ArcaneConfigError, ArcaneAPIError) as error:
        print(f"[Arcane] Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
