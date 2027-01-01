#!/usr/bin/env python3
"""Allowlisted, stdlib-only Arcane v3.x API client and root-only config store.

PorkMox talks exclusively to the Arcane Manager REST API using a scoped API key
stored in ``/etc/ultimate-updater/arcane.conf`` (mode 0600, root-owned).  It
never talks directly to a Docker socket or Arcane agent, and never proxies
arbitrary paths or interactive/exec endpoints.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import difflib
from http.client import HTTPException
import json
import os
from pathlib import Path
import ipaddress
import re
import secrets
import shlex
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, OpenerDirector, ProxyHandler, Request, build_opener, HTTPSHandler, HTTPHandler


DEFAULT_ARCANE_CONFIG_FILE = Path("/etc/ultimate-updater/arcane.conf")
DEFAULT_CACHE_TTL_SECONDS = 45.0
MIN_CACHE_TTL_SECONDS = 30.0
MAX_CACHE_TTL_SECONDS = 60.0
DEFAULT_TIMEOUT_SECONDS = 12.0
MAX_CONFIG_BYTES = 128 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_BUILD_RESPONSE_BYTES = 8 * 1024 * 1024
COMPOSE_WORKING_DIR_RE = re.compile(r"^/[A-Za-z0-9._/@+-]{1,255}$")

TARGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
AGENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ENROLLMENT_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+/=-]{7,1023}$")
PROJECT_OR_IMAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,191}$")
SEVERITY_ORDER = ("none", "unknown", "low", "medium", "high", "critical")
BLOCK_ON_VALUES = frozenset({"none", "critical", "high"})
BLOCK_MODE_VALUES = frozenset({"warn", "enforce"})
AGENT_TRANSPORT_VALUES = frozenset({"auto", "grpc", "websocket"})
AGENT_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{2,255}$")
DEFAULT_ARCANE_AGENT_IMAGE = "ghcr.io/getarcaneapp/agent:v1.17.1"
ARCANE_AGENT_IMAGE = DEFAULT_ARCANE_AGENT_IMAGE
ARCANE_AGENT_INSTALL_DIR = "/opt/arcane-agent"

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
        "projects:build",
        "projects:deploy",
        "projects:backup",
        "updater:run",
    ],
    "phase3_security": [
        "vulnerabilities:list",
        "vulnerabilities:read",
        "vulnerabilities:scan",
        "vulnerabilities:patch",
        "images:patch",
    ],
    "phase4_enrollment": [
        "agents:create",
        "agents:delete",
        "enrollment-tokens:create",
        "environments:pair",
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
    re.compile(r"^/api/openapi\.json$"),
    re.compile(r"^/api/enrollment-tokens$"),
    re.compile(r"^/api/enrollment-tokens/(?P<tid>[A-Za-z0-9][A-Za-z0-9_-]{0,127})/token$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/containers$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/updates/summary$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/image-updates/summary$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/system/health$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/version$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/overview$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/status$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/history$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/vulnerabilities/summaries$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/vulnerabilities/summary$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/vulnerabilities/overview$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/vulnerabilities/scanner$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/vulnerabilities/all$"),
)

ALLOWED_GET_QUERY_PATTERNS = (
    re.compile(
        rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images\?"
        r"(?:start=[0-9]{1,5}&limit=[0-9]{1,3}|page=[0-9]{1,4}&limit=[0-9]{1,3}|limit=[0-9]{1,3}|updates=(?:has_update|true|outdated|available)|hasUpdate=true)$"
    ),
    re.compile(
        rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/vulnerabilities/all\?"
        r"(?:start=[0-9]{1,5}&limit=[0-9]{1,3}|page=[0-9]{1,4}&limit=[0-9]{1,3}|limit=[0-9]{1,3}|severity=[A-Za-z,]{1,48}(?:&(?:start=[0-9]{1,5}|page=[0-9]{1,4}|limit=[0-9]{1,3})){0,2})$"
    ),
)

_CHECK_ACTION_QS = r"action=[A-Za-z][A-Za-z0-9_-]{0,31}"

ALLOWED_POST_PATTERNS = (
    re.compile(r"^/api/enrollment-tokens$"),
    re.compile(rf"^/api/{_AGENT_SEG}$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/deployment$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/pair$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/token$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/enrollment-token$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/containers/(?P<cid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/update$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/updates/check-all$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/updates/check-batch$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/updates/check$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/updates/check/(?P<image>[A-Za-z0-9%][A-Za-z0-9%_.:-]{{0,191}})$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/image-updates/check-all$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/image-updates/check$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/image-updates/check/(?P<image>[A-Za-z0-9%][A-Za-z0-9%_.:-]{{0,191}})$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/vulnerabilities/summaries$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/build$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/pull$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/prune$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/check$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/run$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/updater/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/check$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/backups$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/build$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/pull$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/deploy$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/up$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/redeploy$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/rebuild$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/vulnerabilities/scan-all$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/(?P<image>[A-Za-z0-9%][A-Za-z0-9%_.:-]{{0,191}})/vulnerabilities/scan$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/vulnerabilities/patch$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/(?P<image>[A-Za-z0-9%][A-Za-z0-9%_.:-]{{0,191}})/vulnerabilities/patch$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/(?P<image>[A-Za-z0-9%][A-Za-z0-9%_.:-]{{0,191}})/patch$"),
)

ALLOWED_POST_QUERY_PATTERNS = (
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/images/updates/check\?{_CHECK_ACTION_QS}$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/image-updates/check\?{_CHECK_ACTION_QS}$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/deploy\?action=(?:build|redeploy|up|pull)$"),
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/projects/(?P<pid>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}})/build\?action=(?:build|rebuild)$"),
)

# Strictly limited to removing a non-local remote agent (never local agent "0",
# containers, volumes, users, or API keys).
_REMOTE_AGENT_ID = r"(?!0$)[A-Za-z0-9][A-Za-z0-9_-]{0,127}"
ALLOWED_DELETE_PATTERNS = (
    re.compile(rf"^/api/{_AGENT_SEG}/(?P<agent>{_REMOTE_AGENT_ID})$"),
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


def validate_agent_image(image: Any) -> str:
    """Validate an optional pinned Arcane agent container image reference.

    Returns ``""`` when empty (callers fall back to ``ARCANE_AGENT_IMAGE``).
    Requires an explicit tag (``:tag``) or digest (``@sha256:...``) and rejects
    whitespace, control characters, or shell metacharacters.
    """
    if image is None:
        return ""
    if not isinstance(image, str):
        raise ArcaneConfigError("ARCANE_AGENT_IMAGE must be a string.")
    cleaned = image.strip()
    if not cleaned:
        return ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in cleaned):
        raise ArcaneConfigError("ARCANE_AGENT_IMAGE contains invalid whitespace or control characters.")
    if not AGENT_IMAGE_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ArcaneConfigError("ARCANE_AGENT_IMAGE contains disallowed characters.")
    if "@sha256:" in cleaned:
        repo_part, digest_part = cleaned.split("@sha256:", 1)
        if not repo_part or not re.fullmatch(r"[0-9a-fA-F]{64}", digest_part):
            raise ArcaneConfigError("ARCANE_AGENT_IMAGE digest must be a valid sha256 hex digest.")
        return cleaned
    last_seg = cleaned.rsplit("/", 1)[-1]
    if ":" not in last_seg:
        raise ArcaneConfigError("ARCANE_AGENT_IMAGE must include an explicit tag (e.g. :v1.17.1) or @sha256 digest.")
    name_part, tag_part = last_seg.split(":", 1)
    if not name_part or not tag_part or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", tag_part):
        raise ArcaneConfigError("ARCANE_AGENT_IMAGE has an invalid image tag.")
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
        "auto_prune": True,
        "cache_ttl": int(DEFAULT_CACHE_TTL_SECONDS),
        "agent_image": "",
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
        elif key == "ARCANE_AUTO_PRUNE":
            cfg["auto_prune"] = _parse_bool(val, True)
        elif key == "ARCANE_CACHE_TTL":
            try:
                ttl = int(val)
            except ValueError as error:
                raise ArcaneConfigError("ARCANE_CACHE_TTL must be an integer.") from error
            cfg["cache_ttl"] = max(int(MIN_CACHE_TTL_SECONDS), min(int(MAX_CACHE_TTL_SECONDS), ttl))
        elif key == "ARCANE_AGENT_IMAGE":
            cfg["agent_image"] = validate_agent_image(val)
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
        "auto_prune": bool(cfg.get("auto_prune", True)),
        "cache_ttl": int(cfg.get("cache_ttl") or DEFAULT_CACHE_TTL_SECONDS),
        "agent_image": str(cfg.get("agent_image") or ""),
        "effective_agent_image": str(cfg.get("agent_image") or ARCANE_AGENT_IMAGE),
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
    if "auto_prune" in updates:
        merged["auto_prune"] = _parse_bool(updates["auto_prune"], True)
    if "cache_ttl" in updates:
        try:
            ttl = int(updates["cache_ttl"])
        except (TypeError, ValueError) as error:
            raise ArcaneConfigError("Cache TTL must be a number between 30 and 60.") from error
        merged["cache_ttl"] = max(int(MIN_CACHE_TTL_SECONDS), min(int(MAX_CACHE_TTL_SECONDS), ttl))
    if "agent_image" in updates:
        merged["agent_image"] = validate_agent_image(str(updates["agent_image"] or ""))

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
        f'ARCANE_AUTO_PRUNE={"true" if merged.get("auto_prune", True) else "false"}',
        f'ARCANE_CACHE_TTL={int(merged["cache_ttl"])}',
    ]
    if merged.get("agent_image"):
        lines.append(f'ARCANE_AGENT_IMAGE={_quote(merged["agent_image"])}')
    lines.extend([
        "",
        "# Target-to-Arcane-agent mappings (vmid=agent-uuid)",
    ])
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
    if "#" in path or ".." in path or "\\" in path or "\n" in path or "\r" in path:
        return False
    upper = method.upper()
    if "?" in path:
        if upper == "POST":
            return any(pattern.fullmatch(path) for pattern in ALLOWED_POST_QUERY_PATTERNS)
        if upper == "GET":
            return any(pattern.fullmatch(path) for pattern in ALLOWED_GET_QUERY_PATTERNS)
        return False
    if upper == "GET":
        return any(pattern.fullmatch(path) for pattern in ALLOWED_GET_PATTERNS)
    if upper == "POST":
        return any(pattern.fullmatch(path) for pattern in ALLOWED_POST_PATTERNS)
    if upper == "DELETE":
        return any(pattern.fullmatch(path) for pattern in ALLOWED_DELETE_PATTERNS)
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


_UPDATER_ACTIVE_STATES = frozenset({
    "running", "started", "in_progress", "in-progress", "updating", "pending", "queued", "starting", "active", "accepted",
})
_UPDATER_DONE_STATES = frozenset({
    "idle", "completed", "complete", "done", "succeeded", "success", "finished", "stopped", "ready",
})
_UPDATER_FAILED_STATES = frozenset({"failed", "error"})
_UPDATER_RUNNING_BOOL_KEYS = (
    "running", "isRunning", "is_running", "inProgress", "in_progress", "updating", "active",
)
_UPDATER_ACTIVE_COUNT_KEYS = (
    "updatingContainers", "updating_containers",
    "updatingProjects", "updating_projects",
    "containerIds", "container_ids",
    "projectIds", "project_ids",
    "updatingContainerIds", "updating_container_ids",
    "updatingProjectIds", "updating_project_ids",
    "activeUpdates", "active_updates",
    "activeJobs", "active_jobs",
    "runningJobs", "running_jobs",
)


def parse_updater_run_response(payload: Any) -> dict[str, Any]:
    """Inspect a POST /updater/run response to detect synchronous completion vs async start."""
    data = _extract_dict(payload)
    if isinstance(data.get("result"), dict):
        merged = dict(data)
        merged.update(data["result"])
        data = merged

    raw_state = data.get("status") if isinstance(data.get("status"), str) else data.get("state")
    state_str = str(raw_state or "").strip().lower() if isinstance(raw_state, str) else ""

    explicit_running: bool | None = None
    for key in _UPDATER_RUNNING_BOOL_KEYS:
        if isinstance(data.get(key), bool):
            explicit_running = data[key]
            break

    if state_str in _UPDATER_FAILED_STATES:
        return {
            "completed": True,
            "failed": True,
            "state": state_str,
            "error": str(data.get("error") or data.get("message") or "Arcane updater reported failure."),
            "has_metrics": False,
        }

    if explicit_running is True or state_str in _UPDATER_ACTIVE_STATES:
        return {"completed": False, "failed": False, "state": state_str or "running", "has_metrics": False}

    metric_keys = ("checked", "updated", "skipped", "failed", "duration", "items", "results", "checkedCount", "updatedCount")
    has_metrics = any(k in data for k in metric_keys)
    checked = _parse_int(data.get("checked", data.get("checkedCount", 0)), 0)
    updated = _parse_int(data.get("updated", data.get("updatedCount", 0)), 0)
    skipped = _parse_int(data.get("skipped", data.get("skippedCount", 0)), 0)
    failed_count = _parse_int(data.get("failed", data.get("failedCount", 0)), 0)
    duration = str(data.get("duration") or "").strip()

    if has_metrics or explicit_running is False or state_str in _UPDATER_DONE_STATES:
        return {
            "completed": True,
            "failed": False,
            "state": state_str or "completed",
            "checked": checked,
            "updated": updated,
            "skipped": skipped,
            "failed_count": failed_count,
            "duration": duration,
            "has_metrics": has_metrics,
        }

    return {"completed": False, "failed": False, "state": state_str or "running", "has_metrics": False}


def parse_updater_status(payload: Any) -> dict[str, Any]:
    """Normalize GET /updater/status across Arcane v1/v2/v3.x payload shapes."""
    data = _extract_dict(payload)
    if isinstance(data.get("status"), dict):
        merged = dict(data)
        merged.update(data["status"])
        data = merged

    raw_state = data.get("status") if isinstance(data.get("status"), str) else data.get("state")
    state_str = str(raw_state or "").strip().lower() if isinstance(raw_state, str) else ""

    if state_str in _UPDATER_FAILED_STATES:
        return {
            "running": False,
            "failed": True,
            "state": state_str,
            "error": str(data.get("error") or data.get("message") or "Arcane updater reported failure."),
            "active_count": 0,
            "recognized": True,
        }

    explicit_running: bool | None = None
    for key in _UPDATER_RUNNING_BOOL_KEYS:
        if isinstance(data.get(key), bool):
            explicit_running = data[key]
            break

    has_active_counters = False
    active_count = 0
    for key in _UPDATER_ACTIVE_COUNT_KEYS:
        if key not in data:
            continue
        has_active_counters = True
        val = data.get(key)
        if isinstance(val, bool):
            if val:
                active_count += 1
        elif isinstance(val, (list, tuple, set, dict)):
            active_count += len(val)
        else:
            active_count += _parse_int(val, 0)

    if explicit_running is True or state_str in _UPDATER_ACTIVE_STATES:
        return {
            "running": True,
            "failed": False,
            "state": state_str or "running",
            "active_count": active_count,
            "recognized": True,
        }

    if explicit_running is False or state_str in _UPDATER_DONE_STATES:
        if has_active_counters and active_count > 0:
            return {
                "running": True,
                "failed": False,
                "state": "updating",
                "active_count": active_count,
                "recognized": True,
            }
        return {
            "running": False,
            "failed": False,
            "state": state_str or "completed",
            "active_count": 0,
            "recognized": True,
        }

    if has_active_counters:
        return {
            "running": active_count > 0,
            "failed": False,
            "state": "updating" if active_count > 0 else "idle",
            "active_count": active_count,
            "recognized": True,
        }

    return {
        "running": None,
        "failed": False,
        "state": state_str,
        "active_count": 0,
        "recognized": False,
        "keys": sorted(str(k) for k in data.keys())[:10],
    }


_NON_IMAGE_VULN_MAP_KEYS = frozenset({
    "counts",
    "summary",
    "severitycounts",
    "severity_counts",
    "byseverity",
    "severity",
    "pagination",
    "meta",
    "error",
    "errors",
    "data",
    "summaries",
    "images",
    "vulnerabilities",
    "items",
    "results",
    "total",
    "totalcount",
    "total_count",
    "critical",
    "high",
    "medium",
    "low",
    "unknown",
    "status",
    "success",
    "message",
    "timestamp",
})

_VULN_ENTRY_HINT_KEYS = frozenset({
    "critical",
    "high",
    "medium",
    "low",
    "unknown",
    "summary",
    "counts",
    "severityCounts",
    "severity_counts",
    "bySeverity",
    "vulnerabilities",
    "imageId",
    "image_id",
    "status",
    "total",
    "totalCount",
    "total_count",
})


def _iter_vuln_image_entries(payload: Any) -> list[tuple[str, dict[str, Any]]]:
    """Yield (image_key, entry_dict) for both list-based and Go map-keyed Arcane vulnerability payloads."""
    entries: list[tuple[str, dict[str, Any]]] = []
    items = _extract_list(payload, ("summaries", "images", "vulnerabilities", "items", "results"))
    if items:
        for entry in items:
            if not isinstance(entry, dict):
                continue
            key = str(entry.get("imageId") or entry.get("image_id") or entry.get("id") or "").strip()
            entries.append((key, entry))
        return entries

    if not isinstance(payload, dict):
        return entries

    candidates: list[Any] = [
        payload.get("summaries"),
        payload.get("images"),
        payload.get("data"),
    ]
    data_obj = payload.get("data")
    if isinstance(data_obj, dict):
        candidates.extend([data_obj.get("summaries"), data_obj.get("images")])
    candidates.append(payload)

    for mapping in candidates:
        if not isinstance(mapping, dict) or not mapping:
            continue
        matched: list[tuple[str, dict[str, Any]]] = []
        for raw_k, raw_v in mapping.items():
            if not isinstance(raw_k, str) or not isinstance(raw_v, dict):
                continue
            k = raw_k.strip()
            if not k or k.lower() in _NON_IMAGE_VULN_MAP_KEYS:
                continue
            looks_like_img_key = bool(
                PROJECT_OR_IMAGE_ID_RE.fullmatch(k) or ":" in k or "/" in k
            )
            looks_like_vuln_val = any(hk in raw_v for hk in _VULN_ENTRY_HINT_KEYS)
            if looks_like_img_key or looks_like_vuln_val:
                matched.append((k, raw_v))
        if matched:
            return matched

    return entries


def summarize_vulnerabilities(payload: Any) -> dict[str, Any]:
    """Normalize Arcane vulnerability summary payloads across v3.x shapes."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    severities: list[str] = []

    def add_counts(obj: dict[str, Any]) -> bool:
        summary = obj
        for wrap in ("summary", "counts", "severityCounts", "severity_counts", "bySeverity"):
            if isinstance(obj.get(wrap), dict):
                summary = obj[wrap]
                break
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
                matched = True
        return matched

    items = _extract_list(payload, ("summaries", "images", "vulnerabilities", "items", "results"))
    if items:
        for entry in items:
            if isinstance(entry, dict):
                add_counts(entry)
    elif isinstance(payload, dict):
        matched_top = add_counts(_extract_dict(payload))
        if not matched_top:
            for _img_key, entry in _iter_vuln_image_entries(payload):
                add_counts(entry)

    return {
        "counts": counts,
        "total": sum(counts.values()),
        "worst": worst_severity(severities),
    }


_OS_PKG_TYPES = frozenset({
    "debian", "ubuntu", "alpine", "redhat", "rhel", "centos", "rocky", "almalinux",
    "alma", "amazon", "oracle", "suse", "opensuse", "opensuse.leap", "opensuse.tumbleweed",
    "sles", "cbl-mariner", "azurelinux", "photon", "wolfi", "chainguard", "arch",
    "gentoo", "fedora", "mariner", "os-pkgs", "apk", "dpkg", "deb", "rpm", "os",
})
_APP_PKG_TYPES = frozenset({
    "gomod", "gobinary", "go", "golang", "npm", "yarn", "pnpm", "node-pkg", "nodejs",
    "pip", "python-pkg", "poetry", "pipenv", "uv", "conda", "python", "dotnet-core",
    "nuget", "dotnet", "jar", "pom", "gradle", "java", "java-archive", "bundler",
    "gemspec", "ruby", "cargo", "rustbinary", "rust", "composer", "php", "hex",
    "elixir", "pub", "dart", "swift", "cocoapods", "conan", "cran", "lang-pkgs",
    "library", "app",
})
_UNFIXED_STATUSES = frozenset({"will_not_fix", "end_of_life", "affected", "under_investigation", "not_affected"})
_EMPTY_FIX_MARKERS = frozenset({"", "none", "n/a", "na", "-", "null", "unfixed", "no fix"})
_CVE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{1,95}$")
_IGNORE_RULE_ID_RE = re.compile(r"^ign-[0-9a-f]{8,32}$")
_IGNORE_SCOPES = frozenset({"cve", "image", "agent_unfixable"})
_MAX_CVE_IGNORE_RULES = 500
_CVE_IGNORES_LOCK = threading.Lock()


def _looks_like_app_path(path_val: str) -> bool:
    low = str(path_val or "").strip().lower()
    if not low:
        return False
    return any(
        marker in low
        for marker in (
            "node_modules", "package-lock.json", "yarn.lock", "pnpm-lock",
            "go.mod", "site-packages", "dist-packages", "requirements.txt",
            "poetry.lock", "pipfile", ".jar", ".war", ".dll", ".deps.json",
            "composer.lock", "gemfile.lock", "cargo.lock", "/app/", "/usr/local/bin/",
        )
    )


def classify_vulnerability_item(item: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize a single Trivy/Arcane vulnerability record and classify its fixability.

    Categories:
      - ``os_fixable``: OS package with a non-empty upstream ``fixedVersion`` (Copacetic can patch this).
      - ``app_fixable``: Application/language library CVE with a ``fixedVersion`` (requires upstream image update or local rebuild; Copacetic cannot patch compiled app binaries).
      - ``unfixed``: No upstream ``fixedVersion`` exists yet (waiting on distro/upstream).
    """
    if not isinstance(item, dict):
        return None
    cve_id = ""
    for key in ("vulnerabilityId", "vulnerabilityID", "VulnerabilityID", "cveId", "cve_id", "cve", "id"):
        val = str(item.get(key) or "").strip()
        if val:
            cve_id = val[:96]
            break
    raw_sev = str(item.get("severity") or item.get("Severity") or "").strip().lower()
    if raw_sev not in ("critical", "high", "medium", "low", "unknown"):
        return None
    if not cve_id:
        return None

    fixed_version = ""
    for key in ("fixedVersion", "FixedVersion", "fixed_version", "fixVersion", "fix_version"):
        val = str(item.get(key) or "").strip()
        if val and val.lower() not in _EMPTY_FIX_MARKERS:
            fixed_version = val[:128]
            break

    pkg_name = ""
    for key in ("pkgName", "PkgName", "packageName", "package_name", "pkg", "package"):
        val = str(item.get(key) or "").strip()
        if val:
            pkg_name = val[:128]
            break

    installed_version = ""
    for key in ("installedVersion", "InstalledVersion", "installed_version", "version"):
        val = str(item.get(key) or "").strip()
        if val:
            installed_version = val[:128]
            break

    pkg_type = ""
    for key in ("pkgType", "PkgType", "packageType", "package_type", "type", "class", "Class", "targetClass"):
        val = str(item.get(key) or "").strip().lower()
        if val:
            pkg_type = val[:48]
            break

    pkg_path = ""
    for key in ("pkgPath", "PkgPath", "pkg_path", "target", "Target"):
        val = str(item.get(key) or "").strip()
        if val:
            pkg_path = val[:200]
            break

    image = ""
    for key in ("imageName", "ImageName", "image_name", "imageRef", "image_ref", "image"):
        val = str(item.get(key) or "").strip()
        if val and not val.startswith("sha256:"):
            image = val[:192]
            break
    if not image:
        repo = str(item.get("repository") or item.get("repo") or "").strip()
        tag = str(item.get("tag") or "").strip()
        if repo:
            image = f"{repo}:{tag}" if tag else repo
    if not image:
        img_id = str(item.get("imageId") or item.get("image_id") or "").strip()
        if img_id:
            image = img_id[:64]

    status = str(item.get("status") or item.get("Status") or item.get("fixStatus") or "").strip().lower()
    title = str(item.get("title") or item.get("Title") or "").strip()[:160]

    is_app_pkg = (pkg_type in _APP_PKG_TYPES) or (pkg_type not in _OS_PKG_TYPES and _looks_like_app_path(pkg_path))
    is_os_pkg = (pkg_type in _OS_PKG_TYPES) or (not is_app_pkg)

    if not fixed_version or (status in _UNFIXED_STATUSES and not fixed_version):
        category = "unfixed"
        fixable = False
    elif is_app_pkg:
        category = "app_fixable"
        fixable = False
    else:
        category = "os_fixable"
        fixable = True

    return {
        "cve_id": cve_id,
        "severity": raw_sev,
        "pkg_name": pkg_name,
        "pkg_type": pkg_type,
        "installed_version": installed_version,
        "fixed_version": fixed_version,
        "image": image,
        "status": status,
        "title": title,
        "is_os_pkg": is_os_pkg,
        "fixable": fixable,
        "category": category,
    }


def extract_vulnerability_items(payload: Any) -> list[dict[str, Any]]:
    """Extract and classify individual vulnerability records from an Arcane/Trivy payload."""
    raw_items: list[dict[str, Any]] = []
    if isinstance(payload, list):
        raw_items = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict):
        top_list = _extract_list(payload, ("vulnerabilities", "items", "results", "findings", "records"))
        for entry in top_list:
            if not isinstance(entry, dict):
                continue
            # Support nested Trivy Results[].Vulnerabilities[] structure too
            nested = entry.get("vulnerabilities") or entry.get("Vulnerabilities")
            if isinstance(nested, list):
                parent_img = str(
                    entry.get("imageName") or entry.get("image") or entry.get("Target") or entry.get("target") or ""
                ).strip()
                parent_type = str(entry.get("Type") or entry.get("type") or entry.get("Class") or entry.get("class") or "").strip()
                for child in nested:
                    if isinstance(child, dict):
                        merged = dict(child)
                        if parent_img and not (merged.get("imageName") or merged.get("image") or merged.get("image_name")):
                            merged["imageName"] = parent_img
                        if parent_type and not (merged.get("pkgType") or merged.get("type") or merged.get("class")):
                            merged["pkgType"] = parent_type
                        raw_items.append(merged)
            else:
                raw_items.append(entry)

    classified: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for raw in raw_items:
        rec = classify_vulnerability_item(raw)
        if not rec:
            continue
        dedupe_key = (rec["cve_id"], rec["image"], rec["pkg_name"], rec["installed_version"])
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        classified.append(rec)
    return classified


def cve_ignores_path(config_path: Path | str | None = None) -> Path:
    """Return the root-only JSON file storing CVE acknowledge/ignore rules beside ``arcane.conf``."""
    base = Path(config_path) if config_path else DEFAULT_ARCANE_CONFIG_FILE
    return base.with_name("arcane-cve-ignores.json")


def _parse_iso_utc(raw: str | None) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _sanitize_ignore_rule(entry: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(entry, dict):
        return None
    rule_id = str(entry.get("id") or "").strip()
    if not _IGNORE_RULE_ID_RE.fullmatch(rule_id):
        return None
    scope = str(entry.get("scope") or "").strip().lower()
    if scope not in _IGNORE_SCOPES:
        return None
    agent_id = str(entry.get("agent_id") or "").strip()
    if agent_id != "*":
        try:
            agent_id = validate_agent_id(agent_id)
        except ArcaneConfigError:
            return None
    cve_id = str(entry.get("cve_id") or "").strip()
    if scope == "cve":
        if not cve_id or not _CVE_ID_RE.fullmatch(cve_id):
            return None
    else:
        cve_id = ""
    image = re.sub(r"[\r\n\t\x00]+", "", str(entry.get("image") or "")).strip()[:192]
    if scope == "image" and not image:
        return None
    agent_name = re.sub(r"[\r\n\t\x00]+", " ", str(entry.get("agent_name") or "")).strip()[:128]
    reason = re.sub(r"[\r\n\t\x00]+", " ", str(entry.get("reason") or "")).strip()[:240]
    created_at = str(entry.get("created_at") or _utc_now_iso()).strip()[:40]
    expires_at_raw = entry.get("expires_at")
    expires_at = str(expires_at_raw).strip()[:40] if expires_at_raw else None
    ack_fixed = re.sub(r"[\r\n\t\x00]+", "", str(entry.get("acknowledged_fixed_version") or "")).strip()[:128]
    ack_cat = str(entry.get("acknowledged_category") or "unknown").strip().lower()
    if ack_cat not in ("os_fixable", "app_fixable", "unfixed", "unknown"):
        ack_cat = "unknown"
    ack_upd = max(0, _parse_int(entry.get("acknowledged_updates_available"), 0))
    ack_hp = max(0, _parse_int(entry.get("acknowledged_high_plus_count"), 0))
    raw_ids = entry.get("acknowledged_cve_ids")
    ack_ids: list[str] = []
    if isinstance(raw_ids, list):
        seen_ids: set[str] = set()
        for cid in raw_ids[:200]:
            clean = str(cid or "").strip()
            if clean and _CVE_ID_RE.fullmatch(clean) and clean not in seen_ids:
                seen_ids.add(clean)
                ack_ids.append(clean)
    return {
        "id": rule_id,
        "scope": scope,
        "agent_id": agent_id,
        "agent_name": agent_name,
        "cve_id": cve_id,
        "image": image,
        "reason": reason,
        "created_at": created_at,
        "expires_at": expires_at,
        "acknowledged_fixed_version": ack_fixed,
        "acknowledged_category": ack_cat,
        "acknowledged_updates_available": ack_upd,
        "acknowledged_high_plus_count": ack_hp,
        "acknowledged_cve_ids": ack_ids,
    }


def load_cve_ignores(path: Path | str | None = None) -> list[dict[str, Any]]:
    """Load persisted CVE acknowledge/ignore rules from disk (returns [] if absent)."""
    ignores_file = Path(path) if path else cve_ignores_path()
    with _CVE_IGNORES_LOCK:
        if not ignores_file.exists():
            return []
        try:
            st = ignores_file.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return []
            if st.st_size > MAX_CONFIG_BYTES * 4:
                return []
            raw = json.loads(ignores_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
    entries = raw.get("rules") if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    cleaned: list[dict[str, Any]] = []
    for entry in entries:
        san = _sanitize_ignore_rule(entry)
        if san:
            cleaned.append(san)
    return cleaned[:_MAX_CVE_IGNORE_RULES]


def save_cve_ignores(path: Path | str, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Atomically write CVE ignore rules with mode 0600."""
    ignores_file = Path(path)
    cleaned: list[dict[str, Any]] = []
    for entry in (rules or [])[:_MAX_CVE_IGNORE_RULES]:
        san = _sanitize_ignore_rule(entry)
        if san:
            cleaned.append(san)
    payload = json.dumps({"version": 1, "rules": cleaned}, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    with _CVE_IGNORES_LOCK:
        ignores_file.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=f".{ignores_file.name}.", dir=ignores_file.parent)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = None
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, ignores_file)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
    invalidate_cache()
    return cleaned


def add_cve_ignore_rule(path: Path | str, payload: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate and add (or refresh) an auto-reopening CVE/image/agent ignore rule."""
    if not isinstance(payload, dict):
        raise ArcaneConfigError("Ignore rule payload must be a JSON object.")
    scope = str(payload.get("scope") or "agent_unfixable").strip().lower()
    if scope not in _IGNORE_SCOPES:
        raise ArcaneConfigError("Ignore scope must be cve, image, or agent_unfixable.")
    raw_agent = str(payload.get("agent_id") or "").strip()
    if raw_agent == "*":
        agent_id = "*"
    else:
        agent_id = validate_agent_id(raw_agent)
    cve_id = str(payload.get("cve_id") or "").strip()
    if scope == "cve":
        if not cve_id or not _CVE_ID_RE.fullmatch(cve_id):
            raise ArcaneConfigError("A valid CVE ID is required when ignoring a specific CVE.")
    else:
        cve_id = ""
    image = re.sub(r"[\r\n\t\x00]+", "", str(payload.get("image") or "")).strip()[:192]
    if scope == "image" and not image:
        raise ArcaneConfigError("An image reference is required when ignoring an image.")
    agent_name = re.sub(r"[\r\n\t\x00]+", " ", str(payload.get("agent_name") or agent_id)).strip()[:128]
    reason = re.sub(r"[\r\n\t\x00]+", " ", str(payload.get("reason") or "")).strip()[:240]
    if not reason:
        if scope == "cve":
            reason = "Acknowledged until fix or upstream image update arrives"
        elif scope == "image":
            reason = "Image CVEs acknowledged until fix or upstream image update arrives"
        else:
            reason = "Unfixable / upstream-only CVEs acknowledged until fix or update arrives"
    snooze_days = _parse_int(payload.get("snooze_days"), 0)
    if snooze_days < 0 or snooze_days > 365:
        raise ArcaneConfigError("snooze_days must be between 0 and 365.")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    expires_at = (
        (now + timedelta(days=snooze_days)).isoformat().replace("+00:00", "Z")
        if snooze_days > 0
        else None
    )
    ack_fixed = re.sub(r"[\r\n\t\x00]+", "", str(payload.get("acknowledged_fixed_version") or "")).strip()[:128]
    ack_cat = str(payload.get("acknowledged_category") or "unknown").strip().lower()
    if ack_cat not in ("os_fixable", "app_fixable", "unfixed", "unknown"):
        ack_cat = "unknown"
    ack_upd = max(0, _parse_int(payload.get("acknowledged_updates_available"), 0))
    ack_hp = max(0, _parse_int(payload.get("acknowledged_high_plus_count"), 0))
    raw_ids = payload.get("acknowledged_cve_ids")
    ack_ids = [
        str(x).strip()
        for x in (raw_ids if isinstance(raw_ids, list) else [])[:200]
        if str(x or "").strip() and _CVE_ID_RE.fullmatch(str(x).strip())
    ]

    existing = load_cve_ignores(path)
    match_key = (scope, agent_id, cve_id, image)
    matched_id = None
    filtered: list[dict[str, Any]] = []
    for r in existing:
        if (r["scope"], r["agent_id"], r["cve_id"], r["image"]) == match_key:
            matched_id = r["id"]
        else:
            filtered.append(r)

    new_rule = _sanitize_ignore_rule({
        "id": matched_id or f"ign-{secrets.token_hex(6)}",
        "scope": scope,
        "agent_id": agent_id,
        "agent_name": agent_name,
        "cve_id": cve_id,
        "image": image,
        "reason": reason,
        "created_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": expires_at,
        "acknowledged_fixed_version": ack_fixed,
        "acknowledged_category": ack_cat,
        "acknowledged_updates_available": ack_upd,
        "acknowledged_high_plus_count": ack_hp,
        "acknowledged_cve_ids": ack_ids,
    })
    assert new_rule is not None
    filtered.insert(0, new_rule)
    saved = save_cve_ignores(path, filtered)
    return new_rule, saved


def remove_cve_ignore_rule(path: Path | str, rule_id: str) -> tuple[bool, list[dict[str, Any]]]:
    """Delete a CVE ignore rule by ID."""
    rid = str(rule_id or "").strip()
    if not _IGNORE_RULE_ID_RE.fullmatch(rid):
        raise ArcaneConfigError("Invalid ignore rule ID.")
    existing = load_cve_ignores(path)
    remaining = [r for r in existing if r.get("id") != rid]
    removed = len(remaining) != len(existing)
    if removed:
        remaining = save_cve_ignores(path, remaining)
    return removed, remaining


def evaluate_agent_vulnerabilities(
    agent_id: str,
    raw_counts: dict[str, int],
    vuln_items: list[dict[str, Any]],
    *,
    updates_available: int = 0,
    rules: list[dict[str, Any]] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compute fixability breakdown and evaluate auto-reopening acknowledge/ignore rules for one agent.

    Auto-reopen triggers:
      1. A fix version appears (``fixed_version`` becomes non-empty) for a CVE acknowledged while unfixed.
      2. A new upstream image update is detected (``updates_available > acknowledged_updates_available``).
      3. A brand-new Critical/High CVE appears (or high+ count increases when item-level data is unavailable).
      4. The optional review/snooze period (``expires_at``) has elapsed.
    """
    now_dt = now or datetime.now(timezone.utc)
    raw_crit = max(0, int((raw_counts or {}).get("critical", 0)))
    raw_high = max(0, int((raw_counts or {}).get("high", 0)))
    matching_rules = [
        r for r in (rules or [])
        if isinstance(r, dict) and r.get("agent_id") in (agent_id, "*")
    ]

    hp_items = [
        dict(it) for it in (vuln_items or [])
        if isinstance(it, dict) and it.get("severity") in ("critical", "high")
    ]
    fixability_known = bool(vuln_items)

    def _rule_matches_item(rule: dict[str, Any], item: dict[str, Any]) -> bool:
        scope = rule.get("scope")
        if scope == "cve":
            if item["cve_id"] != rule.get("cve_id"):
                return False
            r_img = rule.get("image") or ""
            return not r_img or item.get("image") == r_img
        if scope == "image":
            return bool(rule.get("image")) and item.get("image") == rule.get("image")
        if scope == "agent_unfixable":
            return item.get("category") in ("app_fixable", "unfixed")
        return False

    # Evaluate every matching rule for reopen triggers
    evaluated_rules: list[dict[str, Any]] = []
    active_rules: list[dict[str, Any]] = []
    reopened_rules: list[dict[str, Any]] = []
    reopened_reasons: list[str] = []

    for rule in matching_rules:
        reasons: list[str] = []
        exp_dt = _parse_iso_utc(rule.get("expires_at"))
        if exp_dt is not None and now_dt >= exp_dt:
            reasons.append("Review period expired")

        ack_upd = int(rule.get("acknowledged_updates_available") or 0)
        if updates_available > ack_upd:
            reasons.append(f"New upstream image update available ({updates_available})")

        scope = rule.get("scope")
        if fixability_known:
            scoped_items = [it for it in hp_items if _rule_matches_item(rule, it)]
            if scope == "cve":
                ack_fixed = str(rule.get("acknowledged_fixed_version") or "").strip()
                ack_cat = str(rule.get("acknowledged_category") or "unknown").strip().lower()
                for it in scoped_items:
                    cur_fixed = str(it.get("fixed_version") or "").strip()
                    if not ack_fixed and cur_fixed:
                        reasons.append(f"Fix available for {it['cve_id']} ({cur_fixed})")
                        break
                    if ack_cat == "app_fixable" and it.get("category") == "os_fixable":
                        reasons.append(f"{it['cve_id']} is now patchable via OS update")
                        break
            elif scope in ("image", "agent_unfixable"):
                ack_ids = set(rule.get("acknowledged_cve_ids") or [])
                # Check if any matching image/agent item is now OS-fixable (for image scope) or newly introduced
                if scope == "image":
                    all_img_items = [it for it in hp_items if it.get("image") == rule.get("image")]
                    os_now = [it for it in all_img_items if it.get("category") == "os_fixable"]
                    if os_now:
                        reasons.append(f"OS fix now available on {rule.get('image')} ({os_now[0]['cve_id']})")
                    if ack_ids:
                        new_ids = [it["cve_id"] for it in all_img_items if it["cve_id"] not in ack_ids]
                        if new_ids:
                            reasons.append(f"New CVE detected on {rule.get('image')}: {new_ids[0]}")
                else:
                    if ack_ids:
                        new_ids = [it["cve_id"] for it in scoped_items if it["cve_id"] not in ack_ids]
                        if new_ids:
                            reasons.append(f"New unfixable CVE detected: {new_ids[0]}")
        else:
            # Summary-only fallback when Arcane doesn't return item-level /vulnerabilities/all
            if scope in ("agent_unfixable", "image"):
                ack_hp = int(rule.get("acknowledged_high_plus_count") or 0)
                cur_hp = raw_crit + raw_high
                if ack_hp > 0 and cur_hp > ack_hp:
                    reasons.append(f"CVE count increased ({ack_hp} → {cur_hp})")

        is_reopened = bool(reasons)
        reason_text = "; ".join(reasons)
        rule_view = dict(rule)
        rule_view["status"] = "reopened" if is_reopened else "active"
        rule_view["reopen_reason"] = reason_text
        evaluated_rules.append(rule_view)
        if is_reopened:
            reopened_rules.append(rule_view)
            if reason_text and reason_text not in reopened_reasons:
                reopened_reasons.append(reason_text)
        else:
            active_rules.append(rule_view)

    os_fix = {"critical": 0, "high": 0}
    app_fix = {"critical": 0, "high": 0}
    unfixed = {"critical": 0, "high": 0}
    active_counts = {"critical": 0, "high": 0}
    unfixable_unack = {"critical": 0, "high": 0}
    acknowledged_count = 0
    sample_items: list[dict[str, Any]] = []

    if fixability_known:
        enriched: list[dict[str, Any]] = []
        for it in hp_items:
            sev = it["severity"]
            cat = it["category"]
            if cat == "os_fixable":
                os_fix[sev] += 1
            elif cat == "app_fixable":
                app_fix[sev] += 1
            else:
                unfixed[sev] += 1

            matched_active = next((r for r in active_rules if _rule_matches_item(r, it)), None)
            matched_reopened = next((r for r in reopened_rules if _rule_matches_item(r, it)), None)
            is_ack = matched_active is not None
            is_reopened = (not is_ack) and (matched_reopened is not None)
            if is_ack:
                acknowledged_count += 1
            elif is_reopened or cat == "os_fixable":
                active_counts[sev] += 1
            else:
                unfixable_unack[sev] += 1

            enriched.append({
                "cve_id": it["cve_id"],
                "severity": sev,
                "pkg_name": it["pkg_name"],
                "pkg_type": it["pkg_type"],
                "installed_version": it["installed_version"],
                "fixed_version": it["fixed_version"],
                "image": it["image"],
                "category": cat,
                "acknowledged": is_ack,
                "reopened": is_reopened,
                "reopen_reason": matched_reopened["reopen_reason"] if is_reopened and matched_reopened else "",
                "rule_id": (matched_active or matched_reopened or {}).get("id", ""),
            })

        cat_rank = {"os_fixable": 0, "app_fixable": 1, "unfixed": 2}
        enriched.sort(key=lambda x: (
            0 if x["reopened"] else 1,
            1 if x["acknowledged"] else 0,
            cat_rank.get(x["category"], 3),
            0 if x["severity"] == "critical" else 1,
            x["cve_id"],
        ))
        sample_items = enriched[:40]
        actionable_total = active_counts["critical"] + active_counts["high"]
        unfixable_total = unfixable_unack["critical"] + unfixable_unack["high"]
        all_hp_cve_ids = sorted({it["cve_id"] for it in hp_items})[:200]
    else:
        # Summary-only fallback: if an active agent_unfixable rule covers this agent, mute counts until reopen trigger
        has_active_agent_ack = any(r.get("scope") == "agent_unfixable" for r in active_rules)
        if has_active_agent_ack and (raw_crit + raw_high) > 0:
            acknowledged_count = raw_crit + raw_high
            active_counts = {"critical": 0, "high": 0}
        else:
            active_counts = {"critical": raw_crit, "high": raw_high}
        actionable_total = active_counts["critical"] + active_counts["high"]
        unfixable_total = 0
        all_hp_cve_ids = []

    return {
        "active_cve_counts": active_counts,
        "cve_breakdown": {
            "fixability_known": fixability_known,
            "os_fixable": os_fix,
            "app_fixable": app_fix,
            "unfixed": unfixed,
            "actionable_total": actionable_total,
            "unfixable_total": unfixable_total,
            "acknowledged_count": acknowledged_count,
            "reopened_count": len(reopened_rules),
            "reopened_reasons": reopened_reasons[:5],
            "high_plus_cve_ids": all_hp_cve_ids,
            "sample_items": sample_items,
        },
        "agent_ignore_rules": evaluated_rules,
    }


def validate_compose_working_dir(raw: str | None) -> str | None:
    """Strictly validate a Docker Compose working directory path before remote execution."""
    text = str(raw or "").strip()
    if not text or text == "/" or "\n" in text or "\r" in text or "\x00" in text:
        return None
    if not COMPOSE_WORKING_DIR_RE.fullmatch(text):
        return None
    parts = [p for p in text.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        return None
    return "/" + "/".join(parts)


def _extract_image_names(img: dict[str, Any]) -> list[str]:
    """Return normalized non-dangling repository:tag names for a Docker image object."""
    names: list[str] = []
    seen: set[str] = set()
    for key in ("repoTags", "RepoTags", "repo_tags", "tags"):
        raw = img.get(key)
        if isinstance(raw, list):
            for item in raw:
                val = str(item or "").strip()
                if val and val != "<none>:<none>" and not val.startswith("<none>:") and val not in seen:
                    seen.add(val)
                    names.append(val)
    repo = str(img.get("repo") or img.get("repository") or "").strip()
    tag = str(img.get("tag") or "").strip()
    if repo and repo != "<none>":
        full = f"{repo}:{tag}" if tag and tag != "<none>" else repo
        if full not in seen:
            seen.add(full)
            names.append(full)
    for key in ("name", "image", "imageName", "image_name", "ref"):
        val = str(img.get(key) or "").strip()
        if val and val != "<none>:<none>" and not val.startswith("<none>:") and not val.startswith("sha256:") and val not in seen:
            seen.add(val)
            names.append(val)
    return names


def _image_valid_tags(img: dict[str, Any]) -> list[str]:
    """Return valid ``repository:tag`` references, excluding untagged/dangling ``<none>`` entries."""
    valid: list[str] = []
    seen: set[str] = set()
    for key in ("repoTags", "RepoTags", "repo_tags", "tags"):
        raw = img.get(key)
        if isinstance(raw, list):
            for item in raw:
                val = str(item or "").strip()
                if (
                    not val
                    or val in ("<none>", "<none>:<none>")
                    or val.startswith("<none>:")
                    or val.endswith(":<none>")
                    or ":" not in val
                ):
                    continue
                if val not in seen:
                    seen.add(val)
                    valid.append(val)
    repo = str(img.get("repo") or img.get("repository") or "").strip()
    tag = str(img.get("tag") or "").strip()
    if repo and repo != "<none>" and tag and tag != "<none>":
        full = f"{repo}:{tag}"
        if full not in seen:
            seen.add(full)
            valid.append(full)
    return valid


def _has_remote_registry_host(image_ref: str) -> bool:
    """Return True when image_ref specifies an explicit remote registry hostname (excluding localhost)."""
    ref = str(image_ref or "").strip()
    if "/" not in ref:
        return False
    first_seg = ref.split("/", 1)[0].strip().lower()
    if not first_seg or ("." not in first_seg and ":" not in first_seg):
        return False
    host_only = first_seg.split(":", 1)[0]
    return host_only not in {"localhost", "127.0.0.1", "::1"}


def _is_local_image(img: dict[str, Any]) -> bool:
    """Detect whether an Arcane/Docker image object represents a locally built image."""
    if not isinstance(img, dict):
        return False
    # Dangling/untagged layers (<none>:<none>, raw sha256 IDs) cannot be rebuilt with docker build
    names = _extract_image_names(img)
    if not names:
        return False
    has_local_tag = str(img.get("tag") or "").strip().lower() == "local" or any(
        ":" in name.rsplit("/", 1)[-1] and name.rsplit("/", 1)[-1].rsplit(":", 1)[-1].strip().lower() == "local"
        for name in names
    )
    if has_local_tag:
        return True
    for flag in ("isLocal", "is_local", "local", "builtLocally", "built_locally", "isCustom", "is_custom", "locallyBuilt"):
        if img.get(flag) is True:
            return True
    # Check RepoDigests before generic updateInfo errors: an image with a registry digest was pulled upstream
    has_digest_key = False
    for digest_key in ("repoDigests", "RepoDigests", "repo_digests"):
        if digest_key in img:
            has_digest_key = True
            raw_digests = img.get(digest_key)
            has_digest = isinstance(raw_digests, list) and any(str(d or "").strip() for d in raw_digests)
            if has_digest:
                return False
            break
    # Images pointing at an explicit remote registry (ghcr.io, lscr.io, registry.gitlab.com, etc.)
    # are upstream registry images unless explicitly tagged :local
    if not has_local_tag and all(_has_remote_registry_host(n) for n in names):
        return False
    for src_key in ("source", "origin", "buildSource", "updateStatus", "update_status"):
        src_val = str(img.get(src_key) or "").strip().lower()
        if src_val in {"local", "local-build", "local_build", "built-locally", "custom"}:
            return True
    # Arcane v3 attaches updateInfo with local-build markers when registry checks are skipped
    update_info = img.get("updateInfo") or img.get("update_info")
    if isinstance(update_info, dict):
        for ui_key in ("updateType", "update_type", "type", "status", "reason", "message", "error", "detail"):
            ui_val = str(update_info.get(ui_key) or "").strip().lower()
            if not ui_val:
                continue
            if ui_val in {"local", "local-build", "local_build", "built-locally", "built_locally"}:
                return True
            if "local build" in ui_val or "locally built" in ui_val or "built locally" in ui_val:
                return True
    # Docker leaves RepoDigests empty for locally built images that were never pulled/pushed
    if has_digest_key:
        return True
    # Fallback when Arcane omits repoDigests from list payloads: detect explicit :local tag
    if has_local_tag:
        return True
    return False


def _project_has_build_directive(project: dict[str, Any]) -> bool:
    """Detect whether an Arcane Compose project builds one or more local images."""
    if not isinstance(project, dict):
        return False
    for flag in ("hasBuild", "has_build", "buildable", "usesBuild", "uses_build", "hasLocalBuild"):
        if project.get(flag) is True:
            return True
    for text_key in ("composeContent", "compose_content", "compose", "composeYaml", "compose_yaml", "yaml", "content", "rawCompose"):
        raw = project.get(text_key)
        if isinstance(raw, str) and re.search(r"(?m)^\s+build\s*:", raw):
            return True
    services = project.get("services")
    if isinstance(services, dict):
        for svc in services.values():
            if isinstance(svc, dict) and (svc.get("build") or svc.get("buildContext") or svc.get("dockerfile")):
                return True
    elif isinstance(services, list):
        for svc in services:
            if isinstance(svc, dict) and (svc.get("build") or svc.get("buildContext") or svc.get("dockerfile")):
                return True
    return False


def _project_image_names(project: dict[str, Any]) -> set[str]:
    """Extract declared image names from an Arcane project object or Compose YAML."""
    found: set[str] = set()
    if not isinstance(project, dict):
        return found
    services = project.get("services")
    if isinstance(services, dict):
        for svc in services.values():
            if isinstance(svc, dict) and svc.get("image"):
                found.add(str(svc["image"]).strip())
    elif isinstance(services, list):
        for svc in services:
            if isinstance(svc, dict) and svc.get("image"):
                found.add(str(svc["image"]).strip())
    for text_key in ("composeContent", "compose_content", "compose", "composeYaml", "compose_yaml", "yaml", "content", "rawCompose"):
        raw = project.get(text_key)
        if isinstance(raw, str):
            for match in re.finditer(r"(?m)^\s+image\s*:\s*['\"]?([^'\"\s#]+)['\"]?", raw):
                found.add(match.group(1).strip())
    return {n for n in found if n}


def _match_image_name(candidate: str, target_names: set[str]) -> bool:
    """Compare Docker image references tolerating implicit :latest and library/ prefixes."""
    cand = str(candidate or "").strip()
    if not cand or not target_names:
        return False
    cand_norm = cand if ":" in cand.rsplit("/", 1)[-1] else f"{cand}:latest"
    cand_short = cand_norm.removeprefix("docker.io/library/").removeprefix("library/")
    for t in target_names:
        t_clean = str(t or "").strip()
        if not t_clean:
            continue
        t_norm = t_clean if ":" in t_clean.rsplit("/", 1)[-1] else f"{t_clean}:latest"
        t_short = t_norm.removeprefix("docker.io/library/").removeprefix("library/")
        if cand == t_clean or cand_norm == t_norm or cand_short == t_short:
            return True
    return False


def _extract_vuln_map_by_image(vuln_payload: Any) -> dict[str, dict[str, int]]:
    """Map image IDs and image names to normalized CVE severity counts."""
    by_key: dict[str, dict[str, int]] = {}
    for entry_key, entry in _iter_vuln_image_entries(vuln_payload):
        if not isinstance(entry, dict):
            continue
        sub = summarize_vulnerabilities(entry)
        counts = dict(sub["counts"])
        counts["total"] = int(sub["total"])
        keys = []
        if entry_key:
            keys.append(entry_key)
        for k in ("imageId", "image_id", "id", "imageName", "image_name", "image", "name", "repoTag", "ref"):
            v = str(entry.get(k) or "").strip()
            if v and v not in keys:
                keys.append(v)
        for k in keys:
            prev = by_key.get(k)
            if prev is None or counts["total"] > prev.get("total", 0):
                by_key[k] = counts
    return by_key


def _parse_ndjson_or_sse_response(raw: bytes, *, allow_stream: bool = False, log_fn=None) -> Any:
    """Parse standard JSON or streaming NDJSON/SSE responses returned by Arcane build/deploy endpoints."""
    text = raw.decode("utf-8", errors="replace")
    try:
        return json.loads(text)
    except json.JSONDecodeError as first_err:
        events: list[dict[str, Any]] = []
        logs: list[str] = []
        plain_lines: list[str] = []
        stream_error = ""
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(":") or line.startswith("event:"):
                continue
            if line.startswith("data:"):
                line = line[5:].strip()
                if not line or line == "[DONE]":
                    continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                plain_lines.append(line)
                continue
            if isinstance(obj, dict):
                events.append(obj)
                err_val = obj.get("error") or obj.get("errorDetail")
                if isinstance(err_val, dict):
                    err_val = err_val.get("message") or json.dumps(err_val)
                if err_val:
                    stream_error = str(err_val).strip()
                elif str(obj.get("status") or "").strip().lower() in {"error", "failed"}:
                    stream_error = str(obj.get("message") or obj.get("detail") or "Build stream reported an error.").strip()
                for msg_key in ("log", "stream", "message", "output", "line", "status"):
                    msg_val = obj.get(msg_key)
                    if isinstance(msg_val, str) and msg_val.strip():
                        clean_msg = msg_val.strip()
                        logs.append(clean_msg)
                        if callable(log_fn) and len(logs) <= 80:
                            log_fn(f"[Arcane build] {clean_msg[:220]}")
                        break
        if stream_error:
            raise ArcaneAPIError(stream_error, code="ARCANE_BUILD_FAILED") from first_err
        if events:
            return {"stream": True, "events": events, "logs": logs[-80:]}
        if allow_stream and plain_lines:
            if callable(log_fn):
                for line in plain_lines[-40:]:
                    log_fn(f"[Arcane build] {line[:220]}")
            return {"stream": True, "events": [], "logs": plain_lines[-80:]}
        raise first_err


def build_local_compose_rebuild_script(
    working_dirs: list[str],
    *,
    no_cache: bool = True,
    pull: bool = True,
) -> str:
    """Generate a safe, strictly quoted bash script to rebuild Docker Compose services with build: directives."""
    clean_dirs: list[str] = []
    seen: set[str] = set()
    for raw in working_dirs:
        wd = validate_compose_working_dir(raw)
        if wd and wd not in seen:
            seen.add(wd)
            clean_dirs.append(wd)
    if not clean_dirs:
        raise ArcaneConfigError("No valid Docker Compose project directories to rebuild.")

    build_flags = []
    if pull:
        build_flags.append("--pull")
    if no_cache:
        build_flags.append("--no-cache")
    flags_str = " ".join(build_flags)
    build_flag_part = f" {flags_str}" if flags_str else ""

    awk_extract_build_svcs = (
        'BEGIN{in_svc=0;svc_ind=-1;prop_ind=-1;cur=""} '
        '{line=$0; sub(/\\r$/,"",line); '
        'if(line~/^[ \\t]*$/ || line~/^[ \\t]*#/) next; '
        'match(line,/^[ \\t]*/); ind=RLENGTH; rest=substr(line,ind+1); '
        'if(ind==0){if(rest~/^services[ \\t]*:([ \\t]*(#.*)?)?$/){in_svc=1;svc_ind=-1;prop_ind=-1;cur=""}else{in_svc=0;cur=""} next} '
        'if(!in_svc) next; '
        'if(svc_ind==-1) svc_ind=ind; '
        'if(ind==svc_ind){prop_ind=-1; cur=""; '
        'if(rest~/^["\']?[A-Za-z0-9_.-]+["\']?[ \\t]*:([ \\t]*(#.*)?)?$/){'
        'cur=rest; sub(/[ \\t]*:.*$/,"",cur); gsub(/^["\']|["\']$/,"",cur)} next} '
        'if(ind>svc_ind && cur!=""){if(prop_ind==-1) prop_ind=ind; '
        'if(ind==prop_ind && rest~/^build[ \\t]*:([ \\t]|$|#)/ && !(cur in seen)){seen[cur]=1; print cur}}}'
    )

    lines = [
        "#!/usr/bin/env bash",
        "set -uo pipefail",
        'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"',
        "REBUILT_COUNT=0",
        "FAILED_COUNT=0",
        "BUILDABLE_DIRS=()",
        "BUILDABLE_FILES=()",
    ]
    # Pass 1: inspect Compose directories for build: directives BEFORE requiring docker compose
    for wd in clean_dirs:
        q_wd = shlex.quote(wd)
        lines.extend([
            f"WD={q_wd}",
            'if [ ! -d "$WD" ]; then',
            '  echo "[PorkMox Rebuild] SKIP: Directory not found: $WD"',
            "else",
            '  FOUND_CF=""',
            '  for cf in "$WD/compose.yaml" "$WD/compose.yml" "$WD/docker-compose.yaml" "$WD/docker-compose.yml"; do',
            '    if [ -f "$cf" ] && grep -Eq "^[[:space:]]+build[[:space:]]*:" "$cf"; then',
            '      FOUND_CF="$cf"',
            "      break",
            "    fi",
            "  done",
            '  if [ -n "$FOUND_CF" ]; then',
            '    BUILDABLE_DIRS+=("$WD")',
            '    BUILDABLE_FILES+=("$FOUND_CF")',
            "  else",
            '    echo "[PorkMox Rebuild] SKIP: No build: directive found in Compose files under $WD"',
            "  fi",
            "fi",
        ])

    lines.extend([
        'if [ "${#BUILDABLE_DIRS[@]}" -eq 0 ]; then',
        '  echo "[PorkMox Rebuild] Summary: rebuilt=0 failed=0"',
        "  exit 0",
        "fi",
        "COMPOSE_ARR=()",
        "if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then",
        "  COMPOSE_ARR=(docker compose)",
        "elif command -v docker-compose >/dev/null 2>&1; then",
        "  COMPOSE_ARR=(docker-compose)",
        "elif [ -x /usr/libexec/docker/cli-plugins/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/libexec/docker/cli-plugins/docker-compose)",
        "elif [ -x /usr/lib/docker/cli-plugins/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/lib/docker/cli-plugins/docker-compose)",
        "elif [ -x /usr/local/lib/docker/cli-plugins/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/local/lib/docker/cli-plugins/docker-compose)",
        "elif [ -x /root/.docker/cli-plugins/docker-compose ]; then",
        "  COMPOSE_ARR=(/root/.docker/cli-plugins/docker-compose)",
        'elif [ -n "${HOME:-}" ] && [ -x "${HOME}/.docker/cli-plugins/docker-compose" ]; then',
        '  COMPOSE_ARR=("${HOME}/.docker/cli-plugins/docker-compose")',
        "elif [ -x /usr/local/bin/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/local/bin/docker-compose)",
        "elif [ -x /usr/bin/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/bin/docker-compose)",
        "else",
        '  echo "[PorkMox Rebuild] ERROR: docker compose is not installed on this host (install with: apt-get install -y docker-compose-plugin)." >&2',
        "  exit 2",
        "fi",
        'for idx in "${!BUILDABLE_DIRS[@]}"; do',
        '  WD="${BUILDABLE_DIRS[$idx]}"',
        '  CF="${BUILDABLE_FILES[$idx]}"',
        "  BUILD_SVCS=()",
        "  while IFS= read -r svc; do",
        '    if [[ "$svc" =~ ^[A-Za-z0-9_.-]+$ ]]; then',
        '      BUILD_SVCS+=("$svc")',
        "    fi",
        f'  done < <(awk {shlex.quote(awk_extract_build_svcs)} "$CF")',
        '  if [ "${#BUILD_SVCS[@]}" -gt 0 ]; then',
        f'    echo "[PorkMox Rebuild] Rebuilding Compose service(s) (${{BUILD_SVCS[*]}}) in $WD ({flags_str or "default"})..."',
        f'    if "${{COMPOSE_ARR[@]}}" --project-directory "$WD" build{build_flag_part} "${{BUILD_SVCS[@]}}" && "${{COMPOSE_ARR[@]}}" --project-directory "$WD" up -d --no-deps "${{BUILD_SVCS[@]}}"; then',
        '      echo "[PorkMox Rebuild] OK: Rebuilt and restarted $WD"',
        "      REBUILT_COUNT=$((REBUILT_COUNT + 1))",
        "    else",
        '      echo "[PorkMox Rebuild] ERROR: Rebuild failed for $WD" >&2',
        "      FAILED_COUNT=$((FAILED_COUNT + 1))",
        "    fi",
        "  else",
        f'    echo "[PorkMox Rebuild] Rebuilding Compose project in $WD ({flags_str or "default"})..."',
        f'    if "${{COMPOSE_ARR[@]}}" --project-directory "$WD" build{build_flag_part} && "${{COMPOSE_ARR[@]}}" --project-directory "$WD" up -d; then',
        '      echo "[PorkMox Rebuild] OK: Rebuilt and restarted $WD"',
        "      REBUILT_COUNT=$((REBUILT_COUNT + 1))",
        "    else",
        '      echo "[PorkMox Rebuild] ERROR: Rebuild failed for $WD" >&2',
        "      FAILED_COUNT=$((FAILED_COUNT + 1))",
        "    fi",
        "  fi",
        "done",
        'echo "[PorkMox Rebuild] Summary: rebuilt=$REBUILT_COUNT failed=$FAILED_COUNT"',
        'if [ "$FAILED_COUNT" -gt 0 ]; then exit 1; fi',
        "exit 0",
    ])
    return "\n".join(lines) + "\n"


def build_local_compose_update_script(
    working_dirs: list[str],
    *,
    prune_after: bool = True,
) -> str:
    """Generate a safe, strictly quoted bash script to pull and recreate external Docker Compose stacks."""
    clean_dirs: list[str] = []
    seen: set[str] = set()
    for raw in working_dirs:
        wd = validate_compose_working_dir(raw)
        if wd and wd not in seen:
            seen.add(wd)
            clean_dirs.append(wd)
    if not clean_dirs:
        raise ArcaneConfigError("No valid Docker Compose project directories to update.")

    lines = [
        "#!/usr/bin/env bash",
        "set -uo pipefail",
        'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"',
        "UPDATED_DIRS=0",
        "UPDATED_CONTAINERS=0",
        "FAILED_COUNT=0",
        "VALID_DIRS=()",
    ]
    for wd in clean_dirs:
        q_wd = shlex.quote(wd)
        lines.extend([
            f"WD={q_wd}",
            'if [ ! -d "$WD" ]; then',
            '  echo "[PorkMox Update] MISSING: Directory not found: $WD"',
            "else",
            '  FOUND_CF=""',
            '  for cf in "$WD/compose.yaml" "$WD/compose.yml" "$WD/docker-compose.yaml" "$WD/docker-compose.yml"; do',
            '    if [ -f "$cf" ]; then FOUND_CF="$cf"; break; fi',
            "  done",
            '  if [ -n "$FOUND_CF" ]; then',
            '    VALID_DIRS+=("$WD")',
            "  else",
            '    echo "[PorkMox Update] SKIP: No Compose file found in $WD"',
            "  fi",
            "fi",
        ])

    lines.extend([
        'if [ "${#VALID_DIRS[@]}" -eq 0 ]; then',
        '  echo "[PorkMox Update] Summary: updated_dirs=0 updated_containers=0 failed=0"',
        "  exit 0",
        "fi",
        "COMPOSE_ARR=()",
        "if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then",
        "  COMPOSE_ARR=(docker compose)",
        "elif command -v docker-compose >/dev/null 2>&1; then",
        "  COMPOSE_ARR=(docker-compose)",
        "elif [ -x /usr/libexec/docker/cli-plugins/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/libexec/docker/cli-plugins/docker-compose)",
        "elif [ -x /usr/lib/docker/cli-plugins/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/lib/docker/cli-plugins/docker-compose)",
        "elif [ -x /usr/local/lib/docker/cli-plugins/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/local/lib/docker/cli-plugins/docker-compose)",
        "elif [ -x /root/.docker/cli-plugins/docker-compose ]; then",
        "  COMPOSE_ARR=(/root/.docker/cli-plugins/docker-compose)",
        'elif [ -n "${HOME:-}" ] && [ -x "${HOME}/.docker/cli-plugins/docker-compose" ]; then',
        '  COMPOSE_ARR=("${HOME}/.docker/cli-plugins/docker-compose")',
        "elif [ -x /usr/local/bin/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/local/bin/docker-compose)",
        "elif [ -x /usr/bin/docker-compose ]; then",
        "  COMPOSE_ARR=(/usr/bin/docker-compose)",
        "else",
        '  echo "[PorkMox Update] ERROR: docker compose is not installed on this host (install with: apt-get install -y docker-compose-plugin)." >&2',
        "  exit 2",
        "fi",
        "PULL_ARGS=(pull)",
        'if "${COMPOSE_ARR[@]}" pull --help 2>/dev/null | grep -Fq -- "--ignore-buildable"; then',
        "  PULL_ARGS=(pull --ignore-buildable)",
        "fi",
        "_snap_dir_images() {",
        '  local d="$1"',
        '  local cids',
        '  cids=$(docker ps -q --filter "label=com.docker.compose.project.working_dir=$d" 2>/dev/null || true)',
        '  if [ -n "$cids" ]; then',
        '    # shellcheck disable=SC2086',
        '    docker inspect --format "{{.Name}}={{.Image}}" $cids 2>/dev/null | sort',
        "  fi",
        "}",
        'for WD in "${VALID_DIRS[@]}"; do',
        '  echo "[PorkMox Update] Pulling latest images for Compose stack $WD..."',
        '  BEFORE_SNAP=$(_snap_dir_images "$WD")',
        '  if "${COMPOSE_ARR[@]}" --project-directory "$WD" "${PULL_ARGS[@]}" && "${COMPOSE_ARR[@]}" --project-directory "$WD" up -d; then',
        '    AFTER_SNAP=$(_snap_dir_images "$WD")',
        '    if [ "$BEFORE_SNAP" != "$AFTER_SNAP" ]; then',
        "      CHANGED_COUNT=0",
        "      while IFS= read -r line; do",
        '        [ -n "$line" ] || continue',
        '        if ! printf "%s\\n" "$BEFORE_SNAP" | grep -Fqx -- "$line"; then',
        "          CHANGED_COUNT=$((CHANGED_COUNT + 1))",
        "        fi",
        '      done <<< "$AFTER_SNAP"',
        '      if [ "$CHANGED_COUNT" -lt 1 ]; then CHANGED_COUNT=1; fi',
        '      echo "[PorkMox Update] UPDATED: $WD ($CHANGED_COUNT container(s))"',
        "      UPDATED_DIRS=$((UPDATED_DIRS + 1))",
        "      UPDATED_CONTAINERS=$((UPDATED_CONTAINERS + CHANGED_COUNT))",
        "    else",
        '      echo "[PorkMox Update] UP_TO_DATE: $WD"',
        "    fi",
        "  else",
        '    echo "[PorkMox Update] ERROR: Compose update failed for $WD" >&2',
        "    FAILED_COUNT=$((FAILED_COUNT + 1))",
        "  fi",
        "done",
    ])
    if prune_after:
        lines.extend([
            'if [ "$UPDATED_CONTAINERS" -gt 0 ] && command -v docker >/dev/null 2>&1; then',
            '  docker image prune -f >/dev/null 2>&1 || true',
            "fi",
        ])
    lines.extend([
        'echo "[PorkMox Update] Summary: updated_dirs=$UPDATED_DIRS updated_containers=$UPDATED_CONTAINERS failed=$FAILED_COUNT"',
        'if [ "$FAILED_COUNT" -gt 0 ] && [ "$UPDATED_DIRS" -eq 0 ]; then exit 1; fi',
        "exit 0",
    ])
    return "\n".join(lines) + "\n"


def _summarize_image_updates_matched(payload: Any) -> tuple[dict[str, Any], bool]:
    """Normalize image update summary/check/overview payloads and report whether a known shape matched."""
    avail_keys = (
        "updatesAvailable",
        "updates_available",
        "imagesWithUpdates",
        "images_with_updates",
        "hasUpdateCount",
        "has_update_count",
        "updatesCount",
        "updates_count",
        "updateCount",
        "update_count",
        "pendingUpdates",
        "pending_updates",
        "containersWithUpdates",
        "containers_with_updates",
        "outdatedCount",
        "outdated_count",
        "outdated",
        "available",
    )
    total_keys = (
        "totalImages",
        "total_images",
        "totalChecked",
        "total_checked",
        "imagesChecked",
        "images_checked",
        "checked",
        "total",
    )
    uptodate_keys = (
        "imagesUpToDate",
        "images_up_to_date",
        "upToDate",
        "up_to_date",
    )

    def _extract_from_dict(obj: dict[str, Any]) -> dict[str, Any] | None:
        candidates = [obj]
        for wrap in ("summary", "stats", "counts", "imageUpdates", "image_updates", "updates"):
            sub = obj.get(wrap)
            if isinstance(sub, dict):
                candidates.append(sub)
        for cand in candidates:
            for key in avail_keys:
                if key in cand and not isinstance(cand.get(key), (bool, dict, list)):
                    available = _parse_int(cand.get(key), 0)
                    total = 0
                    for tkey in total_keys:
                        if tkey in cand and not isinstance(cand.get(tkey), (bool, dict, list)):
                            total = _parse_int(cand.get(tkey), 0)
                            if total > 0:
                                break
                    if total == 0:
                        for ukey in uptodate_keys:
                            if ukey in cand and not isinstance(cand.get(ukey), (bool, dict, list)):
                                total = available + _parse_int(cand.get(ukey), 0)
                                break
                    return {"available": available, "total": max(total, available)}

        # Handle Arcane map response: {imageIdOrRef: {hasUpdate: true, ...}, ...}
        map_candidates = [obj]
        for wrap in ("results", "images", "checks", "items"):
            sub = obj.get(wrap)
            if isinstance(sub, dict):
                map_candidates.append(sub)
        for cand in map_candidates:
            dict_vals = [v for v in cand.values() if isinstance(v, dict)]
            if dict_vals and any(
                any(
                    k in v
                    for k in (
                        "hasUpdate",
                        "has_update",
                        "updateAvailable",
                        "update_available",
                        "outdated",
                        "currentDigest",
                        "latestDigest",
                    )
                )
                for v in dict_vals
            ):
                available = sum(
                    1
                    for v in dict_vals
                    if bool(
                        v.get("hasUpdate")
                        or v.get("has_update")
                        or v.get("updateAvailable")
                        or v.get("update_available")
                        or v.get("outdated")
                    )
                )
                return {"available": available, "total": len(dict_vals)}
        return None

    data = _extract_dict(payload)
    if data:
        found = _extract_from_dict(data)
        if found is not None:
            return found, True

    items = _extract_list(payload, ("images", "updates", "items", "results", "containers"))
    if items:
        available = sum(
            1
            for item in items
            if isinstance(item, dict)
            and bool(
                item.get("hasUpdate")
                or item.get("has_update")
                or item.get("updateAvailable")
                or item.get("update_available")
                or item.get("outdated")
            )
        )
        return {"available": available, "total": len(items)}, True
    return {"available": 0, "total": 0}, False


def summarize_image_updates(payload: Any) -> dict[str, Any]:
    """Normalize `/images/updates/summary`, `/images/updates/check`, and `/updater/overview` responses across Arcane v3.x shapes."""
    summary, _matched = _summarize_image_updates_matched(payload)
    return summary


def _split_image_ref(ref: str) -> tuple[str, str]:
    """Split a Docker image reference into (repository, tag), preserving registry ports."""
    clean = str(ref or "").strip()
    if "@" in clean:
        clean = clean.split("@", 1)[0].strip()
    if not clean:
        return "", ""
    last_slash = clean.rfind("/")
    last_colon = clean.rfind(":")
    if last_colon > last_slash:
        return clean[:last_colon].strip(), clean[last_colon + 1:].strip()
    return clean, "latest"


def _normalize_image_ref_for_match(ref: str) -> str:
    """Normalize an image ref for cross-matching images, containers, and compose files."""
    repo, tag = _split_image_ref(ref)
    if not repo:
        return ""
    low = repo.lower()
    for prefix in ("docker.io/library/", "registry-1.docker.io/library/", "docker.io/", "registry-1.docker.io/"):
        if low.startswith(prefix):
            low = low[len(prefix):]
            break
    clean_tag = (tag or "latest").strip()
    return f"{low}:{clean_tag}"


def _extract_outdated_images_from_payload(payload: Any) -> tuple[list[str], list[str]]:
    """Extract (outdated_refs, outdated_ids) from Arcane update-check or image-list payloads."""
    refs: list[str] = []
    ids: list[str] = []
    seen_refs: set[str] = set()
    seen_ids: set[str] = set()

    def _has_update_flag(obj: dict[str, Any]) -> bool:
        for flag_key in ("hasUpdate", "has_update", "updateAvailable", "update_available", "outdated"):
            if bool(obj.get(flag_key)):
                return True
        cur_d = str(obj.get("currentDigest") or obj.get("current_digest") or "").strip()
        lat_d = str(obj.get("latestDigest") or obj.get("latest_digest") or "").strip()
        if cur_d and lat_d and cur_d != lat_d:
            return True
        for nested_key in ("updateInfo", "update_info", "update", "updateStatus", "update_status"):
            sub = obj.get(nested_key)
            if isinstance(sub, dict):
                for flag_key in ("hasUpdate", "has_update", "updateAvailable", "update_available", "outdated"):
                    if bool(sub.get(flag_key)):
                        return True
                sub_cur = str(sub.get("currentDigest") or sub.get("current_digest") or "").strip()
                sub_lat = str(sub.get("latestDigest") or sub.get("latest_digest") or "").strip()
                if sub_cur and sub_lat and sub_cur != sub_lat:
                    return True
        return False

    def _add_ref(raw_ref: Any) -> None:
        ref = str(raw_ref or "").strip()
        if not ref or "<none>" in ref or ref.startswith("sha256:"):
            return
        if ref not in seen_refs:
            seen_refs.add(ref)
            refs.append(ref)

    def _add_id(raw_id: Any) -> None:
        iid = str(raw_id or "").strip()
        if not iid:
            return
        if iid not in seen_ids:
            seen_ids.add(iid)
            ids.append(iid)

    def _collect_item(obj: dict[str, Any], key_hint: str = "") -> None:
        if not _has_update_flag(obj):
            return
        found_ref = False
        for tags_key in ("repoTags", "RepoTags", "tags"):
            tag_vals = obj.get(tags_key)
            if isinstance(tag_vals, str):
                tag_vals = [tag_vals]
            if isinstance(tag_vals, list):
                for tv in tag_vals:
                    s = str(tv or "").strip()
                    if s and "<none>" not in s:
                        _add_ref(s)
                        found_ref = True
        for ref_key in ("imageRef", "image_ref", "ref", "imageName", "image_name", "image"):
            val = obj.get(ref_key)
            if isinstance(val, str) and val.strip() and "<none>" not in val:
                _add_ref(val.strip())
                found_ref = True
        repo = str(obj.get("repository") or obj.get("repo") or "").strip()
        tag = str(obj.get("tag") or obj.get("currentTag") or "").strip()
        if not repo:
            for nested_key in ("updateInfo", "update_info", "update"):
                sub = obj.get(nested_key)
                if isinstance(sub, dict):
                    sub_ref = str(sub.get("imageRef") or sub.get("image_ref") or sub.get("imageName") or "").strip()
                    if sub_ref and "<none>" not in sub_ref:
                        _add_ref(sub_ref)
                        found_ref = True
                    sub_repo = str(sub.get("repository") or sub.get("repo") or "").strip()
                    sub_tag = str(sub.get("tag") or sub.get("currentTag") or "").strip()
                    if sub_repo and "<none>" not in sub_repo:
                        repo, tag = sub_repo, sub_tag
                        break
        if repo and "<none>" not in repo:
            _add_ref(f"{repo}:{tag or 'latest'}" if ":" not in repo.rsplit("/", 1)[-1] else repo)
            found_ref = True
        if key_hint:
            kh = key_hint.strip()
            if kh.startswith("sha256:"):
                _add_id(kh)
            elif not found_ref and "<none>" not in kh and ("/" in kh or ":" in kh):
                _add_ref(kh)
        for id_key in ("id", "imageId", "image_id", "Id"):
            if obj.get(id_key):
                _add_id(obj.get(id_key))

    data = _extract_dict(payload)
    if data:
        map_candidates = [data]
        for wrap in ("results", "images", "checks", "items", "updates", "records", "pending", "pendingUpdates"):
            sub = data.get(wrap)
            if isinstance(sub, dict):
                map_candidates.append(sub)
        for cand in map_candidates:
            for k, v in cand.items():
                if isinstance(v, dict):
                    _collect_item(v, key_hint=str(k))

    items = _extract_list(payload, ("images", "updates", "items", "results", "checks", "records", "pending", "pendingUpdates", "containers"))
    for item in items:
        if isinstance(item, dict):
            _collect_item(item)

    return refs, ids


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

    def strip_common_prefix(value: str) -> str:
        for prefix in ("docker", "lxc", "pve", "vm"):
            if value.startswith(prefix) and len(value) - len(prefix) >= 3:
                return value[len(prefix):]
        return value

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
        agent_cores = {strip_common_prefix(an) for an in agent_norms if an}
        best_match = None
        best_score = 0
        for cand in candidates:
            cname = cand["name"]
            cnorm = norm(cname.split(".", 1)[0])
            if not cnorm:
                continue
            ccore = strip_common_prefix(cnorm)
            score = 0
            if cnorm in agent_norms:
                score = 100
            elif ccore in agent_cores and len(ccore) >= 4:
                score = 90
            elif any(cnorm in an or an in cnorm for an in agent_norms if len(an) >= 3 and len(cnorm) >= 3):
                score = 75
            else:
                best_ratio = 0.0
                for an in agent_norms:
                    if len(an) >= 4 and len(cnorm) >= 4:
                        best_ratio = max(best_ratio, difflib.SequenceMatcher(None, an, cnorm).ratio())
                for ac in agent_cores:
                    if len(ac) >= 4 and len(ccore) >= 4:
                        best_ratio = max(best_ratio, difflib.SequenceMatcher(None, ac, ccore).ratio())
                if best_ratio >= 0.80:
                    score = int(round(best_ratio * 88))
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


def _is_local_or_lan_host(host: str) -> bool:
    """Return True for private/loopback/link-local IPs or single-label/local LAN names."""
    clean = str(host or "").strip().strip("[]").lower()
    if not clean:
        return False
    if clean in {"localhost", "localhost.localdomain"} or "." not in clean or clean.endswith((".local", ".lan", ".internal", ".home", ".arpa")):
        return True
    try:
        ip = ipaddress.ip_address(clean)
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local)
    except ValueError:
        return False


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
        self._vuln_summary_suffix: str | None = None
        self._update_check_strategy: dict[str, Any] | None = None
        self._openapi_update_check: dict[str, Any] | None = None
        parsed = urlsplit(self.base_url)
        self._origin = (parsed.scheme.lower(), parsed.netloc.lower())
        if opener is not None:
            self._opener = opener
        else:
            ssl_ctx = ssl.create_default_context() if self.verify_tls else ssl._create_unverified_context()
            handlers: list[Any] = []
            if _is_local_or_lan_host(parsed.hostname or ""):
                handlers.append(ProxyHandler({}))
            handlers.extend([
                HTTPHandler(),
                HTTPSHandler(context=ssl_ctx),
                _SameOriginRedirectHandler(self._origin),
            ])
            self._opener = build_opener(*handlers)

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
        timeout: float | None = None,
        allow_stream: bool = False,
        log_fn=None,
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
            "Accept": (
                "application/json, application/x-ndjson, text/event-stream, text/plain"
                if allow_stream
                else "application/json"
            ),
            "X-API-Key": self.api_key,
            "User-Agent": "PorkMox-Updater/ArcaneClient",
        }
        encoded_body = None
        if upper in ("POST", "DELETE"):
            headers["X-Arcane-Update-Initiator"] = "porkmox"
            if initiator:
                headers["X-Arcane-Update-Initiator-User"] = re.sub(r"[\r\n]+", "", str(initiator))[:80]
            if job_unit:
                headers["X-Arcane-Update-Initiator-Job"] = re.sub(r"[\r\n]+", "", str(job_unit))[:128]
        if upper == "POST":
            headers["Content-Type"] = "application/json"
            encoded_body = json.dumps(body if body is not None else {}).encode("utf-8")

        req_timeout = max(2.0, min(900.0, float(timeout))) if timeout is not None else self.timeout
        max_bytes = MAX_BUILD_RESPONSE_BYTES if allow_stream else MAX_RESPONSE_BYTES
        req = Request(f"{self.base_url}{path}", data=encoded_body, headers=headers, method=upper)
        try:
            with self._opener.open(req, timeout=req_timeout) as resp:
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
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
                        if allow_stream:
                            parsed = _parse_ndjson_or_sse_response(raw, allow_stream=True, log_fn=log_fn)
                        else:
                            parsed = json.loads(raw.decode("utf-8"))
                    except ArcaneAPIError:
                        raise
                    except (UnicodeDecodeError, json.JSONDecodeError) as error:
                        raise ArcaneAPIError(
                            f"Arcane Manager returned non-JSON data at {self.base_url}{path}. "
                            "Verify the URL and port point to Arcane Manager.",
                            code="ARCANE_INVALID_JSON",
                        ) from error
        except HTTPError as error:
            detail = ""
            try:
                err_body = error.read(4096).decode("utf-8", errors="replace").strip()
                if err_body:
                    try:
                        err_json = json.loads(err_body)
                        if isinstance(err_json, dict):
                            raw_detail = (
                                err_json.get("error")
                                or err_json.get("message")
                                or err_json.get("detail")
                                or err_json.get("title")
                                or ""
                            )
                            if isinstance(raw_detail, dict):
                                raw_detail = raw_detail.get("message") or raw_detail.get("detail") or json.dumps(raw_detail)
                            detail = str(raw_detail or "").strip()
                            if not detail and isinstance(err_json.get("errors"), list) and err_json["errors"]:
                                first = err_json["errors"][0]
                                detail = str(first.get("message") if isinstance(first, dict) else first).strip()
                    except Exception:
                        if not err_body.lstrip().startswith("<"):
                            detail = err_body[:240]
            except Exception:
                detail = ""
            if error.code in (401, 403):
                msg = detail or "Arcane rejected the API key or required role permission."
                raise ArcaneAPIError(msg, status_code=error.code, code="ARCANE_AUTH_FAILED") from error
            if error.code in (502, 504):
                m_agent = re.match(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/", path)
                if m_agent:
                    aid_str = m_agent.group("agent")
                    kind = "Bad Gateway (HTTP 502)" if error.code == 502 else "Gateway Timeout (HTTP 504)"
                    detail_note = f" Details: {detail}" if detail else ""
                    raise ArcaneAPIError(
                        f"Arcane Manager lost its proxy/tunnel connection to agent {aid_str} ({kind} for {path}).{detail_note} "
                        "This commonly happens if arcane-agent or a network container restarted mid-operation, "
                        "or if a large update exceeded the proxy timeout. Check `docker logs arcane-agent` and Arcane Manager logs if it persists.",
                        status_code=error.code,
                        code="ARCANE_AGENT_GATEWAY_ERROR",
                    ) from error
            if error.code in (502, 504):
                m_agent = re.match(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/", path)
                if m_agent:
                    aid_str = m_agent.group("agent")
                    kind = "Bad Gateway (HTTP 502)" if error.code == 502 else "Gateway Timeout (HTTP 504)"
                    detail_note = f" Details: {detail}" if detail else ""
                    raise ArcaneAPIError(
                        f"Arcane Manager lost its proxy/tunnel connection to agent {aid_str} ({kind} for {path}).{detail_note} "
                        "This commonly happens if arcane-agent or a network container restarted mid-operation, "
                        "or if a large update exceeded the proxy timeout. Check `docker logs arcane-agent` and Arcane Manager logs if it persists.",
                        status_code=error.code,
                        code="ARCANE_AGENT_GATEWAY_ERROR",
                    ) from error
            if error.code == 503:
                m_agent = re.match(rf"^/api/{_AGENT_SEG}/(?P<agent>{_AGENT_ID})/", path)
                if m_agent:
                    aid_str = m_agent.group("agent")
                    raise ArcaneAPIError(
                        f"Arcane agent {aid_str} is currently unreachable or offline (HTTP 503 from Arcane Manager). "
                        "Verify that the arcane-agent container is running on that host, or remove stale duplicate agents in Arcane Manager.",
                        status_code=503,
                        code="ARCANE_AGENT_UNAVAILABLE",
                    ) from error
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
                local_host = socket.gethostname()
                raise ArcaneAPIError(
                    f"Could not reach Arcane Manager at {self.base_url} from PorkMox host '{local_host}' (port {parsed_url.port}: connection refused). "
                    f"Verify Arcane is running and port {parsed_url.port} is reachable from '{local_host}'.",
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

    def create_enrollment_token(
        self,
        name: str,
        *,
        manager_url: str = "",
        initiator: str = "porkmox",
        log_fn=None,
    ) -> dict[str, Any]:
        """Request a single-use Arcane agent enrollment token from Arcane Manager.

        Supports Arcane v3.x ``POST /api/enrollment-tokens`` (with Huma-strict minimal
        payloads), ``POST /api/agents`` + ``POST /api/agents/{id}/deployment`` snippet
        pairing, and legacy ``/api/environments`` fallback.
        """
        clean_name = validate_agent_name(name)
        log = log_fn or (lambda _msg: None)
        try:
            self.list_agents(force=False)
        except ArcaneAPIError:
            pass

        def _extract_token(obj: Any, depth: int = 0) -> str:
            if depth > 6 or obj is None:
                return ""
            if isinstance(obj, str):
                m = re.search(r"(arc_etkn_[A-Za-z0-9._:+/=-]{8,1000})", obj)
                if m:
                    return m.group(1)
                m_env = re.search(r"ARCANE_AGENT_TOKEN\s*[:=]\s*['\"]?([A-Za-z0-9][A-Za-z0-9._:+/=-]{7,1023})['\"]?", obj)
                if m_env:
                    return m_env.group(1)
                return ""
            if isinstance(obj, list):
                for item in obj:
                    found = _extract_token(item, depth + 1)
                    if found:
                        return found
                return ""
            if not isinstance(obj, dict):
                return ""
            for key in (
                "token", "enrollmentToken", "enrollment_token", "agentToken",
                "agent_token", "accessToken", "apiKey", "api_key", "secret",
            ):
                val = obj.get(key)
                if isinstance(val, str) and ENROLLMENT_TOKEN_RE.fullmatch(val.strip()):
                    return val.strip()
            for nested_key in (
                "data", "enrollment", "enrollmentToken", "agent", "environment",
                "deployment", "snippet", "snippets", "dockerCompose", "dockerRun",
                "compose", "command", "commands",
            ):
                if nested_key in obj:
                    found = _extract_token(obj[nested_key], depth + 1)
                    if found:
                        return found
            for val in obj.values():
                if isinstance(val, (dict, list, str)):
                    found = _extract_token(val, depth + 1)
                    if found:
                        return found
            return ""

        def _extract_agent_id(obj: Any) -> str:
            if not isinstance(obj, dict):
                return ""
            for cand in (
                obj.get("data") if isinstance(obj.get("data"), dict) else None,
                obj.get("agent") if isinstance(obj.get("agent"), dict) else None,
                obj.get("environment") if isinstance(obj.get("environment"), dict) else None,
                obj,
            ):
                if not isinstance(cand, dict):
                    continue
                for key in ("agentId", "agent_id", "environmentId", "environment_id", "id"):
                    val = cand.get(key)
                    if val is not None:
                        text = str(val).strip()
                        if AGENT_ID_RE.fullmatch(text):
                            return text
            return ""

        def _discover_openapi_enroll_paths() -> list[str]:
            try:
                spec = self.request("GET", "/api/openapi.json", use_cache=True)
            except ArcaneAPIError:
                return []
            if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
                return []
            hints: list[str] = []
            for p, ops in spec["paths"].items():
                if not isinstance(ops, dict):
                    continue
                low = str(p).lower()
                if any(k in low for k in ("enroll", "deploy", "pair", "agent", "token")):
                    for m in ("post", "get"):
                        if m in ops:
                            hints.append(f"{m.upper()} {p}")
            return hints[:12]

        attempt_errors: list[tuple[str, ArcaneAPIError]] = []
        token = ""
        created_agent_id = ""
        endpoint_used = ""

        # 1. Arcane v3.x dedicated enrollment-tokens endpoint (try Huma-strict minimal bodies)
        et_bodies: tuple[dict[str, Any], ...] = (
            {"name": clean_name, "maxUses": 1},
            {"name": clean_name},
            {},
        )
        for et_body in et_bodies:
            try:
                payload = self.request(
                    "POST",
                    "/api/enrollment-tokens",
                    et_body,
                    initiator=initiator,
                )
                token = _extract_token(payload)
                if not token:
                    tid = _extract_agent_id(payload)
                    if tid:
                        try:
                            secret_payload = self.request(
                                "GET",
                                f"/api/enrollment-tokens/{quote(tid, safe='')}/token",
                                use_cache=False,
                            )
                            token = _extract_token(secret_payload)
                        except ArcaneAPIError as err:
                            attempt_errors.append((f"GET /api/enrollment-tokens/{tid}/token", err))
                if token:
                    endpoint_used = "/api/enrollment-tokens"
                    log("[Arcane] Generated single-use enrollment token via /api/enrollment-tokens.")
                    break
            except ArcaneAPIError as error:
                attempt_errors.append(("POST /api/enrollment-tokens", error))
                if error.code == "ARCANE_AUTH_FAILED":
                    raise ArcaneAPIError(
                        "Arcane rejected creating an enrollment token (your API key needs 'enrollment-tokens:create', 'agents:create', or 'environments:pair' permission). "
                        "Add that permission in Arcane, OR paste a token from Arcane (Agents -> Add Agent) into the Manual Token field.",
                        status_code=error.status_code,
                        code="ARCANE_ENROLL_PERMISSION_DENIED",
                    ) from error
                if error.status_code in (404, 405):
                    break
                if error.status_code in (400, 422):
                    continue
                raise

        # 2. Arcane v3.x agent creation + deployment snippet pairing:
        #    POST /api/agents -> POST /api/agents/{id}/deployment (or /pair, /token)
        if not token:
            primary_prefix = self._resource_prefix or "agents"
            prefixes = [primary_prefix]
            if primary_prefix != "agents":
                prefixes.append("agents")
            for pref in prefixes:
                create_path = f"/api/{pref}"
                agent_bodies: tuple[dict[str, Any], ...] = (
                    {"name": clean_name, "isEdge": True, "enabled": True},
                    {"name": clean_name, "enabled": True},
                    {"name": clean_name},
                )
                for agent_body in agent_bodies:
                    try:
                        payload = self.request("POST", create_path, agent_body, initiator=initiator)
                        token = _extract_token(payload)
                        created_agent_id = _extract_agent_id(payload) or created_agent_id
                        if token:
                            endpoint_used = create_path
                            log(f"[Arcane] Created agent & enrollment token via {create_path}.")
                            break
                        if created_agent_id:
                            log(f"[Arcane] Registered agent '{clean_name}' (ID: {created_agent_id}); requesting deployment pairing token...")
                            for pair_suffix in ("deployment", "pair", "enrollment-token", "token"):
                                pair_path = f"/api/{pref}/{quote(created_agent_id, safe='')}/{pair_suffix}"
                                for pair_body in ({}, {"managerUrl": manager_url} if manager_url else {}):
                                    try:
                                        pair_payload = self.request("POST", pair_path, pair_body, initiator=initiator)
                                        token = _extract_token(pair_payload)
                                        if token:
                                            endpoint_used = pair_path
                                            log(f"[Arcane] Generated pairing token via {pair_path}.")
                                            break
                                    except ArcaneAPIError as pair_err:
                                        attempt_errors.append((f"POST {pair_path}", pair_err))
                                        if pair_err.code == "ARCANE_AUTH_FAILED":
                                            raise ArcaneAPIError(
                                                "Arcane created the agent record, but rejected generating its deployment token "
                                                "(your API key needs 'environments:pair' or 'agents:create' permission). "
                                                "Copy the pairing token from Arcane UI (Agents -> Add Agent) into the Manual Token field.",
                                                status_code=pair_err.status_code,
                                                code="ARCANE_ENROLL_PERMISSION_DENIED",
                                            ) from pair_err
                                        if pair_err.status_code in (404, 405):
                                            break
                                        if pair_err.status_code in (400, 422):
                                            continue
                                        break
                                if token:
                                    break
                            break
                    except ArcaneAPIError as error:
                        attempt_errors.append((f"POST {create_path}", error))
                        if error.code == "ARCANE_AUTH_FAILED":
                            raise ArcaneAPIError(
                                "Arcane rejected creating a new agent (your API key needs 'agents:create', 'enrollment-tokens:create', or 'environments:pair' permission). "
                                "Add that permission in Arcane, OR paste a token from Arcane (Agents -> Add Agent) into the Manual Token field.",
                                status_code=error.status_code,
                                code="ARCANE_ENROLL_PERMISSION_DENIED",
                            ) from error
                        if error.status_code in (404, 405):
                            break
                        if error.status_code in (400, 422):
                            continue
                        raise
                if token:
                    break

        if not token:
            # Prefer non-404 errors (like Huma 400/422 validation messages) over generic 404s
            best_err = next((e for _, e in attempt_errors if e.status_code not in (404, 405)), None)
            if best_err is None and attempt_errors:
                best_err = attempt_errors[0][1]
            best_path = next((p for p, e in attempt_errors if e is best_err), "") if best_err else ""
            detail_parts: list[str] = []
            if best_err is not None:
                detail_parts.append(f"{best_path}: {best_err}" if best_path else str(best_err))
            openapi_hints = _discover_openapi_enroll_paths()
            if openapi_hints:
                log(f"[Arcane] OpenAPI enrollment-related endpoints: {', '.join(openapi_hints)}")
                detail_parts.append(f"Available API paths: {', '.join(openapi_hints[:5])}")
            detail = f" ({'; '.join(detail_parts)})" if detail_parts else ""
            raise ArcaneAPIError(
                f"Arcane Manager did not return an enrollment token automatically{detail}. "
                "Create one in Arcane UI (Agents -> Add Agent) and paste it into the Manual Token field.",
                status_code=getattr(best_err, "status_code", None),
                code="ARCANE_ENROLL_TOKEN_UNAVAILABLE",
            )

        return {
            "token": token,
            "agent_id": created_agent_id,
            "agent_name": clean_name,
            "endpoint": endpoint_used,
            "manager_url": manager_url or self.base_url,
        }

    def delete_offline_agent(
        self,
        agent_id: str,
        *,
        allow_online: bool = False,
        config_path: Path | str | None = None,
        initiator: str = "porkmox",
    ) -> dict[str, Any]:
        """Remove a remote agent from Arcane Manager and clean up PorkMox mappings.

        Refuses to delete the local Arcane Manager agent (``0``). By default also
        refuses to delete an agent that is currently online unless ``allow_online=True``
        is explicitly supplied after user confirmation.
        """
        aid = validate_agent_id(agent_id)
        if aid == "0":
            raise ArcaneAPIError(
                "The local Arcane Manager agent (0) cannot be removed.",
                status_code=400,
                code="ARCANE_LOCAL_AGENT_PROTECTED",
            )

        agents = self.list_agents(force=True)
        matched = next(
            (item for item in agents if isinstance(item, dict) and str(item.get("id") or "").strip() == aid),
            None,
        )
        agent_name = str((matched or {}).get("name") or (matched or {}).get("hostname") or aid)

        if matched is not None and not allow_online:
            raw_status = str(matched.get("status") or ("online" if matched.get("online") else "offline")).strip().lower()
            if raw_status in {"online", "connected", "healthy", "up", "active"}:
                # Confirm whether the agent is genuinely reachable before refusing
                still_reachable = True
                try:
                    self.request("GET", self._agent_path(aid, "system/health"), use_cache=False)
                except ArcaneAPIError as probe_err:
                    if probe_err.code == "ARCANE_AGENT_UNAVAILABLE" or probe_err.status_code == 503:
                        still_reachable = False
                    elif probe_err.status_code in (404, 405):
                        try:
                            self.request("GET", self._agent_path(aid, "images"), use_cache=False)
                        except ArcaneAPIError as img_err:
                            if img_err.code == "ARCANE_AGENT_UNAVAILABLE" or img_err.status_code == 503:
                                still_reachable = False
                if still_reachable:
                    raise ArcaneAPIError(
                        f"Refused to remove agent '{agent_name}' ({aid}) because it is currently online. "
                        "Pass allow_online=true after confirming or stop the arcane-agent container first.",
                        status_code=409,
                        code="ARCANE_AGENT_ONLINE",
                    )

        removed_from_arcane = False
        if matched is not None:
            prefixes = [self._resource_prefix]
            other = "environments" if self._resource_prefix == "agents" else "agents"
            prefixes.append(other)
            last_err: ArcaneAPIError | None = None
            for prefix in prefixes:
                del_path = f"/api/{prefix}/{aid}"
                try:
                    self.request("DELETE", del_path, initiator=initiator)
                    removed_from_arcane = True
                    last_err = None
                    break
                except ArcaneAPIError as error:
                    last_err = error
                    if error.code == "ARCANE_AUTH_FAILED":
                        raise ArcaneAPIError(
                            f"{error} Ensure your Arcane API key includes the 'agents:delete' permission.",
                            status_code=error.status_code,
                            code="ARCANE_AUTH_FAILED",
                        ) from error
                    if error.status_code in (404, 405):
                        continue
                    raise
            if not removed_from_arcane and last_err is not None and last_err.status_code != 404:
                raise last_err

        removed_mappings: list[str] = []
        if config_path is not None:
            conf_path = Path(config_path)
            if conf_path.exists():
                cfg = load_config(conf_path)
                mappings = dict(cfg.get("mappings") or {})
                target_options = dict(cfg.get("target_options") or {})
                remaining_entries: list[dict[str, Any]] = []
                for tid, mapped_aid in sorted(mappings.items()):
                    if str(mapped_aid).strip() == aid:
                        removed_mappings.append(tid)
                        continue
                    opts = dict(target_options.get(tid) or {})
                    entry: dict[str, Any] = {"target_id": tid, "agent_id": mapped_aid}
                    if "update_with_guest" in opts:
                        entry["update_with_guest"] = bool(opts["update_with_guest"])
                    if "project_backup" in opts:
                        entry["project_backup"] = bool(opts["project_backup"])
                    if opts.get("agent_name"):
                        entry["agent_name"] = str(opts["agent_name"])
                    remaining_entries.append(entry)
                if removed_mappings:
                    save_config(conf_path, {"mappings": remaining_entries})

        invalidate_cache()
        parts: list[str] = []
        if removed_from_arcane:
            parts.append(f"Removed Arcane agent '{agent_name}' ({aid}) from Arcane Manager")
        else:
            parts.append(f"Agent '{agent_name}' ({aid}) was already absent from Arcane Manager")
        if removed_mappings:
            parts.append(f"cleaned up {len(removed_mappings)} PorkMox mapping(s)")
        return {
            "ok": True,
            "agent_id": aid,
            "agent_name": agent_name,
            "removed_from_arcane": removed_from_arcane,
            "removed_mappings": removed_mappings,
            "message": "; ".join(parts) + ".",
        }

    def _raise_if_agent_unavailable(self, aid: str, error: ArcaneAPIError) -> None:
        if error.status_code == 503:
            raise ArcaneAPIError(
                f"Arcane agent {aid} is currently unreachable or offline (HTTP 503 from Arcane Manager). "
                "Verify that the arcane-agent container and Docker daemon are running on that host.",
                status_code=503,
                code="ARCANE_AGENT_UNAVAILABLE",
            ) from error

    def _inspect_openapi_update_check(self) -> dict[str, Any]:
        """Inspect cached ``/api/openapi.json`` (if exposed) for image update check contracts."""
        if self._openapi_update_check is not None:
            return self._openapi_update_check
        info: dict[str, Any] = {
            "query_actions": [],
            "body_actions": [],
            "body_props": [],
            "bulk_suffixes": [],
            "summary": "",
        }
        try:
            spec = self.request("GET", "/api/openapi.json", use_cache=True)
        except ArcaneAPIError:
            self._openapi_update_check = info
            return info
        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            self._openapi_update_check = info
            return info

        components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
        schemas = components.get("schemas") if isinstance(components.get("schemas"), dict) else {}

        def _resolve(node: Any, depth: int = 0) -> dict[str, Any]:
            if depth > 6 or not isinstance(node, dict):
                return {}
            out: dict[str, Any] = {}
            ref = node.get("$ref")
            if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
                target = schemas.get(ref.split("/")[-1])
                if isinstance(target, dict):
                    out.update(_resolve(target, depth + 1))
            for k, v in node.items():
                if k != "$ref":
                    out[k] = v
            merged_props: dict[str, Any] = {}
            if isinstance(out.get("properties"), dict):
                merged_props.update(out["properties"])
            for combiner in ("allOf", "oneOf", "anyOf"):
                items = out.get(combiner)
                if isinstance(items, list):
                    for item in items:
                        sub = _resolve(item, depth + 1)
                        if isinstance(sub.get("properties"), dict):
                            merged_props.update(sub["properties"])
            if merged_props:
                out["properties"] = merged_props
            return out

        def _extract_action_vals(schema_node: Any) -> list[str]:
            resolved = _resolve(schema_node)
            vals: list[str] = []

            def _add(raw: Any) -> None:
                text = str(raw or "").strip()
                if text and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", text) and text not in vals:
                    vals.append(text)

            for raw in resolved.get("enum") or []:
                _add(raw)
            if resolved.get("const") is not None:
                _add(resolved.get("const"))
            for combiner in ("oneOf", "anyOf"):
                items = resolved.get(combiner)
                if isinstance(items, list):
                    for item in items:
                        for v in _extract_action_vals(item):
                            _add(v)
            for ex in resolved.get("examples") or []:
                _add(ex)
            if resolved.get("default") is not None:
                _add(resolved.get("default"))
            return vals

        summary_parts: list[str] = []
        for raw_path, ops in spec["paths"].items():
            if not isinstance(ops, dict):
                continue
            path_str = str(raw_path)
            low = path_str.lower()
            if not any(tok in low for tok in ("updates/check", "image-updates/check", "updater/check")):
                continue
            post_op = ops.get("post")
            if not isinstance(post_op, dict):
                continue
            m_suffix = re.match(r"^/api/(?:agents|environments)/\{[^}]+\}/(.+)$", path_str)
            if m_suffix:
                suffix = m_suffix.group(1)
                if "{" not in suffix and suffix not in info["bulk_suffixes"]:
                    info["bulk_suffixes"].append(suffix)
            op_notes: list[str] = []
            for param in post_op.get("parameters") or []:
                if not isinstance(param, dict):
                    continue
                if param.get("in") == "query" and str(param.get("name") or "").lower() == "action":
                    q_vals = _extract_action_vals(param.get("schema") or {})
                    for v in q_vals:
                        if v not in info["query_actions"]:
                            info["query_actions"].append(v)
                    op_notes.append(f"query action={q_vals}" if q_vals else "query action")
            req_body = post_op.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content")
                if isinstance(content, dict):
                    app_json = content.get("application/json") or next(iter(content.values()), None)
                    if isinstance(app_json, dict) and isinstance(app_json.get("schema"), dict):
                        body_schema = _resolve(app_json["schema"])
                        props = body_schema.get("properties")
                        if isinstance(props, dict):
                            for prop_name, prop_schema in props.items():
                                pname = str(prop_name)
                                if pname not in info["body_props"]:
                                    info["body_props"].append(pname)
                                if pname.lower() == "action":
                                    b_vals = _extract_action_vals(prop_schema)
                                    for v in b_vals:
                                        if v not in info["body_actions"]:
                                            info["body_actions"].append(v)
                            op_notes.append(f"body props={sorted(str(k) for k in props.keys())[:8]}")
                            if info["body_actions"]:
                                op_notes.append(f"body action={info['body_actions']}")
            note_str = f" ({'; '.join(op_notes)})" if op_notes else ""
            summary_parts.append(f"POST {path_str}{note_str}")

        info["summary"] = "; ".join(summary_parts[:4])
        self._openapi_update_check = info
        return info

    def check_agent_updates(
        self,
        agent_id: str,
        *,
        initiator: str = "porkmox",
        job_unit: str = "",
        log_fn=None,
    ) -> dict[str, Any]:
        """Trigger an image update check across all images on an Arcane agent.

        Supports Arcane v3.3+ action-based ``POST /images/updates/check`` (both
        JSON body ``{"action": ...}`` and query ``?action=...`` discovered from
        ``/api/openapi.json`` or probed automatically), v3.0–v3.2 ``check-all``
        / ``check-batch`` / per-image ``check`` endpoints, and legacy
        ``image-updates/check*`` routes. Caches the winning strategy across
        agents and converts HTTP 503 into ``ARCANE_AGENT_UNAVAILABLE``.
        """
        aid = validate_agent_id(agent_id)
        log = log_fn or (lambda _msg: None)
        try:
            self.list_agents(force=False)
        except ArcaneAPIError:
            pass

        checked_ok = False
        last_error: ArcaneAPIError | None = None
        last_check_payload: Any = None

        def _try_post(suffix: str, body: dict[str, Any]) -> tuple[bool, Any, ArcaneAPIError | None]:
            path = self._agent_path(aid, suffix)
            if not is_allowed_request("POST", path):
                return False, None, None
            try:
                res = self.request(
                    "POST",
                    path,
                    body,
                    initiator=initiator,
                    job_unit=job_unit,
                )
                return True, res, None
            except ArcaneAPIError as error:
                if error.code == "ARCANE_AUTH_FAILED":
                    raise
                self._raise_if_agent_unavailable(aid, error)
                if error.status_code in (400, 404, 405, 422):
                    return False, None, error
                raise

        def _list_agent_image_entries() -> tuple[list[str], list[str], list[tuple[str, str]]]:
            try:
                images_payload = self.request("GET", self._agent_path(aid, "images"), use_cache=False)
            except ArcaneAPIError as error:
                if error.code == "ARCANE_AUTH_FAILED":
                    raise
                self._raise_if_agent_unavailable(aid, error)
                raise
            images = _extract_list(images_payload, ("images", "items"))
            refs: list[str] = []
            seen_refs: set[str] = set()
            image_ids: list[str] = []
            seen_ids: set[str] = set()
            entries: list[tuple[str, str]] = []
            for img in images:
                if not isinstance(img, dict):
                    continue
                img_id = str(img.get("id") or img.get("imageId") or img.get("Id") or "").strip()
                if img_id and img_id not in seen_ids:
                    seen_ids.add(img_id)
                    image_ids.append(img_id)
                repo_tags = img.get("repoTags") or img.get("RepoTags") or img.get("tags") or []
                if isinstance(repo_tags, str):
                    repo_tags = [repo_tags]
                img_refs: list[str] = []
                for tag in repo_tags:
                    ref = str(tag or "").strip()
                    if not ref or "<none>" in ref or ref in seen_refs:
                        continue
                    seen_refs.add(ref)
                    refs.append(ref)
                    img_refs.append(ref)
                if not repo_tags:
                    repo = str(img.get("repository") or img.get("repo") or "").strip()
                    tag = str(img.get("tag") or "").strip()
                    if repo and tag and "<none>" not in repo and "<none>" not in tag:
                        ref = f"{repo}:{tag}"
                        if ref not in seen_refs:
                            seen_refs.add(ref)
                            refs.append(ref)
                            img_refs.append(ref)
                if img_refs:
                    for ref in img_refs:
                        entries.append((ref, img_id))
                elif img_id:
                    entries.append(("", img_id))
            return refs, image_ids, entries

        def _format_strategy_label(suffix: str, body: dict[str, Any]) -> str:
            action = body.get("action") if isinstance(body, dict) else None
            return f"{suffix} [action={action}]" if action else suffix

        def _run_per_image_mode(
            mode: dict[str, Any],
            entries: list[tuple[str, str]],
        ) -> tuple[int, int, ArcaneAPIError | None, Any]:
            checked_count = 0
            attempted = 0
            first_err: ArcaneAPIError | None = None
            last_res: Any = None
            kind = mode["per_kind"]
            suffix_base = mode.get("suffix", "images/updates/check")
            action_val = mode.get("action")
            field_name = mode.get("field", "imageRef")
            for ref, img_id in entries[:60]:
                target_val = img_id if kind in ("path_id", "body_id") else ref
                if not target_val:
                    continue
                attempted += 1
                if kind == "path_id":
                    suffix = f"{suffix_base}/{quote(img_id, safe='')}"
                    body: dict[str, Any] = {}
                else:
                    suffix = suffix_base
                    body = {field_name: target_val}
                    if action_val:
                        body["action"] = action_val
                ok, res, err = _try_post(suffix, body)
                if ok:
                    checked_count += 1
                    last_res = res
                elif err is not None:
                    if first_err is None:
                        first_err = err
                    # If the very first probe fails with invalid action/404/405, abort immediately
                    # so we don't spam dozens of identical errors per agent.
                    if checked_count == 0 and err.status_code in (400, 404, 405, 422):
                        break
                    label = ref or img_id
                    log(f"[Arcane] Skipped image check for {label}: {err}")
            return checked_count, attempted, first_err, last_res

        # 0. Fast path: reuse cached winning strategy across multi-agent runs
        cached_entries: tuple[list[str], list[str], list[tuple[str, str]]] | None = None
        if self._update_check_strategy is not None:
            strat = self._update_check_strategy
            if strat["kind"] == "bulk":
                ok, res, err = _try_post(strat["suffix"], dict(strat["body"]))
                if ok:
                    checked_ok = True
                    last_check_payload = res
                    log(
                        f"[Arcane] Triggered bulk image update check "
                        f"({_format_strategy_label(strat['suffix'], strat['body'])}) on agent {aid}."
                    )
                else:
                    last_error = err or last_error
                    self._update_check_strategy = None
            elif strat["kind"] == "batch":
                cached_entries = _list_agent_image_entries()
                refs, image_ids, _entries = cached_entries
                values = image_ids[:100] if strat["list_key"] in ("imageIds", "ids") else refs[:100]
                if not values:
                    checked_ok = True
                    log(f"[Arcane] No tagged images found on agent {aid}; nothing to check.")
                else:
                    body = dict(strat.get("extra_body") or {})
                    body[strat["list_key"]] = values
                    ok, res, err = _try_post(strat["suffix"], body)
                    if ok:
                        checked_ok = True
                        last_check_payload = res
                        log(f"[Arcane] Checked {len(values)} image(s) via {_format_strategy_label(strat['suffix'], body)} on agent {aid}.")
                    else:
                        last_error = err or last_error
                        self._update_check_strategy = None
            elif strat["kind"] == "per_image":
                cached_entries = _list_agent_image_entries()
                _refs, _ids, entries = cached_entries
                if not entries:
                    checked_ok = True
                    log(f"[Arcane] No tagged images found on agent {aid}; nothing to check.")
                else:
                    count, attempted, err, res = _run_per_image_mode(strat, entries)
                    if count > 0:
                        checked_ok = True
                        last_check_payload = res
                        log(f"[Arcane] Checked {count}/{attempted} image(s) on agent {aid}.")
                    else:
                        last_error = err or last_error
                        self._update_check_strategy = None

        openapi = self._inspect_openapi_update_check() if not checked_ok else {}

        # 1. Bulk check discovery (OpenAPI-guided first, then standard Arcane v3.x & legacy routes)
        if not checked_ok:
            bulk_candidates: list[tuple[str, dict[str, Any]]] = []
            seen_bulk: set[tuple[str, str]] = set()

            def _add_bulk(suffix: str, body: dict[str, Any]) -> None:
                key = (suffix, json.dumps(body, sort_keys=True))
                if key not in seen_bulk:
                    seen_bulk.add(key)
                    bulk_candidates.append((suffix, body))

            def _is_bulk_action(name: str) -> bool:
                low = name.lower()
                return any(tok in low for tok in ("all", "bulk", "full", "scan", "sync", "refresh"))

            def _is_batch_action(name: str) -> bool:
                low = name.lower()
                return any(tok in low for tok in ("batch", "multi", "refs", "ids", "list"))

            def _is_single_action(name: str) -> bool:
                low = name.lower()
                return low in ("single", "image", "ref", "image-ref", "image_ref", "imageref", "id", "image-id", "image_id", "imageid", "check", "one")

            for act in openapi.get("query_actions") or []:
                if _is_bulk_action(act):
                    _add_bulk(f"images/updates/check?action={act}", {})
            for act in openapi.get("body_actions") or []:
                if _is_bulk_action(act):
                    _add_bulk("images/updates/check", {"action": act})
            for act in openapi.get("query_actions") or []:
                if not _is_batch_action(act) and not _is_single_action(act):
                    _add_bulk(f"images/updates/check?action={act}", {})
            for act in openapi.get("body_actions") or []:
                if not _is_batch_action(act) and not _is_single_action(act):
                    _add_bulk("images/updates/check", {"action": act})
            for suffix in openapi.get("bulk_suffixes") or []:
                if suffix != "images/updates/check":
                    _add_bulk(suffix, {})

            # Standard built-in bulk endpoints & Arcane v3.3.x action selectors
            _add_bulk("images/updates/check-all", {})
            for act in ("all", "check-all", "check_all", "checkAll"):
                _add_bulk("images/updates/check", {"action": act})
            for act in ("all", "check-all", "check_all", "checkAll"):
                _add_bulk(f"images/updates/check?action={act}", {})
            _add_bulk("images/updates/check", {})
            _add_bulk("image-updates/check-all", {})
            _add_bulk("updater/check", {})

            for bulk_suffix, bulk_body in bulk_candidates:
                ok, res, err = _try_post(bulk_suffix, bulk_body)
                if ok:
                    checked_ok = True
                    last_check_payload = res
                    self._update_check_strategy = {
                        "kind": "bulk",
                        "suffix": bulk_suffix,
                        "body": dict(bulk_body),
                    }
                    log(
                        f"[Arcane] Triggered bulk image update check "
                        f"({_format_strategy_label(bulk_suffix, bulk_body)}) on agent {aid}."
                    )
                    break
                if err is not None:
                    last_error = err

        # 2. Batch and per-image fallbacks when bulk check isn't supported
        if not checked_ok:
            if cached_entries is None:
                cached_entries = _list_agent_image_entries()
            refs, image_ids, entries = cached_entries

            if not entries:
                checked_ok = True
                log(f"[Arcane] No tagged images found on agent {aid}; nothing to check.")
            else:
                body_props = set(openapi.get("body_props") or [])
                ref_list_keys = [k for k in ("imageRefs", "refs", "images") if k in body_props] or ["imageRefs"]
                id_list_keys = [k for k in ("imageIds", "ids") if k in body_props] or ["imageIds"]
                single_ref_keys = [k for k in ("imageRef", "ref", "image") if k in body_props] or ["imageRef"]
                single_id_keys = [k for k in ("imageId", "id") if k in body_props] or ["imageId"]

                batch_candidates: list[tuple[str, dict[str, Any], str]] = []
                seen_batch: set[tuple[str, str, str]] = set()

                def _add_batch(suffix: str, extra_body: dict[str, Any], list_key: str) -> None:
                    key = (suffix, json.dumps(extra_body, sort_keys=True), list_key)
                    if key not in seen_batch:
                        seen_batch.add(key)
                        batch_candidates.append((suffix, extra_body, list_key))

                if refs:
                    _add_batch("images/updates/check-batch", {}, "imageRefs")
                    for act in openapi.get("query_actions") or []:
                        if any(tok in act.lower() for tok in ("batch", "multi", "refs", "list")):
                            for lk in ref_list_keys:
                                _add_batch(f"images/updates/check?action={act}", {}, lk)
                    for act in openapi.get("body_actions") or []:
                        if any(tok in act.lower() for tok in ("batch", "multi", "refs", "list")):
                            for lk in ref_list_keys:
                                _add_batch("images/updates/check", {"action": act}, lk)
                    for act in ("batch", "check-batch"):
                        _add_batch("images/updates/check", {"action": act}, "imageRefs")
                        _add_batch(f"images/updates/check?action={act}", {}, "imageRefs")
                if image_ids:
                    for act in openapi.get("query_actions") or []:
                        if any(tok in act.lower() for tok in ("batch", "multi", "ids", "list")):
                            for lk in id_list_keys:
                                _add_batch(f"images/updates/check?action={act}", {}, lk)
                    for act in openapi.get("body_actions") or []:
                        if any(tok in act.lower() for tok in ("batch", "multi", "ids", "list")):
                            for lk in id_list_keys:
                                _add_batch("images/updates/check", {"action": act}, lk)
                    _add_batch("images/updates/check", {"action": "batch"}, "imageIds")
                    _add_batch("images/updates/check?action=batch", {}, "imageIds")

                for suffix, extra_body, list_key in batch_candidates:
                    values = image_ids[:100] if list_key in ("imageIds", "ids") else refs[:100]
                    if not values:
                        continue
                    body = dict(extra_body)
                    body[list_key] = values
                    ok, res, err = _try_post(suffix, body)
                    if ok:
                        checked_ok = True
                        last_check_payload = res
                        self._update_check_strategy = {
                            "kind": "batch",
                            "suffix": suffix,
                            "extra_body": dict(extra_body),
                            "list_key": list_key,
                        }
                        log(f"[Arcane] Checked {len(values)} image(s) via {_format_strategy_label(suffix, body)} on agent {aid}.")
                        break
                    if err is not None:
                        last_error = err

                # Per-image probe: find a working contract on image #1, then apply to the rest
                if not checked_ok:
                    per_modes: list[dict[str, Any]] = []
                    seen_modes: set[tuple[Any, ...]] = set()

                    def _add_mode(mode: dict[str, Any]) -> None:
                        sig = (mode["per_kind"], mode.get("suffix"), mode.get("action"), mode.get("field"))
                        if sig not in seen_modes:
                            seen_modes.add(sig)
                            per_modes.append(mode)

                    for act in openapi.get("query_actions") or []:
                        low = act.lower()
                        if low in ("id", "image-id", "image_id", "imageid"):
                            for fk in single_id_keys:
                                _add_mode({"kind": "per_image", "per_kind": "body_id", "suffix": f"images/updates/check?action={act}", "field": fk})
                        else:
                            for fk in single_ref_keys:
                                _add_mode({"kind": "per_image", "per_kind": "body_ref", "suffix": f"images/updates/check?action={act}", "field": fk})
                    for act in openapi.get("body_actions") or []:
                        low = act.lower()
                        if low in ("id", "image-id", "image_id", "imageid"):
                            for fk in single_id_keys:
                                _add_mode({"kind": "per_image", "per_kind": "body_id", "suffix": "images/updates/check", "action": act, "field": fk})
                        else:
                            for fk in single_ref_keys:
                                _add_mode({"kind": "per_image", "per_kind": "body_ref", "suffix": "images/updates/check", "action": act, "field": fk})

                    for act in ("single", "image", "ref", "check"):
                        _add_mode({"kind": "per_image", "per_kind": "body_ref", "suffix": "images/updates/check", "action": act, "field": "imageRef"})
                        _add_mode({"kind": "per_image", "per_kind": "body_ref", "suffix": f"images/updates/check?action={act}", "field": "imageRef"})
                    if image_ids:
                        _add_mode({"kind": "per_image", "per_kind": "path_id", "suffix": "images/updates/check"})
                        _add_mode({"kind": "per_image", "per_kind": "path_id", "suffix": "image-updates/check"})
                        _add_mode({"kind": "per_image", "per_kind": "body_id", "suffix": "images/updates/check", "action": "id", "field": "imageId"})
                        _add_mode({"kind": "per_image", "per_kind": "body_id", "suffix": "images/updates/check?action=id", "field": "imageId"})
                    _add_mode({"kind": "per_image", "per_kind": "body_ref", "suffix": "images/updates/check", "field": "imageRef"})

                    for mode in per_modes:
                        count, attempted, err, res = _run_per_image_mode(mode, entries)
                        if count > 0:
                            checked_ok = True
                            last_check_payload = res
                            self._update_check_strategy = mode
                            log(f"[Arcane] Checked {count}/{attempted} image(s) on agent {aid}.")
                            break
                        if err is not None:
                            last_error = err

        if not checked_ok and last_error is not None:
            schema_summary = openapi.get("summary") or ""
            if schema_summary:
                log(f"[Arcane] OpenAPI image update check schema: {schema_summary}")
                raise ArcaneAPIError(
                    f"{last_error} (OpenAPI schema: {schema_summary})",
                    status_code=last_error.status_code,
                    code=last_error.code,
                ) from last_error
            raise last_error

        check_summary, check_matched = (
            _summarize_image_updates_matched(last_check_payload)
            if last_check_payload is not None
            else ({"available": 0, "total": 0}, False)
        )
        upd_payload: Any = None
        for sum_suffix in ("images/updates/summary", "image-updates/summary"):
            try:
                upd_payload = self.request("GET", self._agent_path(aid, sum_suffix), use_cache=False)
                break
            except ArcaneAPIError as error:
                if error.code == "ARCANE_AUTH_FAILED":
                    raise
                self._raise_if_agent_unavailable(aid, error)
                if error.status_code in (404, 405):
                    continue
                raise
        summary, summary_matched = (
            _summarize_image_updates_matched(upd_payload)
            if upd_payload is not None
            else ({"available": 0, "total": 0}, False)
        )
        outdated_refs, outdated_ids = (
            _extract_outdated_images_from_payload(last_check_payload)
            if last_check_payload is not None
            else ([], [])
        )
        if upd_payload is not None:
            upd_refs, upd_ids = _extract_outdated_images_from_payload(upd_payload)
            for r in upd_refs:
                if r not in outdated_refs:
                    outdated_refs.append(r)
            for iid in upd_ids:
                if iid not in outdated_ids:
                    outdated_ids.append(iid)

        def _attach_outdated(res_dict: dict[str, Any]) -> dict[str, Any]:
            if outdated_refs:
                res_dict["outdated_refs"] = outdated_refs
            if outdated_ids:
                res_dict["outdated_ids"] = outdated_ids
            return res_dict

        if summary_matched:
            return _attach_outdated(summary)
        if check_matched:
            return _attach_outdated(check_summary)
        try:
            ov_payload = self.request("GET", self._agent_path(aid, "updater/overview"), use_cache=False)
            ov_summary, ov_matched = _summarize_image_updates_matched(ov_payload)
            if ov_matched:
                return _attach_outdated(ov_summary)
        except ArcaneAPIError as error:
            if error.code == "ARCANE_AUTH_FAILED":
                raise
            self._raise_if_agent_unavailable(aid, error)
        return _attach_outdated(summary)

    def fetch_agent_vulnerabilities(
        self,
        agent_id: str,
        *,
        use_cache: bool = False,
        initiator: str = "porkmox",
        job_unit: str = "",
    ) -> Any:
        """Fetch an agent's vulnerability summary across Arcane v3.x API variants.

        Arcane v3.3+ exposes ``GET /vulnerabilities/summary`` & ``GET /vulnerabilities/overview``
        and serves ``/images/vulnerabilities/summaries`` as ``POST`` (returning HTTP 405 on GET).
        """
        aid = validate_agent_id(agent_id)
        last_error: ArcaneAPIError | None = None
        base_suffixes = (
            "vulnerabilities/summary",
            "vulnerabilities/overview",
            "images/vulnerabilities/summaries",
            "vulnerabilities/all",
        )
        ordered_suffixes = (
            (self._vuln_summary_suffix,) + tuple(s for s in base_suffixes if s != self._vuln_summary_suffix)
            if self._vuln_summary_suffix in base_suffixes
            else base_suffixes
        )
        for suffix in ordered_suffixes:
            try:
                res = self.request("GET", self._agent_path(aid, suffix), use_cache=use_cache)
                self._vuln_summary_suffix = suffix
                return res
            except ArcaneAPIError as error:
                last_error = error
                if error.code == "ARCANE_AUTH_FAILED":
                    raise
                if error.status_code == 503:
                    raise ArcaneAPIError(
                        f"Arcane agent {aid} is currently unreachable or offline (HTTP 503 from Arcane Manager). "
                        "Verify that the arcane-agent container and Docker daemon are running on that host.",
                        status_code=503,
                        code="ARCANE_AGENT_UNAVAILABLE",
                    ) from error
                if error.status_code in (400, 404, 405, 422):
                    continue
                raise

        # Fallback: Arcane v3.x batch POST /images/vulnerabilities/summaries
        try:
            images = _extract_list(
                self.request("GET", self._agent_path(aid, "images"), use_cache=use_cache),
                ("images", "items"),
            )
            image_ids = [
                str(img.get("id") or img.get("imageId") or "").strip()
                for img in images[:100]
                if isinstance(img, dict) and str(img.get("id") or img.get("imageId") or "").strip()
            ]
            if image_ids:
                return self.request(
                    "POST",
                    self._agent_path(aid, "images/vulnerabilities/summaries"),
                    {"imageIds": image_ids},
                    initiator=initiator,
                    job_unit=job_unit,
                )
            return []
        except ArcaneAPIError as error:
            if error.code == "ARCANE_AUTH_FAILED":
                raise
            if error.status_code == 503:
                raise ArcaneAPIError(
                    f"Arcane agent {aid} is currently unreachable or offline (HTTP 503 from Arcane Manager). "
                    "Verify that the arcane-agent container and Docker daemon are running on that host.",
                    status_code=503,
                    code="ARCANE_AGENT_UNAVAILABLE",
                ) from error
            if last_error is not None:
                raise last_error
            raise

    def fetch_agent_vulnerability_items(
        self,
        agent_id: str,
        *,
        vuln_payload: Any = None,
        use_cache: bool = True,
        max_pages: int = 3,
    ) -> list[dict[str, Any]]:
        """Fetch individual CVE records (with ``fixedVersion`` and ``pkgType``) for fixability classification.

        Gracefully returns ``[]`` if the connected Arcane version does not expose ``/vulnerabilities/all``.
        """
        if vuln_payload is not None:
            inline_items = extract_vulnerability_items(vuln_payload)
            if inline_items:
                return inline_items

        aid = validate_agent_id(agent_id)
        collected: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str, str, str]] = set()

        def _append_from(payload_obj: Any) -> int:
            added = 0
            for rec in extract_vulnerability_items(payload_obj):
                k = (rec["cve_id"], rec["image"], rec["pkg_name"], rec["installed_version"])
                if k not in seen_keys:
                    seen_keys.add(k)
                    collected.append(rec)
                    added += 1
            return added

        # Try paginated high/critical query first, then full list with limit, then bare endpoint
        first_payload: Any = None
        used_paginated = False
        for suffix in (
            "vulnerabilities/all?limit=500",
            "vulnerabilities/all",
        ):
            try:
                first_payload = self.request("GET", self._agent_path(aid, suffix), use_cache=use_cache)
                used_paginated = "?" in suffix
                break
            except ArcaneAPIError as error:
                if error.code == "ARCANE_AUTH_FAILED":
                    raise
                if error.status_code in (400, 404, 405, 422, 501):
                    continue
                return []

        if first_payload is None:
            return []

        _append_from(first_payload)

        # Follow up to max_pages if Arcane paginated /vulnerabilities/all
        if used_paginated and isinstance(first_payload, dict):
            pagination = first_payload.get("pagination") if isinstance(first_payload.get("pagination"), dict) else {}
            total_pages = _parse_int(pagination.get("totalPages") or pagination.get("total_pages"), 1)
            total_items = _parse_int(pagination.get("totalItems") or pagination.get("total_items") or pagination.get("total"), 0)
            if total_pages > 1 or (total_items > len(collected) and len(collected) >= 50):
                page_size = max(50, len(collected))
                pages_to_fetch = min(max_pages, total_pages if total_pages > 1 else max_pages)
                for page_idx in range(2, pages_to_fetch + 1):
                    start_offset = (page_idx - 1) * page_size
                    page_payload = None
                    for qs in (f"vulnerabilities/all?start={start_offset}&limit=500", f"vulnerabilities/all?page={page_idx}&limit=500"):
                        try:
                            page_payload = self.request("GET", self._agent_path(aid, qs), use_cache=use_cache)
                            break
                        except ArcaneAPIError:
                            continue
                    if page_payload is None:
                        break
                    if _append_from(page_payload) == 0:
                        break

        return collected

    def wait_for_manager_reconnect(
        self,
        *,
        grace: float = 60.0,
        poll_interval: float = 2.0,
        log_fn=None,
    ) -> bool:
        """Wait for Arcane Manager to come back online after a transient restart or connection refusal."""
        if grace <= 0:
            return False
        log = log_fn or (lambda _msg: None)
        started = time.monotonic()
        deadline = started + max(0.0, float(grace))
        sleep_step = max(0.05, min(float(poll_interval), max(0.05, float(grace))))
        log(
            f"[Arcane] Arcane Manager at {self.base_url} briefly disconnected (may be restarting); "
            f"waiting up to {int(round(grace))}s to reconnect..."
        )
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(sleep_step, remaining))
            try:
                self.list_agents(force=True)
                elapsed = max(0.1, time.monotonic() - started)
                log(f"[Arcane] Reconnected to Arcane Manager after {elapsed:.1f}s.")
                return True
            except ArcaneAPIError as err:
                if err.code == "ARCANE_AUTH_FAILED":
                    raise
                continue

    def scan_agent_vulnerabilities(
        self,
        agent_id: str,
        *,
        initiator: str = "porkmox",
        job_unit: str = "",
        log_fn=None,
    ) -> dict[str, Any]:
        """Run a Trivy vulnerability scan across an Arcane agent's images."""
        aid = validate_agent_id(agent_id)
        log = log_fn or (lambda _msg: None)
        try:
            self.list_agents(force=False)
        except ArcaneAPIError:
            pass
        scanned = 0
        bulk_done = False
        try:
            self.request(
                "POST",
                self._agent_path(aid, "vulnerabilities/scan-all"),
                {},
                initiator=initiator,
                job_unit=job_unit,
            )
            bulk_done = True
            log(f"[Arcane] Triggered full Trivy vulnerability scan on agent {aid}.")
        except ArcaneAPIError as error:
            if error.code in ("ARCANE_AUTH_FAILED", "ARCANE_UNREACHABLE", "ARCANE_TIMEOUT"):
                raise
            if error.status_code == 503:
                raise ArcaneAPIError(
                    f"Arcane agent {aid} is currently unreachable or offline (HTTP 503 from Arcane Manager). "
                    "Verify that the arcane-agent container and Docker daemon are running on that host.",
                    status_code=503,
                    code="ARCANE_AGENT_UNAVAILABLE",
                ) from error
            if error.status_code not in (400, 404, 405, 422):
                log(f"[Arcane] Bulk scan endpoint unavailable ({error}); falling back to per-image scans.")
        if not bulk_done:
            scanned = self._scan_agent_images(aid, initiator=initiator, job_unit=job_unit, log_fn=log)
            log(f"[Arcane] Scanned {scanned} image(s) on agent {aid}.")
        vuln = summarize_vulnerabilities(
            self.fetch_agent_vulnerabilities(aid, use_cache=False, initiator=initiator, job_unit=job_unit)
        )
        return {
            "agent_id": aid,
            "scanned_images": scanned,
            "bulk": bulk_done,
            "cve_counts": vuln["counts"],
            "cve_total": vuln["total"],
            "worst_cve": vuln["worst"],
            "message": (
                f"Trivy scan finished: {vuln['counts']['critical']} Critical, "
                f"{vuln['counts']['high']} High, {vuln['counts']['medium']} Medium, "
                f"{vuln['counts']['low']} Low."
            ),
        }

    def fetch_agent_images(
        self,
        agent_id: str,
        *,
        use_cache: bool = False,
        max_images: int = 500,
        raise_on_unreachable: bool = False,
    ) -> list[dict[str, Any]]:
        """Fetch all Docker images on an agent, following Arcane pagination when present."""
        aid = validate_agent_id(agent_id)
        try:
            payload = self.request("GET", self._agent_path(aid, "images"), use_cache=use_cache)
        except ArcaneAPIError as error:
            if raise_on_unreachable and error.code in (
                "ARCANE_UNREACHABLE",
                "ARCANE_TIMEOUT",
                "ARCANE_AUTH_FAILED",
                "ARCANE_AGENT_UNAVAILABLE",
            ):
                raise
            return []

        first_page = [img for img in _extract_list(payload, ("images", "items")) if isinstance(img, dict)]
        results: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        def _append_batch(batch: list[dict[str, Any]]) -> int:
            added = 0
            for item in batch:
                iid = str(item.get("id") or item.get("imageId") or "").strip()
                if iid:
                    if iid in seen_ids:
                        continue
                    seen_ids.add(iid)
                results.append(item)
                added += 1
                if len(results) >= max_images:
                    break
            return added

        _append_batch(first_page)
        pagination = None
        if isinstance(payload, dict):
            pagination = payload.get("pagination") or payload.get("meta")
            if not isinstance(pagination, dict) and isinstance(payload.get("data"), dict):
                pagination = payload["data"].get("pagination") or payload["data"].get("meta")
        if not isinstance(pagination, dict):
            return results

        total_pages = _parse_int(pagination.get("totalPages") or pagination.get("total_pages"), 1)
        total_items = _parse_int(
            pagination.get("totalItems") or pagination.get("total_items") or pagination.get("total"),
            len(results),
        )
        per_page = _parse_int(
            pagination.get("itemsPerPage") or pagination.get("items_per_page") or pagination.get("limit"),
            len(first_page) or 20,
        )
        if total_items <= len(results) and total_pages <= 1:
            return results

        # Try fetching a larger page window first (Arcane v3 start/limit)
        target_limit = min(500, max(per_page, total_items or 200))
        try:
            wide = self.request(
                "GET",
                self._agent_path(aid, f"images?start=0&limit={target_limit}"),
                use_cache=False,
            )
            _append_batch([img for img in _extract_list(wide, ("images", "items")) if isinstance(img, dict)])
        except ArcaneAPIError:
            pass

        if len(results) >= min(total_items, max_images) and (total_items > 0 or total_pages <= 1):
            return results

        # Fall back to page-by-page iteration if needed
        page_size = max(1, min(100, per_page or 20))
        max_pages = min(15, max(total_pages, (min(total_items, max_images) + page_size - 1) // page_size))
        for page_num in range(2, max_pages + 1):
            if len(results) >= max_images or (total_items > 0 and len(results) >= total_items):
                break
            start_offset = (page_num - 1) * page_size
            added = 0
            for qs in (f"images?start={start_offset}&limit={page_size}", f"images?page={page_num}&limit={page_size}"):
                try:
                    more = self.request("GET", self._agent_path(aid, qs), use_cache=False)
                    batch = [img for img in _extract_list(more, ("images", "items")) if isinstance(img, dict)]
                    added = _append_batch(batch)
                    if added > 0:
                        break
                except ArcaneAPIError:
                    continue
            if added == 0:
                break

        return results

    def patch_agent_vulnerabilities(
        self,
        agent_id: str,
        *,
        initiator: str = "porkmox",
        job_unit: str = "",
        log_fn=None,
        patch_delay: float = 1.0,
        reconnect_grace: float = 60.0,
        reconnect_poll: float = 2.0,
    ) -> dict[str, Any]:
        """Request Copacetic OS-package CVE patching through Arcane Manager."""
        aid = validate_agent_id(agent_id)
        log = log_fn or (lambda _msg: None)
        try:
            self.list_agents(force=False)
        except ArcaneAPIError:
            pass

        def _call_with_reconnect(op_fn):
            try:
                return op_fn()
            except ArcaneAPIError as err:
                if err.code in ("ARCANE_UNREACHABLE", "ARCANE_TIMEOUT") and reconnect_grace > 0:
                    if self.wait_for_manager_reconnect(
                        grace=reconnect_grace,
                        poll_interval=reconnect_poll,
                        log_fn=log,
                    ):
                        return op_fn()
                raise

        before_vuln = {"counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}, "total": 0, "worst": "none"}
        raw_vuln_payload: Any = {}
        pre_vuln_ok = False
        try:
            raw_vuln_payload = _call_with_reconnect(
                lambda: self.fetch_agent_vulnerabilities(aid, use_cache=False, initiator=initiator, job_unit=job_unit)
            )
            before_vuln = summarize_vulnerabilities(raw_vuln_payload)
            pre_vuln_ok = True
        except ArcaneAPIError as error:
            if error.code in ("ARCANE_AGENT_UNAVAILABLE", "ARCANE_AUTH_FAILED", "ARCANE_UNREACHABLE", "ARCANE_TIMEOUT"):
                raise
            log(f"[Arcane] Pre-patch vulnerability summary unavailable: {error}")

        patched = 0
        skipped = 0
        local_skipped: list[str] = []
        untagged_skipped: list[str] = []
        clean_skipped = 0
        errors: list[str] = []
        bulk_patched = False

        # 1. Try bulk vulnerability patch endpoint if supported by this Arcane version
        try:
            _call_with_reconnect(
                lambda: self.request(
                    "POST",
                    self._agent_path(aid, "vulnerabilities/patch"),
                    {},
                    initiator=initiator,
                    job_unit=job_unit,
                )
            )
            bulk_patched = True
            log(f"[Arcane] Triggered bulk CVE patch on agent {aid}.")
        except ArcaneAPIError as error:
            if error.code in ("ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE", "ARCANE_UNREACHABLE", "ARCANE_TIMEOUT"):
                raise
            if error.status_code not in (400, 404, 405, 422):
                errors.append(str(error))

        # 2. Fallback to per-image patch endpoints for vulnerable tagged registry images
        if not bulk_patched:
            images = _call_with_reconnect(
                lambda: self.fetch_agent_images(aid, use_cache=False, raise_on_unreachable=True)
            )

            image_meta: dict[str, dict[str, Any]] = {}
            all_valid_image_ids: list[str] = []
            for img in images:
                iid = str(img.get("id") or img.get("imageId") or "").strip()
                if not iid:
                    continue
                valid_tags = _image_valid_tags(img)
                raw_repo = str(img.get("repo") or img.get("repository") or "").strip()
                clean_repo = raw_repo if raw_repo and raw_repo != "<none>" else ""
                label = valid_tags[0] if valid_tags else (clean_repo or iid[:28])
                is_untagged = len(valid_tags) == 0
                is_already_patched = bool(valid_tags) and all(
                    ":" in t.rsplit("/", 1)[-1]
                    and t.rsplit("/", 1)[-1].rsplit(":", 1)[-1].strip().lower().endswith("-patched")
                    for t in valid_tags
                )
                image_meta[iid] = {
                    "label": label,
                    "is_local": _is_local_image(img),
                    "is_dangling": is_untagged,
                    "is_untagged": is_untagged,
                    "is_already_patched": is_already_patched,
                }
                if PROJECT_OR_IMAGE_ID_RE.fullmatch(iid):
                    all_valid_image_ids.append(iid)

            vuln_image_ids: list[str] = []
            seen_ids: set[str] = set()

            def _collect_vuln_ids(payload_obj: Any) -> int:
                parsed_entries = _iter_vuln_image_entries(payload_obj)
                for entry_key, entry in parsed_entries:
                    if not isinstance(entry, dict):
                        continue
                    img_id = str(entry.get("imageId") or entry.get("image_id") or entry.get("id") or entry_key or "").strip()
                    if not img_id or img_id in seen_ids or not PROJECT_OR_IMAGE_ID_RE.fullmatch(img_id):
                        continue
                    if summarize_vulnerabilities(entry)["total"] > 0:
                        seen_ids.add(img_id)
                        vuln_image_ids.append(img_id)
                return len(parsed_entries)

            _collect_vuln_ids(raw_vuln_payload)

            # When /vulnerabilities/summary only returns aggregate totals, query batch per-image
            # summaries so large hosts (e.g. *arr stacks) target vulnerable tagged images directly.
            batch_summary_parsed = False
            if not vuln_image_ids and all_valid_image_ids:
                for offset in range(0, min(len(all_valid_image_ids), 300), 100):
                    batch_ids = all_valid_image_ids[offset : offset + 100]
                    try:
                        batch_payload = _call_with_reconnect(
                            lambda ids=batch_ids: self.request(
                                "POST",
                                self._agent_path(aid, "images/vulnerabilities/summaries"),
                                {"imageIds": ids},
                                initiator=initiator,
                                job_unit=job_unit,
                            )
                        )
                        if _collect_vuln_ids(batch_payload) > 0:
                            batch_summary_parsed = True
                    except ArcaneAPIError as error:
                        if error.code in ("ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE", "ARCANE_UNREACHABLE", "ARCANE_TIMEOUT"):
                            raise
                        break

            # Filter out untagged/dangling, locally built, and already-patched (-patched) images.
            target_image_ids: list[str] = []
            if vuln_image_ids:
                for img_id in vuln_image_ids:
                    meta = image_meta.get(img_id, {})
                    img_label = str(meta.get("label") or img_id[:28])
                    if meta.get("is_untagged"):
                        skipped += 1
                        if img_label not in untagged_skipped:
                            untagged_skipped.append(img_label)
                        continue
                    if meta.get("is_already_patched"):
                        skipped += 1
                        clean_skipped += 1
                        continue
                    if meta.get("is_local"):
                        skipped += 1
                        if img_label not in local_skipped:
                            local_skipped.append(img_label)
                        continue
                    target_image_ids.append(img_id)
            elif batch_summary_parsed or (pre_vuln_ok and before_vuln["total"] == 0):
                # Per-image summaries or pre-patch summary confirmed zero vulnerable images;
                # never blindly blast Copacetic across clean images like hello-world:latest.
                clean_skipped = len(all_valid_image_ids)
                skipped = clean_skipped
            else:
                for img_id in all_valid_image_ids:
                    if img_id in seen_ids:
                        continue
                    seen_ids.add(img_id)
                    meta = image_meta.get(img_id, {})
                    img_label = str(meta.get("label") or img_id[:28])
                    if meta.get("is_untagged"):
                        skipped += 1
                        if img_label not in untagged_skipped:
                            untagged_skipped.append(img_label)
                        continue
                    if meta.get("is_already_patched"):
                        skipped += 1
                        clean_skipped += 1
                        continue
                    if meta.get("is_local"):
                        skipped += 1
                        if img_label not in local_skipped:
                            local_skipped.append(img_label)
                        continue
                    target_image_ids.append(img_id)

            capped_targets = target_image_ids[:150]
            for img_idx, img_id in enumerate(capped_targets):
                if img_idx > 0 and patch_delay > 0:
                    time.sleep(patch_delay)
                meta = image_meta.get(img_id, {})
                img_label = str(meta.get("label") or img_id[:28])
                encoded_id = quote(img_id, safe=":")
                img_patched = False
                last_img_err = ""
                for sfx_idx, suffix in enumerate((f"images/{encoded_id}/vulnerabilities/patch", f"images/{encoded_id}/patch")):
                    try:
                        _call_with_reconnect(
                            lambda sfx=suffix: self.request(
                                "POST",
                                self._agent_path(aid, sfx),
                                {},
                                initiator=initiator,
                                job_unit=job_unit,
                            )
                        )
                        img_patched = True
                        patched += 1
                        log(f"[Arcane] Patched image {img_label} on agent {aid}.")
                        break
                    except ArcaneAPIError as error:
                        if error.code in ("ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"):
                            raise
                        if error.code in ("ARCANE_UNREACHABLE", "ARCANE_TIMEOUT"):
                            prefix = (
                                f"Arcane Manager disconnected after patching {patched}/{len(capped_targets)} image(s) "
                                f"on agent {aid} (stopped at {img_label}): "
                                if patched > 0
                                else f"Arcane Manager became unreachable while patching {img_label} on agent {aid}: "
                            )
                            raise ArcaneAPIError(
                                f"{prefix}{error}",
                                status_code=error.status_code,
                                code="ARCANE_UNREACHABLE",
                            ) from error
                        if sfx_idx == 0:
                            last_img_err = str(error)
                            if error.status_code not in (404, 405):
                                break
                        elif error.status_code not in (404, 405) or not last_img_err:
                            last_img_err = str(error)
                if not img_patched:
                    skipped += 1
                    low_err = last_img_err.lower()
                    is_prereq_err = any(tok in low_err for tok in ("containerd", "copacetic", "buildkit", "snapshotter"))
                    if any(tok in low_err for tok in (
                        "has no tag",
                        "only tagged images",
                        "no tag",
                        "untagged",
                    )):
                        if img_label not in untagged_skipped:
                            untagged_skipped.append(img_label)
                    elif not is_prereq_err and any(tok in low_err for tok in (
                        "locally built",
                        "no registry source",
                        "rebuild it to update",
                    )):
                        if img_label not in local_skipped:
                            local_skipped.append(img_label)
                        log(f"[Arcane] Skipped {img_label} on agent {aid}: {last_img_err}")
                    elif any(tok in low_err for tok in (
                        "no fixable",
                        "no vulnerabilities",
                        "nothing to patch",
                        "already patched",
                        "up to date",
                        "no patches",
                        "not supported",
                        "unsupported",
                        "no os packages",
                        "no package manager",
                    )):
                        clean_skipped += 1
                        log(f"[Arcane] Skipped {img_label} on agent {aid}: {last_img_err}")
                    elif last_img_err:
                        log(f"[Arcane] Could not patch {img_label} on agent {aid}: {last_img_err}")
                        if last_img_err not in errors:
                            errors.append(last_img_err)

            if untagged_skipped:
                log(
                    f"[Arcane] Skipped {len(untagged_skipped)} untagged/dangling image(s) on agent {aid} "
                    "(Copacetic only patches tagged images; run 'docker image prune -f' on the host to clean unused <none>:<none> images)."
                )

        # 3. Re-scan and refresh CVE summary after patching
        if bulk_patched or patched > 0:
            try:
                _call_with_reconnect(
                    lambda: self.scan_agent_vulnerabilities(aid, initiator=initiator, job_unit=job_unit, log_fn=log)
                )
            except ArcaneAPIError as scan_err:
                log(f"[Arcane] Post-patch Trivy rescan skipped on agent {aid}: {scan_err}")

        after_vuln = before_vuln
        try:
            after_vuln = summarize_vulnerabilities(
                _call_with_reconnect(
                    lambda: self.fetch_agent_vulnerabilities(aid, use_cache=False, initiator=initiator, job_unit=job_unit)
                )
            )
        except ArcaneAPIError as sum_err:
            log(f"[Arcane] Post-patch CVE summary refresh skipped on agent {aid}: {sum_err}")

        warning = False
        cve_suffix = (
            f" ({before_vuln['total']} → {after_vuln['total']} total CVEs)"
            if (before_vuln["total"] > 0 or after_vuln["total"] > 0)
            else ""
        )
        if not bulk_patched and patched == 0 and errors:
            warning = True
            message = (
                f"Arcane did not patch any images on agent {aid}: {errors[0]} "
                "(Ensure Copacetic patching and containerd image store are enabled on this Arcane agent, "
                "or run Update Docker to pull newer upstream images.)"
            )
        elif not bulk_patched and patched == 0 and untagged_skipped and after_vuln["total"] > 0:
            warning = True
            message = (
                f"Skipped {len(untagged_skipped)} untagged/dangling image(s) on agent {aid}; Copacetic can only patch tagged images. "
                "Run 'docker image prune -f' on the host to remove unused <none>:<none> images (or add explicit :tags in Compose), then rescan."
            )
        elif not bulk_patched and patched == 0 and local_skipped:
            sample = ", ".join(local_skipped[:3]) + ("…" if len(local_skipped) > 3 else "")
            message = (
                f"No registry-patchable images found (skipped {len(local_skipped)} local/untracked image(s): {sample}; "
                "use Rebuild Local Images or Update Docker to refresh them)."
            )
        elif not bulk_patched and patched == 0:
            untagged_note = (
                f"; skipped {len(untagged_skipped)} untagged/dangling image(s)"
                if untagged_skipped
                else ""
            )
            message = (
                "No patchable OS CVEs found"
                + (f" (checked {skipped} image(s))" if skipped else "")
                + f"{cve_suffix}{untagged_note}."
            )
        elif bulk_patched:
            message = f"Arcane CVE patch completed{cve_suffix}."
        else:
            notes: list[str] = []
            if local_skipped:
                notes.append(f"{len(local_skipped)} local/untracked image(s) skipped (use Rebuild Local Images)")
            if untagged_skipped:
                notes.append(f"{len(untagged_skipped)} untagged/dangling image(s) skipped (prune unused images on host)")
            extra_note = f"; {'; '.join(notes)}" if notes else ""
            message = (
                f"Patched {patched} image(s)"
                + (f", skipped {skipped}" if skipped else "")
                + f"{cve_suffix}{extra_note}."
            )

        return {
            "agent_id": aid,
            "status": "completed_with_warnings" if warning else "success",
            "warning": warning,
            "patched_images": patched,
            "bulk_patched": bulk_patched,
            "skipped_images": skipped,
            "local_skipped_images": local_skipped,
            "untagged_skipped_images": untagged_skipped,
            "clean_skipped_images": clean_skipped,
            "before_cves": before_vuln["counts"],
            "after_cves": after_vuln["counts"],
            "cve_counts": after_vuln["counts"],
            "worst_cve": after_vuln["worst"],
            "message": message,
        }

    def inspect_agent_local_images(
        self,
        agent_id: str,
        *,
        images: list[Any] | None = None,
        vuln_payload: Any = None,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Identify locally built Docker images on an agent and pair them with CVE counts."""
        aid = validate_agent_id(agent_id)
        img_list = images
        if img_list is None:
            img_list = self.fetch_agent_images(aid, use_cache=use_cache)
        vuln_by_key = _extract_vuln_map_by_image(vuln_payload) if vuln_payload is not None else {}

        raw_local_imgs = [img for img in (img_list or []) if isinstance(img, dict) and _is_local_image(img)]
        if raw_local_imgs and not vuln_by_key:
            local_ids = [
                str(img.get("id") or img.get("imageId") or "").strip()
                for img in raw_local_imgs[:50]
                if str(img.get("id") or img.get("imageId") or "").strip()
            ]
            per_img_payload: Any = None
            if local_ids:
                try:
                    per_img_payload = self.request(
                        "POST",
                        self._agent_path(aid, "images/vulnerabilities/summaries"),
                        {"imageIds": local_ids},
                        use_cache=False,
                    )
                except ArcaneAPIError:
                    try:
                        per_img_payload = self.request(
                            "GET",
                            self._agent_path(aid, "images/vulnerabilities/summaries"),
                            use_cache=use_cache,
                        )
                    except ArcaneAPIError:
                        per_img_payload = None
            if per_img_payload is not None:
                vuln_by_key = _extract_vuln_map_by_image(per_img_payload)

        local_items: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        for img in raw_local_imgs:
            names = _extract_image_names(img)
            img_id = str(img.get("id") or img.get("imageId") or "").strip()
            display_name = names[0] if names else img_id[:24]
            if not display_name or display_name in seen_names:
                continue
            seen_names.add(display_name)

            counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0, "total": 0}
            lookup_keys = [img_id, *names]
            for key in lookup_keys:
                if key and key in vuln_by_key:
                    counts = dict(vuln_by_key[key])
                    break
            else:
                # Fallback: inline vulnerability summary embedded on image object itself
                if any(k in img for k in ("vulnerabilities", "vulnerabilitySummary", "cveCounts", "critical", "high")):
                    sub = summarize_vulnerabilities(img)
                    counts = dict(sub["counts"])
                    counts["total"] = int(sub["total"])

            sev_list = [sev for sev in ("critical", "high", "medium", "low", "unknown") if counts.get(sev, 0) > 0]
            local_items.append({
                "id": img_id,
                "name": display_name[:120],
                "names": names[:8],
                "cve_total": int(counts.get("total", 0)),
                "critical": int(counts.get("critical", 0)),
                "high": int(counts.get("high", 0)),
                "medium": int(counts.get("medium", 0)),
                "low": int(counts.get("low", 0)),
                "worst_cve": worst_severity(sev_list),
            })

        local_items.sort(key=lambda item: (
            -int(item.get("critical", 0)),
            -int(item.get("high", 0)),
            -int(item.get("cve_total", 0)),
            str(item.get("name") or "").lower(),
        ))
        vulnerable_count = sum(1 for item in local_items if int(item.get("cve_total", 0)) > 0)
        high_plus_count = sum(1 for item in local_items if int(item.get("critical", 0)) + int(item.get("high", 0)) > 0)
        return {
            "local_images": local_items,
            "local_images_total": len(local_items),
            "local_images_vulnerable": vulnerable_count,
            "local_images_high_plus": high_plus_count,
        }

    def _build_arcane_project(
        self,
        agent_id: str,
        project_id: str,
        project_name: str,
        *,
        no_cache: bool = True,
        pull: bool = True,
        initiator: str = "porkmox",
        job_unit: str = "",
        log_fn=None,
    ) -> dict[str, Any]:
        """Trigger a build + redeploy for one Arcane Compose project across API variants."""
        log = log_fn or (lambda _msg: None)
        body_variants: list[dict[str, Any]] = []
        full_opts: dict[str, Any] = {}
        if no_cache:
            full_opts["noCache"] = True
        if pull:
            full_opts["pull"] = True
        if full_opts:
            body_variants.append(full_opts)
        if pull and no_cache:
            body_variants.append({"pull": True})
        body_variants.append({})

        build_suffixes = (
            f"projects/{project_id}/build",
            f"projects/{project_id}/deploy?action=build",
            f"projects/{project_id}/rebuild",
        )
        built = False
        used_endpoint = ""
        last_error: ArcaneAPIError | None = None
        for suffix in build_suffixes:
            for payload_body in body_variants:
                try:
                    self.request(
                        "POST",
                        self._agent_path(agent_id, suffix),
                        payload_body,
                        initiator=initiator,
                        job_unit=job_unit,
                        timeout=600.0,
                        allow_stream=True,
                        log_fn=log,
                    )
                    built = True
                    used_endpoint = suffix
                    break
                except ArcaneAPIError as error:
                    last_error = error
                    if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE", "ARCANE_BUILD_FAILED"}:
                        raise
                    if error.status_code in (400, 422):
                        continue
                    if error.status_code in (404, 405):
                        break
                    raise
            if built:
                break

        if not built:
            raise last_error or ArcaneAPIError(
                f"Arcane Manager did not accept a build request for project '{project_name}'.",
                code="ARCANE_BUILD_UNSUPPORTED",
            )

        log(f"[Arcane] Built local image(s) for project '{project_name}' via {used_endpoint}.")

        # Redeploy / recreate project containers so running services switch to the freshly built image
        deployed = False
        deploy_endpoint = ""
        deploy_suffixes = (
            f"projects/{project_id}/deploy?action=up",
            f"projects/{project_id}/up",
            f"projects/{project_id}/deploy?action=redeploy",
            f"projects/{project_id}/redeploy",
            f"projects/{project_id}/deploy",
        )
        for suffix in deploy_suffixes:
            try:
                self.request(
                    "POST",
                    self._agent_path(agent_id, suffix),
                    {},
                    initiator=initiator,
                    job_unit=job_unit,
                    timeout=300.0,
                    allow_stream=True,
                    log_fn=log,
                )
                deployed = True
                deploy_endpoint = suffix
                break
            except ArcaneAPIError as error:
                if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                    raise
                if error.status_code in (400, 404, 405, 422):
                    continue
                log(f"[Arcane] Warning: redeploy step for project '{project_name}' returned: {error}")
                break

        if deployed:
            log(f"[Arcane] Redeployed project '{project_name}' with rebuilt image(s) via {deploy_endpoint}.")
        else:
            log(
                f"[Arcane] Note: built project '{project_name}', but Arcane did not expose a separate redeploy endpoint "
                "(redeploy may already have completed during build)."
            )
        return {
            "project_id": project_id,
            "project_name": project_name,
            "build_endpoint": used_endpoint,
            "deployed": deployed,
        }

    def rebuild_local_images(
        self,
        agent_id: str,
        *,
        no_cache: bool = True,
        pull: bool = True,
        project_backup: bool = False,
        target_spec: dict[str, Any] | None = None,
        initiator: str = "porkmox",
        job_unit: str = "",
        log_fn=None,
        executor=None,
    ) -> dict[str, Any]:
        """Rebuild local (custom-built) Docker images via Arcane Projects and mapped Compose stacks."""
        aid = validate_agent_id(agent_id)
        log = log_fn or (lambda _msg: None)
        try:
            self.list_agents(force=False)
        except ArcaneAPIError:
            pass

        before_vuln = {"counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}, "total": 0, "worst": "none"}
        raw_vuln_payload: Any = {}
        try:
            raw_vuln_payload = self.fetch_agent_vulnerabilities(aid, use_cache=False, initiator=initiator, job_unit=job_unit)
            before_vuln = summarize_vulnerabilities(raw_vuln_payload)
        except ArcaneAPIError as error:
            if error.code == "ARCANE_AGENT_UNAVAILABLE":
                raise
            log(f"[Arcane] Pre-rebuild vulnerability summary unavailable: {error}")

        images: list[Any] = []
        try:
            images = _extract_list(
                self.request("GET", self._agent_path(aid, "images"), use_cache=False),
                ("images", "items"),
            )
        except ArcaneAPIError as error:
            if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                raise
            log(f"[Arcane] Could not list images on agent {aid}: {error}")

        local_info = self.inspect_agent_local_images(aid, images=images, vuln_payload=raw_vuln_payload, use_cache=False)
        local_images = list(local_info["local_images"])
        local_image_names: set[str] = set()
        for item in local_images:
            local_image_names.add(str(item.get("name") or ""))
            for n in item.get("names") or []:
                local_image_names.add(str(n))
        local_image_names = {n for n in local_image_names if n}

        if local_images:
            sample_desc = ", ".join(
                f"{item['name']} ({item['cve_total']} CVE{'s' if item['cve_total'] != 1 else ''})"
                if item.get("cve_total", 0) > 0
                else str(item["name"])
                for item in local_images[:6]
            )
            log(
                f"[Arcane] Detected {len(local_images)} local image(s) on agent {aid} "
                f"({local_info['local_images_vulnerable']} with CVEs): {sample_desc}"
            )
        else:
            log(f"[Arcane] No local-only images detected via RepoDigests on agent {aid}; checking buildable Compose projects...")

        # Inspect Arcane Compose projects
        projects: list[Any] = []
        try:
            projects = _extract_list(
                self.request("GET", self._agent_path(aid, "projects"), use_cache=False),
                ("projects", "items"),
            )
        except ArcaneAPIError as error:
            if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                raise
            log(f"[Arcane] Could not list Arcane projects on agent {aid}: {error}")

        buildable_projects: list[dict[str, Any]] = []
        verified_project_registry_images: set[str] = set()
        for proj in projects:
            if not isinstance(proj, dict):
                continue
            pid = str(proj.get("id") or proj.get("projectId") or proj.get("name") or "").strip()
            if not pid or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", pid):
                continue
            pname = str(proj.get("name") or pid).strip()
            detail = dict(proj)
            try:
                fetched = _extract_dict(self.request("GET", self._agent_path(aid, f"projects/{pid}"), use_cache=False))
                if fetched:
                    detail.update(fetched)
            except ArcaneAPIError as error:
                if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                    raise
            proj_images = _project_image_names(detail)
            has_build = _project_has_build_directive(detail)
            has_compose_yaml = any(
                isinstance(detail.get(k), str) and str(detail.get(k)).strip()
                for k in ("composeContent", "compose_content", "compose", "composeYaml", "compose_yaml", "yaml", "content", "rawCompose")
            )
            matches_local = any(_match_image_name(img_name, local_image_names) for img_name in proj_images)
            if has_build or (matches_local and not has_compose_yaml):
                buildable_projects.append({
                    "id": pid,
                    "name": pname,
                    "images": proj_images,
                    "has_build": has_build,
                })
            elif matches_local and has_compose_yaml and proj_images:
                # Project YAML was inspected and confirmed to use image: without build:
                verified_project_registry_images.update(proj_images)

        rebuilt_projects: list[str] = []
        rebuilt_compose_dirs: list[str] = []
        covered_local_names: set[str] = set(verified_project_registry_images)
        errors: list[str] = []

        # Tier 1: Rebuild buildable Arcane Compose projects via Arcane Manager API
        for proj in buildable_projects:
            pid = proj["id"]
            pname = proj["name"]
            if project_backup:
                try:
                    self.request(
                        "POST",
                        self._agent_path(aid, f"projects/{pid}/backups"),
                        {},
                        initiator=initiator,
                        job_unit=job_unit,
                    )
                    log(f"[Arcane] Created pre-rebuild backup for project '{pname}'.")
                except ArcaneAPIError as b_err:
                    log(f"[Arcane] Pre-rebuild backup skipped for project '{pname}': {b_err}")
            try:
                log(
                    f"[Arcane] Rebuilding Compose project '{pname}' "
                    f"(pull base images: {'yes' if pull else 'no'}, no-cache: {'yes' if no_cache else 'no'})..."
                )
                self._build_arcane_project(
                    aid,
                    pid,
                    pname,
                    no_cache=no_cache,
                    pull=pull,
                    initiator=initiator,
                    job_unit=job_unit,
                    log_fn=log,
                )
                rebuilt_projects.append(pname)
                covered_local_names.update(proj["images"])
            except ArcaneAPIError as error:
                if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                    raise
                errors.append(f"Project '{pname}': {error}")
                log(f"[Arcane] WARNING: Could not rebuild Arcane project '{pname}': {error}")

        # Tier 2: Inspect running container Compose labels for local images not managed by Arcane Projects
        containers: list[Any] = []
        try:
            containers = _extract_list(
                self.request("GET", self._agent_path(aid, "containers"), use_cache=False),
                ("containers", "items"),
            )
        except ArcaneAPIError:
            containers = []

        compose_dirs_by_dir: dict[str, set[str]] = {}
        for cont in containers:
            if not isinstance(cont, dict):
                continue
            c_img = str(cont.get("image") or cont.get("Image") or "").strip()
            if not c_img:
                continue
            if local_image_names and not _match_image_name(c_img, local_image_names):
                continue
            if covered_local_names and _match_image_name(c_img, covered_local_names):
                continue
            labels = cont.get("labels") or cont.get("Labels") or {}
            if not isinstance(labels, dict):
                continue
            raw_wd = labels.get("com.docker.compose.project.working_dir")
            wd = validate_compose_working_dir(raw_wd)
            if wd:
                compose_dirs_by_dir.setdefault(wd, set()).add(c_img)

        unmapped_compose_dirs: list[str] = []
        missing_compose_dirs: list[str] = []
        verified_no_build_dirs: list[str] = []
        checked_compose_dirs = 0
        target_label = aid
        if compose_dirs_by_dir:
            target_dirs = sorted(compose_dirs_by_dir.keys())
            if target_spec:
                checked_compose_dirs = len(target_dirs)
                target_label = str(target_spec.get("display_name") or target_spec.get("canonical_id") or aid)
                dir_word = "directory" if len(target_dirs) == 1 else "directories"
                if local_image_names:
                    log(
                        f"[Arcane] Found {len(target_dirs)} local Compose stack {dir_word} "
                        f"outside Arcane Projects on {target_label}: {', '.join(target_dirs)}"
                    )
                else:
                    log(
                        f"[Arcane] Checking {len(target_dirs)} Compose stack {dir_word} "
                        f"outside Arcane Projects on {target_label} for build: directives: {', '.join(target_dirs)}"
                    )
                script = build_local_compose_rebuild_script(target_dirs, no_cache=no_cache, pull=pull)
                run_fn = executor if callable(executor) else execute_target_install_script
                reported_rebuilt: list[str] = []
                reported_no_build: list[str] = []
                reported_missing: list[str] = []

                def capture_log(line: str) -> None:
                    log(line)
                    text = str(line or "").strip()
                    prefix_ok = "[PorkMox Rebuild] OK: Rebuilt and restarted "
                    prefix_no_build = "[PorkMox Rebuild] SKIP: No build: directive found in Compose files under "
                    prefix_missing = "[PorkMox Rebuild] SKIP: Directory not found: "
                    if text.startswith(prefix_ok):
                        wd_done = text[len(prefix_ok):].strip()
                        if wd_done in compose_dirs_by_dir and wd_done not in reported_rebuilt:
                            reported_rebuilt.append(wd_done)
                    elif text.startswith(prefix_no_build):
                        wd_skip = text[len(prefix_no_build):].strip()
                        if wd_skip in compose_dirs_by_dir and wd_skip not in reported_no_build:
                            reported_no_build.append(wd_skip)
                    elif text.startswith(prefix_missing):
                        wd_miss = text[len(prefix_missing):].strip()
                        if wd_miss in compose_dirs_by_dir and wd_miss not in reported_missing:
                            reported_missing.append(wd_miss)

                rc = run_fn(target_spec, script, log_fn=capture_log, timeout=600)
                for wd in reported_rebuilt:
                    rebuilt_compose_dirs.append(wd)
                    covered_local_names.update(compose_dirs_by_dir[wd])
                for wd in reported_no_build:
                    verified_no_build_dirs.append(wd)
                    covered_local_names.update(compose_dirs_by_dir[wd])
                if reported_missing and len(reported_missing) == len(target_dirs):
                    missing_compose_dirs = list(reported_missing)
                    for wd in reported_missing:
                        covered_local_names.update(compose_dirs_by_dir[wd])
                    miss_word = "directory" if len(missing_compose_dirs) == 1 else "directories"
                    log(
                        f"[Arcane] WARNING: None of the {len(missing_compose_dirs)} Compose {miss_word} "
                        f"({', '.join(missing_compose_dirs[:4])}) exist on {target_label}. "
                        "Verify this Arcane agent is mapped to the correct Proxmox LXC/VM in Connection & Settings."
                    )
                if rc != 0:
                    msg = f"Remote Docker Compose rebuild on {target_label} exited with code {rc}."
                    errors.append(msg)
                    log(f"[Arcane] WARNING: {msg}")
            elif local_image_names:
                unmapped_compose_dirs = target_dirs
                for wd in target_dirs:
                    covered_local_names.update(compose_dirs_by_dir[wd])
                log(
                    f"[Arcane] WARNING: Local image(s) belong to Compose director{'y' if len(target_dirs) == 1 else 'ies'} "
                    f"{', '.join(target_dirs)}, which are outside Arcane Projects and this agent is not mapped to a Proxmox host/LXC/VM. "
                    "Map this agent in Connection & Settings (or import the stack into Arcane Projects) so PorkMox can rebuild it automatically."
                )
            else:
                log(
                    f"[Arcane] Skipping Compose directory probe on unmapped agent {aid} "
                    "(no local-only images detected; map this agent in Connection & Settings to inspect external Compose stacks)."
                )

        # Tier 3: Identify any remaining local images with no Compose build definition
        unlinked_local: list[dict[str, Any]] = []
        for item in local_images:
            item_names = set(item.get("names") or []) | {str(item.get("name") or "")}
            if any(_match_image_name(n, covered_local_names) for n in item_names if n):
                continue
            # Also mark covered if any Arcane project with build: succeeded and we didn't get image names from YAML
            if rebuilt_projects and all(not p["images"] for p in buildable_projects):
                continue
            unlinked_local.append(item)

        if unlinked_local:
            names_preview = ", ".join(
                f"{item['name']} ({item['cve_total']} CVEs)" if item.get("cve_total", 0) > 0 else str(item["name"])
                for item in unlinked_local[:6]
            )
            log(
                f"[Arcane] Note: {len(unlinked_local)} standalone local image(s) have no linked Compose build: project "
                f"({names_preview}). Rebuild from their Dockerfile directory with: docker build --pull --no-cache -t <image> ."
            )

        rebuilt_total = len(rebuilt_projects) + len(rebuilt_compose_dirs)
        after_vuln = before_vuln
        if rebuilt_total > 0:
            log(f"[Arcane] Running post-rebuild Trivy vulnerability scan on agent {aid}...")
            try:
                self.scan_agent_vulnerabilities(aid, initiator=initiator, job_unit=job_unit, log_fn=log)
            except ArcaneAPIError as scan_err:
                log(f"[Arcane] Post-rebuild Trivy scan skipped: {scan_err}")
            try:
                after_vuln = summarize_vulnerabilities(
                    self.fetch_agent_vulnerabilities(aid, use_cache=False, initiator=initiator, job_unit=job_unit)
                )
            except ArcaneAPIError:
                pass

        warning = False
        if errors and rebuilt_total == 0:
            warning = True
            message = f"Failed to rebuild local images on agent {aid}: {errors[0]}"
        elif rebuilt_total > 0:
            parts = []
            if rebuilt_projects:
                parts.append(f"{len(rebuilt_projects)} Arcane project{'s' if len(rebuilt_projects) != 1 else ''}")
            if rebuilt_compose_dirs:
                parts.append(f"{len(rebuilt_compose_dirs)} Compose stack{'s' if len(rebuilt_compose_dirs) != 1 else ''}")
            if after_vuln["total"] == 0 and before_vuln["total"] > 0:
                message = (
                    f"Rebuilt {' + '.join(parts)} with fresh base layers; post-rebuild Trivy scan started "
                    f"(was {before_vuln['total']} CVEs — refresh shortly for updated counts)."
                )
            else:
                message = (
                    f"Rebuilt {' + '.join(parts)} with fresh base layers "
                    f"({before_vuln['total']} → {after_vuln['total']} total CVEs)."
                )
            if errors or unlinked_local or missing_compose_dirs:
                warning = True
                if unlinked_local:
                    message += f" {len(unlinked_local)} standalone local image(s) still require manual docker build."
                if missing_compose_dirs:
                    message += f" Could not find Compose directories on {target_label}; verify agent mapping."
        elif missing_compose_dirs:
            warning = True
            miss_word = "directory" if len(missing_compose_dirs) == 1 else "directories"
            message = (
                f"None of the {len(missing_compose_dirs)} Compose {miss_word} ({', '.join(missing_compose_dirs[:3])}) "
                f"exist on {target_label}. Verify this agent is mapped to the right Proxmox LXC/VM in Connection & Settings."
            )
        elif unmapped_compose_dirs:
            warning = True
            message = (
                f"Detected local Compose stack(s) ({', '.join(unmapped_compose_dirs[:3])}), but this agent is not mapped "
                "to a Proxmox target and the stack is not in Arcane Projects. Map the agent in Connection & Settings to enable automatic rebuilds."
            )
        elif unlinked_local:
            warning = True
            names_preview = ", ".join(str(item["name"]) for item in unlinked_local[:4])
            message = (
                f"Detected {len(unlinked_local)} standalone local image(s) ({names_preview}) with no Compose build: project. "
                "Rebuild manually with 'docker build --pull --no-cache' from their Dockerfile directory."
            )
        elif checked_compose_dirs > 0:
            dir_word = "directory" if checked_compose_dirs == 1 else "directories"
            if verified_no_build_dirs:
                message = (
                    f"No buildable local Compose projects found "
                    f"(checked {checked_compose_dirs} stack {dir_word}; all use pre-built registry images)."
                )
            else:
                message = (
                    f"No buildable local Compose projects found "
                    f"(checked {checked_compose_dirs} stack {dir_word})."
                )
        else:
            message = "No local (custom-built) Docker images or buildable Compose projects found on this agent."

        return {
            "agent_id": aid,
            "status": "completed_with_warnings" if warning else "success",
            "warning": warning,
            "rebuilt_count": rebuilt_total,
            "rebuilt_projects": rebuilt_projects,
            "rebuilt_compose_dirs": rebuilt_compose_dirs,
            "local_images_detected": len(local_images),
            "unlinked_local_images": [str(item["name"]) for item in unlinked_local],
            "before_cves": before_vuln["counts"],
            "after_cves": after_vuln["counts"],
            "cve_counts": after_vuln["counts"],
            "worst_cve": after_vuln["worst"],
            "message": message,
        }

    def summarize_agent(
        self,
        agent_id: str,
        agent_meta: dict[str, Any] | None = None,
        *,
        force: bool = False,
        ignore_rules: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Collect read-only Phase 1 inventory, update summary, and CVE summary for one agent."""
        aid = validate_agent_id(agent_id)
        meta = agent_meta if isinstance(agent_meta, dict) else {}
        agent_name = str(meta.get("name") or meta.get("hostname") or aid)
        hostname = str(meta.get("hostname") or meta.get("host") or "")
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
        containers_sample: list[dict[str, str]] = []
        updates_available = 0
        vuln_summary = {"counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}, "total": 0, "worst": "none"}
        vuln_payload: Any = None
        vuln_items: list[dict[str, Any]] = []
        local_info = {"local_images": [], "local_images_total": 0, "local_images_vulnerable": 0, "local_images_high_plus": 0}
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
                for c in containers:
                    if not isinstance(c, dict):
                        continue
                    c_state = str(c.get("state") or c.get("status") or "").strip()
                    if c_state.lower().startswith(("running", "up")):
                        containers_running += 1
                    if len(containers_sample) < 30:
                        raw_names = c.get("names") or c.get("Names")
                        if isinstance(raw_names, list) and raw_names:
                            c_name = str(raw_names[0]).lstrip("/")
                        else:
                            c_name = str(c.get("name") or c.get("id") or "")[:64].lstrip("/")
                        containers_sample.append({
                            "name": c_name,
                            "image": str(c.get("image") or c.get("Image") or "")[:96],
                            "state": c_state.lower() or "unknown",
                        })
            except ArcaneAPIError as error:
                errors.append(str(error))

            try:
                upd_payload = self.request("GET", self._agent_path(aid, "images/updates/summary"), use_cache=not force)
                updates_available = summarize_image_updates(upd_payload)["available"]
            except ArcaneAPIError as error:
                try:
                    upd_payload = self.request("GET", self._agent_path(aid, "image-updates/summary"), use_cache=not force)
                    updates_available = summarize_image_updates(upd_payload)["available"]
                except ArcaneAPIError:
                    errors.append(str(error))

            try:
                vuln_payload = self.fetch_agent_vulnerabilities(aid, use_cache=not force)
                vuln_summary = summarize_vulnerabilities(vuln_payload)
            except ArcaneAPIError as error:
                errors.append(str(error))

            # Fetch item-level fixability breakdown whenever crit/high CVEs exist (or rules exist for this agent)
            has_agent_rules = any(
                isinstance(r, dict) and r.get("agent_id") in (aid, "*")
                for r in (ignore_rules or [])
            )
            if (
                int(vuln_summary["counts"].get("critical", 0)) > 0
                or int(vuln_summary["counts"].get("high", 0)) > 0
                or has_agent_rules
            ):
                try:
                    vuln_items = self.fetch_agent_vulnerability_items(
                        aid,
                        vuln_payload=vuln_payload,
                        use_cache=not force,
                    )
                except ArcaneAPIError:
                    vuln_items = []

            try:
                local_info = self.inspect_agent_local_images(aid, vuln_payload=vuln_payload, use_cache=not force)
            except ArcaneAPIError:
                pass

        eval_res = evaluate_agent_vulnerabilities(
            aid,
            vuln_summary["counts"],
            vuln_items,
            updates_available=updates_available,
            rules=ignore_rules,
        )

        return {
            "agent_id": aid,
            "agent_name": agent_name,
            "hostname": hostname,
            "status": raw_status,
            "containers_total": containers_total,
            "containers_running": containers_running,
            "containers": containers_sample,
            "updates_available": updates_available,
            "worst_cve": vuln_summary["worst"],
            "cve_counts": vuln_summary["counts"],
            "active_cve_counts": eval_res["active_cve_counts"],
            "cve_breakdown": eval_res["cve_breakdown"],
            "agent_ignore_rules": eval_res["agent_ignore_rules"],
            "cve_total": vuln_summary["total"],
            "local_images_total": local_info["local_images_total"],
            "local_images_vulnerable": local_info["local_images_vulnerable"],
            "local_images": local_info["local_images"][:20],
            "deep_link": agent_deep_link(self.base_url, aid, self._resource_prefix),
            "checked_at": _utc_now_iso(),
            "error": errors[0] if errors else None,
        }

    def summarize_mapped_targets(
        self,
        cfg: dict[str, Any],
        *,
        force: bool = False,
        ignore_rules: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Build the merged per-agent & per-guest dashboard summary for ``GET /api/arcane/summary``."""
        mappings = cfg.get("mappings") or {}
        rules_list = list(ignore_rules) if isinstance(ignore_rules, list) else []
        if not cfg.get("enabled"):
            return {"enabled": False, "configured": False, "agents": [], "targets": {}, "totals": {}, "cve_ignores": rules_list}
        agents = self.list_agents(force=force)
        agents_by_id: dict[str, dict[str, Any]] = {}
        ordered_agent_ids: list[str] = []
        for item in agents:
            if not isinstance(item, dict) or item.get("id") is None:
                continue
            aid = str(item.get("id")).strip()
            if aid and AGENT_ID_RE.fullmatch(aid) and aid not in agents_by_id:
                agents_by_id[aid] = item
                ordered_agent_ids.append(aid)

        # Also include any mapped agent_ids even if currently missing from list_agents
        agent_to_target: dict[str, str] = {}
        for target_id, agent_id in sorted(mappings.items()):
            aid = str(agent_id).strip()
            if aid:
                agent_to_target.setdefault(aid, target_id)
                if aid not in agents_by_id:
                    agents_by_id[aid] = {"id": aid, "name": aid, "status": "offline"}
                    ordered_agent_ids.append(aid)

        summaries_by_agent: dict[str, dict[str, Any]] = {}
        if len(ordered_agent_ids) <= 1:
            for aid in ordered_agent_ids:
                summaries_by_agent[aid] = self.summarize_agent(
                    aid, agents_by_id.get(aid), force=force, ignore_rules=rules_list
                )
        else:
            max_workers = min(6, len(ordered_agent_ids))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                future_map = {
                    pool.submit(
                        self.summarize_agent, aid, agents_by_id.get(aid), force=force, ignore_rules=rules_list
                    ): aid
                    for aid in ordered_agent_ids
                }
                for fut in as_completed(future_map):
                    aid = future_map[fut]
                    try:
                        summaries_by_agent[aid] = fut.result()
                    except Exception as error:
                        meta = agents_by_id.get(aid) or {}
                        summaries_by_agent[aid] = {
                            "agent_id": aid,
                            "agent_name": str(meta.get("name") or meta.get("hostname") or aid),
                            "hostname": str(meta.get("hostname") or ""),
                            "status": "offline",
                            "containers_total": 0,
                            "containers_running": 0,
                            "containers": [],
                            "updates_available": 0,
                            "worst_cve": "none",
                            "cve_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0},
                            "active_cve_counts": {"critical": 0, "high": 0},
                            "cve_breakdown": {
                                "fixability_known": False,
                                "os_fixable": {"critical": 0, "high": 0},
                                "app_fixable": {"critical": 0, "high": 0},
                                "unfixed": {"critical": 0, "high": 0},
                                "actionable_total": 0,
                                "unfixable_total": 0,
                                "acknowledged_count": 0,
                                "reopened_count": 0,
                                "reopened_reasons": [],
                                "high_plus_cve_ids": [],
                                "sample_items": [],
                            },
                            "agent_ignore_rules": [],
                            "cve_total": 0,
                            "deep_link": agent_deep_link(self.base_url, aid, self._resource_prefix),
                            "checked_at": _utc_now_iso(),
                            "error": str(error),
                        }

        agents_list: list[dict[str, Any]] = []
        total_updates = 0
        total_critical = 0
        total_high = 0
        total_actionable_crit = 0
        total_actionable_high = 0
        total_unfixable = 0
        total_acknowledged = 0
        total_reopened = 0
        total_containers_running = 0
        total_containers = 0
        total_local_images = 0
        total_local_vulnerable = 0
        online_count = 0
        offline_count = 0
        attention_count = 0
        evaluated_rules_by_id: dict[str, dict[str, Any]] = {}

        for aid in ordered_agent_ids:
            snap = dict(summaries_by_agent[aid])
            mapped_tid = agent_to_target.get(aid)
            opts = (cfg.get("target_options") or {}).get(mapped_tid) or {} if mapped_tid else {}
            snap["mapped_target_id"] = mapped_tid
            snap["update_with_guest"] = bool(opts.get("update_with_guest", cfg.get("update_with_guest", False)))
            snap["project_backup"] = bool(opts.get("project_backup", cfg.get("project_backup", False)))
            agents_list.append(snap)

            st = str(snap.get("status") or "").lower()
            is_online = st in {"online", "connected", "healthy", "up", "active"}
            if is_online:
                online_count += 1
            else:
                offline_count += 1
            c_run = int(snap.get("containers_running") or 0)
            c_tot = int(snap.get("containers_total") or 0)
            upd = int(snap.get("updates_available") or 0)
            crit = int((snap.get("cve_counts") or {}).get("critical", 0))
            high = int((snap.get("cve_counts") or {}).get("high", 0))
            act_counts = snap.get("active_cve_counts") or {"critical": crit, "high": high}
            act_crit = int(act_counts.get("critical", 0))
            act_high = int(act_counts.get("high", 0))
            bd = snap.get("cve_breakdown") or {}
            unfix = int(bd.get("unfixable_total", 0))
            ack = int(bd.get("acknowledged_count", 0))
            reop = int(bd.get("reopened_count", 0))
            loc_tot = int(snap.get("local_images_total") or 0)
            loc_vuln = int(snap.get("local_images_vulnerable") or 0)
            total_containers_running += c_run
            total_containers += c_tot
            total_updates += upd
            total_critical += crit
            total_high += high
            total_actionable_crit += act_crit
            total_actionable_high += act_high
            total_unfixable += unfix
            total_acknowledged += ack
            total_reopened += reop
            total_local_images += loc_tot
            total_local_vulnerable += loc_vuln
            if (not is_online) or upd > 0 or act_crit > 0 or act_high > 0 or reop > 0 or loc_vuln > 0 or snap.get("error"):
                attention_count += 1
            for r in snap.get("agent_ignore_rules") or []:
                rid = str(r.get("id") or "")
                if rid:
                    prev = evaluated_rules_by_id.get(rid)
                    if prev is None or r.get("status") == "reopened":
                        evaluated_rules_by_id[rid] = r

        agents_list.sort(key=lambda item: (
            0 if item.get("status") == "online" else 1,
            -(int((item.get("cve_breakdown") or {}).get("reopened_count", 0))),
            -(int((item.get("active_cve_counts") or item.get("cve_counts") or {}).get("critical", 0))),
            -(int((item.get("active_cve_counts") or item.get("cve_counts") or {}).get("high", 0))),
            -(int(item.get("updates_available") or 0)),
            str(item.get("agent_name") or "").lower(),
        ))

        targets_summary: dict[str, dict[str, Any]] = {}
        for target_id, agent_id in sorted(mappings.items()):
            aid = str(agent_id).strip()
            if aid in summaries_by_agent:
                summary = dict(summaries_by_agent[aid])
                opts = (cfg.get("target_options") or {}).get(target_id) or {}
                summary["mapped_target_id"] = target_id
                summary["update_with_guest"] = bool(opts.get("update_with_guest", cfg.get("update_with_guest", False)))
                summary["project_backup"] = bool(opts.get("project_backup", cfg.get("project_backup", False)))
                targets_summary[target_id] = summary

        # Merge evaluated rule status back onto the full rules list
        rules_view: list[dict[str, Any]] = []
        for r in rules_list:
            rid = str(r.get("id") or "")
            merged_r = dict(evaluated_rules_by_id.get(rid) or r)
            merged_r.setdefault("status", "active")
            merged_r.setdefault("reopen_reason", "")
            rules_view.append(merged_r)

        return {
            "enabled": True,
            "configured": True,
            "url": self.base_url,
            "block_on": cfg.get("block_on") or "none",
            "block_mode": cfg.get("block_mode") or "warn",
            "checked_at": _utc_now_iso(),
            "agents": agents_list,
            "targets": targets_summary,
            "cve_ignores": rules_view,
            "totals": {
                "agents_total": len(agents_list),
                "agents_online": online_count,
                "agents_offline": offline_count,
                "containers_running": total_containers_running,
                "containers_total": total_containers,
                "mapped_targets": len(targets_summary),
                "updates_available": total_updates,
                "critical_cves": total_critical,
                "high_cves": total_high,
                "actionable_critical_cves": total_actionable_crit,
                "actionable_high_cves": total_actionable_high,
                "unfixable_cves": total_unfixable,
                "acknowledged_cves": total_acknowledged,
                "reopened_alerts": total_reopened,
                "local_images_total": total_local_images,
                "local_images_vulnerable": total_local_vulnerable,
                "needs_attention": attention_count,
            },
        }

    def run_coordinated_update(
        self,
        agent_id: str,
        *,
        project_backup: bool = False,
        block_on: str = "none",
        block_mode: str = "warn",
        auto_prune: bool = False,
        target_spec: dict[str, Any] | None = None,
        executor=None,
        initiator: str = "porkmox",
        job_unit: str = "",
        poll_interval: float = 2.0,
        poll_timeout: float = 600.0,
        reconnect_grace: float = 90.0,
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

        # 2. Check image updates (supports v3.x action-based check, check-all, check-batch, and imageRef fallback)
        log(f"[Arcane] Checking Docker image updates on agent {aid}...")
        before_upd = self.check_agent_updates(aid, initiator=initiator, job_unit=job_unit, log_fn=log)
        result["updates_before"] = before_upd["available"]
        total_checked = int(before_upd.get("total") or 0)
        if total_checked > 0:
            log(f"[Arcane] Image updates available: {before_upd['available']} (checked {total_checked} image(s))")
        else:
            log(f"[Arcane] Image updates available: {before_upd['available']}")

        # 3. Baseline CVE counts before pulling / redeploying
        baseline_vuln = {"counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}, "worst": "none", "total": 0}
        try:
            baseline_vuln = summarize_vulnerabilities(
                self.fetch_agent_vulnerabilities(aid, use_cache=False, initiator=initiator, job_unit=job_unit)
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
                self.fetch_agent_vulnerabilities(aid, use_cache=False, initiator=initiator, job_unit=job_unit)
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
                log(
                    "[Arcane] Next steps: (1) Run 'Patch CVEs' (Copacetic) to patch OS vulnerabilities, "
                    "(2) click 'Update anyway (bypass gate)' to pull newer images that may fix these CVEs, "
                    "(3) inspect the CVE list in Arcane Manager, or "
                    "(4) switch Security Gate Mode to 'Warn only' or threshold to 'Critical' in Connection & Settings."
                )
                return result

        # 4. Run Arcane updater & poll status
        if before_upd["available"] == 0:
            log(f"[Arcane] All Docker images on agent {aid} are already up to date.")
            result["updates_after"] = 0
            result["worst_cve"] = baseline_vuln["worst"]
            result["cve_counts"] = baseline_vuln["counts"]
            result["message"] = "No Docker image updates were needed."
            return result

        transient_codes = frozenset({
            "ARCANE_UNREACHABLE",
            "ARCANE_TIMEOUT",
            "ARCANE_PROTOCOL_ERROR",
            "ARCANE_AGENT_UNAVAILABLE",
            "ARCANE_AGENT_GATEWAY_ERROR",
        })
        transient_statuses = frozenset({502, 503, 504})

        def _poll_updater_until_idle(
            *,
            poll_limit: float,
            grace_seconds: float,
        ) -> str:
            poll_started = time.monotonic()
            deadline = poll_started + max(5.0, float(poll_limit))
            grace_limit = max(0.0, min(float(grace_seconds), max(5.0, float(poll_limit))))
            last_progress_log = poll_started
            disconnect_started: float | None = None
            last_disconnect_log = 0.0
            unrecognized_polls = 0
            state_out = "running"

            while time.monotonic() < deadline:
                try:
                    raw_status = self.request("GET", self._agent_path(aid, "updater/status"), use_cache=False)
                except ArcaneAPIError as poll_err:
                    is_transient = (
                        poll_err.code in transient_codes
                        or poll_err.status_code in transient_statuses
                    )
                    if not is_transient:
                        raise
                    now = time.monotonic()
                    is_agent_disconnect = (
                        poll_err.code in {"ARCANE_AGENT_UNAVAILABLE", "ARCANE_AGENT_GATEWAY_ERROR"}
                        or poll_err.status_code in {502, 503, 504}
                    )
                    if disconnect_started is None:
                        disconnect_started = now
                        last_disconnect_log = now
                        elapsed = max(0, int(now - poll_started))
                        if is_agent_disconnect:
                            log(
                                f"[Arcane] Agent {aid} briefly disconnected during update ({elapsed}s elapsed — "
                                f"normal if arcane-agent is restarting); waiting up to {int(grace_limit)}s to reconnect..."
                            )
                        else:
                            log(
                                f"[Arcane] Lost connection to Arcane Manager during update ({elapsed}s elapsed: {poll_err}); "
                                f"waiting up to {int(grace_limit)}s in case Arcane is restarting..."
                            )
                    elif (now - last_disconnect_log) >= 15.0:
                        last_disconnect_log = now
                        down_for = max(1, int(now - disconnect_started))
                        log(f"[Arcane] Still waiting for Arcane Manager / agent to reconnect ({down_for}s/{int(grace_limit)}s)...")

                    down_elapsed = now - disconnect_started
                    sleep_step = max(0.1, float(poll_interval))
                    if down_elapsed >= grace_limit or (now + min(sleep_step, 0.25)) >= deadline:
                        total_elapsed = max(0, int(now - poll_started))
                        down_secs = max(0, int(round(down_elapsed)))
                        if is_agent_disconnect:
                            raise ArcaneAPIError(
                                f"Arcane agent {aid} stayed unreachable for {down_secs}s during update ({total_elapsed}s after trigger). "
                                "Check the arcane-agent container on that host (`docker logs arcane-agent`); the container updates may have already completed.",
                                status_code=poll_err.status_code or 503,
                                code="ARCANE_AGENT_UNAVAILABLE",
                            ) from poll_err
                        mgr_host = urlsplit(self.base_url).hostname or self.base_url
                        raise ArcaneAPIError(
                            f"Arcane Manager at {self.base_url} stopped responding {total_elapsed}s into the update "
                            f"and did not reconnect within {down_secs}s ({poll_err}). "
                            f"Check whether the Arcane Manager container crashed, ran out of memory, or restarted on '{mgr_host}'; "
                            f"container updates on agent {aid} may have already completed.",
                            code="ARCANE_UNREACHABLE",
                        ) from poll_err
                    time.sleep(min(sleep_step, max(0.05, grace_limit - down_elapsed)))
                    continue

                if disconnect_started is not None:
                    down_secs = max(1, int(round(time.monotonic() - disconnect_started)))
                    log(f"[Arcane] Reconnected after {down_secs}s interruption; resuming updater status check.")
                    disconnect_started = None

                parsed_status = parse_updater_status(raw_status)
                if parsed_status.get("failed"):
                    raise ArcaneAPIError(
                        parsed_status.get("error") or "Arcane updater reported failure.",
                        code="ARCANE_UPDATER_FAILED",
                    )
                if parsed_status.get("running") is False:
                    state_out = str(parsed_status.get("state") or "completed")
                    break
                if not parsed_status.get("recognized"):
                    unrecognized_polls += 1
                    if unrecognized_polls >= 2:
                        keys_txt = ", ".join(parsed_status.get("keys") or []) or "empty"
                        log(f"[Arcane] Updater status returned no active-run fields ({keys_txt}); treating run as completed.")
                        state_out = "completed"
                        break
                else:
                    unrecognized_polls = 0

                now = time.monotonic()
                if (now - last_progress_log) >= 20.0:
                    last_progress_log = now
                    elapsed = max(1, int(now - poll_started))
                    act = int(parsed_status.get("active_count") or 0)
                    extra = f" · {act} active update(s)" if act > 0 else ""
                    log(f"[Arcane] Updater still running on agent {aid} ({elapsed}s elapsed{extra})...")
                time.sleep(max(0.1, float(poll_interval)))
            else:
                raise ArcaneAPIError("Timed out waiting for Arcane updater run to finish.", code="ARCANE_UPDATER_TIMEOUT")

            return state_out

        def _record_sync_run_metrics(info_dict: dict[str, Any], label: str = "Updater finished") -> None:
            if info_dict.get("has_metrics"):
                metric_summary = (
                    f"checked={info_dict.get('checked', 0)}, "
                    f"updated={info_dict.get('updated', 0)}, "
                    f"skipped={info_dict.get('skipped', 0)}, "
                    f"failed={info_dict.get('failed_count', 0)}"
                )
                if info_dict.get("duration"):
                    metric_summary += f", duration={info_dict['duration']}"
                log(f"[Arcane] {label} ({metric_summary}).")
                result["updater_summary"] = {
                    "checked": info_dict.get("checked", 0),
                    "updated": info_dict.get("updated", 0),
                    "skipped": info_dict.get("skipped", 0),
                    "failed": info_dict.get("failed_count", 0),
                }
                if int(info_dict.get("failed_count") or 0) > 0:
                    result["warning"] = True
                    result["status"] = "completed_with_warnings"
                    result["message"] = (
                        f"Arcane updater finished with {info_dict['failed_count']} failed container/project update(s) "
                        f"(updated={info_dict.get('updated', 0)}, skipped={info_dict.get('skipped', 0)})."
                    )
            else:
                log(f"[Arcane] {label} ({info_dict.get('state') or 'completed'}).")

        log(f"[Arcane] Triggering Arcane updater run on agent {aid}...")
        run_timeout = max(self.timeout, min(180.0, max(30.0, float(poll_timeout))))
        run_payload: Any = None
        run_interrupted_err: ArcaneAPIError | None = None
        retry_interrupted_err: ArcaneAPIError | None = None
        run_started = time.monotonic()
        try:
            run_payload = self.request(
                "POST",
                self._agent_path(aid, "updater/run"),
                {},
                initiator=initiator,
                job_unit=job_unit,
                timeout=run_timeout,
            )
        except ArcaneAPIError as run_err:
            if run_err.status_code == 409 or "already running" in str(run_err).lower():
                log(f"[Arcane] Updater is already running on agent {aid}; attaching to status polling...")
            elif run_err.code in transient_codes or run_err.status_code in transient_statuses:
                run_interrupted_err = run_err
                run_elapsed = max(0, int(round(time.monotonic() - run_started)))
                if run_err.status_code in transient_statuses:
                    log(
                        f"[Arcane] Connection interrupted while waiting for updater/run response "
                        f"(HTTP {run_err.status_code} after {run_elapsed}s — normal if arcane-agent or a network container restarted mid-update); "
                        "checking updater status..."
                    )
                else:
                    log(
                        f"[Arcane] Connection interrupted while waiting for updater/run response ({run_err}); "
                        "checking updater status..."
                    )
            else:
                raise

        run_info = parse_updater_run_response(run_payload)
        if run_info.get("failed"):
            raise ArcaneAPIError(run_info.get("error") or "Arcane updater reported failure.", code="ARCANE_UPDATER_FAILED")

        if run_info.get("completed"):
            _record_sync_run_metrics(run_info)
        else:
            last_state = _poll_updater_until_idle(poll_limit=poll_timeout, grace_seconds=reconnect_grace)
            log(f"[Arcane] Updater finished ({last_state}).")

        fallback_info: dict[str, Any] = {
            "triggered": False,
            "projects_redeployed": [],
            "compose_dirs_updated": [],
            "compose_containers_updated": 0,
            "unmapped_compose_dirs": [],
            "containers_updated": [],
            "images_pulled": [],
            "pruned_images": 0,
            "phantom_updates_cleared": False,
            "outdated_images": [],
            "patched_containers": [],
            "direct_containers": [],
            "unused_images": [],
            "pull_errors": [],
        }

        # If POST /updater/run was interrupted by a gateway/tunnel error (HTTP 502/503/504
        # or timeout), verify whether updates actually finished. If pending updates remain,
        # retry POST /updater/run once (e.g. after arcane-agent self-updated) and fall back
        # to per-project/image updates if the bulk endpoint is interrupted again.
        cached_after_summary: dict[str, Any] | None = None
        if run_interrupted_err is not None:
            try:
                cached_after_summary = summarize_image_updates(
                    self.request("GET", self._agent_path(aid, "images/updates/summary"), use_cache=False)
                )
            except ArcaneAPIError:
                cached_after_summary = None

            remaining_after_interrupt = (
                int(cached_after_summary["available"])
                if isinstance(cached_after_summary, dict)
                else before_upd["available"]
            )
            if remaining_after_interrupt > 0:
                log(
                    f"[Arcane] Re-checking Docker image updates after interrupted updater run on agent {aid}..."
                )
                try:
                    refreshed_interrupt = self.check_agent_updates(
                        aid,
                        initiator=initiator,
                        job_unit=job_unit,
                        log_fn=lambda _m: None,
                    )
                    remaining_after_interrupt = int(refreshed_interrupt["available"])
                    cached_after_summary = refreshed_interrupt
                except ArcaneAPIError as recheck_err:
                    log(f"[Arcane] Update re-check after disconnect unavailable ({recheck_err}); continuing with cached count.")

            if remaining_after_interrupt > 0:
                log(
                    f"[Arcane] {remaining_after_interrupt} image update(s) still pending after interrupted updater run; "
                    f"retrying updater once now that agent {aid} is online..."
                )
                cached_after_summary = None
                retry_payload: Any = None
                try:
                    retry_payload = self.request(
                        "POST",
                        self._agent_path(aid, "updater/run"),
                        {},
                        initiator=initiator,
                        job_unit=job_unit,
                        timeout=run_timeout,
                    )
                except ArcaneAPIError as retry_err:
                    if retry_err.status_code == 409 or "already running" in str(retry_err).lower():
                        log(f"[Arcane] Updater is already running on agent {aid}; waiting for completion...")
                        retry_state = _poll_updater_until_idle(poll_limit=poll_timeout, grace_seconds=reconnect_grace)
                        log(f"[Arcane] Updater retry finished ({retry_state}).")
                    elif retry_err.code in transient_codes or retry_err.status_code in transient_statuses:
                        retry_interrupted_err = retry_err
                        err_label = (
                            f"HTTP {retry_err.status_code}"
                            if retry_err.status_code in transient_statuses
                            else retry_err.code
                        )
                        log(
                            f"[Arcane] Second updater/run attempt was also interrupted ({err_label}); "
                            "waiting for agent to settle and falling back to per-project/image updates..."
                        )
                        try:
                            _poll_updater_until_idle(
                                poll_limit=min(float(poll_timeout), max(10.0, float(reconnect_grace))),
                                grace_seconds=reconnect_grace,
                            )
                        except ArcaneAPIError:
                            pass
                    else:
                        raise
                else:
                    retry_info = parse_updater_run_response(retry_payload)
                    if retry_info.get("failed"):
                        raise ArcaneAPIError(
                            retry_info.get("error") or "Arcane updater reported failure.",
                            code="ARCANE_UPDATER_FAILED",
                        )
                    run_info = retry_info
                    if retry_info.get("completed"):
                        _record_sync_run_metrics(retry_info, label="Updater retry finished")
                    else:
                        retry_state = _poll_updater_until_idle(poll_limit=poll_timeout, grace_seconds=reconnect_grace)
                        log(f"[Arcane] Updater retry finished ({retry_state}).")

        updater_reported_zero = (
            bool(run_info.get("completed"))
            and bool(run_info.get("has_metrics"))
            and int(run_info.get("updated") or 0) == 0
            and before_upd["available"] > 0
        )
        need_fallback = updater_reported_zero or (retry_interrupted_err is not None)
        if need_fallback:
            fallback_info["triggered"] = True
            if updater_reported_zero:
                log(
                    f"[Arcane] Arcane auto-updater updated 0 containers "
                    f"(checked={run_info.get('checked', 0)}, skipped={run_info.get('skipped', 0)}) "
                    f"despite {before_upd['available']} reported image update(s); inspecting outdated images..."
                )
            else:
                log(
                    f"[Arcane] Inspecting outdated images on agent {aid} for per-project/image fallback update..."
                )
            fallback_info.update(
                self._apply_pending_updates_fallback(
                    aid,
                    seed_refs=list(before_upd.get("outdated_refs") or []),
                    seed_ids=list(before_upd.get("outdated_ids") or []),
                    auto_prune=auto_prune,
                    target_spec=target_spec,
                    executor=executor,
                    initiator=initiator,
                    job_unit=job_unit,
                    log_fn=log,
                )
            )
            result["fallback_update"] = fallback_info
            if (
                fallback_info["projects_redeployed"]
                or fallback_info["compose_dirs_updated"]
                or fallback_info["containers_updated"]
                or fallback_info["images_pulled"]
            ):
                log(f"[Arcane] Re-checking Docker image updates after fallback update on agent {aid}...")
                try:
                    refreshed_upd = self.check_agent_updates(
                        aid,
                        initiator=initiator,
                        job_unit=job_unit,
                        log_fn=lambda _m: None,
                    )
                    log(f"[Arcane] Remaining image updates available: {refreshed_upd['available']}")
                except ArcaneAPIError as recheck_err:
                    log(f"[Arcane] Post-update re-check skipped: {recheck_err}")
            elif fallback_info.get("phantom_updates_cleared"):
                cached_after_summary = {"available": int(fallback_info.get("remaining_after_fallback") or 0)}
        elif auto_prune and run_interrupted_err is None:
            pruned_post, reclaimed_post, _supported_post = self._prune_unused_images_quiet(
                aid,
                initiator=initiator,
                job_unit=job_unit,
                log_fn=log,
            )
            if pruned_post > 0:
                fallback_info["pruned_images"] = pruned_post
                reclaimed_mb = reclaimed_post / (1024 * 1024) if reclaimed_post > 0 else 0.0
                size_txt = f" ({reclaimed_mb:.1f} MB reclaimed)" if reclaimed_mb >= 0.1 else ""
                log(f"[Arcane] Auto-pruned {pruned_post} unused image(s) after update{size_txt}.")

        # 5. Post-update vulnerability scan & gate evaluation (Phase 3)
        post_vuln = baseline_vuln
        if threshold != "none":
            log(f"[Arcane] Running post-update Trivy vulnerability scan (policy: {threshold}, mode: {mode})...")
            try:
                self._scan_agent_images(aid, initiator=initiator, job_unit=job_unit, log_fn=log)
            except ArcaneAPIError as scan_err:
                if scan_err.code in transient_codes or scan_err.status_code in transient_statuses:
                    log(f"[Arcane] Agent briefly settling before post-update scan ({scan_err}); retrying once...")
                    time.sleep(min(5.0, max(0.2, float(poll_interval) * 2.0)))
                    try:
                        self._scan_agent_images(aid, initiator=initiator, job_unit=job_unit, log_fn=log)
                    except ArcaneAPIError as retry_err:
                        log(f"[Arcane] Post-update Trivy scan skipped after retry: {retry_err}")
                else:
                    raise
        try:
            post_vuln = summarize_vulnerabilities(
                self.fetch_agent_vulnerabilities(aid, use_cache=False, initiator=initiator, job_unit=job_unit)
            )
        except ArcaneAPIError as error:
            log(f"[Arcane] Post-update vulnerability summary unavailable: {error}")

        result["worst_cve"] = post_vuln["worst"]
        result["cve_counts"] = post_vuln["counts"]

        # 6. Refresh remaining updates count before composing final status/warning message
        if isinstance(cached_after_summary, dict):
            result["updates_after"] = int(cached_after_summary.get("available") or 0)
        else:
            try:
                after_upd = summarize_image_updates(
                    self.request("GET", self._agent_path(aid, "images/updates/summary"), use_cache=False)
                )
                result["updates_after"] = after_upd["available"]
            except ArcaneAPIError:
                result["updates_after"] = 0

        pulled_count = len(fallback_info["images_pulled"])
        redeployed_count = len(fallback_info["projects_redeployed"])
        compose_updated_count = len(fallback_info["compose_dirs_updated"])
        compose_containers_updated = int(fallback_info.get("compose_containers_updated") or 0)
        containers_updated_count = len(fallback_info["containers_updated"])
        pruned_count = int(fallback_info.get("pruned_images") or 0)
        phantom_cleared = bool(fallback_info.get("phantom_updates_cleared"))

        if retry_interrupted_err is not None and result["updates_after"] > 0:
            err_label = (
                f"HTTP {retry_interrupted_err.status_code}"
                if retry_interrupted_err.status_code in transient_statuses
                else retry_interrupted_err.code
            )
            if (
                result["updates_after"] >= before_upd["available"]
                and redeployed_count == 0
                and compose_updated_count == 0
                and containers_updated_count == 0
                and pulled_count == 0
            ):
                raise ArcaneAPIError(
                    f"Arcane bulk updater on agent {aid} was repeatedly interrupted ({err_label}) "
                    f"and per-project fallback could not apply the {result['updates_after']} pending image update(s). "
                    f"Check `docker logs arcane-agent` on that host and Arcane Manager logs at {self.base_url}, "
                    "or redeploy the stack(s) directly in Arcane Manager.",
                    status_code=retry_interrupted_err.status_code,
                    code=retry_interrupted_err.code,
                ) from retry_interrupted_err
            completed_count = max(0, before_upd["available"] - result["updates_after"])
            result["warning"] = True
            result["status"] = "completed_with_warnings"
            result["message"] = (
                f"Docker update partially completed after bulk updater returned {err_label} "
                f"({completed_count} of {before_upd['available']} update(s) applied, {result['updates_after']} remaining; "
                f"redeployed {redeployed_count} project(s)). Re-run update or inspect `docker logs arcane-agent`."
            )

        did_container_update = (
            (not updater_reported_zero and retry_interrupted_err is None)
            or redeployed_count > 0
            or compose_updated_count > 0
            or containers_updated_count > 0
            or (retry_interrupted_err is not None and result["updates_after"] == 0)
        )
        cve_suffix = ""

        if threshold != "none":
            before_severe = count_at_or_above(baseline_vuln["counts"], threshold)
            after_severe = count_at_or_above(post_vuln["counts"], threshold)
            added = max(0, after_severe - before_severe)
            if after_severe > 0 and (added > 0 or mode == "warn"):
                result["warning"] = True
                result["status"] = "completed_with_warnings"
                result["new_cves_above_threshold"] = added if added > 0 else after_severe
                cve_suffix = (
                    f"{after_severe} {threshold}+ CVE finding(s) remain"
                    + (f" ({added} new)" if added > 0 else "")
                )

        if not result["message"]:
            if did_container_update:
                lead_parts: list[str] = []
                if redeployed_count > 0:
                    lead_parts.append(f"Redeployed {redeployed_count} Arcane project(s)")
                if compose_updated_count > 0:
                    ctr_note = (
                        f" ({compose_containers_updated} container(s))"
                        if compose_containers_updated > 0
                        else ""
                    )
                    lead_parts.append(f"Updated {compose_updated_count} external Compose stack(s){ctr_note}")
                if containers_updated_count > 0:
                    lead_parts.append(f"Updated {containers_updated_count} container(s)")
                if lead_parts:
                    action_lead = " and ".join(lead_parts)
                    if pulled_count > 0:
                        action_lead += f" and pulled {pulled_count} image(s)"
                    if pruned_count > 0:
                        action_lead += f" (pruned {pruned_count} unused image(s))"
                else:
                    action_lead = "Docker containers updated"
                if cve_suffix:
                    result["message"] = f"{action_lead}, but {cve_suffix}."
                    log(f"[Arcane] WARNING: {result['message']}")
                elif lead_parts:
                    result["message"] = f"{action_lead} ({result['updates_after']} update(s) remaining)."
                elif run_interrupted_err is not None:
                    result["message"] = (
                        f"Docker container update completed ({before_upd['available']} image update(s) processed; "
                        "recovered cleanly after transient agent disconnect)."
                    )
                else:
                    prune_note = f"; pruned {pruned_count} unused image(s)" if pruned_count > 0 else ""
                    result["message"] = (
                        f"Docker container update completed ({before_upd['available']} image update(s) processed{prune_note})."
                    )
            elif phantom_cleared and result["updates_after"] == 0:
                base_msg = (
                    f"Pruned {pruned_count} unused cached image(s); all phantom pending updates cleared "
                    "(0 container updates needed)"
                )
                result["message"] = f"{base_msg}, but {cve_suffix}." if cve_suffix else f"{base_msg}."
                if cve_suffix:
                    log(f"[Arcane] WARNING: {result['message']}")
            elif pulled_count > 0:
                affected = list(dict.fromkeys(fallback_info["patched_containers"] + fallback_info["direct_containers"]))
                if affected:
                    result["warning"] = True
                    result["status"] = "completed_with_warnings"
                    names = ", ".join(affected[:5]) + ("…" if len(affected) > 5 else "")
                    base_msg = (
                        f"Pulled {pulled_count} outdated image(s), but 0 running containers were recreated by Arcane auto-updater "
                        f"(container(s) on '-patched' tags or external stacks: {names} — redeploy their stack to use the new image)"
                    )
                    result["message"] = f"{base_msg} · {cve_suffix}." if cve_suffix else f"{base_msg}."
                    log(f"[Arcane] WARNING: {result['message']}")
                else:
                    base_msg = (
                        f"Pulled {pulled_count} outdated unused cached image(s) "
                        f"(0 running containers needed updating; {result['updates_after']} update(s) remaining)"
                    )
                    result["message"] = f"{base_msg} · {cve_suffix}." if cve_suffix else f"{base_msg}."
                    if cve_suffix:
                        log(f"[Arcane] WARNING: {result['message']}")
            else:
                result["warning"] = True
                result["status"] = "completed_with_warnings"
                reasons: list[str] = []
                if fallback_info["patched_containers"]:
                    names = ", ".join(fallback_info["patched_containers"][:4])
                    reasons.append(f"container(s) {names} are running Copacetic '-patched' tags")
                if fallback_info["unused_images"]:
                    reasons.append(f"{len(fallback_info['unused_images'])} outdated image(s) are unused in Docker cache")
                if fallback_info["direct_containers"]:
                    names = ", ".join(fallback_info["direct_containers"][:4])
                    reasons.append(f"container(s) {names} are excluded from Arcane auto-update or managed externally")
                if fallback_info.get("unmapped_compose_dirs"):
                    dirs_txt = ", ".join(fallback_info["unmapped_compose_dirs"][:3])
                    reasons.append(
                        f"external Compose stack(s) ({dirs_txt}) require mapping this agent to its Proxmox LXC/VM in Arcane Settings"
                    )
                unused_total = int(fallback_info.get("unused_image_count") or 0)
                total_imgs = int(fallback_info.get("total_images") or 0)
                patched_total = int(fallback_info.get("patched_container_count") or 0)
                if not reasons:
                    if unused_total > 0 and pruned_count == 0:
                        reasons.append(
                            f"{unused_total}/{total_imgs} images on this host are unused in Docker cache — run 'Prune unused' to clear stale images & phantom CVEs"
                        )
                    elif pruned_count > 0:
                        reasons.append(
                            f"pruned {pruned_count} unused image(s), but {result['updates_after']} update(s) still remain on running containers not managed by Arcane auto-updater"
                        )
                    if patched_total > 0:
                        reasons.append(f"{patched_total} container(s) are running Copacetic '-patched' tags")
                if not reasons:
                    reasons.append("outdated images may be unused in cache, running '-patched' tags, or excluded from auto-update")
                img_note = ""
                if fallback_info["outdated_images"]:
                    shown = ", ".join(fallback_info["outdated_images"][:3])
                    extra = f" (+{len(fallback_info['outdated_images']) - 3} more)" if len(fallback_info["outdated_images"]) > 3 else ""
                    img_note = f" [{shown}{extra}]"
                base_msg = (
                    f"Arcane auto-updater updated 0 containers despite {before_upd['available']} pending image update(s){img_note} "
                    f"({'; '.join(reasons)})"
                )
                result["message"] = f"{base_msg} · {cve_suffix}." if cve_suffix else f"{base_msg}."
                log(f"[Arcane] WARNING: {result['message']}")
        elif cve_suffix and cve_suffix not in result["message"]:
            result["message"] = f"{result['message']} · {cve_suffix}."
            log(f"[Arcane] WARNING: {result['message']}")

        return result

    def prune_agent_images(
        self,
        agent_id: str,
        *,
        all_unused: bool = True,
        initiator: str = "porkmox",
        job_unit: str = "",
        log_fn=None,
    ) -> dict[str, Any]:
        """Prune unused/old Docker images on an Arcane agent and refresh updates & CVE counts."""
        aid = validate_agent_id(agent_id)
        log = log_fn or (lambda _msg: None)
        try:
            self.list_agents(force=False)
        except ArcaneAPIError:
            pass

        log(f"[Arcane] Pruning {'all unused' if all_unused else 'dangling'} Docker images on agent {aid}...")
        bodies = (
            [{"all": True, "dangling": False}, {"all": True}, {"dangling": False}, {}]
            if all_unused
            else [{"dangling": True}, {}]
        )
        prune_payload: Any = None
        last_err: ArcaneAPIError | None = None
        for body in bodies:
            try:
                prune_payload = self.request(
                    "POST",
                    self._agent_path(aid, "images/prune"),
                    body,
                    initiator=initiator,
                    job_unit=job_unit,
                    timeout=180.0,
                )
                last_err = None
                break
            except ArcaneAPIError as error:
                last_err = error
                if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                    raise
                if error.status_code in (400, 422):
                    continue
                if error.status_code in (404, 405):
                    break
                raise

        if last_err is not None:
            if last_err.status_code in (404, 405):
                return {
                    "agent_id": aid,
                    "deleted_images": 0,
                    "space_reclaimed_bytes": 0,
                    "updates_after": 0,
                    "cve_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0},
                    "warning": True,
                    "message": (
                        f"Arcane agent {aid} did not expose POST /images/prune ({last_err}). "
                        "Use Images -> Prune Unused in Arcane Manager."
                    ),
                }
            raise last_err

        data = _extract_dict(prune_payload)
        deleted_list = (
            data.get("imagesDeleted")
            or data.get("images_deleted")
            or data.get("deleted")
            or data.get("removed")
            or []
        )
        if isinstance(deleted_list, list):
            deleted_count = len(deleted_list)
        else:
            deleted_count = _parse_int(
                data.get("deletedCount")
                or data.get("deleted_count")
                or data.get("imagesRemoved")
                or data.get("count")
                or deleted_list,
                0,
            )
        reclaimed = _parse_int(
            data.get("spaceReclaimed")
            or data.get("space_reclaimed")
            or data.get("reclaimedSpace")
            or data.get("reclaimed"),
            0,
        )
        reclaimed_mb = reclaimed / (1024 * 1024) if reclaimed > 0 else 0.0
        size_txt = f" ({reclaimed_mb:.1f} MB reclaimed)" if reclaimed_mb >= 0.1 else ""
        log(f"[Arcane] Pruned {deleted_count} unused image(s) on agent {aid}{size_txt}.")

        # Refresh update check & vulnerability summary so phantom CVEs/updates clear immediately
        updates_after = 0
        try:
            upd = self.check_agent_updates(aid, initiator=initiator, job_unit=job_unit, log_fn=lambda _m: None)
            updates_after = int(upd.get("available") or 0)
        except ArcaneAPIError as err:
            log(f"[Arcane] Post-prune update check skipped: {err}")

        vuln_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
        try:
            vuln = summarize_vulnerabilities(
                self.fetch_agent_vulnerabilities(aid, use_cache=False, initiator=initiator, job_unit=job_unit)
            )
            vuln_counts = vuln["counts"]
        except ArcaneAPIError as err:
            log(f"[Arcane] Post-prune CVE summary unavailable: {err}")

        msg = (
            f"Pruned {deleted_count} unused image(s){size_txt} · "
            f"{updates_after} update(s) remaining · "
            f"{vuln_counts.get('critical', 0)} Crit / {vuln_counts.get('high', 0)} High CVEs"
        )
        return {
            "agent_id": aid,
            "deleted_images": deleted_count,
            "space_reclaimed_bytes": reclaimed,
            "updates_after": updates_after,
            "cve_counts": vuln_counts,
            "warning": False,
            "message": msg,
        }

    def _pull_agent_image(
        self,
        agent_id: str,
        image_ref: str,
        *,
        initiator: str,
        job_unit: str,
    ) -> tuple[bool, bool, str]:
        """Pull a tagged registry image via POST /images/pull.

        Returns (pulled_ok, endpoint_unsupported, error_message).
        """
        repo, tag = _split_image_ref(image_ref)
        if not repo or "<none>" in repo or "<none>" in tag:
            return False, False, "invalid image reference"
        low_tag = tag.lower()
        if low_tag == "local" or low_tag.endswith("-patched"):
            return False, False, f"skipped local/patched tag '{image_ref}'"

        full_ref = f"{repo}:{tag}"
        payloads = [{"imageName": repo, "tag": tag}, {"imageName": full_ref}]
        last_err = ""
        for body in payloads:
            try:
                self.request(
                    "POST",
                    self._agent_path(agent_id, "images/pull"),
                    body,
                    initiator=initiator,
                    job_unit=job_unit,
                    timeout=180.0,
                    allow_stream=True,
                )
                return True, False, ""
            except ArcaneAPIError as error:
                last_err = str(error)
                if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                    raise
                if error.status_code in (404, 405):
                    return False, True, last_err
                if error.status_code in (400, 422):
                    continue
                return False, False, last_err
        return False, False, last_err or f"failed to pull {full_ref}"

    def _pull_and_redeploy_project(
        self,
        agent_id: str,
        project_id: str,
        project_name: str,
        *,
        initiator: str,
        job_unit: str,
        log_fn,
    ) -> bool:
        """Pull fresh images and redeploy an Arcane Compose project."""
        pulled = False
        for suffix in (f"projects/{project_id}/pull", f"projects/{project_id}/deploy?action=pull"):
            try:
                self.request(
                    "POST",
                    self._agent_path(agent_id, suffix),
                    {},
                    initiator=initiator,
                    job_unit=job_unit,
                    timeout=240.0,
                    allow_stream=True,
                )
                pulled = True
                break
            except ArcaneAPIError as error:
                if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                    raise
                if error.status_code in (400, 404, 405, 422):
                    continue
                log_fn(f"[Arcane] Project '{project_name}' pull warning: {error}")
                break

        for suffix in (
            f"projects/{project_id}/redeploy",
            f"projects/{project_id}/deploy?action=redeploy",
            f"projects/{project_id}/up",
            f"projects/{project_id}/deploy?action=up",
        ):
            try:
                self.request(
                    "POST",
                    self._agent_path(agent_id, suffix),
                    {},
                    initiator=initiator,
                    job_unit=job_unit,
                    timeout=240.0,
                    allow_stream=True,
                )
                log_fn(
                    f"[Arcane] Redeployed Arcane project '{project_name}' via {suffix}"
                    + (" (after pulling latest images)." if pulled else ".")
                )
                return True
            except ArcaneAPIError as error:
                if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                    raise
                if error.status_code in (400, 404, 405, 422):
                    continue
                log_fn(f"[Arcane] Project '{project_name}' redeploy failed: {error}")
                return False
        return False

    def _prune_unused_images_quiet(
        self,
        agent_id: str,
        *,
        initiator: str,
        job_unit: str,
        log_fn,
    ) -> tuple[int, int, bool]:
        """Prune unused Docker images via POST /images/prune without failing on 404/405.

        Returns (deleted_count, reclaimed_bytes, endpoint_supported).
        """
        bodies = [{"all": True, "dangling": False}, {"all": True}, {"dangling": False}, {}]
        prune_payload: Any = None
        last_err: ArcaneAPIError | None = None
        for body in bodies:
            try:
                prune_payload = self.request(
                    "POST",
                    self._agent_path(agent_id, "images/prune"),
                    body,
                    initiator=initiator,
                    job_unit=job_unit,
                    timeout=180.0,
                )
                last_err = None
                break
            except ArcaneAPIError as error:
                last_err = error
                if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                    raise
                if error.status_code in (400, 422):
                    continue
                if error.status_code in (404, 405):
                    return 0, 0, False
                log_fn(f"[Arcane] Unused image prune skipped on agent {agent_id}: {error}")
                return 0, 0, False
        if last_err is not None:
            return 0, 0, False
        data = _extract_dict(prune_payload)
        deleted_list = (
            data.get("imagesDeleted")
            or data.get("images_deleted")
            or data.get("deleted")
            or data.get("removed")
            or []
        )
        if isinstance(deleted_list, list):
            deleted_count = len(deleted_list)
        else:
            deleted_count = _parse_int(
                data.get("deletedCount")
                or data.get("deleted_count")
                or data.get("imagesRemoved")
                or data.get("count")
                or deleted_list,
                0,
            )
        reclaimed = _parse_int(
            data.get("spaceReclaimed")
            or data.get("space_reclaimed")
            or data.get("reclaimedSpace")
            or data.get("reclaimed"),
            0,
        )
        return deleted_count, reclaimed, True

    def _update_agent_container(
        self,
        agent_id: str,
        container_id: str,
        *,
        initiator: str,
        job_unit: str,
    ) -> tuple[bool, bool, str]:
        """Trigger Arcane's per-container update endpoint POST /containers/{cid}/update.

        Returns (updated_ok, endpoint_unsupported, error_message).
        """
        cid = str(container_id or "").strip()
        if not cid or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", cid):
            return False, False, "invalid container ID"
        try:
            self.request(
                "POST",
                self._agent_path(agent_id, f"containers/{cid}/update"),
                {},
                initiator=initiator,
                job_unit=job_unit,
                timeout=180.0,
                allow_stream=True,
            )
            return True, False, ""
        except ArcaneAPIError as error:
            if error.code in {"ARCANE_AUTH_FAILED", "ARCANE_AGENT_UNAVAILABLE"}:
                raise
            if error.status_code in (404, 405):
                return False, True, str(error)
            return False, False, str(error)

    def _apply_pending_updates_fallback(
        self,
        agent_id: str,
        *,
        seed_refs: list[str],
        seed_ids: list[str],
        auto_prune: bool = False,
        target_spec: dict[str, Any] | None = None,
        executor=None,
        initiator: str,
        job_unit: str,
        log_fn,
    ) -> dict[str, Any]:
        """Inspect outdated images and apply updates across Arcane projects, external Compose stacks, or containers."""
        info: dict[str, Any] = {
            "projects_redeployed": [],
            "compose_dirs_updated": [],
            "compose_containers_updated": 0,
            "unmapped_compose_dirs": [],
            "containers_updated": [],
            "images_pulled": [],
            "pruned_images": 0,
            "phantom_updates_cleared": False,
            "remaining_after_fallback": None,
            "outdated_images": [],
            "patched_containers": [],
            "direct_containers": [],
            "unused_images": [],
            "pull_errors": [],
            "total_images": 0,
            "unused_image_count": 0,
            "patched_container_count": 0,
        }
        images = self.fetch_agent_images(agent_id, use_cache=False)
        info["total_images"] = len(images)

        # Also query filtered images?updates=has_update in case full /images omits updateInfo or truncates
        filtered_outdated_images: list[dict[str, Any]] = []
        for qs in ("images?updates=has_update", "images?updates=true"):
            try:
                filt_payload = self.request("GET", self._agent_path(agent_id, qs), use_cache=False)
                batch = [x for x in _extract_list(filt_payload, ("images", "items")) if isinstance(x, dict)]
                if batch:
                    filtered_outdated_images = batch
                    break
            except ArcaneAPIError:
                continue

        try:
            containers = _extract_list(
                self.request("GET", self._agent_path(agent_id, "containers"), use_cache=False),
                ("containers", "items"),
            )
        except ArcaneAPIError:
            containers = []

        try:
            projects = _extract_list(
                self.request("GET", self._agent_path(agent_id, "projects"), use_cache=False),
                ("projects", "items"),
            )
        except ArcaneAPIError:
            projects = []

        overview_payload: Any = None
        try:
            overview_payload = self.request("GET", self._agent_path(agent_id, "updater/overview"), use_cache=False)
        except ArcaneAPIError:
            overview_payload = None

        def _id_keys(raw_id: str) -> list[str]:
            s = str(raw_id or "").strip().lower()
            if not s:
                return []
            bare = s[7:] if s.startswith("sha256:") else s
            keys = [s, bare]
            if len(bare) >= 12:
                keys.append(bare[:12])
            return list(dict.fromkeys(k for k in keys if k))

        img_refs_by_id: dict[str, list[str]] = {}
        img_in_use_by_ref: dict[str, bool] = {}
        outdated_refs: list[str] = []
        seen_outdated_norm: set[str] = set()
        unused_count = 0

        def _add_outdated(raw_ref: str) -> None:
            clean = str(raw_ref or "").strip()
            if not clean or "<none>" in clean or clean.startswith("sha256:"):
                return
            norm = _normalize_image_ref_for_match(clean)
            if not norm or norm in seen_outdated_norm:
                return
            seen_outdated_norm.add(norm)
            outdated_refs.append(clean)

        def _container_name(ctr: dict[str, Any]) -> str:
            cname = str(ctr.get("name") or ctr.get("id") or "").strip().lstrip("/")
            if isinstance(ctr.get("names"), list) and ctr["names"]:
                cname = str(ctr["names"][0]).strip().lstrip("/")
            return cname

        def _is_self_container(cname: str, cnorm: str) -> bool:
            low_name = cname.lower()
            low_img = cnorm.lower()
            return (
                "arcane" in low_name
                or "getarcaneapp/" in low_img
                or "/arcane:" in low_img
                or "/arcane-agent:" in low_img
            )

        def _is_running_container(ctr: dict[str, Any]) -> bool:
            raw_state = str(ctr.get("state") or ctr.get("State") or ctr.get("status") or "").strip().lower()
            if not raw_state:
                return True
            return raw_state.startswith("running") or raw_state.startswith("up")

        container_norm_imgs: set[str] = set()
        patched_ctr_names: list[str] = []
        running_compose_dirs_all: list[str] = []
        seen_compose_dirs: set[str] = set()
        compose_dirs_by_norm: dict[str, set[str]] = {}
        standalone_running_containers: list[tuple[str, str, str, bool]] = []
        direct_containers_by_norm: dict[str, list[tuple[str, str, bool]]] = {}

        for ctr in containers:
            if not isinstance(ctr, dict):
                continue
            cid = str(ctr.get("id") or ctr.get("Id") or "").strip()
            cname = _container_name(ctr)
            cimg = str(ctr.get("image") or ctr.get("Image") or "").strip()
            cnorm = _normalize_image_ref_for_match(cimg)
            labels = ctr.get("labels") or ctr.get("Labels") or {}
            if not isinstance(labels, dict):
                labels = {}
            wd = validate_compose_working_dir(labels.get("com.docker.compose.project.working_dir"))
            running = _is_running_container(ctr)
            is_self = _is_self_container(cname, cnorm)

            if cnorm:
                container_norm_imgs.add(cnorm)
                if cnorm.endswith("-patched"):
                    patched_ctr_names.append(cname or cimg)
                elif running and cid:
                    direct_containers_by_norm.setdefault(cnorm, []).append((cid, cname or cimg, is_self))

            if running:
                if wd:
                    if wd not in seen_compose_dirs:
                        seen_compose_dirs.add(wd)
                        running_compose_dirs_all.append(wd)
                    if cnorm:
                        compose_dirs_by_norm.setdefault(cnorm, set()).add(wd)
                        if cnorm.endswith("-patched"):
                            compose_dirs_by_norm.setdefault(cnorm[:-8], set()).add(wd)
                elif cid and not cnorm.endswith("-patched"):
                    standalone_running_containers.append((cid, cname or cimg, cnorm, is_self))
        info["patched_container_count"] = len(patched_ctr_names)

        def _extract_img_tags(img: dict[str, Any]) -> list[str]:
            tags = img.get("repoTags") or img.get("RepoTags") or img.get("tags") or []
            if isinstance(tags, str):
                tags = [tags]
            clean_tags = [str(t).strip() for t in tags if str(t or "").strip() and "<none>" not in str(t)]
            if not clean_tags:
                repo = str(img.get("repository") or img.get("repo") or "").strip()
                tag = str(img.get("tag") or "").strip()
                if repo and tag and "<none>" not in repo and "<none>" not in tag:
                    clean_tags = [f"{repo}:{tag}"]
            return clean_tags

        for img in images:
            if not isinstance(img, dict):
                continue
            iid = str(img.get("id") or img.get("imageId") or img.get("Id") or "").strip()
            clean_tags = _extract_img_tags(img)
            if iid and clean_tags:
                for k in _id_keys(iid):
                    img_refs_by_id[k] = clean_tags
            in_use_val = img.get("inUse")
            if in_use_val is None:
                in_use_val = img.get("in_use")
            if isinstance(in_use_val, bool):
                if not in_use_val:
                    unused_count += 1
                for t in clean_tags:
                    img_in_use_by_ref[_normalize_image_ref_for_match(t)] = in_use_val
            else:
                if not clean_tags or not any(_normalize_image_ref_for_match(t) in container_norm_imgs for t in clean_tags):
                    unused_count += 1
        info["unused_image_count"] = unused_count

        # Collect outdated refs from all sources
        all_seed_ids = list(seed_ids)
        for r in seed_refs:
            _add_outdated(r)
        for source_payload in (images, filtered_outdated_images, containers, overview_payload):
            if not source_payload:
                continue
            s_refs, s_ids = _extract_outdated_images_from_payload(source_payload)
            for r in s_refs:
                _add_outdated(r)
            all_seed_ids.extend(s_ids)
        if filtered_outdated_images and len(filtered_outdated_images) < len(images):
            for fimg in filtered_outdated_images:
                for t in _extract_img_tags(fimg):
                    _add_outdated(t)
        for iid in all_seed_ids:
            for k in _id_keys(iid):
                if k in img_refs_by_id:
                    for t in img_refs_by_id[k]:
                        _add_outdated(t)
                    break

        projects_by_name: dict[str, dict[str, Any]] = {}
        matched_projects: dict[str, dict[str, Any]] = {}
        for proj in projects:
            if not isinstance(proj, dict):
                continue
            pid = str(proj.get("id") or "").strip()
            pname = str(proj.get("name") or pid).strip()
            if not pid or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", pid):
                continue
            projects_by_name[pname.lower()] = {"id": pid, "name": pname}
            projects_by_name[pid.lower()] = {"id": pid, "name": pname}
            proj_upd_info = proj.get("updateInfo") if isinstance(proj.get("updateInfo"), dict) else {}
            proj_has_upd = bool(
                proj.get("hasUpdate")
                or proj.get("hasUpdates")
                or proj.get("has_update")
                or _parse_int(proj.get("updatesAvailable") or proj.get("updates_available") or proj.get("outdatedCount"), 0) > 0
                or proj_upd_info.get("hasUpdate")
                or proj_upd_info.get("has_update")
            )
            if proj_has_upd:
                matched_projects[pid] = {"id": pid, "name": pname, "refs": set()}

        def _run_external_compose_updates(target_dirs: list[str]) -> tuple[list[str], int]:
            if not target_dirs:
                return [], 0
            if not target_spec:
                for wd in target_dirs:
                    if wd not in info["unmapped_compose_dirs"]:
                        info["unmapped_compose_dirs"].append(wd)
                return [], 0
            target_label = str(target_spec.get("display_name") or target_spec.get("canonical_id") or agent_id)
            log_fn(
                f"[Arcane] Updating {len(target_dirs)} external Docker Compose stack(s) on {target_label} "
                f"({', '.join(target_dirs[:4])})..."
            )
            script = build_local_compose_update_script(target_dirs, prune_after=auto_prune)
            run_fn = executor if callable(executor) else execute_target_install_script
            updated_dirs: list[str] = []
            updated_ctrs = 0

            def _capture(line: str) -> None:
                nonlocal updated_ctrs
                log_fn(line)
                m_upd = re.search(r"\[PorkMox Update\] UPDATED: (/\S+)(?: \((\d+) container\(s\)\))?", line)
                if m_upd:
                    wd_done = m_upd.group(1).strip()
                    cnt = int(m_upd.group(2)) if m_upd.group(2) else 1
                    if wd_done not in updated_dirs:
                        updated_dirs.append(wd_done)
                    updated_ctrs += cnt

            rc = run_fn(target_spec, script, log_fn=_capture, timeout=600)
            if rc != 0 and not updated_dirs:
                log_fn(f"[Arcane] External Compose update script exited with code {rc} on {target_label}.")
            if updated_dirs and agent_id == "0":
                self.wait_for_manager_reconnect(grace=30.0, poll_interval=1.5, log_fn=log_fn)
            return updated_dirs, updated_ctrs

        def _run_targeted_container_updates(candidates: list[tuple[str, str, bool]]) -> list[str]:
            if not candidates:
                return []
            ordered = sorted(candidates, key=lambda item: (1 if item[2] else 0, item[1].lower()))
            updated_names: list[str] = []
            seen_cids: set[str] = set()
            for cid, cname, is_self in ordered[:20]:
                if cid in seen_cids:
                    continue
                seen_cids.add(cid)
                ok, unsupported, err_msg = self._update_agent_container(
                    agent_id,
                    cid,
                    initiator=initiator,
                    job_unit=job_unit,
                )
                if ok:
                    updated_names.append(cname or cid)
                    log_fn(f"[Arcane] Updated container '{cname or cid}' directly via Arcane container update endpoint.")
                    if is_self and agent_id == "0":
                        self.wait_for_manager_reconnect(grace=30.0, poll_interval=1.5, log_fn=log_fn)
                elif unsupported:
                    break
                else:
                    log_fn(f"[Arcane] Direct container update skipped for '{cname or cid}': {err_msg}")
            return updated_names

        info["outdated_images"] = list(outdated_refs)
        if not outdated_refs and not matched_projects:
            remaining_after_prune: int | None = None
            if auto_prune and unused_count > 0:
                log_fn(
                    f"[Arcane] Auto-pruning {unused_count} unused cached image(s) on agent {agent_id} "
                    "to clear phantom pending updates..."
                )
                deleted_cnt, reclaimed_bytes, prune_ok = self._prune_unused_images_quiet(
                    agent_id,
                    initiator=initiator,
                    job_unit=job_unit,
                    log_fn=log_fn,
                )
                if prune_ok:
                    info["pruned_images"] = deleted_cnt
                    reclaimed_mb = reclaimed_bytes / (1024 * 1024) if reclaimed_bytes > 0 else 0.0
                    size_txt = f" ({reclaimed_mb:.1f} MB reclaimed)" if reclaimed_mb >= 0.1 else ""
                    log_fn(f"[Arcane] Pruned {deleted_cnt} unused image(s) on agent {agent_id}{size_txt}.")
                    try:
                        rechecked = self.check_agent_updates(
                            agent_id,
                            initiator=initiator,
                            job_unit=job_unit,
                            log_fn=lambda _m: None,
                        )
                        remaining_after_prune = int(rechecked.get("available") or 0)
                        info["remaining_after_fallback"] = remaining_after_prune
                        for r in rechecked.get("outdated_refs") or []:
                            _add_outdated(r)
                        if remaining_after_prune == 0:
                            info["phantom_updates_cleared"] = True
                            log_fn(
                                f"[Arcane] All phantom pending updates cleared after pruning {deleted_cnt} unused image(s) "
                                "(0 updates remaining)."
                            )
                            return info
                        log_fn(
                            f"[Arcane] {remaining_after_prune} real image update(s) still pending after pruning "
                            f"{deleted_cnt} unused image(s); escalating to stack/container update..."
                        )
                    except ArcaneAPIError as recheck_err:
                        log_fn(f"[Arcane] Post-prune update re-check skipped: {recheck_err}")

            # If still no explicit outdated tags (or still >0 updates after pruning), try external Compose stacks
            if not outdated_refs and not matched_projects:
                if running_compose_dirs_all:
                    u_dirs, u_ctrs = _run_external_compose_updates(running_compose_dirs_all)
                    if u_dirs:
                        info["compose_dirs_updated"].extend(u_dirs)
                        info["compose_containers_updated"] += u_ctrs
                        return info

                # If no Compose stack updated and we know real updates remain (pruned unused or 0 unused),
                # try Arcane's targeted per-container update endpoint for standalone running containers.
                if standalone_running_containers and (
                    (remaining_after_prune is not None and remaining_after_prune > 0)
                    or unused_count == 0
                ):
                    cand = [(cid, cname, is_self) for cid, cname, _cnorm, is_self in standalone_running_containers]
                    u_ctrs_names = _run_targeted_container_updates(cand)
                    if u_ctrs_names:
                        info["containers_updated"].extend(u_ctrs_names)
                        return info

                hint_parts: list[str] = []
                if info["unmapped_compose_dirs"]:
                    hint_parts.append(
                        f"Detected external Compose stack(s) ({', '.join(info['unmapped_compose_dirs'][:3])}) — "
                        "map this agent to its Proxmox LXC/VM in Arcane Settings to update them automatically."
                    )
                elif unused_count > 0 and info["pruned_images"] == 0:
                    hint_parts.append(
                        f"Run 'Prune unused' to remove {unused_count} stale/unused images and clear phantom CVEs."
                    )
                else:
                    hint_parts.append("Check Images -> Updates in Arcane Manager.")
                log_fn(
                    f"[Arcane] Inspected {len(images)} image(s) ({unused_count} unused), "
                    f"{len(containers)} container(s) ({len(patched_ctr_names)} on '-patched' tags), "
                    f"{len(projects)} Arcane project(s) — Arcane did not expose individual outdated tags. "
                    + " ".join(hint_parts)
                )
                return info

        info["outdated_images"] = list(outdated_refs)
        covered_norms: set[str] = set()
        details_log: list[str] = []

        for ref in outdated_refs:
            norm = _normalize_image_ref_for_match(ref)
            direct_c: list[str] = []
            patched_c: list[str] = []
            for ctr in containers:
                if not isinstance(ctr, dict):
                    continue
                cname = _container_name(ctr)
                cimg = str(ctr.get("image") or ctr.get("Image") or "").strip()
                cnorm = _normalize_image_ref_for_match(cimg)
                labels = ctr.get("labels") or ctr.get("Labels") or {}
                if not isinstance(labels, dict):
                    labels = {}
                cproj = str(labels.get("com.docker.compose.project") or "").strip()

                matched_kind = ""
                if cnorm == norm:
                    matched_kind = "direct"
                elif cnorm.endswith("-patched") and cnorm[:-8] == norm:
                    matched_kind = "patched"

                if matched_kind:
                    if matched_kind == "direct":
                        direct_c.append(cname or cimg)
                    else:
                        patched_c.append(cname or cimg)
                    if cproj and cproj.lower() in projects_by_name:
                        pinfo = projects_by_name[cproj.lower()]
                        matched_projects[pinfo["id"]] = {
                            "id": pinfo["id"],
                            "name": pinfo["name"],
                            "refs": matched_projects.get(pinfo["id"], {}).get("refs", set()) | {norm},
                        }

            for n in direct_c:
                if n not in info["direct_containers"]:
                    info["direct_containers"].append(n)
            for n in patched_c:
                if n not in info["patched_containers"]:
                    info["patched_containers"].append(n)

            if patched_c:
                details_log.append(f"{ref} (container {', '.join(patched_c[:2])} running -patched tag)")
            elif direct_c:
                details_log.append(f"{ref} (container {', '.join(direct_c[:2])})")
            else:
                if img_in_use_by_ref.get(norm) is False or not direct_c:
                    info["unused_images"].append(ref)
                details_log.append(f"{ref} (unused cached image)")

        if details_log:
            log_fn(f"[Arcane] Outdated image(s) detected: {'; '.join(details_log[:8])}")
        elif matched_projects:
            pnames = ", ".join(p["name"] for p in matched_projects.values())
            log_fn(f"[Arcane] Outdated Arcane project(s) detected: {pnames}")

        # 1. Redeploy matching Arcane Compose projects so running containers get updated too
        for pid, pinfo in matched_projects.items():
            if self._pull_and_redeploy_project(
                agent_id,
                pid,
                pinfo["name"],
                initiator=initiator,
                job_unit=job_unit,
                log_fn=log_fn,
            ):
                info["projects_redeployed"].append(pinfo["name"])
                covered_norms.update(pinfo["refs"])

        # 2. Update external Docker Compose stacks for remaining uncovered outdated refs
        matched_compose_dirs: list[str] = []
        compose_norms_by_dir: dict[str, set[str]] = {}
        for ref in outdated_refs:
            norm = _normalize_image_ref_for_match(ref)
            if norm in covered_norms:
                continue
            for wd in sorted(compose_dirs_by_norm.get(norm) or ()):
                compose_norms_by_dir.setdefault(wd, set()).add(norm)
                if wd not in matched_compose_dirs:
                    matched_compose_dirs.append(wd)
        if matched_compose_dirs:
            u_dirs, u_ctrs = _run_external_compose_updates(matched_compose_dirs)
            for wd in u_dirs:
                info["compose_dirs_updated"].append(wd)
                covered_norms.update(compose_norms_by_dir.get(wd, set()))
            info["compose_containers_updated"] += u_ctrs

        # 3. Targeted Arcane container update for remaining uncovered direct running containers
        direct_candidates: list[tuple[str, str, bool]] = []
        direct_norms_by_name: dict[str, str] = {}
        for ref in outdated_refs:
            norm = _normalize_image_ref_for_match(ref)
            if norm in covered_norms:
                continue
            for cid, cname, is_self in direct_containers_by_norm.get(norm) or ():
                direct_candidates.append((cid, cname, is_self))
                direct_norms_by_name[cname or cid] = norm
        if direct_candidates:
            updated_ctrs_names = _run_targeted_container_updates(direct_candidates)
            for cname in updated_ctrs_names:
                info["containers_updated"].append(cname)
                if cname in direct_norms_by_name:
                    covered_norms.add(direct_norms_by_name[cname])

        # 4. Pull remaining outdated registry images directly so Docker has the fresh upstream digest
        pull_supported = True
        for ref in outdated_refs[:20]:
            norm = _normalize_image_ref_for_match(ref)
            if norm in covered_norms:
                continue
            if not pull_supported:
                break
            pulled_ok, unsupported, err_msg = self._pull_agent_image(
                agent_id,
                ref,
                initiator=initiator,
                job_unit=job_unit,
            )
            if pulled_ok:
                info["images_pulled"].append(ref)
                log_fn(f"[Arcane] Pulled updated upstream image {ref} on agent {agent_id}.")
            elif unsupported:
                pull_supported = False
                log_fn(f"[Arcane] Agent {agent_id} does not expose POST /images/pull ({err_msg}).")
            else:
                info["pull_errors"].append(f"{ref}: {err_msg}")
                log_fn(f"[Arcane] Could not pull {ref} on agent {agent_id}: {err_msg}")

        return info

    def _scan_agent_images(self, agent_id: str, *, initiator: str, job_unit: str, log_fn) -> int:
        scanned = 0
        try:
            images = _extract_list(
                self.request("GET", self._agent_path(agent_id, "images"), use_cache=False),
                ("images", "items"),
            )
        except ArcaneAPIError as error:
            if error.status_code == 503:
                raise ArcaneAPIError(
                    f"Arcane agent {agent_id} is currently unreachable or offline (HTTP 503 from Arcane Manager). "
                    "Verify that the arcane-agent container and Docker daemon are running on that host.",
                    status_code=503,
                    code="ARCANE_AGENT_UNAVAILABLE",
                ) from error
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


def validate_agent_name(raw: Any) -> str:
    value = str(raw or "").strip()
    if not value:
        raise ArcaneConfigError("Agent name is required (letters, numbers, dots, underscores, or hyphens).")
    if not AGENT_NAME_RE.fullmatch(value):
        raise ArcaneConfigError("Agent name must be 1–64 characters using letters, numbers, dots, underscores, or hyphens.")
    return value


def validate_enrollment_token(raw: Any) -> str:
    value = str(raw or "").strip()
    if not value:
        raise ArcaneConfigError("Enrollment token is required.")
    if not ENROLLMENT_TOKEN_RE.fullmatch(value):
        raise ArcaneConfigError("Enrollment token contains unsupported characters or is too short.")
    return value


def validate_agent_transport(raw: Any) -> str:
    value = str(raw or "auto").strip().lower()
    if value not in AGENT_TRANSPORT_VALUES:
        raise ArcaneConfigError("Agent transport must be auto, grpc, or websocket.")
    return value


def _redact_token_text(text: str, token: str = "") -> str:
    out = str(text or "")
    if token:
        out = out.replace(token, "arc_etkn_***")
    out = re.sub(r"arc_etkn_[A-Za-z0-9._:-]+", "arc_etkn_***", out)
    out = re.sub(r"(ARCANE_AGENT_TOKEN\s*=\s*)[^\s'\"\\]+", r"\1arc_etkn_***", out)
    return out


def build_agent_install_artifacts(
    manager_url: str,
    token: str,
    *,
    agent_name: str = "",
    transport: str = "auto",
    install_docker: bool = False,
    replace_existing: bool = True,
    agent_image: str | None = None,
) -> dict[str, str]:
    """Build copyable Docker Compose / docker run snippets and a safe target install script."""
    clean_url = validate_arcane_url(manager_url)
    if not clean_url:
        raise ArcaneConfigError("Arcane Manager URL is required.")
    clean_token = validate_enrollment_token(token)
    clean_transport = validate_agent_transport(transport)
    clean_name = validate_agent_name(agent_name) if str(agent_name or "").strip() else ""
    effective_image = validate_agent_image(agent_image) or ARCANE_AGENT_IMAGE

    compose_lines = [
        "services:",
        "  arcane-agent:",
        f"    image: {effective_image}",
        "    container_name: arcane-agent",
        "    restart: unless-stopped",
        "    environment:",
        "      - ARCANE_AGENT=true",
        f"      - ARCANE_AGENT_TRANSPORT={clean_transport}",
        f"      - ARCANE_MANAGER_API_URL={clean_url}",
        f"      - ARCANE_AGENT_TOKEN={clean_token}",
    ]
    if clean_name:
        compose_lines.append(f"      - ARCANE_AGENT_NAME={clean_name}")
    compose_lines.extend([
        "    volumes:",
        "      - /var/run/docker.sock:/var/run/docker.sock",
        "      - arcane-agent-data:/app/data",
        "",
        "volumes:",
        "  arcane-agent-data:",
        "",
    ])
    docker_compose_yaml = "\n".join(compose_lines)

    run_parts = [
        "docker", "run", "-d",
        "--name", "arcane-agent",
        "--restart", "unless-stopped",
        "-e", "ARCANE_AGENT=true",
        "-e", f"ARCANE_AGENT_TRANSPORT={clean_transport}",
        "-e", f"ARCANE_MANAGER_API_URL={clean_url}",
        "-e", f"ARCANE_AGENT_TOKEN={clean_token}",
    ]
    if clean_name:
        run_parts.extend(["-e", f"ARCANE_AGENT_NAME={clean_name}"])
    run_parts.extend([
        "-v", "/var/run/docker.sock:/var/run/docker.sock",
        "-v", "arcane-agent-data:/app/data",
        effective_image,
    ])
    docker_run_cmd = " ".join(shlex.quote(part) for part in run_parts)

    # Server-deployed compose file references .env (mode 0600) so token is never in compose YAML
    target_compose_yaml = "\n".join([
        "services:",
        "  arcane-agent:",
        f"    image: {effective_image}",
        "    container_name: arcane-agent",
        "    restart: unless-stopped",
        "    env_file:",
        "      - .env",
        "    volumes:",
        "      - /var/run/docker.sock:/var/run/docker.sock",
        "      - arcane-agent-data:/app/data",
        "",
        "volumes:",
        "  arcane-agent-data:",
        "",
    ])
    env_lines = [
        "ARCANE_AGENT=true",
        f"ARCANE_AGENT_TRANSPORT={clean_transport}",
        f"ARCANE_MANAGER_API_URL={clean_url}",
        f"ARCANE_AGENT_TOKEN={clean_token}",
    ]
    if clean_name:
        env_lines.append(f"ARCANE_AGENT_NAME={clean_name}")
    env_b64 = base64.b64encode(("\n".join(env_lines) + "\n").encode("utf-8")).decode("ascii")
    compose_b64 = base64.b64encode(target_compose_yaml.encode("utf-8")).decode("ascii")

    install_flag = "true" if install_docker else "false"
    replace_flag = "true" if replace_existing else "false"

    install_script = f"""#!/usr/bin/env bash
set -euo pipefail
INSTALL_DIR={shlex.quote(ARCANE_AGENT_INSTALL_DIR)}
AGENT_IMAGE={shlex.quote(effective_image)}
INSTALL_DOCKER={install_flag}
REPLACE_EXISTING={replace_flag}

echo "[Arcane Agent] Checking Docker availability on $(hostname)..."
if ! command -v docker >/dev/null 2>&1; then
  if [ "$INSTALL_DOCKER" = "true" ]; then
    echo "[Arcane Agent] Docker not found; installing Docker Engine..."
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL https://get.docker.com | sh
    elif command -v wget >/dev/null 2>&1; then
      wget -qO- https://get.docker.com | sh
    else
      echo "[Arcane Agent] ERROR: Neither curl nor wget is installed; cannot install Docker automatically." >&2
      exit 1
    fi
    if command -v systemctl >/dev/null 2>&1; then
      systemctl enable --now docker >/dev/null 2>&1 || true
    elif command -v service >/dev/null 2>&1; then
      service docker start >/dev/null 2>&1 || true
    fi
  else
    echo "[Arcane Agent] ERROR: Docker is not installed on this target. Enable 'Install Docker automatically if missing' or install Docker first." >&2
    exit 1
  fi
fi

if ! docker info >/dev/null 2>&1; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl start docker >/dev/null 2>&1 || true
  elif command -v service >/dev/null 2>&1; then
    service docker start >/dev/null 2>&1 || true
  fi
fi

if ! docker info >/dev/null 2>&1; then
  echo "[Arcane Agent] ERROR: Docker daemon is not running or /var/run/docker.sock is inaccessible." >&2
  exit 1
fi

if [ ! -S /var/run/docker.sock ]; then
  echo "[Arcane Agent] ERROR: /var/run/docker.sock not found." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
chmod 750 "$INSTALL_DIR"

(
  umask 077
  printf '%s' {shlex.quote(env_b64)} | base64 -d > "$INSTALL_DIR/.env"
  chmod 600 "$INSTALL_DIR/.env"
)
printf '%s' {shlex.quote(compose_b64)} | base64 -d > "$INSTALL_DIR/docker-compose.yml"
chmod 644 "$INSTALL_DIR/docker-compose.yml"

echo "[Arcane Agent] Pulling $AGENT_IMAGE..."
docker pull "$AGENT_IMAGE"

if [ "$REPLACE_EXISTING" = "true" ]; then
  if docker ps -a --format '{{{{.Names}}}}' | grep -qx 'arcane-agent'; then
    echo "[Arcane Agent] Replacing existing arcane-agent container..."
    docker rm -f arcane-agent >/dev/null 2>&1 || true
  fi
fi

echo "[Arcane Agent] Starting arcane-agent container..."
if docker compose version >/dev/null 2>&1; then
  docker compose -f "$INSTALL_DIR/docker-compose.yml" --env-file "$INSTALL_DIR/.env" up -d
elif command -v docker-compose >/dev/null 2>&1; then
  (cd "$INSTALL_DIR" && docker-compose up -d)
else
  docker run -d \\
    --name arcane-agent \\
    --restart unless-stopped \\
    --env-file "$INSTALL_DIR/.env" \\
    -v /var/run/docker.sock:/var/run/docker.sock \\
    -v arcane-agent-data:/app/data \\
    "$AGENT_IMAGE"
fi

sleep 3
RUNNING=$(docker inspect -f '{{{{.State.Running}}}}' arcane-agent 2>/dev/null || echo false)
if [ "$RUNNING" != "true" ]; then
  echo "[Arcane Agent] ERROR: arcane-agent container did not stay running." >&2
  docker logs --tail 25 arcane-agent 2>&1 | sed 's/arc_etkn_[^[:space:]]*/arc_etkn_***/g' >&2 || true
  exit 1
fi

echo "[Arcane Agent] Container arcane-agent is running and connecting to Arcane Manager."
"""

    return {
        "docker_compose_yaml": docker_compose_yaml,
        "docker_run_cmd": docker_run_cmd,
        "install_script": install_script,
        "install_dir": ARCANE_AGENT_INSTALL_DIR,
        "image": effective_image,
    }


def execute_target_install_script(
    target_spec: dict[str, Any],
    install_script: str,
    *,
    token_to_redact: str = "",
    log_fn=None,
    timeout: int = 300,
) -> int:
    """Safely execute the Arcane agent installer script on a validated PorkMox target."""
    log = log_fn or (lambda _msg: None)
    kind = str(target_spec.get("runner_kind") or "").strip().lower()
    if kind not in {"host", "lxc", "vm", "vm-ssh", "external"}:
        raise ArcaneConfigError(f"Unsupported target transport: {kind}")

    target_id = str(target_spec.get("target_id") or "").strip()
    local_target = bool(target_spec.get("local_target"))
    host = str(target_spec.get("host") or "").strip()
    user = str(target_spec.get("user") or "root").strip() or "root"
    port = int(target_spec.get("port") or 22)
    identity = str(target_spec.get("identity_file") or "").strip()

    if kind in {"lxc", "vm"} and not re.fullmatch(r"[0-9]+", target_id):
        raise ArcaneConfigError("Proxmox LXC/VM ID must be numeric.")
    if not 1 <= port <= 65535:
        raise ArcaneConfigError("SSH port must be between 1 and 65535.")
    if not local_target:
        if not host or not re.fullmatch(r"[A-Za-z0-9_.:-]+", host):
            raise ArcaneConfigError("Target SSH host is missing or invalid.")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", user):
            raise ArcaneConfigError("Target SSH user is invalid.")
        if identity and (not identity.startswith("/") or "\n" in identity or "\r" in identity):
            raise ArcaneConfigError("Target SSH identity file path is invalid.")

    def _ssh_base() -> list[str]:
        cmd = [
            "ssh", "-q",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=6",
        ]
        if identity:
            cmd.extend(["-o", "IdentitiesOnly=yes", "-i", identity])
        cmd.extend(["-p", str(port), f"{user}@{host}"])
        return cmd

    stdin_data: str | None = install_script
    if kind == "host":
        cmd = ["bash", "-s"] if local_target else _ssh_base() + ["bash -s"]
    elif kind == "lxc":
        remote_shell = (
            f"set -u; status=$(pct status {target_id} </dev/null 2>&1 || true); "
            f"if printf '%s\\n' \"$status\" | grep -q 'status: running'; then :; "
            f"elif printf '%s\\n' \"$status\" | grep -q 'status: stopped'; then "
            f"echo '[Arcane Agent] LXC {target_id} is stopped; starting container...'; "
            f"pct start {target_id} </dev/null || exit 1; "
            f"ready=false; for _i in $(seq 1 30); do if pct exec {target_id} -- true </dev/null >/dev/null 2>&1; then ready=true; break; fi; sleep 2; done; "
            f"if [ \"$ready\" != true ]; then echo '[Arcane Agent] LXC {target_id} did not become ready in time.' >&2; exit 1; fi; "
            f"else echo \"[Arcane Agent] LXC {target_id} is unavailable ($status).\" >&2; exit 1; fi; "
            f"pct exec {target_id} -- bash -s"
        )
        cmd = ["bash", "-c", remote_shell] if local_target else _ssh_base() + [remote_shell]
    elif kind == "vm":
        script_b64 = base64.b64encode(install_script.encode("utf-8")).decode("ascii")
        stdin_data = None
        qga_cmd = (
            f"set -u; status=$(qm status {target_id} </dev/null 2>&1 || true); "
            f"if printf '%s\\n' \"$status\" | grep -q 'status: running'; then :; "
            f"elif printf '%s\\n' \"$status\" | grep -q 'status: stopped'; then "
            f"echo '[Arcane Agent] VM {target_id} is stopped; starting VM...'; "
            f"qm start {target_id} </dev/null || exit 1; "
            f"ready=false; for _i in $(seq 1 45); do if qm agent {target_id} ping </dev/null >/dev/null 2>&1; then ready=true; break; fi; sleep 3; done; "
            f"if [ \"$ready\" != true ]; then echo '[Arcane Agent] VM {target_id} QEMU Guest Agent did not become ready in time.' >&2; exit 1; fi; "
            f"else echo \"[Arcane Agent] VM {target_id} is unavailable ($status).\" >&2; exit 1; fi; "
            f"out=$(qm guest exec {target_id} --timeout 240 -- bash -c 'printf %s {script_b64} | base64 -d | bash' </dev/null 2>&1) || {{ printf '%s\\n' \"$out\" >&2; exit 1; }}; "
            f"python3 -c 'import json,sys; d=json.loads(sys.argv[1]); out=d.get(\"out-data\",\"\"); err=d.get(\"err-data\",\"\"); out and sys.stdout.write(out); err and sys.stderr.write(err); sys.exit(int(d.get(\"exitcode\", 1)))' \"$out\""
        )
        cmd = ["bash", "-c", qga_cmd] if local_target else _ssh_base() + [qga_cmd]
    else:
        remote_shell = "bash -s" if user == "root" else "sudo -n bash -s"
        cmd = _ssh_base() + [remote_shell]

    proc = subprocess.run(
        cmd,
        input=stdin_data,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    for stream in (proc.stdout, proc.stderr):
        if not stream:
            continue
        for raw_line in stream.splitlines():
            clean_line = _redact_token_text(raw_line, token_to_redact)
            if clean_line.strip():
                log(clean_line)
    return int(proc.returncode)


ARCANE_JOB_ID_RE = re.compile(r"^arcane-(?:check|update|scan|patch|rebuild|remediate|prune|enroll)-[0-9]{8}-[0-9]{6}-[a-f0-9]{6}$")
ARCANE_JOB_ACTIONS = frozenset({"check", "update", "scan", "patch", "rebuild", "remediate", "prune"})
MAX_STORED_ARCANE_JOBS = 50


class ArcaneJobManager:
    """Thread-backed, file-persisted job runner for single/multi-agent Arcane actions."""

    def __init__(self, storage_dir: Path | str):
        self.storage_dir = Path(storage_dir)
        self._lock = threading.Lock()
        self._cancel_events: dict[str, threading.Event] = {}
        self._threads: dict[str, threading.Thread] = {}

    def _ensure_dir(self) -> None:
        self.storage_dir.mkdir(parents=True, exist_ok=True)

    def _meta_path(self, job_id: str) -> Path:
        if not ARCANE_JOB_ID_RE.fullmatch(job_id):
            raise ValueError("Invalid Arcane job ID.")
        return self.storage_dir / f"{job_id}.json"

    def _log_path(self, job_id: str) -> Path:
        if not ARCANE_JOB_ID_RE.fullmatch(job_id):
            raise ValueError("Invalid Arcane job ID.")
        return self.storage_dir / f"{job_id}.log"

    def _write_meta(self, meta: dict[str, Any]) -> None:
        self._ensure_dir()
        path = self._meta_path(meta["id"])
        encoded = (json.dumps(meta, indent=2) + "\n").encode("utf-8")
        descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=self.storage_dir)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = None
                handle.write(encoded)
                handle.flush()
            os.replace(temporary, path)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

    def _append_log(self, job_id: str, line: str) -> None:
        self._ensure_dir()
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        path = self._log_path(job_id)
        with self._lock:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as handle:
                    fd = None
                    handle.write(f"[{stamp}] {line}\n")
            finally:
                if fd is not None:
                    os.close(fd)

    def _prune_old_jobs(self) -> None:
        try:
            metas = self.list_jobs(limit=MAX_STORED_ARCANE_JOBS + 100)
        except OSError:
            return
        finished = [m for m in metas if m.get("state") not in {"running", "pending", "starting"}]
        if len(finished) <= MAX_STORED_ARCANE_JOBS:
            return
        for stale in finished[MAX_STORED_ARCANE_JOBS:]:
            jid = str(stale.get("id") or "")
            if not ARCANE_JOB_ID_RE.fullmatch(jid):
                continue
            for p in (self._meta_path(jid), self._log_path(jid)):
                try:
                    p.unlink()
                except FileNotFoundError:
                    pass

    def start_job(
        self,
        cfg: dict[str, Any],
        action: str,
        agent_ids: list[str] | str,
        *,
        initiator: str = "webui",
        project_backup: str | bool = "auto",
        bypass_security_gate: bool = False,
        no_cache: bool = True,
        pull: bool = True,
        target_specs_by_agent: dict[str, dict[str, Any]] | None = None,
        status_file: Path | str | None = None,
        agent_names: dict[str, str] | None = None,
        client_factory=None,
        executor=None,
    ) -> dict[str, Any]:
        clean_action = str(action or "").strip().lower()
        if clean_action not in ARCANE_JOB_ACTIONS:
            raise ArcaneConfigError(f"Unsupported Arcane job action: {action}")
        if not cfg.get("enabled"):
            raise ArcaneConfigError("Arcane integration is disabled.")

        client = client_factory(cfg) if callable(client_factory) else ArcaneClient.from_config(cfg)
        discovered: dict[str, dict[str, Any]] = {}
        try:
            for item in client.list_agents(force=False):
                if isinstance(item, dict) and item.get("id") is not None:
                    discovered[str(item["id"]).strip()] = item
        except ArcaneAPIError:
            discovered = {}

        clean_ids: list[str] = []
        if agent_ids == "all" or (isinstance(agent_ids, list) and len(agent_ids) == 1 and agent_ids[0] == "all"):
            if not discovered:
                for item in client.list_agents(force=True):
                    if isinstance(item, dict) and item.get("id") is not None:
                        discovered[str(item["id"]).strip()] = item
            clean_ids = [aid for aid in discovered.keys() if AGENT_ID_RE.fullmatch(aid)]
        elif isinstance(agent_ids, list):
            seen: set[str] = set()
            for raw_id in agent_ids:
                aid = validate_agent_id(str(raw_id or ""))
                if aid not in seen:
                    seen.add(aid)
                    clean_ids.append(aid)
        else:
            raise ArcaneConfigError("agent_ids must be a list of Arcane agent IDs or 'all'.")

        if not clean_ids:
            raise ArcaneConfigError("Select at least one Arcane agent before starting a job.")

        names_map = dict(agent_names or {})
        labels = []
        for aid in clean_ids:
            meta_item = discovered.get(aid) or {}
            label = str(names_map.get(aid) or meta_item.get("name") or meta_item.get("hostname") or aid)
            names_map[aid] = label
            labels.append(label)

        if len(labels) == 1:
            target_summary = labels[0]
        elif len(labels) <= 3:
            target_summary = ", ".join(labels)
        else:
            target_summary = f"{', '.join(labels[:2])} (+{len(labels) - 2} more · {len(labels)} agents)"

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        job_id = f"arcane-{clean_action}-{stamp}-{secrets.token_hex(3)}"
        action_verbs = {
            "check": "Checking Docker updates",
            "update": "Updating Docker containers",
            "scan": "Scanning Docker images (Trivy)",
            "patch": "Patching Docker CVEs (Copacetic)",
            "rebuild": "Rebuilding local Docker images",
            "remediate": "Fixing CVEs (rebuild local + patch)",
            "prune": "Pruning unused Docker images",
        }
        job_meta: dict[str, Any] = {
            "id": job_id,
            "unit": job_id,
            "type": "arcane",
            "action": clean_action,
            "action_label": clean_action,
            "target": target_summary,
            "target_summary": target_summary,
            "agent_ids": clean_ids,
            "agent_labels": names_map,
            "bypass_security_gate": bool(bypass_security_gate and clean_action == "update"),
            "gate_policy": str(cfg.get("block_on") or "none"),
            "gate_mode": str(cfg.get("block_mode") or "warn"),
            "state": "running",
            "started_at": _utc_now_iso(),
            "finished_at": None,
            "exit_code": None,
            "source": f"arcane:{re.sub(r'[^A-Za-z0-9_.@-]', '', str(initiator or 'webui'))[:48] or 'webui'}",
            "progress": {
                "current": 0,
                "total": len(clean_ids),
                "percent": 5,
                "label": f"{action_verbs[clean_action]} ({len(clean_ids)} agent{'s' if len(clean_ids) != 1 else ''})…",
            },
            "summary": "",
            "results": {},
            "diagnostic": None,
        }
        cancel_event = threading.Event()
        with self._lock:
            self._cancel_events[job_id] = cancel_event
        self._write_meta(job_meta)
        self._append_log(
            job_id,
            f"=== PorkMox Arcane Job: {clean_action.upper()} ({len(clean_ids)} agent{'s' if len(clean_ids) != 1 else ''}) ===",
        )
        self._append_log(job_id, f"Agents: {', '.join(labels)}")
        self._append_log(job_id, f"Arcane Manager: {client.base_url} | Initiator: {initiator}")
        if bypass_security_gate and clean_action == "update":
            self._append_log(
                job_id,
                "[Arcane] Security gate override enabled for this run (will update containers and report remaining CVEs as warnings).",
            )

        mappings = cfg.get("mappings") or {}
        agent_to_target = {str(aid).strip(): str(tid) for tid, aid in mappings.items()}
        target_opts = cfg.get("target_options") or {}

        def worker():
            succeeded = 0
            warned = 0
            failed = 0
            total_updates_found = 0
            total_patched = 0
            total_rebuilt = 0
            total_pruned = 0
            total_crit = 0
            total_high = 0
            specs_map = dict(target_specs_by_agent or {})
            error_samples: list[str] = []
            warning_samples: list[str] = []
            try:
                # Refresh agent metadata once so _resource_prefix & names are exact
                live_agents = {}
                try:
                    for item in client.list_agents(force=True):
                        if isinstance(item, dict) and item.get("id") is not None:
                            live_agents[str(item["id"]).strip()] = item
                except ArcaneAPIError as err:
                    self._append_log(job_id, f"[WARN] Could not refresh agent catalog: {err}")

                total = len(clean_ids)
                manager_down_err: str | None = None

                def _safe_summarize(aid_val: str, meta_val: dict[str, Any], fallback_cves: dict[str, Any] | None = None) -> dict[str, Any]:
                    try:
                        return client.summarize_agent(aid_val, meta_val, force=True)
                    except ArcaneAPIError as snap_err:
                        self._append_log(job_id, f"[Arcane] Post-action agent refresh skipped ({snap_err}).")
                        return {
                            "agent_id": aid_val,
                            "agent_name": str(meta_val.get("name") or aid_val),
                            "status": "online",
                            "containers_running": 0,
                            "containers_total": 0,
                            "updates_available": 0,
                            "cve_counts": fallback_cves or {},
                        }

                for idx, aid in enumerate(clean_ids, start=1):
                    label = names_map.get(aid) or aid
                    if cancel_event.is_set():
                        self._append_log(job_id, f"[CANCELLED] Skipping remaining agent {label} ({aid}).")
                        job_meta["results"][aid] = {
                            "agent_id": aid,
                            "agent_name": label,
                            "status": "cancelled",
                            "message": "Cancelled before execution.",
                        }
                        continue

                    pct = min(95, max(8, int(((idx - 1) / max(1, total)) * 90) + 8))
                    job_meta["progress"] = {
                        "current": idx - 1,
                        "total": total,
                        "percent": pct,
                        "label": f"{action_verbs[clean_action]}: {label} ({idx}/{total})…",
                    }
                    self._write_meta(job_meta)
                    self._append_log(job_id, f"--- [{idx}/{total}] {label} ({aid}) ---")

                    if manager_down_err is not None:
                        reconnected = False
                        try:
                            reconnected = client.wait_for_manager_reconnect(
                                grace=15.0,
                                poll_interval=2.0,
                                log_fn=lambda m: self._append_log(job_id, m),
                            )
                        except ArcaneAPIError:
                            reconnected = False
                        if reconnected:
                            manager_down_err = None
                        else:
                            failed += 1
                            err_text = (
                                f"Skipped {label}: Arcane Manager at {client.base_url} is still unreachable "
                                f"({manager_down_err})."
                            )
                            error_samples.append(f"{label}: {err_text}")
                            self._append_log(job_id, f"[ERROR] {label}: {err_text}")
                            job_meta["results"][aid] = {
                                "agent_id": aid,
                                "agent_name": label,
                                "status": "failed",
                                "error": err_text,
                                "message": err_text,
                            }
                            job_meta["progress"] = {
                                "current": idx,
                                "total": total,
                                "percent": min(98, int((idx / max(1, total)) * 95) + 3),
                                "label": f"Completed {idx}/{total} agents",
                            }
                            self._write_meta(job_meta)
                            continue

                    mapped_tid = agent_to_target.get(aid)
                    opts = target_opts.get(mapped_tid) or {} if mapped_tid else {}
                    if project_backup == "auto":
                        do_backup = bool(opts.get("project_backup", cfg.get("project_backup", False)))
                    else:
                        do_backup = _parse_bool(project_backup, False)

                    try:
                        agent_meta = live_agents.get(aid) or discovered.get(aid) or {"id": aid, "name": label}
                        if clean_action == "check":
                            upd = client.check_agent_updates(
                                aid,
                                initiator=initiator,
                                job_unit=job_id,
                                log_fn=lambda m: self._append_log(job_id, m),
                            )
                            snap = _safe_summarize(aid, agent_meta)
                            avail = int(snap.get("updates_available") or upd.get("available") or 0)
                            total_updates_found += avail
                            cves = snap.get("cve_counts") or {}
                            total_crit += int(cves.get("critical", 0))
                            total_high += int(cves.get("high", 0))
                            msg = (
                                f"{snap['containers_running']}/{snap['containers_total']} containers running · "
                                f"{avail} update(s) available · "
                                f"{cves.get('critical', 0)} Crit / {cves.get('high', 0)} High CVEs"
                            )
                            self._append_log(job_id, f"[OK] {label}: {msg}")
                            if mapped_tid and status_file:
                                record_docker_status(status_file, mapped_tid, snap)
                            job_meta["results"][aid] = {
                                "agent_id": aid,
                                "agent_name": label,
                                "status": "completed",
                                "updates_available": avail,
                                "cve_counts": cves,
                                "containers_running": snap.get("containers_running", 0),
                                "containers_total": snap.get("containers_total", 0),
                                "message": msg,
                            }
                            succeeded += 1

                        elif clean_action == "scan":
                            scan_res = client.scan_agent_vulnerabilities(
                                aid,
                                initiator=initiator,
                                job_unit=job_id,
                                log_fn=lambda m: self._append_log(job_id, m),
                            )
                            snap = _safe_summarize(aid, agent_meta, scan_res.get("cve_counts"))
                            cves = scan_res.get("cve_counts") or snap.get("cve_counts") or {}
                            total_crit += int(cves.get("critical", 0))
                            total_high += int(cves.get("high", 0))
                            if mapped_tid and status_file:
                                record_docker_status(status_file, mapped_tid, snap)
                            has_crit = int(cves.get("critical", 0)) > 0
                            self._append_log(job_id, f"[{'WARN' if has_crit else 'OK'}] {label}: {scan_res['message']}")
                            job_meta["results"][aid] = {
                                "agent_id": aid,
                                "agent_name": label,
                                "status": "completed_with_warnings" if has_crit else "completed",
                                "cve_counts": cves,
                                "message": scan_res["message"],
                            }
                            if has_crit:
                                warned += 1
                                warning_samples.append(f"{label}: {cves.get('critical', 0)} Critical CVE(s)")
                            else:
                                succeeded += 1

                        elif clean_action == "prune":
                            prune_res = client.prune_agent_images(
                                aid,
                                all_unused=True,
                                initiator=initiator,
                                job_unit=job_id,
                                log_fn=lambda m: self._append_log(job_id, m),
                            )
                            snap = _safe_summarize(aid, agent_meta, prune_res.get("cve_counts"))
                            cves = prune_res.get("cve_counts") or snap.get("cve_counts") or {}
                            total_pruned += int(prune_res.get("deleted_images") or 0)
                            total_crit += int(cves.get("critical", 0))
                            total_high += int(cves.get("high", 0))
                            if mapped_tid and status_file:
                                record_docker_status(status_file, mapped_tid, snap)
                            is_warn = bool(prune_res.get("warning"))
                            self._append_log(job_id, f"[{'WARN' if is_warn else 'OK'}] {label}: {prune_res['message']}")
                            job_meta["results"][aid] = {
                                "agent_id": aid,
                                "agent_name": label,
                                "status": "completed_with_warnings" if is_warn else "completed",
                                "deleted_images": prune_res.get("deleted_images", 0),
                                "updates_available": prune_res.get("updates_after", 0),
                                "cve_counts": cves,
                                "message": prune_res["message"],
                            }
                            if is_warn:
                                warned += 1
                                warning_samples.append(f"{label}: {prune_res['message']}")
                            else:
                                succeeded += 1

                        elif clean_action == "patch":
                            patch_res = client.patch_agent_vulnerabilities(
                                aid,
                                initiator=initiator,
                                job_unit=job_id,
                                log_fn=lambda m: self._append_log(job_id, m),
                            )
                            snap = _safe_summarize(aid, agent_meta, patch_res.get("cve_counts"))
                            cves = patch_res.get("cve_counts") or snap.get("cve_counts") or {}
                            total_patched += int(patch_res.get("patched_images") or 0)
                            total_crit += int(cves.get("critical", 0))
                            total_high += int(cves.get("high", 0))
                            if mapped_tid and status_file:
                                record_docker_status(status_file, mapped_tid, snap)
                            is_warn = bool(patch_res.get("warning"))
                            self._append_log(job_id, f"[{'WARN' if is_warn else 'OK'}] {label}: {patch_res['message']}")
                            job_meta["results"][aid] = {
                                "agent_id": aid,
                                "agent_name": label,
                                "status": "completed_with_warnings" if is_warn else "completed",
                                "patched_images": patch_res.get("patched_images", 0),
                                "cve_counts": cves,
                                "message": patch_res["message"],
                            }
                            if is_warn:
                                warned += 1
                                warning_samples.append(f"{label}: {patch_res['message']}")
                            else:
                                succeeded += 1

                        elif clean_action == "update":
                            eff_block_mode = "warn" if bypass_security_gate else str(cfg.get("block_mode") or "warn")
                            upd_res = client.run_coordinated_update(
                                aid,
                                project_backup=do_backup,
                                block_on=str(cfg.get("block_on") or "none"),
                                block_mode=eff_block_mode,
                                auto_prune=bool(cfg.get("auto_prune", True)),
                                target_spec=specs_map.get(aid),
                                executor=executor,
                                initiator=initiator,
                                job_unit=job_id,
                                log_fn=lambda m: self._append_log(job_id, m),
                            )
                            snap = _safe_summarize(aid, agent_meta, upd_res.get("cve_counts"))
                            if snap.get("updates_available", 0) == 0 and upd_res.get("updates_after"):
                                snap["updates_available"] = upd_res.get("updates_after", 0)
                            snap["last_update"] = {
                                "status": upd_res["status"],
                                "timestamp": upd_res["timestamp"],
                                "updates_processed": upd_res["updates_before"],
                                "backups_created": upd_res["backups_created"],
                                "blocked_by_security_gate": upd_res["blocked_by_security_gate"],
                                "message": upd_res["message"],
                            }
                            if mapped_tid and status_file:
                                record_docker_status(status_file, mapped_tid, snap)
                            cves = upd_res.get("cve_counts") or snap.get("cve_counts") or {}
                            total_crit += int(cves.get("critical", 0))
                            total_high += int(cves.get("high", 0))
                            is_warn = bool(upd_res.get("warning"))
                            self._append_log(job_id, f"[{'WARN' if is_warn else 'OK'}] {label}: {upd_res['message']}")
                            job_meta["results"][aid] = {
                                "agent_id": aid,
                                "agent_name": label,
                                "status": "completed_with_warnings" if is_warn else "completed",
                                "updates_processed": upd_res.get("updates_before", 0),
                                "blocked_by_security_gate": upd_res.get("blocked_by_security_gate", False),
                                "cve_counts": cves,
                                "message": upd_res["message"],
                            }
                            if is_warn:
                                warned += 1
                                warning_samples.append(f"{label}: {upd_res['message']}")
                            else:
                                succeeded += 1

                        elif clean_action == "rebuild":
                            reb_res = client.rebuild_local_images(
                                aid,
                                no_cache=bool(no_cache),
                                pull=bool(pull),
                                project_backup=do_backup,
                                target_spec=specs_map.get(aid),
                                initiator=initiator,
                                job_unit=job_id,
                                log_fn=lambda m: self._append_log(job_id, m),
                                executor=executor,
                            )
                            snap = _safe_summarize(aid, agent_meta, reb_res.get("cve_counts"))
                            cves = reb_res.get("cve_counts") or snap.get("cve_counts") or {}
                            total_rebuilt += int(reb_res.get("rebuilt_count") or 0)
                            total_crit += int(cves.get("critical", 0))
                            total_high += int(cves.get("high", 0))
                            if mapped_tid and status_file:
                                record_docker_status(status_file, mapped_tid, snap)
                            is_warn = bool(reb_res.get("warning"))
                            self._append_log(job_id, f"[{'WARN' if is_warn else 'OK'}] {label}: {reb_res['message']}")
                            job_meta["results"][aid] = {
                                "agent_id": aid,
                                "agent_name": label,
                                "status": "completed_with_warnings" if is_warn else "completed",
                                "rebuilt_count": reb_res.get("rebuilt_count", 0),
                                "rebuilt_projects": reb_res.get("rebuilt_projects", []),
                                "rebuilt_compose_dirs": reb_res.get("rebuilt_compose_dirs", []),
                                "unlinked_local_images": reb_res.get("unlinked_local_images", []),
                                "cve_counts": cves,
                                "message": reb_res["message"],
                            }
                            if is_warn:
                                warned += 1
                                warning_samples.append(f"{label}: {reb_res['message']}")
                            else:
                                succeeded += 1

                        elif clean_action == "remediate":
                            reb_res: dict[str, Any] | None = None
                            local_info = {"local_images_total": 0, "local_images_vulnerable": 0, "local_images": []}
                            try:
                                local_info = client.inspect_agent_local_images(aid, use_cache=False)
                            except ArcaneAPIError as local_err:
                                if local_err.code in ("ARCANE_UNREACHABLE", "ARCANE_TIMEOUT"):
                                    if client.wait_for_manager_reconnect(
                                        grace=60.0,
                                        poll_interval=2.0,
                                        log_fn=lambda m: self._append_log(job_id, m),
                                    ):
                                        try:
                                            local_info = client.inspect_agent_local_images(aid, use_cache=False)
                                        except ArcaneAPIError:
                                            pass
                                    else:
                                        raise
                            if int(local_info.get("local_images_total") or 0) > 0:
                                self._append_log(
                                    job_id,
                                    f"[Arcane] Step 1/2: Found {local_info['local_images_total']} local image(s) on {label}; rebuilding Compose stacks…",
                                )
                                reb_res = client.rebuild_local_images(
                                    aid,
                                    no_cache=bool(no_cache),
                                    pull=bool(pull),
                                    project_backup=do_backup,
                                    target_spec=specs_map.get(aid),
                                    initiator=initiator,
                                    job_unit=job_id,
                                    log_fn=lambda m: self._append_log(job_id, m),
                                    executor=executor,
                                )
                            else:
                                self._append_log(
                                    job_id,
                                    f"[Arcane] Step 1/2: No locally built images detected on {label}; skipping local rebuild.",
                                )

                            self._append_log(
                                job_id,
                                f"[Arcane] Step 2/2: Patching registry image CVEs via Copacetic on {label}…",
                            )
                            patch_res = client.patch_agent_vulnerabilities(
                                aid,
                                initiator=initiator,
                                job_unit=job_id,
                                log_fn=lambda m: self._append_log(job_id, m),
                            )
                            snap = _safe_summarize(aid, agent_meta, patch_res.get("cve_counts"))
                            cves = patch_res.get("cve_counts") or snap.get("cve_counts") or {}
                            rebuilt_cnt = int((reb_res or {}).get("rebuilt_count") or 0)
                            patched_cnt = int(patch_res.get("patched_images") or 0)
                            total_rebuilt += rebuilt_cnt
                            total_patched += patched_cnt
                            total_crit += int(cves.get("critical", 0))
                            total_high += int(cves.get("high", 0))
                            if mapped_tid and status_file:
                                record_docker_status(status_file, mapped_tid, snap)
                            is_warn = bool((reb_res or {}).get("warning")) or bool(patch_res.get("warning"))
                            summary_bits: list[str] = []
                            if reb_res is not None:
                                summary_bits.append(f"rebuilt {rebuilt_cnt} local stack(s)")
                            if patch_res.get("bulk_patched") or patched_cnt > 0:
                                summary_bits.append(
                                    "patched registry images"
                                    if patch_res.get("bulk_patched") and patched_cnt == 0
                                    else f"patched {patched_cnt} image(s)"
                                )
                            used_patch_msg_as_summary = False
                            if not summary_bits:
                                summary_bits.append(patch_res.get("message") or "no patchable images found")
                                used_patch_msg_as_summary = bool(patch_res.get("message"))
                            lead = ", ".join(summary_bits)
                            if lead and lead[0].islower():
                                lead = lead[0].upper() + lead[1:]
                            combined_msg = (
                                f"{lead} · "
                                f"{cves.get('critical', 0)} Crit / {cves.get('high', 0)} High CVEs remaining."
                            )
                            if is_warn:
                                warn_parts: list[str] = []
                                if isinstance(reb_res, dict) and reb_res.get("warning") and reb_res.get("message"):
                                    warn_parts.append(str(reb_res.get("message")).strip())
                                if (
                                    not used_patch_msg_as_summary
                                    and isinstance(patch_res, dict)
                                    and patch_res.get("warning")
                                    and patch_res.get("message")
                                ):
                                    warn_parts.append(str(patch_res.get("message")).strip())
                                if warn_parts:
                                    combined_msg = f"{combined_msg} ({'; '.join(warn_parts)})"
                            self._append_log(job_id, f"[{'WARN' if is_warn else 'OK'}] {label}: {combined_msg}")
                            job_meta["results"][aid] = {
                                "agent_id": aid,
                                "agent_name": label,
                                "status": "completed_with_warnings" if is_warn else "completed",
                                "rebuilt_count": rebuilt_cnt,
                                "patched_images": patched_cnt,
                                "rebuilt_projects": (reb_res or {}).get("rebuilt_projects", []),
                                "rebuilt_compose_dirs": (reb_res or {}).get("rebuilt_compose_dirs", []),
                                "unlinked_local_images": (reb_res or {}).get("unlinked_local_images", []),
                                "cve_counts": cves,
                                "message": combined_msg,
                            }
                            if is_warn:
                                warned += 1
                                warning_samples.append(f"{label}: {combined_msg}")
                            else:
                                succeeded += 1

                    except Exception as error:
                        failed += 1
                        err_text = str(error) or "Unknown Arcane error"
                        if isinstance(error, ArcaneAPIError) and error.code in ("ARCANE_UNREACHABLE", "ARCANE_TIMEOUT"):
                            manager_down_err = err_text
                        error_samples.append(f"{label}: {err_text}")
                        self._append_log(job_id, f"[ERROR] {label}: {err_text}")
                        job_meta["results"][aid] = {
                            "agent_id": aid,
                            "agent_name": label,
                            "status": "failed",
                            "error": err_text,
                            "message": err_text,
                        }

                    job_meta["progress"] = {
                        "current": idx,
                        "total": total,
                        "percent": min(98, int((idx / max(1, total)) * 95) + 3),
                        "label": f"Completed {idx}/{total} agents",
                    }
                    self._write_meta(job_meta)

                if cancel_event.is_set():
                    final_state = "cancelled"
                    exit_code = 130
                    summary_msg = f"Cancelled after processing {succeeded + warned + failed}/{total} agents."
                elif failed > 0 and (succeeded + warned) == 0:
                    final_state = "failed"
                    exit_code = 1
                    summary_msg = f"Failed on {failed}/{total} agent{'s' if total != 1 else ''}."
                elif failed > 0 or warned > 0:
                    final_state = "completed_with_warnings"
                    exit_code = 10
                    parts_msg = [f"{succeeded} ok"]
                    if warned:
                        parts_msg.append(f"{warned} warning{'s' if warned != 1 else ''}")
                    if failed:
                        parts_msg.append(f"{failed} failed")
                    summary_msg = f"Finished {total} agent{'s' if total != 1 else ''}: {', '.join(parts_msg)}."
                else:
                    final_state = "completed"
                    exit_code = 0
                    if clean_action == "check":
                        summary_msg = f"Checked {total}/{total} agent{'s' if total != 1 else ''} · {total_updates_found} image update{'s' if total_updates_found != 1 else ''} available."
                    elif clean_action == "scan":
                        summary_msg = f"Scanned {total}/{total} agent{'s' if total != 1 else ''} · {total_crit} Critical, {total_high} High CVEs."
                    elif clean_action == "patch":
                        summary_msg = f"Patched {total}/{total} agent{'s' if total != 1 else ''} ({total_patched} image{'s' if total_patched != 1 else ''} patched)."
                    elif clean_action == "rebuild":
                        summary_msg = (
                            f"Rebuilt local images across {total}/{total} agent{'s' if total != 1 else ''} "
                            f"({total_rebuilt} project{'s' if total_rebuilt != 1 else ''}/stack{'s' if total_rebuilt != 1 else ''} rebuilt)."
                        )
                    elif clean_action == "remediate":
                        summary_msg = (
                            f"Fixed CVEs across {total}/{total} agent{'s' if total != 1 else ''} "
                            f"({total_rebuilt} local stack{'s' if total_rebuilt != 1 else ''} rebuilt, "
                            f"{total_patched} image{'s' if total_patched != 1 else ''} patched · "
                            f"{total_crit} Crit / {total_high} High remaining)."
                        )
                    elif clean_action == "prune":
                        summary_msg = (
                            f"Pruned unused images across {total}/{total} agent{'s' if total != 1 else ''} "
                            f"({total_pruned} image{'s' if total_pruned != 1 else ''} removed · "
                            f"{total_crit} Crit / {total_high} High CVEs remaining)."
                        )
                    else:
                        summary_msg = f"Updated {total}/{total} agent{'s' if total != 1 else ''} via Arcane."

                blocked_agent_ids = [
                    aid
                    for aid, r in job_meta["results"].items()
                    if isinstance(r, dict) and r.get("blocked_by_security_gate")
                ]
                diagnostic = None
                if final_state in {"failed", "completed_with_warnings"}:
                    details = (error_samples + warning_samples)[:3]
                    if blocked_agent_ids and not error_samples:
                        gate_hint = (
                            "Your CVE Security Gate is set to Enforce, so PorkMox paused this redeploy because existing images have open CVEs. "
                            "Run Patch CVEs first, click 'Update anyway (bypass gate)' to pull newer images (which often fix CVEs), "
                            "inspect CVEs in Arcane, or switch Security Gate Mode to Warn only in Connection & Settings."
                        )
                        diag_code = "ARCANE_SECURITY_GATE_BLOCKED"
                    else:
                        gate_hint = (
                            "Check the job log for per-agent details. Verify the Arcane API key role permissions and agent connectivity."
                            if error_samples
                            else "Review warnings in the job log (such as Trivy CVE security gate findings or Copacetic patching prerequisites)."
                        )
                        diag_code = "ARCANE_JOB_ERROR" if error_samples else "ARCANE_JOB_WARNING"
                    diagnostic = {
                        "code": diag_code,
                        "severity": "bad" if final_state == "failed" else "warn",
                        "summary": error_samples[0] if error_samples else (warning_samples[0] if warning_samples else summary_msg),
                        "fix_hint": gate_hint,
                        "details": details,
                        "blocked_agent_ids": blocked_agent_ids,
                    }

                job_meta["state"] = final_state
                job_meta["exit_code"] = exit_code
                job_meta["finished_at"] = _utc_now_iso()
                job_meta["summary"] = summary_msg
                job_meta["diagnostic"] = diagnostic
                job_meta["progress"] = {"current": total, "total": total, "percent": 100, "label": summary_msg}
                self._append_log(job_id, f"=== Job finished ({final_state}): {summary_msg} ===")
                self._write_meta(job_meta)
                invalidate_cache()
                self._prune_old_jobs()
            except Exception as fatal:
                job_meta["state"] = "failed"
                job_meta["exit_code"] = 1
                job_meta["finished_at"] = _utc_now_iso()
                job_meta["summary"] = str(fatal) or "Arcane job failed unexpectedly."
                job_meta["diagnostic"] = {
                    "severity": "bad",
                    "summary": job_meta["summary"],
                    "fix_hint": "Check Arcane Manager connectivity and API key permissions.",
                    "details": [job_meta["summary"]],
                }
                self._append_log(job_id, f"[FATAL] {job_meta['summary']}")
                self._write_meta(job_meta)
            finally:
                with self._lock:
                    self._cancel_events.pop(job_id, None)
                    self._threads.pop(job_id, None)

        thread = threading.Thread(target=worker, name=f"arcane-job-{job_id}", daemon=True)
        with self._lock:
            self._threads[job_id] = thread
        thread.start()
        return dict(job_meta)

    def list_jobs(self, limit: int = 30) -> list[dict[str, Any]]:
        if not self.storage_dir.is_dir():
            return []
        records: list[dict[str, Any]] = []
        for path in self.storage_dir.glob("arcane-*.json"):
            if not ARCANE_JOB_ID_RE.fullmatch(path.stem):
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict) or not data.get("id"):
                continue
            jid = str(data["id"])
            if data.get("state") in {"running", "pending", "starting"}:
                with self._lock:
                    thread = self._threads.get(jid)
                if thread is None or not thread.is_alive():
                    data["state"] = "interrupted"
                    data["finished_at"] = data.get("finished_at") or _utc_now_iso()
                    data["summary"] = data.get("summary") or "Interrupted when WebUI service restarted."
                    try:
                        self._write_meta(data)
                    except OSError:
                        pass
            records.append(data)
        records.sort(key=lambda item: str(item.get("started_at") or ""), reverse=True)
        running = [r for r in records if r.get("state") in {"running", "pending", "starting"}]
        finished = [r for r in records if r.get("state") not in {"running", "pending", "starting"}]
        merged = running + finished[:max(0, limit - len(running))]
        merged.sort(key=lambda item: str(item.get("started_at") or ""), reverse=True)
        return merged

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        if not ARCANE_JOB_ID_RE.fullmatch(job_id):
            return None
        path = self._meta_path(job_id)
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError):
            return None

    def read_log(self, job_id: str, tail_lines: int | None = None) -> str | None:
        if not ARCANE_JOB_ID_RE.fullmatch(job_id):
            return None
        path = self._log_path(job_id)
        if not path.is_file():
            return None
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        if tail_lines is not None and tail_lines > 0:
            lines = raw.splitlines()
            return "\n".join(lines[-tail_lines:])
        return raw

    def start_enroll_job(
        self,
        cfg: dict[str, Any],
        target_spec: dict[str, Any],
        *,
        agent_name: str,
        manager_url: str = "",
        enrollment_token: str = "",
        transport: str = "auto",
        install_docker: bool = False,
        replace_existing: bool = True,
        auto_map: bool = True,
        config_path: Path | str | None = None,
        status_file: Path | str | None = None,
        initiator: str = "webui",
        poll_timeout: float = 45.0,
        poll_interval: float = 2.0,
        client_factory=None,
        executor=None,
    ) -> dict[str, Any]:
        """Install & enroll the Arcane Agent container on a Proxmox LXC/VM/Host/External target."""
        if not cfg.get("enabled"):
            raise ArcaneConfigError("Arcane integration is disabled.")
        clean_name = validate_agent_name(agent_name)
        clean_transport = validate_agent_transport(transport)
        effective_mgr_url = validate_arcane_url(manager_url) if str(manager_url or "").strip() else resolve_arcane_base_url(
            str(cfg.get("url") or ""), cfg.get("port")
        )
        if not effective_mgr_url:
            raise ArcaneConfigError("Arcane Manager URL must be configured before enrolling an agent.")
        manual_token = validate_enrollment_token(enrollment_token) if str(enrollment_token or "").strip() else ""

        canonical_target = str(target_spec.get("canonical_id") or target_spec.get("target_id") or "").strip()
        target_display = str(target_spec.get("display_name") or canonical_target or clean_name)

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        job_id = f"arcane-enroll-{stamp}-{secrets.token_hex(3)}"
        meta: dict[str, Any] = {
            "id": job_id,
            "unit": job_id,
            "type": "arcane",
            "action": "enroll",
            "action_label": "Install & Connect Agent",
            "state": "running",
            "initiator": str(initiator or "webui"),
            "agent_ids": [],
            "agent_names": {},
            "target_summary": f"{target_display} -> {clean_name}",
            "started_at": _utc_now_iso(),
            "finished_at": None,
            "exit_code": None,
            "progress": {
                "current": 0,
                "total": 5,
                "percent": 5,
                "label": f"Preparing Arcane agent enrollment on {target_display}…",
            },
            "summary": "",
            "results": {},
            "warnings": [],
            "errors": [],
        }
        cancel_event = threading.Event()
        self._write_meta(meta)
        self._append_log(
            job_id,
            f"[Arcane] Starting agent installation & enrollment for {target_display} (agent name: {clean_name}, manager: {effective_mgr_url}).",
        )
        with self._lock:
            self._cancel_events[job_id] = cancel_event

        worker = threading.Thread(
            target=self._run_enroll_job,
            args=(
                job_id,
                dict(cfg),
                dict(target_spec),
                clean_name,
                effective_mgr_url,
                manual_token,
                clean_transport,
                bool(install_docker),
                bool(replace_existing),
                bool(auto_map),
                Path(config_path) if config_path else None,
                Path(status_file) if status_file else None,
                str(initiator or "webui"),
                float(poll_timeout),
                float(poll_interval),
                cancel_event,
                client_factory,
                executor,
            ),
            daemon=True,
        )
        with self._lock:
            self._threads[job_id] = worker
        worker.start()
        return meta

    def _run_enroll_job(
        self,
        job_id: str,
        cfg: dict[str, Any],
        target_spec: dict[str, Any],
        agent_name: str,
        manager_url: str,
        manual_token: str,
        transport: str,
        install_docker: bool,
        replace_existing: bool,
        auto_map: bool,
        config_path: Path | None,
        status_file: Path | None,
        initiator: str,
        poll_timeout: float,
        poll_interval: float,
        cancel_event: threading.Event,
        client_factory=None,
        executor=None,
    ) -> None:
        meta = self.get_job(job_id) or {"id": job_id, "unit": job_id, "action": "enroll", "results": {}, "warnings": [], "errors": []}
        secret_token = manual_token

        def log_safe(msg: str) -> None:
            self._append_log(job_id, _redact_token_text(msg, secret_token))

        def update_step(step_num: int, pct: int, label: str) -> None:
            meta["progress"] = {"current": step_num, "total": 5, "percent": pct, "label": label}
            self._write_meta(meta)

        canonical_target = str(target_spec.get("canonical_id") or target_spec.get("target_id") or "").strip()
        target_display = str(target_spec.get("display_name") or canonical_target or agent_name)

        try:
            client = client_factory(cfg) if callable(client_factory) else ArcaneClient.from_config(cfg)

            # Step 1: Snapshot existing agents and obtain enrollment token
            update_step(1, 15, "Requesting enrollment token from Arcane Manager…")
            before_agents = {}
            try:
                for a in client.list_agents(force=True):
                    if isinstance(a, dict) and a.get("id") is not None:
                        before_agents[str(a["id"]).strip()] = a
            except ArcaneAPIError as err:
                log_safe(f"[Arcane] Warning: could not read initial agent list: {err}")

            precreated_agent_id = ""
            if secret_token:
                log_safe("[Arcane] Using user-supplied manual enrollment token (arc_etkn_***).")
            else:
                token_info = client.create_enrollment_token(
                    agent_name,
                    manager_url=manager_url,
                    initiator=initiator,
                    log_fn=log_safe,
                )
                secret_token = token_info["token"]
                precreated_agent_id = str(token_info.get("agent_id") or "")

            if cancel_event.is_set():
                raise InterruptedError("Cancelled by user.")

            # Step 2: Build installer script & execute on target
            update_step(2, 40, f"Installing arcane-agent container on {target_display}…")
            artifacts = build_agent_install_artifacts(
                manager_url,
                secret_token,
                agent_name=agent_name,
                transport=transport,
                install_docker=install_docker,
                replace_existing=replace_existing,
                agent_image=cfg.get("agent_image"),
            )
            run_fn = executor if callable(executor) else execute_target_install_script
            rc = run_fn(
                target_spec,
                artifacts["install_script"],
                token_to_redact=secret_token,
                log_fn=log_safe,
            )
            if rc != 0:
                raise RuntimeError(f"Agent installation on {target_display} exited with code {rc}.")

            if cancel_event.is_set():
                raise InterruptedError("Cancelled by user.")

            # Step 3: Wait for the new agent to appear & come online in Arcane Manager
            update_step(3, 72, f"Waiting for '{agent_name}' to connect to Arcane Manager…")
            log_safe(f"[Arcane] Waiting up to {int(poll_timeout)}s for agent '{agent_name}' to register with Arcane Manager...")
            matched_agent: dict[str, Any] | None = None
            deadline = time.monotonic() + max(1.0, poll_timeout)
            norm_name = agent_name.casefold()

            while time.monotonic() < deadline and not cancel_event.is_set():
                try:
                    current_agents = client.list_agents(force=True)
                except ArcaneAPIError:
                    current_agents = []
                # Prefer exact pre-created ID, then newly appeared agent, then matching name/hostname
                for a in current_agents:
                    if not isinstance(a, dict) or a.get("id") is None:
                        continue
                    aid = str(a["id"]).strip()
                    aname = str(a.get("name") or "").strip().casefold()
                    ahost = str(a.get("hostname") or "").strip().casefold()
                    if precreated_agent_id and aid == precreated_agent_id:
                        matched_agent = a
                        break
                    if aid not in before_agents:
                        matched_agent = a
                        break
                    if aname == norm_name or ahost == norm_name:
                        matched_agent = a
                if matched_agent is not None:
                    st = str(matched_agent.get("status") or "").strip().lower()
                    if st == "online" or matched_agent.get("online") is True or not st:
                        break
                time.sleep(max(0.05, poll_interval))

            if cancel_event.is_set():
                raise InterruptedError("Cancelled by user.")

            # Step 4: Optional auto-mapping in arcane.conf + status.json refresh
            matched_id = str(matched_agent.get("id")).strip() if matched_agent and matched_agent.get("id") is not None else precreated_agent_id
            matched_display = str(matched_agent.get("name") or agent_name) if matched_agent else agent_name
            if matched_id:
                meta["agent_ids"] = [matched_id]
                meta["agent_names"] = {matched_id: matched_display}
                log_safe(f"[Arcane] Agent connected to Arcane Manager: {matched_display} (ID: {matched_id}).")
                if auto_map and canonical_target and config_path is not None:
                    update_step(4, 90, f"Mapping Proxmox target {canonical_target} to Arcane agent {matched_id}…")
                    try:
                        latest_cfg = load_config(config_path)
                        mappings = dict(latest_cfg.get("mappings") or {})
                        mappings[canonical_target] = matched_id
                        latest_cfg["mappings"] = mappings
                        save_config(config_path, latest_cfg)
                        log_safe(f"[Arcane] Saved Proxmox mapping: {canonical_target} -> {matched_id}.")
                    except Exception as map_err:
                        warn_msg = f"Agent installed and connected, but could not save mapping: {map_err}"
                        meta.setdefault("warnings", []).append(warn_msg)
                        log_safe(f"[Arcane] WARNING: {warn_msg}")
                if status_file and canonical_target:
                    try:
                        snap = client.summarize_agent(matched_id, matched_agent, force=True)
                        record_docker_status(status_file, canonical_target, snap)
                    except Exception:
                        pass
                meta["results"][matched_id] = {
                    "status": "completed",
                    "detail": f"Installed & connected ({matched_display})",
                }
                meta["state"] = "completed_with_warnings" if meta.get("warnings") else "completed"
                meta["exit_code"] = 0
                meta["summary"] = f"Arcane agent '{matched_display}' installed on {target_display} and connected to Arcane Manager."
            else:
                warn_msg = (
                    f"Container arcane-agent is running on {target_display}, but did not appear in Arcane Manager within {int(poll_timeout)}s. "
                    "Verify the target can reach the Arcane Manager URL and click Refresh Docker status."
                )
                meta.setdefault("warnings", []).append(warn_msg)
                meta["state"] = "completed_with_warnings"
                meta["exit_code"] = 0
                meta["summary"] = warn_msg
                log_safe(f"[Arcane] WARNING: {warn_msg}")

            invalidate_cache()
            meta["progress"] = {"current": 5, "total": 5, "percent": 100, "label": "Completed"}
        except InterruptedError:
            meta["state"] = "cancelled"
            meta["exit_code"] = 130
            meta["summary"] = "Cancelled by user."
            log_safe("[Arcane] Agent enrollment cancelled by user.")
        except Exception as exc:
            err_text = _redact_token_text(str(exc), secret_token) or "Arcane agent installation failed."
            meta["state"] = "failed"
            meta["exit_code"] = 1
            meta["summary"] = err_text
            meta.setdefault("errors", []).append(err_text)
            log_safe(f"[Arcane] ERROR: {err_text}")
        finally:
            meta["finished_at"] = _utc_now_iso()
            self._write_meta(meta)
            with self._lock:
                self._cancel_events.pop(job_id, None)
                self._threads.pop(job_id, None)
            self._prune_old_jobs()

    def cancel_job(self, job_id: str) -> dict[str, Any] | None:
        job = self.get_job(job_id)
        if not job:
            return None
        with self._lock:
            ev = self._cancel_events.get(job_id)
        if ev is not None:
            ev.set()
            self._append_log(job_id, "[Arcane] Cancellation requested by user.")
        elif job.get("state") in {"running", "pending", "starting"}:
            job["state"] = "cancelled"
            job["finished_at"] = _utc_now_iso()
            job["summary"] = "Cancelled by user."
            self._write_meta(job)
        return self.get_job(job_id)

    def clear_jobs(self, include_running: bool = False) -> dict[str, Any]:
        if not self.storage_dir.is_dir():
            return {"cleared": 0, "stopped": 0, "remaining": 0, "message": "No Arcane jobs to clear."}
        cleared = 0
        stopped = 0
        remaining = 0
        for job in self.list_jobs(limit=200):
            jid = str(job.get("id") or "")
            if not ARCANE_JOB_ID_RE.fullmatch(jid):
                continue
            active = job.get("state") in {"running", "pending", "starting"}
            if active:
                if not include_running:
                    remaining += 1
                    continue
                self.cancel_job(jid)
                stopped += 1
            for p in (self._meta_path(jid), self._log_path(jid)):
                try:
                    p.unlink()
                except FileNotFoundError:
                    pass
            cleared += 1
        if stopped and cleared:
            msg = f"Stopped {stopped} running Arcane job{'s' if stopped != 1 else ''} and cleared {cleared} job{'s' if cleared != 1 else ''}."
        elif cleared:
            msg = f"Cleared {cleared} finished Arcane job{'s' if cleared != 1 else ''}."
        else:
            msg = "No Arcane jobs to clear."
        return {"cleared": cleared, "stopped": stopped, "remaining": remaining, "message": msg}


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
            client.check_agent_updates(aid, initiator=args.initiator)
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
                auto_prune=bool(cfg.get("auto_prune", True)),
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
