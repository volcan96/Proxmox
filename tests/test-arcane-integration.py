#!/usr/bin/env python3
"""Regression tests for the PorkMox x Arcane integration (Phases 1, 2, and 3)."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ARCANE_CLIENT_PATH = ROOT / "web-ui" / "arcane_client.py"
SERVER_PATH = ROOT / "web-ui" / "server.py"
JOB_RUNNER_PATH = ROOT / "job-runner.sh"
STATUS_MODEL_PATH = ROOT / "status-model.sh"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


arcane = load_module("arcane_client_test", ARCANE_CLIENT_PATH)
server_mod = load_module("porkmox_server_test", SERVER_PATH)


class MockArcaneState:
    def __init__(self):
        self.expected_key = "arc_secret_test_key_12345"
        self.calls: list[tuple[str, str, dict]] = []
        self.critical_cves = 0
        self.high_cves = 0
        self.updates_available = 2
        self.updater_run_count = 0
        self.backup_calls: list[str] = []
        self.scan_calls: list[str] = []
        self.patch_calls: list[str] = []
        self.check_payloads: list[tuple[str, dict]] = []
        self.redirect_to_other_origin = False
        self.return_html = False
        self.legacy_environments_only = False
        self.strict_check_requires_image_ref = False
        self.disable_check_all = False
        self.extra_agents: list[dict] = []
        self.enroll_endpoint_mode = "enrollment-tokens"
        self.enroll_forbid = False
        self.issued_token = "arc_etkn_supersecret_enroll_987654321"
        self.vuln_summaries_post_only = False
        self.images_503 = False
        self.check_action_mode = ""  # "", "body:all", "query:full-check", "503"
        self.openapi_spec: dict | None = None
        self.deleted_agents: list[str] = []
        self.custom_images: list[dict] | None = None
        self.custom_containers: list[dict] | None = None
        self.custom_projects: list[dict] | None = None
        self.project_details: dict[str, dict] = {}
        self.build_calls: list[tuple[str, dict]] = []
        self.deploy_calls: list[str] = []
        self.clear_cves_on_build = False


def start_mock_arcane_server(state: MockArcaneState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt, *_args):
            return

        def _send(self, code: int, payload: dict | list):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            if self.headers.get("X-API-Key") != state.expected_key:
                self._send(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self):  # noqa: N802
            if state.redirect_to_other_origin:
                self.send_response(302)
                self.send_header("Location", "http://evil.example.invalid/steal")
                self.end_headers()
                return
            if state.return_html:
                body = b"<!DOCTYPE html><html><head><title>Login</title></head><body>Not API</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if not self._check_auth():
                return
            path = urlsplit(self.path).path
            state.calls.append(("GET", path, dict(self.headers)))
            prefix = "/api/environments" if state.legacy_environments_only else "/api/agents"
            if path == prefix:
                self._send(200, {
                    "data": [
                        {"id": "agent-105", "name": "docker-media", "hostname": "docker-media", "status": "online"},
                        {"id": "0", "name": "arcane-local", "hostname": "pve1", "status": "online"},
                        *state.extra_agents,
                    ]
                })
            elif path == "/api/roles/permissions":
                self._send(200, {"data": ["agents:read", "updater:run", "vulnerabilities:scan"]})
            elif path == "/api/openapi.json" and state.openapi_spec is not None:
                self._send(200, state.openapi_spec)
            elif path == f"{prefix}/agent-105/containers":
                if state.custom_containers is not None:
                    self._send(200, {"data": state.custom_containers})
                else:
                    self._send(200, {
                        "data": [
                            {"id": "c1", "name": "plex", "image": "lscr.io/linuxserver/plex:latest", "state": "running"},
                            {"id": "c2", "name": "jellyfin", "image": "jellyfin/jellyfin:latest", "state": "running"},
                            {"id": "c3", "name": "stopped-helper", "image": "alpine:3.20", "state": "exited"},
                        ]
                    })
            elif path == f"{prefix}/0/containers":
                self._send(200, {
                    "data": [
                        {"id": "c0", "name": "arcane", "image": "ghcr.io/getarcaneapp/manager:latest", "state": "running"},
                    ]
                })
            elif path == f"{prefix}/agent-105/images/updates/summary":
                self._send(200, {"data": {"updatesAvailable": state.updates_available}})
            elif path == f"{prefix}/0/images/updates/summary":
                self._send(200, {"data": {"updatesAvailable": 0}})
            elif path == f"{prefix}/agent-105/images/vulnerabilities/summaries":
                if state.vuln_summaries_post_only:
                    self._send(405, {"error": "method not allowed"})
                else:
                    self._send(200, {
                        "data": [
                            {
                                "imageId": "sha256:abc123",
                                "imageName": "local-custom-app:latest",
                                "critical": state.critical_cves,
                                "high": state.high_cves,
                                "medium": 1,
                                "low": 2,
                            }
                        ]
                    })
            elif path == f"{prefix}/agent-105/vulnerabilities/summary":
                if state.vuln_summaries_post_only:
                    self._send(404, {"error": "not found"})
                else:
                    self._send(200, {
                        "data": {
                            "summary": {
                                "critical": state.critical_cves,
                                "high": state.high_cves,
                                "medium": 1,
                                "low": 2,
                            }
                        }
                    })
            elif path in (f"{prefix}/0/images/vulnerabilities/summaries", f"{prefix}/0/vulnerabilities/summary"):
                self._send(200, {"data": []})
            elif path == f"{prefix}/agent-105/projects":
                if state.check_action_mode == "503":
                    self._send(503, {"error": "agent offline"})
                elif state.custom_projects is not None:
                    self._send(200, {"data": state.custom_projects})
                else:
                    self._send(200, {"data": [{"id": "proj-media", "name": "media-stack"}]})
            elif path.startswith(f"{prefix}/agent-105/projects/"):
                pid = path[len(f"{prefix}/agent-105/projects/"):]
                if pid in state.project_details:
                    self._send(200, {"data": state.project_details[pid]})
                else:
                    self._send(404, {"error": f"project not found: {pid}"})
            elif path == f"{prefix}/0/projects":
                self._send(200, {"data": []})
            elif path in (f"{prefix}/agent-105/images", f"{prefix}/0/images"):
                if state.images_503 and path.startswith(f"{prefix}/agent-105/"):
                    self._send(503, {"error": "agent offline"})
                elif state.custom_images is not None and path.startswith(f"{prefix}/agent-105/"):
                    self._send(200, {"data": state.custom_images})
                else:
                    self._send(200, {"data": [{"id": "sha256:abc123", "repoTags": ["ghcr.io/demo/app:latest"]}]})
            elif path in (f"{prefix}/agent-105/updater/status", f"{prefix}/0/updater/status"):
                self._send(200, {"data": {"running": False, "state": "completed", "updated": 2}})
            elif path == f"{prefix}/agent-109/containers":
                self._send(200, {"data": [{"id": "c9", "name": "nginx", "image": "nginx:latest", "state": "running"}]})
            elif path == f"{prefix}/agent-109/images/updates/summary":
                self._send(200, {"data": {"updatesAvailable": 0}})
            elif path == f"{prefix}/agent-109/images/vulnerabilities/summaries":
                self._send(200, {"data": []})
            elif path == "/api/enrollment-tokens/et-1/token":
                self._send(200, {"data": {"token": state.issued_token}})
            else:
                self._send(404, {"error": f"not found: {path}"})

        def do_POST(self):  # noqa: N802
            if not self._check_auth():
                return
            length = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(length) if length else b""
            try:
                body_json = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except Exception:
                body_json = {}
            parsed_req = urlsplit(self.path)
            path = parsed_req.path
            query = parsed_req.query
            state.calls.append(("POST", self.path, dict(self.headers)))
            if path.endswith("/images/updates/check-all"):
                state.check_payloads.append((self.path, body_json))
                if state.check_action_mode == "503":
                    self._send(503, {"error": "agent offline"})
                elif state.disable_check_all or state.check_action_mode:
                    self._send(404, {"error": "check-all disabled in test"})
                else:
                    self._send(200, {"data": {"checked": True, "updatesAvailable": state.updates_available}})
            elif path.endswith("/images/updates/check-batch"):
                state.check_payloads.append((self.path, body_json))
                if state.check_action_mode:
                    self._send(404, {"error": "check-batch disabled in test"})
                    return
                refs = body_json.get("imageRefs") if isinstance(body_json, dict) else None
                if isinstance(refs, list) and refs:
                    self._send(200, {"data": {"checked": len(refs)}})
                else:
                    self._send(400, {"error": "imageRefs is required"})
            elif path.endswith("/images/updates/check"):
                state.check_payloads.append((self.path, body_json))
                if state.check_action_mode == "503":
                    self._send(503, {"error": "agent offline"})
                elif state.check_action_mode.startswith("body:"):
                    expected_act = state.check_action_mode.split(":", 1)[1]
                    got_act = str(body_json.get("action") or "") if isinstance(body_json, dict) else ""
                    if got_act == expected_act:
                        self._send(200, {"data": {"checked": True, "updatesAvailable": state.updates_available}})
                    else:
                        self._send(400, {"error": f"invalid action: {got_act}"})
                elif state.check_action_mode.startswith("query:"):
                    expected_act = state.check_action_mode.split(":", 1)[1]
                    got_act = query.split("action=", 1)[1].split("&", 1)[0] if "action=" in query else ""
                    if got_act == expected_act:
                        self._send(200, {"data": {"checked": True, "updatesAvailable": state.updates_available}})
                    else:
                        self._send(400, {"error": f"invalid action: {got_act}"})
                elif state.strict_check_requires_image_ref and not (isinstance(body_json, dict) and body_json.get("imageRef")):
                    self._send(400, {"error": "imageRef is required"})
                else:
                    self._send(200, {"data": {"checked": True, "updatesAvailable": state.updates_available}})
            elif path.endswith("/projects/proj-media/backups") or path.endswith("/backups"):
                state.backup_calls.append(path)
                self._send(200, {"data": {"backupId": "bk-1"}})
            elif re.search(r"/projects/[A-Za-z0-9_.-]+/build$", path):
                state.build_calls.append((self.path, body_json))
                if state.clear_cves_on_build:
                    state.critical_cves = 0
                    state.high_cves = 0
                ndjson = (
                    json.dumps({"log": "Step 1/3 : FROM python:3.12-slim (pulling latest)"}) + "\n"
                    + json.dumps({"log": "Step 2/3 : RUN apt-get update && apt-get upgrade -y"}) + "\n"
                    + json.dumps({"log": "Successfully built local-custom-app:latest", "done": True}) + "\n"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Content-Length", str(len(ndjson)))
                self.end_headers()
                self.wfile.write(ndjson)
            elif re.search(r"/projects/[A-Za-z0-9_.-]+/(?:deploy|up|redeploy)$", path):
                state.deploy_calls.append(self.path)
                self._send(200, {"data": {"deployed": True}})
            elif path.endswith("/vulnerabilities/scan-all") or path.endswith("/vulnerabilities/scan"):
                state.scan_calls.append(path)
                self._send(200, {"data": {"scanned": True}})
            elif path.endswith("/images/vulnerabilities/summaries"):
                self._send(200, {
                    "data": [
                        {
                            "imageId": "sha256:abc123",
                            "critical": state.critical_cves,
                            "high": state.high_cves,
                            "medium": 1,
                            "low": 2,
                        }
                    ]
                })
            elif path.endswith("/vulnerabilities/patch") or path.endswith("/patch"):
                state.patch_calls.append(path)
                self._send(200, {"data": {"patched": True}})
            elif path.endswith("/updater/run"):
                state.updater_run_count += 1
                self._send(200, {"data": {"started": True}})
            elif path == "/api/enrollment-tokens":
                if state.enroll_forbid:
                    self._send(403, {"error": "forbidden: missing enrollment-tokens:create"})
                elif state.enroll_endpoint_mode == "enrollment-tokens":
                    self._send(201, {"data": {"id": "et-1", "token": state.issued_token}})
                elif state.enroll_endpoint_mode == "two-step":
                    self._send(201, {"data": {"id": "et-1"}})
                else:
                    self._send(404, {"error": "enrollment-tokens endpoint unavailable"})
            elif path in ("/api/agents", "/api/environments"):
                if state.enroll_forbid:
                    self._send(403, {"error": "forbidden: missing agents:create"})
                elif state.enroll_endpoint_mode == "deployment-snippet":
                    self._send(201, {"data": {"id": "agent-109", "name": body_json.get("name") or "docker-new"}})
                else:
                    self._send(201, {"data": {"id": "agent-109", "name": body_json.get("name") or "docker-new", "enrollmentToken": state.issued_token}})
            elif path.endswith("/deployment"):
                self._send(200, {
                    "data": {
                        "dockerCompose": f"services:\n  arcane-agent:\n    environment:\n      - ARCANE_AGENT=true\n      - ARCANE_AGENT_TOKEN={state.issued_token}\n"
                    }
                })
            else:
                self._send(404, {"error": f"not found: {path}"})

        def do_DELETE(self):  # noqa: N802
            if not self._check_auth():
                return
            path = urlsplit(self.path).path
            state.calls.append(("DELETE", path, dict(self.headers)))
            prefix = "/api/environments" if state.legacy_environments_only else "/api/agents"
            if path.startswith(f"{prefix}/"):
                aid = path[len(f"{prefix}/"):]
                state.deleted_agents.append(aid)
                state.extra_agents = [a for a in state.extra_agents if str(a.get("id") or "") != aid]
                self._send(200, {"data": {"deleted": True, "id": aid}})
                return
            self._send(404, {"error": f"not found: {path}"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def test_config_security_and_roundtrip():
    with tempfile.TemporaryDirectory() as tmp:
        conf = Path(tmp) / "arcane.conf"
        # Missing file -> disabled default
        cfg = arcane.load_config(conf)
        assert cfg["enabled"] is False
        assert cfg["api_key"] == ""

        # Save atomic 0600 config
        saved = arcane.save_config(conf, {
            "enabled": True,
            "url": "https://arcane.local:3552/",
            "api_key": "arc_live_supersecret_9999",
            "verify_tls": True,
            "block_on": "critical",
            "block_mode": "enforce",
            "project_backup": True,
            "update_with_guest": True,
            "mappings": [
                {"target_id": "105", "agent_id": "agent-105", "update_with_guest": True, "project_backup": True}
            ],
        })
        mode = stat.S_IMODE(conf.lstat().st_mode)
        assert mode == 0o600, f"Expected 0600, got {oct(mode)}"
        assert saved["url"] == "https://arcane.local:3552"
        assert saved["mappings"] == {"105": "agent-105"}

        # Public view must NEVER expose raw API key
        view = arcane.public_config_view(saved)
        assert "api_key" not in view
        assert view["api_key_configured"] is True
        assert "supersecret" not in json.dumps(view)

        # Saving without api_key preserves existing key
        saved2 = arcane.save_config(conf, {
            "enabled": True,
            "url": "https://arcane.local:3552",
            "api_key": "",
            "mappings": {"105": "agent-105"},
        })
        assert saved2["api_key"] == "arc_live_supersecret_9999"

        # clear_api_key clears it
        saved3 = arcane.save_config(conf, {
            "enabled": False,
            "url": "https://arcane.local:3552",
            "clear_api_key": True,
        })
        assert saved3["api_key"] == ""

        # Fail-closed on overly permissive mode (0644)
        os.chmod(conf, 0o644)
        try:
            arcane.load_config(conf)
            raise AssertionError("Should reject 0644 arcane.conf")
        except arcane.ArcaneConfigError:
            pass
        os.chmod(conf, 0o600)

        # Fail-closed on symlink
        link = Path(tmp) / "symlink.conf"
        link.symlink_to(conf)
        try:
            arcane.load_config(link)
            raise AssertionError("Should reject symlinked arcane.conf")
        except arcane.ArcaneConfigError:
            pass

        # Reject invalid URL schemes / embedded credentials
        for bad_url in ("javascript:alert(1)", "file:///etc/passwd", "https://user:pass@arcane.local", "https://arcane.local?x=1"):
            try:
                arcane.validate_arcane_url(bad_url)
                raise AssertionError(f"Should reject URL: {bad_url}")
            except arcane.ArcaneConfigError:
                pass

        # Optional port persistence + URL resolution (IPv4, hostname, IPv6) + invalid port rejection
        saved_port = arcane.save_config(conf, {
            "enabled": True,
            "url": "https://192.168.1.124",
            "port": "3552",
            "api_key": "arc_live_port_test_key",
        })
        assert saved_port["port"] == 3552
        assert arcane.load_config(conf)["port"] == 3552
        port_view = arcane.public_config_view(saved_port)
        assert port_view["port"] == 3552
        assert port_view["effective_url"] == "https://192.168.1.124:3552"
        assert arcane.resolve_arcane_base_url("http://[::1]/arcane", 8443) == "http://[::1]:8443/arcane"
        for bad_port in ("0", "65536", "-1", "abc"):
            try:
                arcane.validate_arcane_port(bad_port)
                raise AssertionError(f"Should reject port: {bad_port}")
            except arcane.ArcaneConfigError:
                pass


def test_strict_route_allowlist():
    # Allowed routes
    assert arcane.is_allowed_request("GET", "/api/agents")
    assert arcane.is_allowed_request("GET", "/api/agents/agent-105/containers")
    assert arcane.is_allowed_request("GET", "/api/agents/0/images/vulnerabilities/summaries")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/images/updates/check")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/images/updates/check?action=all")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/images/updates/check/sha256%3Aabc")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/updater/run")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/projects/proj-1/backups")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/images/sha256%3Aabc/vulnerabilities/scan")
    assert arcane.is_allowed_request("POST", "/api/enrollment-tokens")
    assert arcane.is_allowed_request("GET", "/api/enrollment-tokens/et-1/token")
    assert arcane.is_allowed_request("POST", "/api/agents")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-109/deployment")
    assert arcane.is_allowed_request("GET", "/api/openapi.json")
    assert arcane.is_allowed_request("DELETE", "/api/agents/agent-105")
    assert arcane.is_allowed_request("DELETE", "/api/environments/agent-105")

    # Blocked dangerous / non-allowlisted routes
    for method, path in (
        ("POST", "/api/agents/agent-105/containers/c1/exec"),
        ("GET", "/api/agents/agent-105/containers/c1/attach"),
        ("GET", "/api/agents/agent-105/terminal"),
        ("GET", "/api/users"),
        ("POST", "/api/api-keys"),
        ("DELETE", "/api/agents/0"),
        ("DELETE", "/api/environments/0"),
        ("DELETE", "/api/agents/agent-105/containers/c1"),
        ("DELETE", "/api/users"),
        ("DELETE", "/api/api-keys/1"),
        ("DELETE", "/api/agents/agent-105?force=1"),
        ("GET", "/api/agents/../users"),
        ("GET", "/api/agents?all=1"),
        ("GET", "/api/agents/agent-105/images/updates/check?action=all"),
        ("POST", "/api/agents/agent-105/images/updates/check?foo=bar"),
        ("POST", "/api/agents/agent-105/images/updates/check?action=all&x=1"),
        ("POST", "/api/agents/agent-105/containers"),
    ):
        assert not arcane.is_allowed_request(method, path), f"Must reject {method} {path}"


def test_phase1_phase2_phase3_end_to_end():
    state = MockArcaneState()
    srv, base_url = start_mock_arcane_server(state)
    try:
        arcane.invalidate_cache()
        client = arcane.ArcaneClient(base_url, state.expected_key, verify_tls=True, cache_ttl=45)

        # Phase 1: list agents + auto-mapping suggestion + summary + TTL cache
        agents = client.list_agents(force=True)
        assert len(agents) == 2
        suggestions = arcane.suggest_agent_mappings(
            agents,
            proxmox_resources=[
                {"type": "lxc", "vmid": 105, "name": "docker-media", "node": "pve1"},
                {"type": "node", "node": "pve1"},
            ],
            status_targets=[],
        )
        by_id = {s["agent_id"]: s for s in suggestions}
        assert by_id["agent-105"]["suggested_target_id"] == "105"
        assert by_id["0"]["suggested_target_id"] == "host:pve1"

        cfg = {
            "enabled": True,
            "url": base_url,
            "api_key": state.expected_key,
            "verify_tls": True,
            "block_on": "none",
            "block_mode": "warn",
            "project_backup": True,
            "update_with_guest": False,
            "cache_ttl": 45,
            "mappings": {"105": "agent-105"},
            "target_options": {"105": {"update_with_guest": False, "project_backup": True}},
        }
        summary = client.summarize_mapped_targets(cfg, force=True)
        t105 = summary["targets"]["105"]
        assert t105["containers_running"] == 2
        assert t105["containers_total"] == 3
        assert t105["updates_available"] == 2
        assert t105["deep_link"] == f"{base_url}/agents/agent-105/containers"

        # Cache hit avoids duplicate GET calls
        calls_before = len(state.calls)
        client.summarize_mapped_targets(cfg, force=False)
        assert len(state.calls) == calls_before, "Expected cached response without extra HTTP calls"

        # Cross-origin redirect must be blocked
        state.redirect_to_other_origin = True
        try:
            client.list_agents(force=True)
            raise AssertionError("Cross-origin redirect should be blocked")
        except arcane.ArcaneAPIError as err:
            assert err.code == "ARCANE_REDIRECT_BLOCKED"
        finally:
            state.redirect_to_other_origin = False

        # Phase 2: coordinated update with project backup + audit headers + status.json recording
        with tempfile.TemporaryDirectory() as tmp:
            status_file = Path(tmp) / "status.json"
            status_file.write_text(json.dumps({
                "generated_at": "2026-12-12T10:00:00Z",
                "targets": [{"id": "105", "type": "lxc", "name": "docker-media", "node": "pve1", "status": "ok"}],
            }), encoding="utf-8")

            res = client.run_coordinated_update(
                "agent-105",
                project_backup=True,
                block_on="none",
                block_mode="warn",
                initiator="admin",
                job_unit="ultimate-updater-arcane-update-105-20261212-120000-1-1",
                poll_interval=0.05,
                poll_timeout=5.0,
            )
            assert res["status"] == "success"
            assert res["blocked_by_security_gate"] is False
            assert state.updater_run_count == 1
            assert len(state.backup_calls) == 1

            # Verify audit headers on updater/run POST
            run_posts = [c for c in state.calls if c[0] == "POST" and c[1] == "/api/agents/agent-105/updater/run"]
            assert len(run_posts) == 1
            hdrs = {k.lower(): v for k, v in run_posts[0][2].items()}
            assert hdrs.get("x-arcane-update-initiator") == "porkmox"
            assert hdrs.get("x-arcane-update-initiator-user") == "admin"
            assert hdrs.get("x-arcane-update-initiator-job") == "ultimate-updater-arcane-update-105-20261212-120000-1-1"

            # Verify record_docker_status writes docker block to status.json
            agent_snap = client.summarize_agent("agent-105", {"id": "agent-105", "name": "docker-media", "status": "online"}, force=True)
            agent_snap["last_update"] = res
            arcane.record_docker_status(status_file, "105", agent_snap)
            written = json.loads(status_file.read_text(encoding="utf-8"))
            assert written["targets"][0]["docker"]["agent_id"] == "agent-105"
            assert written["targets"][0]["docker"]["updates_available"] == 2
            assert written["targets"][0]["docker"]["last_update"]["status"] == "success"

            # Phase 3a: Enforce security gate blocks updater/run when Critical CVEs exist
            state.critical_cves = 3
            res_blocked = client.run_coordinated_update(
                "agent-105",
                project_backup=False,
                block_on="critical",
                block_mode="enforce",
                initiator="admin",
                job_unit="ultimate-updater-arcane-update-105-20261212-120100-1-2",
                poll_interval=0.05,
                poll_timeout=5.0,
            )
            assert res_blocked["blocked_by_security_gate"] is True
            assert res_blocked["warning"] is True
            assert res_blocked["status"] == "completed_with_warnings"
            assert state.updater_run_count == 1, "Enforce mode MUST skip POST /updater/run"
            assert len(state.scan_calls) >= 1, "Security gate must trigger Trivy scan"

            # Phase 3b: Warn mode updates containers AND returns warning
            res_warn = client.run_coordinated_update(
                "agent-105",
                project_backup=False,
                block_on="critical",
                block_mode="warn",
                initiator="admin",
                job_unit="ultimate-updater-arcane-update-105-20261212-120200-1-3",
                poll_interval=0.05,
                poll_timeout=5.0,
            )
            assert res_warn["blocked_by_security_gate"] is False
            assert res_warn["warning"] is True
            assert res_warn["status"] == "completed_with_warnings"
            assert state.updater_run_count == 2
    finally:
        srv.shutdown()
        srv.server_close()


def test_port_override_html_response_and_legacy_environments():
    state = MockArcaneState()
    srv, _base_url = start_mock_arcane_server(state)
    port = srv.server_address[1]
    try:
        arcane.invalidate_cache()
        # 1. Explicit port override connects to http://127.0.0.1:<port>
        client = arcane.ArcaneClient("http://127.0.0.1", state.expected_key, port=port, verify_tls=False)
        assert client.base_url == f"http://127.0.0.1:{port}"
        assert len(client.list_agents(force=True)) == 2

        # 2. HTML response raises ARCANE_HTML_RESPONSE with actionable guidance instead of JSON crash
        state.return_html = True
        try:
            client.list_agents(force=True)
            raise AssertionError("Expected ARCANE_HTML_RESPONSE on HTML body")
        except arcane.ArcaneAPIError as err:
            assert err.code == "ARCANE_HTML_RESPONSE", f"Unexpected code: {err.code}"
            assert "HTML" in str(err) and "3552" in str(err)
        finally:
            state.return_html = False

        # 3. Legacy Arcane v1/v2 (/api/environments) automatic fallback
        state.legacy_environments_only = True
        legacy_client = arcane.ArcaneClient("http://127.0.0.1", state.expected_key, port=port, verify_tls=False)
        agents = legacy_client.list_agents(force=True)
        assert len(agents) == 2
        assert legacy_client._resource_prefix == "environments"
        snap = legacy_client.summarize_agent("agent-105", agents[0], force=True)
        assert snap["containers_running"] == 2
        assert snap["updates_available"] == 2
        assert snap["deep_link"] == f"http://127.0.0.1:{port}/environments/agent-105/containers"

        # 4. Connection refused on https://<host> without explicit port gives actionable HTTP + 3552 hint
        class _RefusedOpener:
            def open(self, _req, timeout=None):
                raise arcane.URLError(ConnectionRefusedError(111, "Connection refused"))

        refused_client = arcane.ArcaneClient("https://192.168.1.124", state.expected_key, opener=_RefusedOpener())
        try:
            refused_client.list_agents(force=True)
            raise AssertionError("Expected ARCANE_UNREACHABLE on ConnectionRefusedError")
        except arcane.ArcaneAPIError as err:
            assert err.code == "ARCANE_UNREACHABLE"
            assert "port 443" in str(err) and "http://192.168.1.124" in str(err) and "3552" in str(err)
    finally:
        srv.shutdown()
        srv.server_close()


def test_job_runner_snapshot_and_state_and_status_model():
    state = MockArcaneState()
    state.critical_cves = 2
    srv, base_url = start_mock_arcane_server(state)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            jobs_dir = tmp_path / "jobs"
            jobs_dir.mkdir()
            conf_file = tmp_path / "arcane.conf"
            update_conf = tmp_path / "update.conf"
            status_file = tmp_path / "status.json"
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            snap_log = tmp_path / "pct.log"

            # Stub pct to prove Proxmox snapshot is taken when SNAPSHOT=true
            pct_stub = fake_bin / "pct"
            pct_stub.write_text(f"#!/usr/bin/env bash\necho \"$@\" >> {snap_log}\nexit 0\n", encoding="utf-8")
            pct_stub.chmod(0o755)

            update_conf.write_text("SNAPSHOT=true\n", encoding="utf-8")
            status_file.write_text(json.dumps({
                "generated_at": "2026-12-12T10:00:00Z",
                "targets": [{"id": "105", "type": "lxc", "name": "docker-media", "node": "pve1", "status": "ok"}],
            }), encoding="utf-8")

            arcane.save_config(conf_file, {
                "enabled": True,
                "url": base_url,
                "api_key": state.expected_key,
                "verify_tls": True,
                "block_on": "critical",
                "block_mode": "enforce",
                "project_backup": False,
                "mappings": {"105": "agent-105"},
            })

            unit = "ultimate-updater-arcane-update-105-20261212-120500-000000001-123"
            (jobs_dir / f"{unit}.state").write_text(
                f"unit={unit}\ntarget=105\ntype=arcane\nstate=running\nstarted_at=2026-12-12T12:05:00Z\n",
                encoding="utf-8",
            )

            env = dict(os.environ)
            env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
            env["UU_JOB_STATE_DIR"] = str(jobs_dir)
            env["UU_ARCANE_CONFIG_FILE"] = str(conf_file)
            env["UU_ARCANE_CLIENT"] = str(ARCANE_CLIENT_PATH)
            env["UU_STATUS_MODEL_FILE"] = str(status_file)
            env["UU_UPDATE_CONFIG_FILE"] = str(update_conf)

            proc = subprocess.run(
                [
                    "bash", str(JOB_RUNNER_PATH), "run-arcane-update",
                    unit, "105", "lxc", "", "root", "22", "", "true", "admin", "false", "false", "",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert proc.returncode == 0, f"Unexpected rc={proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}"
            assert snap_log.exists(), "Expected pct snapshot to be invoked when SNAPSHOT=true"
            assert "snapshot 105 porkmox-arcane-" in snap_log.read_text(encoding="utf-8")
            state_text = (jobs_dir / f"{unit}.state").read_text(encoding="utf-8")
            assert "state=completed_with_warnings" in state_text
            assert "exit_code=10" in state_text

            # Verify status-model.sh renders Docker (Arcane) section in notifications
            notif = subprocess.run(
                [
                    "bash", "-c",
                    f'source "{STATUS_MODEL_PATH}"; STATUS_MODEL_RENDER_NOTIFICATION "{status_file}" check',
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            assert "Docker (Arcane):" in notif.stdout
            assert "docker-media" in notif.stdout
            assert "2 critical CVEs" in notif.stdout
            assert "redeploy blocked by security gate" in notif.stdout
    finally:
        srv.shutdown()
        srv.server_close()


def test_server_api_v1_diagnostics_and_ui_js():
    # 1. API v1 target projection & status-summary Home Assistant metrics
    handler = server_mod.StatusHandler.__new__(server_mod.StatusHandler)
    rec = {
        "id": "105",
        "type": "lxc",
        "name": "docker-media",
        "node": "pve1",
        "status": "ok",
        "updates_normal": 0,
        "updates_security": 0,
        "docker": {
            "agent_id": "agent-105",
            "agent_name": "docker-media",
            "status": "online",
            "containers_running": 4,
            "containers_total": 5,
            "updates_available": 2,
            "cve_counts": {"critical": 1, "high": 3, "medium": 0, "low": 0},
            "worst_cve": "critical",
            "deep_link": "https://arcane.local/agents/agent-105/containers",
        },
    }
    proj = handler._api_v1_target(rec, 86400)
    assert proj["docker"]["updates_available"] == 2
    assert proj["docker"]["critical_cves"] == 1
    assert proj["docker"]["high_cves"] == 3
    assert proj["docker"]["worst_cve"] == "critical"

    with tempfile.TemporaryDirectory() as tmp:
        status_file = Path(tmp) / "status.json"
        status_file.write_text(json.dumps({
            "schema_version": 1,
            "generated_at": "2026-12-12T12:00:00Z",
            "targets": [rec],
        }), encoding="utf-8")

        class DummyServer:
            status_api_max_age_seconds = 86400
            package_freshness_max_age_seconds = 86400

        DummyServer.status_file = status_file
        handler.server = DummyServer()
        summary = handler._api_v1_status_summary()
        assert summary["docker"]["updates_available"] == 2
        assert summary["docker"]["critical_cves"] == 1
        assert summary["docker"]["high_cves"] == 3
        assert summary["docker"]["targets"]["docker_media"]["docker_updates"] == 2
        assert summary["docker"]["targets"]["docker_media"]["docker_critical_cves"] == 1

    # 2. Job diagnostic extraction for Arcane gate & auth errors
    diag_gate = server_mod.extract_job_diagnostic(
        {"unit": "ultimate-updater-arcane-update-105-1", "target": "105", "type": "arcane", "state": "completed_with_warnings", "exit_code": 10},
        state_message="Arcane security gate warning",
        log_text="[Arcane] WARNING: Blocked Docker redeploy: 2 critical+ CVE finding(s) detected. Existing containers were left running.",
    )
    assert diag_gate and ("security gate" in diag_gate["summary"].lower() or "cve" in diag_gate["summary"].lower() or "blocked" in diag_gate["summary"].lower())

    diag_auth = server_mod.extract_job_diagnostic(
        {"unit": "ultimate-updater-arcane-update-105-2", "target": "105", "type": "arcane", "state": "failed", "exit_code": 1},
        state_message="Arcane Docker update failed",
        log_text="Arcane rejected the API key or required role permission.",
    )
    assert diag_auth and "arcane" in diag_auth["summary"].lower()

    # 3. Verify JOB_RE accepts arcane-update units
    assert server_mod.JOB_RE.fullmatch("ultimate-updater-arcane-update-105-20261212-120000-000000001-99")

    # 4. Verify UI HTML/JS injection and validate every <script> block with node --check
    page = server_mod.PAGE
    for marker in (
        'data-page="arcane"',
        'id="arcane-page"',
        'id="arcane-panel"',
        'id="arcane-toggle-settings"',
        'id="arcane-kpis"',
        'id="arcane-bulk-check"',
        'id="arcane-bulk-update"',
        'id="arcane-bulk-scan"',
        'id="arcane-bulk-patch"',
        'id="arcane-agents-overview"',
        'id="arcane-jobs"',
        'id="arcane-settings-card"',
        'id="arcane-settings-open"',
        'id="arcane-port"',
        'id="arcane-effective-url"',
        "docker-badge",
        "renderArcaneDetailSection",
        "safeArcaneHref",
        "DOCKER (ARCANE)",
        "Test &amp; Discover Agents",
        'id="arcane-add-agent-btn"',
        'id="arcane-add-modal"',
        'id="arcane-enroll-form"',
        'id="arcane-manual-form"',
        "/api/arcane/enroll",
        "/api/arcane/enroll/token",
    ):
        assert marker in page, f"Missing UI marker in PAGE: {marker}"

    scripts = re.findall(r"<script[^>]*>(.*?)</script>", page, flags=re.DOTALL | re.IGNORECASE)
    assert scripts, "Expected inline <script> blocks in PAGE"
    for idx, script in enumerate(scripts):
        if not script.strip():
            continue
        check = subprocess.run(["node", "--check"], input=script, text=True, capture_output=True)
        assert check.returncode == 0, f"JS syntax error in script block #{idx}:\n{check.stderr}"


def test_http400_check_fallback_scan_patch_and_job_manager():
    import time
    state = MockArcaneState()
    state.strict_check_requires_image_ref = True
    srv, base_url = start_mock_arcane_server(state)
    try:
        arcane.invalidate_cache()
        client = arcane.ArcaneClient(base_url, state.expected_key, verify_tls=True, cache_ttl=10)

        # 1. check-all succeeds cleanly even when /check returns 400 on {}
        res_all = client.check_agent_updates("agent-105", initiator="admin")
        assert res_all["available"] == 2
        assert any(p.endswith("/images/updates/check-all") for p, _ in state.check_payloads)

        # 2. If check-all is 404 AND /check returns 400 on {}, falls back to check-batch with imageRefs
        state.disable_check_all = True
        res_batch = client.check_agent_updates("agent-105", initiator="admin")
        assert res_batch["available"] == 2
        assert any(
            p.endswith("/images/updates/check-batch") and body.get("imageRefs") == ["ghcr.io/demo/app:latest"]
            for p, body in state.check_payloads
        )
        state.disable_check_all = False

        # 3. summarize_mapped_targets returns ALL discovered agents (both mapped and unmapped)
        cfg = {
            "enabled": True,
            "url": base_url,
            "api_key": state.expected_key,
            "verify_tls": True,
            "block_on": "none",
            "block_mode": "warn",
            "project_backup": False,
            "update_with_guest": False,
            "cache_ttl": 10,
            "mappings": {"105": "agent-105"},
            "target_options": {},
        }
        summary = client.summarize_mapped_targets(cfg, force=True)
        assert len(summary["agents"]) == 2, f"Expected all 2 agents, got {len(summary['agents'])}"
        assert summary["totals"]["agents_total"] == 2
        assert summary["totals"]["agents_online"] == 2
        assert summary["totals"]["mapped_targets"] == 1

        # 4. Scan and patch helpers work (including HTTP 405 GET -> POST fallback & HTTP 503 offline guidance)
        scan_res = client.scan_agent_vulnerabilities("agent-105", initiator="admin")
        assert scan_res["bulk"] is True
        state.vuln_summaries_post_only = True
        state.critical_cves = 2
        post_vuln = arcane.summarize_vulnerabilities(client.fetch_agent_vulnerabilities("agent-105", use_cache=False))
        assert post_vuln["counts"]["critical"] == 2
        state.images_503 = True
        try:
            client.fetch_agent_vulnerabilities("agent-105", use_cache=False)
            raise AssertionError("Expected ARCANE_AGENT_UNAVAILABLE on HTTP 503")
        except arcane.ArcaneAPIError as err:
            assert err.code == "ARCANE_AGENT_UNAVAILABLE"
            assert "offline" in str(err).lower()
        finally:
            state.images_503 = False
            state.vuln_summaries_post_only = False
            state.critical_cves = 0
        patch_res = client.patch_agent_vulnerabilities("agent-105", initiator="admin")
        assert patch_res["bulk_patched"] is True
        assert patch_res["status"] == "success"
        assert state.patch_calls

        # 5. ArcaneJobManager runs multi-agent check, scan, patch, and update jobs, persists logs, and clears
        with tempfile.TemporaryDirectory() as tmp:
            mgr = arcane.ArcaneJobManager(Path(tmp) / "arcane-jobs")
            for action in ("check", "scan", "patch", "update"):
                job = mgr.start_job(
                    cfg,
                    action=action,
                    agent_ids=["agent-105", "0"],
                    agent_names={"agent-105": "docker-media", "0": "arcane-local"},
                    initiator="admin",
                )
                jid = job["id"]
                assert arcane.ARCANE_JOB_ID_RE.fullmatch(jid)
                deadline = time.monotonic() + 10.0
                final = job
                while time.monotonic() < deadline:
                    final = mgr.get_job(jid)
                    if final and final["state"] not in {"running", "cancelling"}:
                        break
                    time.sleep(0.05)
                assert final and final["state"] in {"completed", "completed_with_warnings"}, f"Job {action} failed: {final}"
                assert "agent-105" in final["results"]
                log_text = mgr.read_log(jid)
                assert log_text and "docker-media" in log_text
            assert len(mgr.list_jobs()) == 4
            cleared = mgr.clear_jobs(include_running=False)
            assert cleared["cleared"] == 4
            assert mgr.list_jobs() == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_phase4_agent_enrollment_and_redaction():
    import time
    state = MockArcaneState()
    srv, base_url = start_mock_arcane_server(state)
    try:
        arcane.invalidate_cache()
        client = arcane.ArcaneClient(base_url, state.expected_key, verify_tls=True, cache_ttl=10)

        # 1. Enrollment token via POST /api/enrollment-tokens (direct + two-step)
        tok1 = client.create_enrollment_token("docker-new", manager_url=base_url, initiator="admin")
        assert tok1["token"] == state.issued_token
        assert tok1["endpoint"] == "/api/enrollment-tokens"

        state.enroll_endpoint_mode = "two-step"
        tok_two = client.create_enrollment_token("docker-new", manager_url=base_url, initiator="admin")
        assert tok_two["token"] == state.issued_token

        # 2. Fallback to POST /api/agents when /api/enrollment-tokens is 404
        state.enroll_endpoint_mode = "agents-fallback"
        tok2 = client.create_enrollment_token("docker-new", manager_url=base_url, initiator="admin")
        assert tok2["token"] == state.issued_token
        assert tok2["agent_id"] == "agent-109"
        assert tok2["endpoint"] == "/api/agents"

        # 2b. Two-step Arcane v3.x pairing: POST /api/agents -> POST /api/agents/{id}/deployment snippet
        state.enroll_endpoint_mode = "deployment-snippet"
        tok_dep = client.create_enrollment_token("docker-new", manager_url=base_url, initiator="admin")
        assert tok_dep["token"] == state.issued_token
        assert tok_dep["agent_id"] == "agent-109"
        assert tok_dep["endpoint"] == "/api/agents/agent-109/deployment"

        # 3. Permission denied (403) surfaces actionable ARCANE_ENROLL_PERMISSION_DENIED error
        state.enroll_endpoint_mode = "enrollment-tokens"
        state.enroll_forbid = True
        try:
            client.create_enrollment_token("docker-new", manager_url=base_url, initiator="admin")
            raise AssertionError("Expected ARCANE_ENROLL_PERMISSION_DENIED on 403")
        except arcane.ArcaneAPIError as err:
            assert err.code == "ARCANE_ENROLL_PERMISSION_DENIED"
            assert "Manual Token" in str(err)
        finally:
            state.enroll_forbid = False

        # 4. Artifact builder safety & shell-injection rejection
        artifacts = arcane.build_agent_install_artifacts(
            base_url,
            state.issued_token,
            agent_name="docker-new",
            transport="auto",
            install_docker=False,
            replace_existing=True,
        )
        assert not arcane.ARCANE_AGENT_IMAGE.endswith(":latest")
        assert arcane.ARCANE_AGENT_IMAGE in artifacts["docker_compose_yaml"]
        assert "ARCANE_AGENT: \"true\"" in artifacts["docker_compose_yaml"] or "ARCANE_AGENT: 'true'" in artifacts["docker_compose_yaml"] or "ARCANE_AGENT=true" in artifacts["docker_compose_yaml"]
        assert arcane.ARCANE_AGENT_IMAGE in artifacts["docker_run_cmd"]
        assert "umask 077" in artifacts["install_script"]
        assert "chmod 600" in artifacts["install_script"]

        assert arcane.validate_enrollment_token("arc_etkn_eyJ1cmwiOiJodHRwOi8vMTkyLjE2OC4xLjEyNDozNTUyIn0=+/abc123")
        assert arcane._is_local_or_lan_host("192.168.1.124")
        assert arcane._is_local_or_lan_host("127.0.0.1")
        assert not arcane._is_local_or_lan_host("arcane.example.com")

        # Verify LAN requests bypass HTTP_PROXY even when http_proxy points to a closed port
        prev_proxy = os.environ.get("http_proxy")
        os.environ["http_proxy"] = "http://127.0.0.1:1"
        try:
            lan_client = arcane.ArcaneClient(base_url, state.expected_key, verify_tls=True, cache_ttl=10)
            assert len(lan_client.list_agents(force=True)) >= 2
        finally:
            if prev_proxy is None:
                os.environ.pop("http_proxy", None)
            else:
                os.environ["http_proxy"] = prev_proxy

        for bad_name in ("bad;rm -rf /", "$(whoami)", "../evil", ""):
            try:
                arcane.validate_agent_name(bad_name)
                raise AssertionError(f"Should reject agent_name: {bad_name!r}")
            except arcane.ArcaneConfigError:
                pass
        for bad_tok in ("tok;echo pwn", "tok\nnewline", "short", "bad token with space"):
            try:
                arcane.validate_enrollment_token(bad_tok)
                raise AssertionError(f"Should reject enrollment_token: {bad_tok!r}")
            except arcane.ArcaneConfigError:
                pass
        try:
            arcane.validate_agent_transport("ssh;id")
            raise AssertionError("Should reject invalid transport")
        except arcane.ArcaneConfigError:
            pass

        # 5. End-to-end ArcaneJobManager.start_enroll_job:
        #    executes installer, waits for agent online, auto-maps in arcane.conf,
        #    updates status.json, and NEVER leaks raw enrollment token to log/meta files.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            conf_file = tmp_path / "arcane.conf"
            status_file = tmp_path / "status.json"
            jobs_dir = tmp_path / "arcane-jobs"

            cfg = arcane.save_config(conf_file, {
                "enabled": True,
                "url": base_url,
                "api_key": state.expected_key,
                "verify_tls": True,
                "mappings": {"105": "agent-105"},
            })
            status_file.write_text(json.dumps({
                "generated_at": "2026-12-15T10:00:00Z",
                "targets": [{"id": "109", "type": "lxc", "name": "docker-new", "node": "pve1", "status": "ok"}],
            }), encoding="utf-8")

            captured_scripts: list[str] = []

            def fake_executor(target_spec, install_script, *, token_to_redact="", log_fn=None, timeout=300):
                captured_scripts.append(install_script)
                assert target_spec["canonical_id"] == "109"
                assert token_to_redact == state.issued_token
                if log_fn:
                    # Even if target output echoed the raw token, log_fn must redact it!
                    log_fn(f"[Arcane Agent] Deploying with token={state.issued_token}")
                    log_fn("[Arcane Agent] Container arcane-agent started.")
                # Simulate the newly installed agent registering with Arcane Manager
                state.extra_agents.append({
                    "id": "agent-109",
                    "name": "docker-new",
                    "hostname": "docker-new",
                    "status": "online",
                })
                return 0

            mgr = arcane.ArcaneJobManager(jobs_dir)
            job = mgr.start_enroll_job(
                cfg,
                {
                    "canonical_id": "109",
                    "target_id": "109",
                    "display_name": "109 (docker-new)",
                    "runner_kind": "lxc",
                    "local_target": True,
                },
                agent_name="docker-new",
                manager_url=base_url,
                transport="auto",
                install_docker=False,
                replace_existing=True,
                auto_map=True,
                config_path=conf_file,
                status_file=status_file,
                initiator="admin",
                poll_timeout=5.0,
                poll_interval=0.05,
                executor=fake_executor,
            )
            jid = job["id"]
            assert arcane.ARCANE_JOB_ID_RE.fullmatch(jid)
            deadline = time.monotonic() + 10.0
            final = job
            while time.monotonic() < deadline:
                final = mgr.get_job(jid)
                if final and final["state"] not in {"running", "cancelling"}:
                    break
                time.sleep(0.05)

            assert final and final["state"] == "completed", f"Enroll job failed: {final}"
            assert final["agent_ids"] == ["agent-109"]
            assert captured_scripts and arcane.ARCANE_AGENT_IMAGE in captured_scripts[0]

            # Strict secret redaction check in BOTH .log and .json files + 0600 file permissions
            log_path = jobs_dir / f"{jid}.log"
            meta_path = jobs_dir / f"{jid}.json"
            assert stat.S_IMODE(log_path.lstat().st_mode) == 0o600
            assert stat.S_IMODE(meta_path.lstat().st_mode) == 0o600
            log_text = log_path.read_text(encoding="utf-8")
            meta_text = meta_path.read_text(encoding="utf-8")
            assert state.issued_token not in log_text, "Raw enrollment token leaked into job log!"
            assert state.issued_token not in meta_text, "Raw enrollment token leaked into job metadata!"
            assert "arc_etkn_***" in log_text

            # Auto-mapping persisted atomically with 0600 permissions
            reloaded_cfg = arcane.load_config(conf_file)
            assert reloaded_cfg["mappings"].get("109") == "agent-109"
            assert reloaded_cfg["mappings"].get("105") == "agent-105"

            # status.json updated with docker info for 109
            written_status = json.loads(status_file.read_text(encoding="utf-8"))
            assert written_status["targets"][0]["docker"]["agent_id"] == "agent-109"
            assert written_status["targets"][0]["docker"]["containers_running"] == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_arcane_v33_action_update_check_openapi_and_503():
    state = MockArcaneState()
    state.check_action_mode = "body:all"
    srv, base_url = start_mock_arcane_server(state)
    try:
        # 1. Arcane v3.3.x returning `invalid action: ` when action is missing -> resolved via {"action": "all"} and cached
        arcane.invalidate_cache()
        client = arcane.ArcaneClient(base_url, state.expected_key, verify_tls=True, cache_ttl=10)
        res1 = client.check_agent_updates("agent-105", initiator="admin")
        assert res1["available"] == 2
        assert any(
            p.endswith("/images/updates/check") and body.get("action") == "all"
            for p, body in state.check_payloads
        )
        # Second agent reuses cached strategy in exactly 1 POST request (zero wasted 400/404s)
        state.check_payloads.clear()
        res2 = client.check_agent_updates("0", initiator="admin")
        assert res2["available"] == 0
        assert len(state.check_payloads) == 1
        assert state.check_payloads[0][0].endswith("/0/images/updates/check")
        assert state.check_payloads[0][1] == {"action": "all"}

        # 2. OpenAPI-discovered query-param action selector (?action=full-check)
        arcane.invalidate_cache()
        state.check_payloads.clear()
        state.check_action_mode = "query:full-check"
        state.openapi_spec = {
            "openapi": "3.1.0",
            "paths": {
                "/api/agents/{id}/images/updates/check": {
                    "post": {
                        "parameters": [
                            {
                                "name": "action",
                                "in": "query",
                                "schema": {"type": "string", "enum": ["full-check", "single"]},
                            }
                        ],
                    }
                }
            },
        }
        client2 = arcane.ArcaneClient(base_url, state.expected_key, verify_tls=True, cache_ttl=10)
        res3 = client2.check_agent_updates("agent-105", initiator="admin")
        assert res3["available"] == 2
        assert state.check_payloads[0][0].endswith("/images/updates/check?action=full-check")

        # 3. HTTP 503 offline agent surfaces clean ARCANE_AGENT_UNAVAILABLE on both check and projects backup
        state.check_action_mode = "503"
        client3 = arcane.ArcaneClient(base_url, state.expected_key, verify_tls=True, cache_ttl=10)
        try:
            client3.check_agent_updates("agent-105", initiator="admin")
            raise AssertionError("Expected ARCANE_AGENT_UNAVAILABLE on HTTP 503")
        except arcane.ArcaneAPIError as err:
            assert err.code == "ARCANE_AGENT_UNAVAILABLE"
            assert "offline" in str(err).lower()
        try:
            client3.run_coordinated_update("agent-105", project_backup=True, initiator="admin")
            raise AssertionError("Expected ARCANE_AGENT_UNAVAILABLE on /projects HTTP 503")
        except arcane.ArcaneAPIError as err:
            assert err.code == "ARCANE_AGENT_UNAVAILABLE"
            assert "offline" in str(err).lower()

        # 4. summarize_image_updates handles Arcane v3.3.x imagesWithUpdates, nested summary, and Go map payloads
        assert arcane.summarize_image_updates({"imagesWithUpdates": 3, "imagesUpToDate": 9}) == {"available": 3, "total": 12}
        assert arcane.summarize_image_updates({"data": {"summary": {"imagesWithUpdates": 2, "totalImages": 8}}}) == {"available": 2, "total": 8}
        assert arcane.summarize_image_updates({
            "data": {
                "sha256:aaa": {"hasUpdate": True, "imageRef": "ghcr.io/a:latest"},
                "sha256:bbb": {"hasUpdate": False, "imageRef": "ghcr.io/b:latest"},
            }
        }) == {"available": 1, "total": 2}
        assert "arcane-select-attention" in server_mod.PAGE
        assert 'data-arcane-kpi="attention"' in server_mod.PAGE
    finally:
        srv.shutdown()
        srv.server_close()


def test_remove_offline_arcane_agent():
    state = MockArcaneState()
    state.extra_agents = [
        {"id": "stale-dup-1", "name": "docker-arr", "hostname": "docker-arr", "status": "offline"},
        {"id": "stale-pending-2", "name": "docker-arr", "hostname": "docker-arr", "status": "pending"},
    ]
    srv, base_url = start_mock_arcane_server(state)
    try:
        arcane.invalidate_cache()
        client = arcane.ArcaneClient(base_url, state.expected_key, verify_tls=True, cache_ttl=10)
        with tempfile.TemporaryDirectory() as tmp:
            conf_file = Path(tmp) / "arcane.conf"
            arcane.save_config(conf_file, {
                "enabled": True,
                "url": base_url,
                "api_key": state.expected_key,
                "verify_tls": True,
                "mappings": [
                    {"target_id": "105", "agent_id": "agent-105", "update_with_guest": True},
                    {"target_id": "106", "agent_id": "stale-dup-1", "project_backup": True},
                ],
            })

            # 1. Local agent "0" is strictly protected even with allow_online=True
            for allow_online in (False, True):
                try:
                    client.delete_offline_agent("0", allow_online=allow_online, config_path=conf_file, initiator="admin")
                    raise AssertionError("Must refuse deleting local agent 0")
                except arcane.ArcaneAPIError as err:
                    assert err.code == "ARCANE_LOCAL_AGENT_PROTECTED"

            # 2. Online remote agent is refused (409) by default (allow_online=False)
            try:
                client.delete_offline_agent("agent-105", config_path=conf_file, initiator="admin")
                raise AssertionError("Must refuse deleting online agent when allow_online=False")
            except arcane.ArcaneAPIError as err:
                assert err.code == "ARCANE_AGENT_ONLINE"
                assert err.status_code == 409

            # 3. Pending remote agent is deleted cleanly even with allow_online=False
            res_pending = client.delete_offline_agent("stale-pending-2", config_path=conf_file, initiator="admin")
            assert res_pending["ok"] is True
            assert res_pending["removed_from_arcane"] is True
            assert "stale-pending-2" in state.deleted_agents

            # 4. Offline remote agent is deleted cleanly + PorkMox mapping cleaned up
            res = client.delete_offline_agent("stale-dup-1", config_path=conf_file, initiator="admin")
            assert res["ok"] is True
            assert res["removed_from_arcane"] is True
            assert res["removed_mappings"] == ["106"]
            assert "stale-dup-1" in state.deleted_agents

            reloaded = arcane.load_config(conf_file)
            assert reloaded["mappings"] == {"105": "agent-105"}
            assert reloaded["target_options"]["105"]["update_with_guest"] is True
            assert "106" not in reloaded["target_options"]

            # 5. Online remote agent IS deleted when allow_online=True (explicit user confirmation)
            res_online = client.delete_offline_agent("agent-105", allow_online=True, config_path=conf_file, initiator="admin")
            assert res_online["ok"] is True
            assert res_online["removed_from_arcane"] is True
            assert res_online["removed_mappings"] == ["105"]
            assert "agent-105" in state.deleted_agents
            assert arcane.load_config(conf_file)["mappings"] == {}

            # 6. UI has toolbar Remove button + drawer remove + clean grouped cockpit row/container layout classes
            assert 'id="arcane-bulk-remove" class="danger"' in server_mod.PAGE
            assert 'id="arcane-bulk-remove" class="danger" hidden' not in server_mod.PAGE
            assert "data-ag-remove" in server_mod.PAGE
            assert "arcane-agent-row" in server_mod.PAGE
            assert "arcane-agent-drawer" in server_mod.PAGE
            assert "arcane-id-copy" in server_mod.PAGE
            assert "arcane-container-info" in server_mod.PAGE
    finally:
        srv.shutdown()
        srv.server_close()


def test_security_gate_guidance_and_bypass():
    state = MockArcaneState()
    state.critical_cves = 2
    state.high_cves = 5
    srv, base_url = start_mock_arcane_server(state)
    try:
        arcane.invalidate_cache()
        with tempfile.TemporaryDirectory() as tmp:
            mgr = arcane.ArcaneJobManager(Path(tmp) / "jobs")
            cfg = {
                "enabled": True,
                "url": base_url,
                "api_key": state.expected_key,
                "verify_tls": True,
                "block_on": "high",
                "block_mode": "enforce",
                "mappings": {},
                "target_options": {},
            }

            # 1. Enforce mode blocks update and emits structured ARCANE_SECURITY_GATE_BLOCKED diagnostic + log guidance
            job_blocked = mgr.start_job(cfg, "update", ["agent-105"], initiator="admin")
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                cur = mgr.get_job(job_blocked["id"])
                if cur and cur.get("state") != "running":
                    break
                time.sleep(0.05)
            cur = mgr.get_job(job_blocked["id"])
            assert cur is not None
            assert cur["state"] == "completed_with_warnings"
            assert cur["results"]["agent-105"]["blocked_by_security_gate"] is True
            assert cur["diagnostic"]["code"] == "ARCANE_SECURITY_GATE_BLOCKED"
            assert cur["diagnostic"]["blocked_agent_ids"] == ["agent-105"]
            assert state.updater_run_count == 0
            log_text = mgr.read_log(job_blocked["id"]) or ""
            assert "[Arcane] Next steps:" in log_text

            # 2. bypass_security_gate=True overrides enforce once so updater runs and reports remaining CVEs as warnings
            job_bypass = mgr.start_job(cfg, "update", ["agent-105"], initiator="admin", bypass_security_gate=True)
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                cur2 = mgr.get_job(job_bypass["id"])
                if cur2 and cur2.get("state") != "running":
                    break
                time.sleep(0.05)
            cur2 = mgr.get_job(job_bypass["id"])
            assert cur2 is not None
            assert cur2["bypass_security_gate"] is True
            assert cur2["results"]["agent-105"]["blocked_by_security_gate"] is False
            assert state.updater_run_count == 1
            log_text2 = mgr.read_log(job_bypass["id"]) or ""
            assert "Security gate override enabled" in log_text2

            # 3. Verify Arcane page renders policy bar and bypass/adjust controls
            assert 'id="arcane-policy-bar"' in server_mod.PAGE
            assert "data-aj-bypass-blocked" in server_mod.PAGE
            assert "data-aj-patch-blocked" in server_mod.PAGE
            assert "data-aj-open-gate" in server_mod.PAGE
            assert "bypass_security_gate" in server_mod.PAGE
    finally:
        srv.shutdown()
        srv.server_close()


def test_rebuild_local_images_and_allowlist():
    # 1. Strict route allowlist permits project detail/build/deploy and rejects bad queries/traversal
    assert arcane.is_allowed_request("GET", "/api/agents/agent-105/projects/proj-custom")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/projects/proj-custom/build")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/projects/proj-custom/deploy?action=up")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/projects/proj-custom/deploy?action=redeploy")
    assert not arcane.is_allowed_request("POST", "/api/agents/agent-105/projects/proj-custom/deploy?action=exec")
    assert not arcane.is_allowed_request("POST", "/api/agents/agent-105/projects/../etc/build")
    assert arcane.validate_compose_working_dir("/opt/stacks/my-app") == "/opt/stacks/my-app"
    assert arcane.validate_compose_working_dir("/opt/stacks/../root") is None
    assert arcane.validate_compose_working_dir("/opt/stacks/bad;rm -rf /") is None
    assert arcane.validate_compose_working_dir("/") is None

    # 2. Local image detection (RepoDigests, updateInfo, :local tag, and no false positives when omitted)
    assert arcane._is_local_image({"id": "sha256:1", "repoTags": ["my-app:latest"], "repoDigests": []}) is True
    assert arcane._is_local_image({"id": "sha256:2", "repoTags": ["nginx:latest"], "repoDigests": ["nginx@sha256:999"]}) is False
    assert arcane._is_local_image({"id": "sha256:3", "repoTags": ["custom:1"], "isLocal": True}) is True
    assert arcane._is_local_image({"id": "sha256:4", "repoTags": ["ghcr.io/demo/app:latest"]}) is False
    assert arcane._is_local_image({"id": "sha256:5", "repoTags": ["app:latest"], "updateInfo": {"updateType": "local-build"}}) is True
    assert arcane._is_local_image({"id": "sha256:6", "repoTags": ["app:latest"], "updateInfo": {"reason": "Skipped: locally built image"}}) is True
    assert arcane._is_local_image({"id": "sha256:7", "repoTags": ["my-stack/web:local"]}) is True
    assert arcane._is_local_image({"id": "sha256:8", "repo": "my-stack/web", "tag": "local"}) is True

    # 2b. Verify build_local_compose_rebuild_script bash syntax, two-pass skip, and service-only rebuilds
    with tempfile.TemporaryDirectory() as script_tmp:
        st = Path(script_tmp)
        reg_dir = st / "registry-only"
        reg_dir.mkdir()
        (reg_dir / "compose.yaml").write_text("services:\n  nginx:\n    image: nginx:latest\n", encoding="utf-8")

        mix_dir = st / "mixed-stack"
        mix_dir.mkdir()
        (mix_dir / "docker-compose.yml").write_text(
            "services:\n"
            "  db:\n"
            "    image: postgres:16\n"
            "  web:\n"
            "    build: .\n"
            "    image: myapp:local\n"
            "  \"api-2\":\n"
            "    image: myapi:latest\n"
            "    build:\n"
            "      context: ./api\n",
            encoding="utf-8",
        )

        script = arcane.build_local_compose_rebuild_script([str(reg_dir), str(mix_dir)], no_cache=True, pull=True)
        chk = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        assert chk.returncode == 0, f"Generated rebuild script failed bash -n:\n{chk.stderr}"

        reg_script = arcane.build_local_compose_rebuild_script([str(reg_dir)])
        r_reg = subprocess.run(["bash"], input=reg_script, text=True, capture_output=True)
        assert r_reg.returncode == 0, f"Registry-only skip failed:\n{r_reg.stderr}"
        assert "Summary: rebuilt=0 failed=0" in r_reg.stdout

        fake_bin = st / "bin"
        fake_bin.mkdir()
        docker_log = st / "docker.log"
        docker_stub = fake_bin / "docker"
        docker_stub.write_text(
            "#!/usr/bin/env bash\n"
            "if [ \"$1\" = \"compose\" ] && [ \"$2\" = \"version\" ]; then echo 'v2.29.0'; exit 0; fi\n"
            f"echo \"$*\" >> {docker_log}\n"
            "exit 0\n",
            encoding="utf-8",
        )
        docker_stub.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        r_mix = subprocess.run(["bash"], input=script, text=True, capture_output=True, env=env)
        assert r_mix.returncode == 0, f"Mixed Compose rebuild failed:\n{r_mix.stdout}\n{r_mix.stderr}"
        assert f"OK: Rebuilt and restarted {mix_dir}" in r_mix.stdout
        assert "Summary: rebuilt=1 failed=0" in r_mix.stdout
        dlog = docker_log.read_text(encoding="utf-8")
        assert f"compose --project-directory {mix_dir} build --pull --no-cache web api-2" in dlog
        assert f"compose --project-directory {mix_dir} up -d --no-deps web api-2" in dlog
        assert " db" not in dlog

    # 3. End-to-end Tier 1 (Arcane API NDJSON build + deploy + post-scan) + Tier 2 (Compose fallback) + Tier 3 (standalone)
    state = MockArcaneState()
    state.critical_cves = 2
    state.high_cves = 3
    state.clear_cves_on_build = True
    state.custom_images = [
        {"id": "sha256:abc123", "repoTags": ["local-custom-app:latest"], "repoDigests": []},
        {"id": "sha256:def456", "repoTags": ["dockge-worker:latest"], "repoDigests": []},
        {"id": "sha256:ghi789", "repoTags": ["orphan-manual:dev"], "repoDigests": []},
        {"id": "sha256:reg000", "repoTags": ["lscr.io/linuxserver/plex:latest"], "repoDigests": ["lscr.io/linuxserver/plex@sha256:111"]},
    ]
    state.custom_projects = [
        {"id": "proj-custom", "name": "custom-web"},
        {"id": "proj-reg", "name": "registry-only"},
    ]
    state.project_details = {
        "proj-custom": {
            "id": "proj-custom",
            "name": "custom-web",
            "composeContent": "services:\n  web:\n    build: .\n    image: local-custom-app:latest\n",
        },
        "proj-reg": {
            "id": "proj-reg",
            "name": "registry-only",
            "composeContent": "services:\n  plex:\n    image: lscr.io/linuxserver/plex:latest\n",
        },
    }
    state.custom_containers = [
        {
            "id": "c-web",
            "name": "custom-web",
            "image": "local-custom-app:latest",
            "state": "running",
            "labels": {"com.docker.compose.project.working_dir": "/opt/arcane/projects/custom-web"},
        },
        {
            "id": "c-dockge",
            "name": "dockge-worker",
            "image": "dockge-worker:latest",
            "state": "running",
            "labels": {"com.docker.compose.project.working_dir": "/opt/stacks/dockge-worker"},
        },
    ]

    srv, base_url = start_mock_arcane_server(state)
    try:
        arcane.invalidate_cache()
        client = arcane.ArcaneClient(base_url, state.expected_key, verify_tls=True, cache_ttl=10)
        # Summary exposes local_images_total and local_images_vulnerable accurately
        snap = client.summarize_agent("agent-105", {"id": "agent-105", "name": "docker-media", "status": "online"}, force=True)
        assert snap["local_images_total"] == 3
        assert snap["local_images_vulnerable"] == 1
        assert snap["local_images"][0]["name"] == "local-custom-app:latest"

        captured_scripts: list[str] = []

        def fake_executor(target_spec, script, **kwargs):
            captured_scripts.append(script)
            log_fn = kwargs.get("log_fn")
            if callable(log_fn):
                log_fn("[PorkMox Rebuild] OK: Rebuilt and restarted /opt/stacks/dockge-worker")
            return 0

        with tempfile.TemporaryDirectory() as tmp:
            mgr = arcane.ArcaneJobManager(Path(tmp) / "jobs")
            cfg = {
                "enabled": True,
                "url": base_url,
                "api_key": state.expected_key,
                "verify_tls": True,
                "mappings": {"105": "agent-105"},
                "target_options": {},
            }
            target_specs = {
                "agent-105": {
                    "canonical_id": "105",
                    "target_id": "105",
                    "display_name": "105 (docker-media)",
                    "runner_kind": "lxc",
                    "local_target": True,
                }
            }
            job = mgr.start_job(
                cfg,
                "rebuild",
                ["agent-105"],
                initiator="admin",
                project_backup=True,
                no_cache=True,
                pull=True,
                target_specs_by_agent=target_specs,
                executor=fake_executor,
            )
            assert arcane.ARCANE_JOB_ID_RE.fullmatch(job["id"])
            deadline = time.monotonic() + 10.0
            final = job
            while time.monotonic() < deadline:
                final = mgr.get_job(job["id"])
                if final and final.get("state") != "running":
                    break
                time.sleep(0.05)
            assert final is not None
            # Completed with warning because orphan-manual:dev has no Compose build: project
            assert final["state"] == "completed_with_warnings", f"Unexpected rebuild state: {final}"
            res = final["results"]["agent-105"]
            assert res["rebuilt_projects"] == ["custom-web"]
            assert res["rebuilt_compose_dirs"] == ["/opt/stacks/dockge-worker"]
            assert res["unlinked_local_images"] == ["orphan-manual:dev"]
            assert res["cve_counts"]["critical"] == 0
            assert res["cve_counts"]["high"] == 0
            # Verify Tier 1 called backup + NDJSON build with noCache & pull + deploy?action=up + post-scan
            assert any(p.endswith("/projects/proj-custom/build") and b == {"noCache": True, "pull": True} for p, b in state.build_calls)
            assert any(p.endswith("/projects/proj-custom/deploy?action=up") for p in state.deploy_calls)
            assert any(p.endswith("/vulnerabilities/scan-all") for p in state.scan_calls)
            # Verify Tier 2 ran safe quoted script for /opt/stacks/dockge-worker
            assert captured_scripts and "/opt/stacks/dockge-worker" in captured_scripts[0]
            assert "--pull --no-cache" in captured_scripts[0]
            log_text = mgr.read_log(job["id"]) or ""
            assert "Successfully built local-custom-app:latest" in log_text
            assert "orphan-manual:dev" in log_text

        # 3b. When Arcane omits repoDigests on /images, Tier 2 still probes mapped Compose working_dir labels
        state.custom_images = [{"id": "sha256:nodig", "repoTags": ["stealth-local:latest"]}]
        state.custom_projects = []
        state.custom_containers = [
            {
                "id": "c-stealth",
                "name": "stealth-local",
                "image": "stealth-local:latest",
                "state": "running",
                "labels": {"com.docker.compose.project.working_dir": "/opt/stacks/stealth-local"},
            }
        ]
        probe_logs: list[str] = []
        res_probe = client.rebuild_local_images(
            "agent-105",
            target_spec={"canonical_id": "105", "target_id": "105", "display_name": "105 (docker-media)", "runner_kind": "lxc"},
            log_fn=probe_logs.append,
            executor=lambda _spec, _script, **kw: (kw["log_fn"]("[PorkMox Rebuild] Summary: rebuilt=0 failed=0") or 0),
        )
        assert res_probe["status"] == "success"
        assert res_probe["rebuilt_count"] == 0
        assert "checked 1 stack directory" in res_probe["message"]

        # 4. Verify UI exposes Rebuild local buttons and local image details drawer
        assert 'id="arcane-bulk-rebuild"' in server_mod.PAGE
        assert "data-ag-rebuild" in server_mod.PAGE
        assert "data-aj-rebuild-blocked" in server_mod.PAGE
        assert "Locally built images" in server_mod.PAGE
        assert "projects:build" in server_mod.PAGE
    finally:
        srv.shutdown()
        srv.server_close()


def test_patch_classification_compose_paths_and_fuzzy_mapping():
    # 1. Typo-tolerant mapping suggestion matches docker-huggin -> docker-huginn / huginn
    suggestions = arcane.suggest_agent_mappings(
        [{"id": "agent-huggin", "name": "docker-huggin", "hostname": "docker-huggin", "status": "online"}],
        proxmox_resources=[
            {"type": "lxc", "vmid": 141, "name": "docker-huginn", "node": "pve1"},
            {"type": "lxc", "vmid": 142, "name": "postgres", "node": "pve1"},
        ],
    )
    assert len(suggestions) == 1
    assert suggestions[0]["suggested_target_id"] == "141"
    assert suggestions[0]["confidence"] >= 80

    # 2. Compose rebuild script checks Debian /usr/lib and /root plugin paths and gives actionable install hint
    script = arcane.build_local_compose_rebuild_script(["/opt/stacks/demo"])
    assert "/usr/lib/docker/cli-plugins/docker-compose" in script
    assert "/root/.docker/cli-plugins/docker-compose" in script
    assert "docker-compose-plugin" in script

    # 3. patch_agent_vulnerabilities does not emit false Copacetic [WARN] on locally built or no-fixable-CVE images,
    #    but DOES still warn on real Copacetic/containerd errors.
    client = arcane.ArcaneClient("http://127.0.0.1:9", "arc_test_key_1234567890", verify_tls=True, cache_ttl=10)
    client.list_agents = lambda force=False: [{"id": "agent-local", "name": "dockge", "status": "online"}]
    client.fetch_agent_vulnerabilities = lambda aid, **kw: {
        "summaries": [
            {"imageId": "sha256:aaa111", "summary": {"critical": 0, "high": 1, "medium": 0, "low": 0}},
        ]
    }
    client.scan_agent_vulnerabilities = lambda aid, **kw: {"bulk": True}

    def fake_request_local(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/vulnerabilities/patch"):
            if "/images/" in path:
                raise arcane.ArcaneAPIError(
                    "locally built image has no registry source to patch from; rebuild it to update its packages",
                    code="ARCANE_HTTP_ERROR",
                    status_code=400,
                )
            raise arcane.ArcaneAPIError("not found", code="ARCANE_HTTP_ERROR", status_code=404)
        if method == "POST" and path.endswith("/patch"):
            raise arcane.ArcaneAPIError(
                "locally built image has no registry source to patch from; rebuild it to update its packages",
                code="ARCANE_HTTP_ERROR",
                status_code=400,
            )
        if method == "GET" and path.endswith("/images"):
            return {
                "images": [
                    {"id": "sha256:aaa111", "repoTags": ["custom-dockge:latest"]},
                    {"id": "sha256:bbb222", "repoTags": ["local-only:latest"], "repoDigests": []},
                ]
            }
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_request_local
    res_local = client.patch_agent_vulnerabilities("agent-local", initiator="admin")
    assert res_local["warning"] is False, f"Unexpected false warning: {res_local}"
    assert res_local["status"] == "success"
    assert "custom-dockge:latest" in res_local["local_skipped_images"]
    assert "Rebuild Local Images" in res_local["message"]
    assert "Ensure Copacetic patching" not in res_local["message"]

    # Real Copacetic / containerd failure must still warn!
    def fake_request_real_err(method, path, body=None, **kw):
        if method == "POST" and "/images/" not in path and path.endswith("/vulnerabilities/patch"):
            raise arcane.ArcaneAPIError("not found", code="ARCANE_HTTP_ERROR", status_code=404)
        if method == "POST" and "/images/" in path:
            raise arcane.ArcaneAPIError(
                "copacetic requires containerd image store enabled",
                code="ARCANE_HTTP_ERROR",
                status_code=500,
            )
        if method == "GET" and path.endswith("/images"):
            return {"images": [{"id": "sha256:aaa111", "repoTags": ["nginx:latest"], "repoDigests": ["nginx@sha256:1"]}]}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_request_real_err
    res_err = client.patch_agent_vulnerabilities("agent-local", initiator="admin")
    assert res_err["warning"] is True
    assert res_err["status"] == "completed_with_warnings"
    assert "containerd image store" in res_err["message"]


def test_rebuild_false_positive_filtering_and_mapping_mismatch():
    # 1. Dangling untagged images and explicit remote-registry images must NOT be flagged as local builds
    assert arcane._is_local_image({
        "id": "sha256:1154be0f037a59767",
        "repoTags": ["<none>:<none>"],
        "repoDigests": [],
        "updateInfo": {"error": "locally built image has no registry source"},
    }) is False
    assert arcane._is_local_image({
        "id": "sha256:aaa",
        "repoTags": ["ghcr.io/getarcaneapp/agent:latest"],
        "repoDigests": [],
        "updateInfo": {"reason": "Skipped: locally built image"},
    }) is False
    assert arcane._is_local_image({
        "id": "sha256:bbb",
        "repoTags": ["lscr.io/linuxserver/beets:latest"],
        "repoDigests": [],
    }) is False
    assert arcane._is_local_image({
        "id": "sha256:ccc",
        "repoTags": ["registry.gitlab.com/bockiii/deemix-docker:latest"],
        "repoDigests": [],
    }) is False
    assert arcane._is_local_image({
        "id": "sha256:ddd",
        "repoTags": ["postgres:17"],
        "repoDigests": ["postgres@sha256:123456"],
        "updateInfo": {"error": "locally built image"},
    }) is False
    # Local registry images (localhost) without digest remain local
    assert arcane._is_local_image({
        "id": "sha256:eee",
        "repoTags": ["localhost:5000/my-app:latest"],
        "repoDigests": [],
    }) is True

    # 2. Compose directory verified as having no build: directive clears Docker Hub images (warning=False)
    client = arcane.ArcaneClient("http://127.0.0.1:9", "arc_test_key_1234567890", verify_tls=True, cache_ttl=10)
    client.list_agents = lambda force=False: [{"id": "agent-dockge", "name": "dockge", "status": "online"}]
    client.fetch_agent_vulnerabilities = lambda aid, **kw: {"summaries": []}

    def fake_dockge_req(method, path, body=None, **kw):
        if path.endswith("/images"):
            return {
                "images": [
                    {"id": "sha256:1", "repoTags": ["ghcr.io/getarcaneapp/agent:latest"], "repoDigests": []},
                    {"id": "sha256:2", "repoTags": ["louislam/dockge:1"], "repoDigests": []},
                ]
            }
        if path.endswith("/projects"):
            return {"projects": []}
        if path.endswith("/containers"):
            return {
                "containers": [
                    {
                        "id": "c1",
                        "image": "louislam/dockge:1",
                        "labels": {"com.docker.compose.project.working_dir": "/opt/dockge"},
                    }
                ]
            }
        if path.endswith("/images/vulnerabilities/summaries"):
            return {"summaries": []}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_dockge_req
    res_ok = client.rebuild_local_images(
        "agent-dockge",
        target_spec={"canonical_id": "109", "target_id": "109", "display_name": "109 (dockge)", "runner_kind": "lxc"},
        executor=lambda _spec, _script, **kw: (
            kw["log_fn"]("[PorkMox Rebuild] SKIP: No build: directive found in Compose files under /opt/dockge")
            or kw["log_fn"]("[PorkMox Rebuild] Summary: rebuilt=0 failed=0")
            or 0
        ),
    )
    assert res_ok["warning"] is False, f"Expected clean success for registry-only Compose stack: {res_ok}"
    assert res_ok["status"] == "success"
    assert res_ok["unlinked_local_images"] == []
    assert "pre-built registry images" in res_ok["message"]

    # 3. All probed Compose dirs missing on mapped target surfaces a clear mapping-mismatch warning
    res_miss = client.rebuild_local_images(
        "agent-dockge",
        target_spec={"canonical_id": "122", "target_id": "122", "display_name": "122 (n8n)", "runner_kind": "lxc"},
        executor=lambda _spec, _script, **kw: (
            kw["log_fn"]("[PorkMox Rebuild] SKIP: Directory not found: /opt/dockge")
            or kw["log_fn"]("[PorkMox Rebuild] Summary: rebuilt=0 failed=0")
            or 0
        ),
    )
    assert res_miss["warning"] is True
    assert res_miss["status"] == "completed_with_warnings"
    assert res_miss["unlinked_local_images"] == []
    assert "exist on 122 (n8n)" in res_miss["message"]
    assert "Connection & Settings" in res_miss["message"]
    assert "docker build" not in res_miss["message"]

    # 4. Dangling <none>:<none> images do not block probing/rebuilding real Compose stacks (docker-arr case)
    def fake_arr_req(method, path, body=None, **kw):
        if path.endswith("/images"):
            return {
                "images": [
                    {"id": "sha256:1154be0f037a59767", "repoTags": ["<none>:<none>"], "repoDigests": [], "updateInfo": {"error": "locally built"}},
                    {"id": "sha256:22222222222222222", "repoTags": ["media-req:latest"]},
                ]
            }
        if path.endswith("/projects"):
            return {"projects": []}
        if path.endswith("/containers"):
            return {
                "containers": [
                    {
                        "id": "c-media",
                        "image": "media-req:latest",
                        "labels": {"com.docker.compose.project.working_dir": "/opt/media-req"},
                    }
                ]
            }
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_arr_req
    client.scan_agent_vulnerabilities = lambda aid, **kw: {"bulk": True}
    res_arr = client.rebuild_local_images(
        "agent-dockge",
        target_spec={"canonical_id": "130", "target_id": "130", "display_name": "130 (docker-arr)", "runner_kind": "lxc"},
        executor=lambda _spec, _script, **kw: (
            kw["log_fn"]("[PorkMox Rebuild] OK: Rebuilt and restarted /opt/media-req")
            or kw["log_fn"]("[PorkMox Rebuild] Summary: rebuilt=1 failed=0")
            or 0
        ),
    )
    assert res_arr["warning"] is False, f"Dangling images should not cause warning: {res_arr}"
    assert res_arr["rebuilt_compose_dirs"] == ["/opt/media-req"]
    assert res_arr["unlinked_local_images"] == []


def test_guided_cve_remediation_action_and_ui():
    assert "remediate" in arcane.ARCANE_JOB_ACTIONS

    # 1. Verify UI exposes the simplified cockpit controls, interactive KPIs, and job-progress wiring
    for marker in (
        'id="arcane-overview-card"',
        'data-arcane-kpi="attention"',
        'data-arcane-kpi="healthy"',
        'data-arcane-kpi="updates"',
        'data-arcane-kpi="cves"',
        'data-arcane-tab="attention"',
        'data-arcane-tab="healthy"',
        'id="arcane-workflow-guide"',
        '1. Update Images',
        '2. Fix CVEs',
        'Individual steps (already included in Fix CVEs):',
        'Patch OS CVEs only',
        'Rebuild local only',
        'id="arcane-select-attention"',
        'id="arcane-quick-remediate"',
        'id="arcane-bulk-update"',
        'id="arcane-bulk-patch"',
        'id="arcane-bulk-rebuild"',
        'id="arcane-rebuild-nocache"',
        'data-ag-details',
        'data-ag-remediate',
        'data-aj-remediate-blocked',
        'data-arcane-remediate',
    ):
        assert marker in server_mod.PAGE, f"Missing Arcane cockpit UI marker: {marker}"
    assert 'id="arcane-remediation-panel"' not in server_mod.PAGE, "Redundant remediation panel should be consolidated into fleet overview"

    # Verify #arcane-jobs sits at the bottom beneath #arcane-agents-overview (matching main Dashboard)
    idx_ov = server_mod.PAGE.index('id="arcane-overview-card"')
    idx_agents = server_mod.PAGE.index('id="arcane-agents-overview"')
    idx_jobs = server_mod.PAGE.index('id="arcane-jobs"')
    assert idx_ov < idx_agents < idx_jobs, "Arcane Jobs must appear at the bottom below Docker Agents, matching Dashboard"
    assert "function focusArcaneKpi(" in server_mod.PAGE
    assert "function upsertArcaneJob(" in server_mod.PAGE
    assert "list.insertBefore(item,refNode)" in server_mod.PAGE
    assert "_baseRenderRunningIndicatorBeforeArcane" in server_mod.PAGE

    # 2. End-to-end remediate job: rebuilds local Compose image AND patches registry images with Copacetic
    state = MockArcaneState()
    state.critical_cves = 2
    state.high_cves = 1
    state.clear_cves_on_build = True
    state.custom_images = [
        {"id": "sha256:loc111", "repoTags": ["my-local-app:latest"], "repoDigests": []},
        {"id": "sha256:reg222", "repoTags": ["nginx:latest"], "repoDigests": ["nginx@sha256:aaa"]},
    ]
    state.custom_projects = [{"id": "proj-loc", "name": "local-app"}]
    state.project_details = {
        "proj-loc": {
            "id": "proj-loc",
            "name": "local-app",
            "composeContent": "services:\n  app:\n    build: .\n    image: my-local-app:latest\n",
        }
    }
    state.custom_containers = [
        {"id": "c-loc", "name": "local-app", "image": "my-local-app:latest", "state": "running", "labels": {}},
        {"id": "c-reg", "name": "nginx", "image": "nginx:latest", "state": "running", "labels": {}},
    ]

    srv, base_url = start_mock_arcane_server(state)
    try:
        arcane.invalidate_cache()
        with tempfile.TemporaryDirectory() as tmp:
            mgr = arcane.ArcaneJobManager(Path(tmp) / "jobs")
            cfg = {
                "enabled": True,
                "url": base_url,
                "api_key": state.expected_key,
                "verify_tls": True,
                "mappings": {"105": "agent-105"},
                "target_options": {},
            }
            job = mgr.start_job(
                cfg,
                "remediate",
                ["agent-105"],
                agent_names={"agent-105": "docker-media"},
                initiator="admin",
                no_cache=False,
                pull=True,
            )
            assert arcane.ARCANE_JOB_ID_RE.fullmatch(job["id"])
            deadline = time.monotonic() + 10.0
            final = job
            while time.monotonic() < deadline:
                final = mgr.get_job(job["id"])
                if final and final.get("state") != "running":
                    break
                time.sleep(0.05)
            assert final is not None
            assert final["state"] == "completed", f"Expected clean remediate completion: {final}"
            res = final["results"]["agent-105"]
            assert res["rebuilt_projects"] == ["local-app"]
            assert any(p.endswith("/projects/proj-loc/build") and b == {"pull": True} for p, b in state.build_calls)
            assert any(p.endswith("/projects/proj-loc/deploy?action=up") for p in state.deploy_calls)
            log_text = mgr.read_log(job["id"]) or ""
            assert "Step 1/2" in log_text
            assert "Step 2/2" in log_text
    finally:
        srv.shutdown()
        srv.server_close()


def test_paginated_images_and_untagged_patch_skip():
    # Allowlist permits strictly validated image pagination query strings only
    assert arcane.is_allowed_request("GET", "/api/agents/agent-105/images?start=0&limit=100")
    assert arcane.is_allowed_request("GET", "/api/environments/agent-105/images?page=2&limit=20")
    assert not arcane.is_allowed_request("GET", "/api/agents/agent-105/images?start=0&limit=100&x=1")
    assert not arcane.is_allowed_request("GET", "/api/agents/agent-105/images?foo=bar")

    # _image_valid_tags accurately rejects <none> / missing tags
    assert arcane._image_valid_tags({"repoTags": ["<none>:<none>"], "repo": "<none>", "tag": "<none>"}) == []
    assert arcane._image_valid_tags({"repoTags": [], "repo": "lscr.io/linuxserver/sonarr", "tag": "<none>"}) == []
    assert arcane._image_valid_tags({"repoTags": ["lscr.io/linuxserver/sonarr:<none>"]}) == []
    assert arcane._image_valid_tags({"repoTags": ["ghcr.io/getarcaneapp/tools:latest"]}) == ["ghcr.io/getarcaneapp/tools:latest"]
    assert arcane._image_valid_tags({"repo": "lscr.io/linuxserver/sonarr", "tag": "latest"}) == ["lscr.io/linuxserver/sonarr:latest"]

    # Reproduce docker-arr scenario: 25 untagged/dangling images on page 1, tagged vulnerable images on page 2
    dangling_page1 = [
        {"id": f"sha256:dangling{i:02d}", "repoTags": ["<none>:<none>"], "repo": "<none>", "tag": "<none>"}
        for i in range(20)
    ]
    dangling_digest_only = [
        {"id": f"sha256:notag{i:02d}", "repoTags": [], "repo": "lscr.io/linuxserver/radarr", "tag": "<none>"}
        for i in range(5)
    ]
    tagged_page2 = [
        {"id": "sha256:tools01", "repoTags": ["ghcr.io/getarcaneapp/tools:latest"], "repoDigests": ["ghcr.io/getarcaneapp/tools@sha256:1"]},
        {"id": "sha256:sonarr01", "repoTags": ["lscr.io/linuxserver/sonarr:latest"], "repoDigests": ["lscr.io/linuxserver/sonarr@sha256:2"]},
    ]
    all_imgs = dangling_page1 + dangling_digest_only + tagged_page2
    patched_ids: list[str] = []
    client = arcane.ArcaneClient("http://127.0.0.1:9", "arc_test_key_1234567890", verify_tls=True, cache_ttl=10)
    client.list_agents = lambda force=False: [{"id": "agent-arr", "name": "docker-arr", "status": "online"}]

    def fake_arr_patch_req(method, path, body=None, **kw):
        if method == "GET" and path.endswith("/vulnerabilities/summary"):
            return {"critical": 0 if patched_ids else 5, "high": 0 if patched_ids else 20, "medium": 0, "low": 0}
        if method == "POST" and path.endswith("/agent-arr/vulnerabilities/patch"):
            raise arcane.ArcaneAPIError("Not Found", status_code=404)
        if method == "GET" and path.endswith("/images"):
            return {"data": all_imgs[:20], "pagination": {"totalItems": len(all_imgs), "totalPages": 2, "itemsPerPage": 20}}
        if method == "GET" and "/images?start=0&limit=" in path:
            return {"data": all_imgs, "pagination": {"totalItems": len(all_imgs), "totalPages": 1, "itemsPerPage": 100}}
        if method == "POST" and path.endswith("/images/vulnerabilities/summaries"):
            return {
                "summaries": [
                    {"imageId": "sha256:dangling00", "critical": 3, "high": 10},
                    {"imageId": "sha256:notag00", "critical": 1, "high": 5},
                    {"imageId": "sha256:tools01", "critical": 1, "high": 3},
                    {"imageId": "sha256:sonarr01", "critical": 0, "high": 2},
                ]
            }
        if method == "POST" and "/images/" in path and path.endswith("/vulnerabilities/patch"):
            assert "dangling" not in path and "notag" not in path, f"Must not send untagged image to Copacetic: {path}"
            patched_ids.append(path)
            return {"ok": True}
        if method == "POST" and path.endswith("/vulnerabilities/scan-all"):
            return {"ok": True}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_arr_patch_req
    logs: list[str] = []
    res = client.patch_agent_vulnerabilities("agent-arr", log_fn=logs.append)
    assert res["warning"] is False, f"Expected clean patch of tagged images on page 2: {res}"
    assert res["patched_images"] == 2
    assert len(res["untagged_skipped_images"]) == 2
    assert any("sha256:tools01" in p for p in patched_ids)
    assert any("sha256:sonarr01" in p for p in patched_ids)
    assert any("docker image prune -f" in line for line in logs)

    # Also verify clear untagged-only warning when only untagged images remain vulnerable
    def fake_untagged_only_req(method, path, body=None, **kw):
        if method == "GET" and path.endswith("/vulnerabilities/summary"):
            return {"critical": 2, "high": 4, "medium": 0, "low": 0}
        if method == "POST" and path.endswith("/vulnerabilities/patch"):
            raise arcane.ArcaneAPIError("Not Found", status_code=404)
        if method == "GET" and path.endswith("/images"):
            return {"data": [{"id": "sha256:dangling99", "repoTags": ["<none>:<none>"], "repo": "<none>", "tag": "<none>"}]}
        if method == "POST" and path.endswith("/images/vulnerabilities/summaries"):
            return {"summaries": [{"imageId": "sha256:dangling99", "critical": 2, "high": 4}]}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_untagged_only_req
    res_untagged = client.patch_agent_vulnerabilities("agent-arr")
    assert res_untagged["warning"] is True
    assert res_untagged["patched_images"] == 0
    assert "docker image prune -f" in res_untagged["message"]
    assert "containerd image store" not in res_untagged["message"]


def test_updater_reconnect_resilience():
    # 1. Transient Arcane Manager disconnect (connection refused) + agent 503 during polling recovers cleanly
    client = arcane.ArcaneClient("http://192.168.1.124:3552", "arc_test_key_1234567890", verify_tls=True, cache_ttl=10)
    client.list_agents = lambda force=False: [{"id": "agent-arr", "name": "docker-arr", "status": "online"}]
    client.check_agent_updates = lambda aid, **kw: {"available": 2, "total": 68}
    client.fetch_agent_vulnerabilities = lambda aid, **kw: {"critical": 0, "high": 0, "medium": 0, "low": 0}

    poll_calls = {"n": 0}

    def fake_flaky_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            # Verify generous timeout is passed to POST updater/run
            assert kw.get("timeout", 0) >= 30.0
            raise arcane.ArcaneAPIError("Timed out connecting to Arcane Manager", code="ARCANE_TIMEOUT")
        if method == "GET" and path.endswith("/updater/status"):
            poll_calls["n"] += 1
            if poll_calls["n"] == 1:
                return {"running": True, "status": "running"}
            if poll_calls["n"] == 2:
                raise arcane.ArcaneAPIError("connection refused", code="ARCANE_UNREACHABLE")
            if poll_calls["n"] == 3:
                raise arcane.ArcaneAPIError("agent offline", status_code=503, code="ARCANE_AGENT_UNAVAILABLE")
            return {"running": False, "status": "completed"}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 0, "imagesUpToDate": 68}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_flaky_req
    logs: list[str] = []
    res = client.run_coordinated_update(
        "agent-arr",
        poll_interval=0.1,
        poll_timeout=10.0,
        reconnect_grace=5.0,
        log_fn=logs.append,
    )
    assert res["status"] == "success"
    assert res["updates_before"] == 2
    assert res["updates_after"] == 0
    assert poll_calls["n"] == 4
    assert any("checking updater status" in line for line in logs)
    assert any("Lost connection to Arcane Manager during update" in line for line in logs)
    assert any("Reconnected after" in line for line in logs)

    # 2. Prolonged Arcane Manager outage past reconnect_grace raises clear mid-update failure guidance
    def fake_down_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"status": "started"}
        if method == "GET" and path.endswith("/updater/status"):
            raise arcane.ArcaneAPIError("port 3552: connection refused", code="ARCANE_UNREACHABLE")
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_down_req
    try:
        client.run_coordinated_update(
            "agent-arr",
            poll_interval=0.1,
            poll_timeout=5.0,
            reconnect_grace=0.25,
            log_fn=lambda _m: None,
        )
        raise AssertionError("Expected ARCANE_UNREACHABLE when manager stays down past reconnect_grace")
    except arcane.ArcaneAPIError as err:
        assert err.code == "ARCANE_UNREACHABLE"
        assert "stopped responding" in str(err)
        assert "may have already completed" in str(err)

    # 3. Arcane v3.x synchronous POST updater/run metrics finish immediately without hanging on updater/status
    status_called = {"n": 0}

    def fake_sync_run_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"success": True, "data": {"checked": 2, "updated": 1, "skipped": 1, "failed": 0, "duration": "1.4s"}}
        if method == "GET" and path.endswith("/updater/status"):
            status_called["n"] += 1
            return {"data": {"updatingContainers": 0, "updatingProjects": 0}}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 0, "imagesUpToDate": 30}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_sync_run_req
    sync_logs: list[str] = []
    res_sync = client.run_coordinated_update("agent-arr", poll_interval=0.1, poll_timeout=5.0, log_fn=sync_logs.append)
    assert res_sync["status"] == "success"
    assert status_called["n"] == 0, "Synchronous updater/run completion should not spin polling updater/status"
    assert res_sync["updater_summary"] == {"checked": 2, "updated": 1, "skipped": 1, "failed": 0}
    assert any("checked=2, updated=1, skipped=1, failed=0" in line for line in sync_logs)

    # 4. Arcane v3.x GET updater/status using updatingContainers/updatingProjects/containerIds/projectIds (no 'running' key)
    v3_polls = {"n": 0}

    def fake_v3_status_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"success": True}
        if method == "GET" and path.endswith("/updater/status"):
            v3_polls["n"] += 1
            if v3_polls["n"] == 1:
                return {"success": True, "data": {"updatingContainers": 1, "updatingProjects": 0, "containerIds": ["c1"], "projectIds": []}}
            return {"success": True, "data": {"updatingContainers": 0, "updatingProjects": 0, "containerIds": [], "projectIds": []}}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 0, "imagesUpToDate": 30}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_v3_status_req
    res_v3 = client.run_coordinated_update("agent-arr", poll_interval=0.1, poll_timeout=5.0, log_fn=lambda _m: None)
    assert res_v3["status"] == "success"
    assert v3_polls["n"] == 2, f"Expected poll 1 active then poll 2 idle, got {v3_polls['n']}"

    # 5. Unrecognized updater/status shape (e.g. only {'enabled': True}) exits cleanly instead of hanging 10 minutes
    assert arcane.parse_updater_status({"data": {"enabled": True}})["recognized"] is False
    assert arcane.parse_updater_status({"data": {"isRunning": False}})["running"] is False
    unrec_polls = {"n": 0}

    def fake_unrec_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"ok": True}
        if method == "GET" and path.endswith("/updater/status"):
            unrec_polls["n"] += 1
            return {"data": {"enabled": True, "schedule": "@daily"}}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 0, "imagesUpToDate": 30}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_unrec_req
    res_unrec = client.run_coordinated_update("agent-arr", poll_interval=0.1, poll_timeout=5.0, log_fn=lambda _m: None)
    assert res_unrec["status"] == "success"
    assert unrec_polls["n"] == 2

    # 6. HTTP 502 on POST /updater/run (e.g. docker-arr tunnel drop / agent self-update) recovers cleanly
    polls_502 = {"n": 0}
    logs_502: list[str] = []

    def fake_502_recover_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            raise arcane.ArcaneAPIError(
                "Arcane Manager lost its proxy/tunnel connection to agent agent-arr (Bad Gateway (HTTP 502))",
                status_code=502,
                code="ARCANE_AGENT_GATEWAY_ERROR",
            )
        if method == "GET" and path.endswith("/updater/status"):
            polls_502["n"] += 1
            if polls_502["n"] == 1:
                raise arcane.ArcaneAPIError("Bad Gateway", status_code=502, code="ARCANE_AGENT_GATEWAY_ERROR")
            return {"running": False, "status": "completed"}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 0, "imagesUpToDate": 32}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_502_recover_req
    client.check_agent_updates = lambda aid, **kw: {"available": 4, "total": 32}
    res_502 = client.run_coordinated_update(
        "agent-arr", poll_interval=0.05, poll_timeout=5.0, reconnect_grace=3.0, log_fn=logs_502.append
    )
    assert res_502["status"] == "success"
    assert res_502["updates_after"] == 0
    assert polls_502["n"] == 2
    assert any("HTTP 502" in line and "checking updater status" in line for line in logs_502)
    assert any("briefly disconnected during update" in line for line in logs_502)
    assert "recovered cleanly" in res_502["message"]

    # 7. HTTP 502 on POST /updater/run with updates still pending retries updater/run once and completes
    run_attempts = {"n": 0}
    check_calls = {"n": 0}
    logs_retry: list[str] = []

    def fake_check_updates_retry(aid, **kw):
        check_calls["n"] += 1
        return {"available": 4 if check_calls["n"] == 1 else 2, "total": 32}

    def fake_502_then_retry_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            run_attempts["n"] += 1
            if run_attempts["n"] == 1:
                raise arcane.ArcaneAPIError("Bad Gateway", status_code=502, code="ARCANE_AGENT_GATEWAY_ERROR")
            return {"success": True, "data": {"checked": 2, "updated": 2, "skipped": 0, "failed": 0, "duration": "3.1s"}}
        if method == "GET" and path.endswith("/updater/status"):
            return {"running": False, "status": "completed"}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 2 if run_attempts["n"] == 1 else 0, "imagesUpToDate": 32}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_502_then_retry_req
    client.check_agent_updates = fake_check_updates_retry
    res_retry = client.run_coordinated_update(
        "agent-arr", poll_interval=0.05, poll_timeout=5.0, reconnect_grace=3.0, log_fn=logs_retry.append
    )
    assert res_retry["status"] == "success"
    assert run_attempts["n"] == 2
    assert res_retry["updates_after"] == 0
    assert res_retry["updater_summary"] == {"checked": 2, "updated": 2, "skipped": 0, "failed": 0}
    assert any("retrying updater once" in line for line in logs_retry)

    # 8. Repeated HTTP 502 on bulk POST /updater/run falls back to per-project redeploy and succeeds
    fallback_called = {"n": 0}
    logs_fb: list[str] = []

    def fake_always_502_run(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            raise arcane.ArcaneAPIError("Bad Gateway", status_code=502, code="ARCANE_AGENT_GATEWAY_ERROR")
        if method == "GET" and path.endswith("/updater/status"):
            return {"running": False, "status": "completed"}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 0 if fallback_called["n"] else 4, "imagesUpToDate": 32}
        raise AssertionError(f"Unexpected request: {method} {path}")

    def fake_fallback(aid, **kw):
        fallback_called["n"] += 1
        return {
            "projects_redeployed": ["media-stack"],
            "images_pulled": ["lscr.io/linuxserver/sonarr:latest"],
            "outdated_images": ["lscr.io/linuxserver/sonarr:latest"],
            "patched_containers": [],
            "direct_containers": [],
            "unused_images": [],
            "pull_errors": [],
        }

    orig_fallback = client._apply_pending_updates_fallback
    client._apply_pending_updates_fallback = fake_fallback
    client.request = fake_always_502_run
    client.check_agent_updates = lambda aid, **kw: {"available": 0 if fallback_called["n"] else 4, "total": 32}
    try:
        res_fb = client.run_coordinated_update(
            "agent-arr", poll_interval=0.05, poll_timeout=5.0, reconnect_grace=3.0, log_fn=logs_fb.append
        )
    finally:
        client._apply_pending_updates_fallback = orig_fallback
    assert res_fb["status"] == "success"
    assert fallback_called["n"] == 1
    assert res_fb["updates_after"] == 0
    assert any("falling back to per-project/image updates" in line for line in logs_fb)

    # 9. Repeated HTTP 502 with zero progress from fallback raises clear actionable ARCANE_AGENT_GATEWAY_ERROR
    def fake_noop_fallback(aid, **kw):
        return {
            "projects_redeployed": [],
            "images_pulled": [],
            "outdated_images": [],
            "patched_containers": [],
            "direct_containers": [],
            "unused_images": [],
            "pull_errors": [],
        }

    client._apply_pending_updates_fallback = fake_noop_fallback
    client.request = lambda method, path, body=None, **kw: (
        (_ for _ in ()).throw(arcane.ArcaneAPIError("Bad Gateway", status_code=502, code="ARCANE_AGENT_GATEWAY_ERROR"))
        if method == "POST" and path.endswith("/updater/run")
        else ({"running": False, "status": "completed"} if path.endswith("/updater/status") else {"imagesWithUpdates": 4, "imagesUpToDate": 28})
    )
    client.check_agent_updates = lambda aid, **kw: {"available": 4, "total": 32}
    try:
        client.run_coordinated_update("agent-arr", poll_interval=0.05, poll_timeout=5.0, reconnect_grace=2.0, log_fn=lambda _m: None)
        raise AssertionError("Expected ARCANE_AGENT_GATEWAY_ERROR when repeated 502 makes zero progress")
    except arcane.ArcaneAPIError as err:
        assert err.code == "ARCANE_AGENT_GATEWAY_ERROR"
        assert err.status_code == 502
        assert "docker logs arcane-agent" in str(err)
    finally:
        client._apply_pending_updates_fallback = orig_fallback

    # 10. ArcaneClient.request classifies raw HTTP 502/504 on /api/agents/<id>/... as ARCANE_AGENT_GATEWAY_ERROR
    class _Fake502Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, _fmt, *_args):
            return

    srv_502 = ThreadingHTTPServer(("127.0.0.1", 0), _Fake502Handler)
    t_502 = threading.Thread(target=srv_502.serve_forever, daemon=True)
    t_502.start()
    try:
        raw_client = arcane.ArcaneClient(f"http://127.0.0.1:{srv_502.server_port}", "arc_test_key_1234567890", verify_tls=True)
        try:
            raw_client.request("POST", "/api/agents/agent-arr/updater/run", {})
            raise AssertionError("Expected ARCANE_AGENT_GATEWAY_ERROR for HTTP 502")
        except arcane.ArcaneAPIError as err:
            assert err.code == "ARCANE_AGENT_GATEWAY_ERROR"
            assert err.status_code == 502
            assert "Bad Gateway (HTTP 502)" in str(err)
            assert "docker logs arcane-agent" in str(err)
    finally:
        srv_502.shutdown()
        srv_502.server_close()


    # 6. HTTP 502 on POST /updater/run (e.g. docker-arr tunnel drop / agent self-update) recovers cleanly
    polls_502 = {"n": 0}
    logs_502: list[str] = []

    def fake_502_recover_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            raise arcane.ArcaneAPIError(
                "Arcane Manager lost its proxy/tunnel connection to agent agent-arr (Bad Gateway (HTTP 502))",
                status_code=502,
                code="ARCANE_AGENT_GATEWAY_ERROR",
            )
        if method == "GET" and path.endswith("/updater/status"):
            polls_502["n"] += 1
            if polls_502["n"] == 1:
                raise arcane.ArcaneAPIError("Bad Gateway", status_code=502, code="ARCANE_AGENT_GATEWAY_ERROR")
            return {"running": False, "status": "completed"}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 0, "imagesUpToDate": 32}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_502_recover_req
    client.check_agent_updates = lambda aid, **kw: {"available": 4, "total": 32}
    res_502 = client.run_coordinated_update(
        "agent-arr", poll_interval=0.05, poll_timeout=5.0, reconnect_grace=3.0, log_fn=logs_502.append
    )
    assert res_502["status"] == "success"
    assert res_502["updates_after"] == 0
    assert polls_502["n"] == 2
    assert any("HTTP 502" in line and "checking updater status" in line for line in logs_502)
    assert any("briefly disconnected during update" in line for line in logs_502)
    assert "recovered cleanly" in res_502["message"]

    # 7. HTTP 502 on POST /updater/run with updates still pending retries updater/run once and completes
    run_attempts = {"n": 0}
    check_calls = {"n": 0}
    logs_retry: list[str] = []

    def fake_check_updates_retry(aid, **kw):
        check_calls["n"] += 1
        return {"available": 4 if check_calls["n"] == 1 else 2, "total": 32}

    def fake_502_then_retry_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            run_attempts["n"] += 1
            if run_attempts["n"] == 1:
                raise arcane.ArcaneAPIError("Bad Gateway", status_code=502, code="ARCANE_AGENT_GATEWAY_ERROR")
            return {"success": True, "data": {"checked": 2, "updated": 2, "skipped": 0, "failed": 0, "duration": "3.1s"}}
        if method == "GET" and path.endswith("/updater/status"):
            return {"running": False, "status": "completed"}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 2 if run_attempts["n"] == 1 else 0, "imagesUpToDate": 32}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_502_then_retry_req
    client.check_agent_updates = fake_check_updates_retry
    res_retry = client.run_coordinated_update(
        "agent-arr", poll_interval=0.05, poll_timeout=5.0, reconnect_grace=3.0, log_fn=logs_retry.append
    )
    assert res_retry["status"] == "success"
    assert run_attempts["n"] == 2
    assert res_retry["updates_after"] == 0
    assert res_retry["updater_summary"] == {"checked": 2, "updated": 2, "skipped": 0, "failed": 0}
    assert any("retrying updater once" in line for line in logs_retry)

    # 8. Repeated HTTP 502 on bulk POST /updater/run falls back to per-project redeploy and succeeds
    fallback_called = {"n": 0}
    logs_fb: list[str] = []

    def fake_always_502_run(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            raise arcane.ArcaneAPIError("Bad Gateway", status_code=502, code="ARCANE_AGENT_GATEWAY_ERROR")
        if method == "GET" and path.endswith("/updater/status"):
            return {"running": False, "status": "completed"}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 0 if fallback_called["n"] else 4, "imagesUpToDate": 32}
        raise AssertionError(f"Unexpected request: {method} {path}")

    def fake_fallback(aid, **kw):
        fallback_called["n"] += 1
        return {
            "projects_redeployed": ["media-stack"],
            "images_pulled": ["lscr.io/linuxserver/sonarr:latest"],
            "outdated_images": ["lscr.io/linuxserver/sonarr:latest"],
            "patched_containers": [],
            "direct_containers": [],
            "unused_images": [],
            "pull_errors": [],
        }

    orig_fallback = client._apply_pending_updates_fallback
    client._apply_pending_updates_fallback = fake_fallback
    client.request = fake_always_502_run
    client.check_agent_updates = lambda aid, **kw: {"available": 0 if fallback_called["n"] else 4, "total": 32}
    try:
        res_fb = client.run_coordinated_update(
            "agent-arr", poll_interval=0.05, poll_timeout=5.0, reconnect_grace=3.0, log_fn=logs_fb.append
        )
    finally:
        client._apply_pending_updates_fallback = orig_fallback
    assert res_fb["status"] == "success"
    assert fallback_called["n"] == 1
    assert res_fb["updates_after"] == 0
    assert any("falling back to per-project/image updates" in line for line in logs_fb)

    # 9. Repeated HTTP 502 with zero progress from fallback raises clear actionable ARCANE_AGENT_GATEWAY_ERROR
    def fake_noop_fallback(aid, **kw):
        return {
            "projects_redeployed": [],
            "images_pulled": [],
            "outdated_images": [],
            "patched_containers": [],
            "direct_containers": [],
            "unused_images": [],
            "pull_errors": [],
        }

    client._apply_pending_updates_fallback = fake_noop_fallback
    client.request = lambda method, path, body=None, **kw: (
        (_ for _ in ()).throw(arcane.ArcaneAPIError("Bad Gateway", status_code=502, code="ARCANE_AGENT_GATEWAY_ERROR"))
        if method == "POST" and path.endswith("/updater/run")
        else ({"running": False, "status": "completed"} if path.endswith("/updater/status") else {"imagesWithUpdates": 4, "imagesUpToDate": 28})
    )
    client.check_agent_updates = lambda aid, **kw: {"available": 4, "total": 32}
    try:
        client.run_coordinated_update("agent-arr", poll_interval=0.05, poll_timeout=5.0, reconnect_grace=2.0, log_fn=lambda _m: None)
        raise AssertionError("Expected ARCANE_AGENT_GATEWAY_ERROR when repeated 502 makes zero progress")
    except arcane.ArcaneAPIError as err:
        assert err.code == "ARCANE_AGENT_GATEWAY_ERROR"
        assert err.status_code == 502
        assert "docker logs arcane-agent" in str(err)
    finally:
        client._apply_pending_updates_fallback = orig_fallback

    # 10. ArcaneClient.request classifies raw HTTP 502/504 on /api/agents/<id>/... as ARCANE_AGENT_GATEWAY_ERROR
    class _Fake502Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, _fmt, *_args):
            return

    srv_502 = ThreadingHTTPServer(("127.0.0.1", 0), _Fake502Handler)
    t_502 = threading.Thread(target=srv_502.serve_forever, daemon=True)
    t_502.start()
    try:
        raw_client = arcane.ArcaneClient(f"http://127.0.0.1:{srv_502.server_port}", "arc_test_key_1234567890", verify_tls=True)
        try:
            raw_client.request("POST", "/api/agents/agent-arr/updater/run", {})
            raise AssertionError("Expected ARCANE_AGENT_GATEWAY_ERROR for HTTP 502")
        except arcane.ArcaneAPIError as err:
            assert err.code == "ARCANE_AGENT_GATEWAY_ERROR"
            assert err.status_code == 502
            assert "Bad Gateway (HTTP 502)" in str(err)
            assert "docker logs arcane-agent" in str(err)
    finally:
        srv_502.shutdown()
        srv_502.server_close()



def test_patch_gomap_summaries_clean_skip_and_reconnect_handling():
    # 1. Go-map shaped POST /images/vulnerabilities/summaries targets ONLY vulnerable non-patched images
    map_payload = {
        "success": True,
        "data": {
            "sha256:vuln01": {"summary": {"critical": 2, "high": 5, "medium": 0, "low": 0}},
            "sha256:hello02": {"summary": {"critical": 0, "high": 0, "medium": 0, "low": 0}},
            "sha256:patched03": {"summary": {"critical": 1, "high": 1, "medium": 0, "low": 0}},
        },
    }
    vuln_map = arcane._extract_vuln_map_by_image(map_payload)
    assert vuln_map["sha256:vuln01"]["critical"] == 2
    assert vuln_map["sha256:hello02"]["total"] == 0
    assert arcane.summarize_vulnerabilities(map_payload)["counts"]["critical"] == 3

    client = arcane.ArcaneClient("http://192.168.1.124:3552", "arc_test_key_1234567890", verify_tls=True, cache_ttl=10)
    client.list_agents = lambda force=False: [{"id": "agent-arr", "name": "docker-arr", "status": "online"}]

    patched_paths: list[str] = []

    def fake_gomap_req(method, path, body=None, **kw):
        if method == "GET" and path.endswith("/vulnerabilities/summary"):
            return {"critical": 0 if patched_paths else 2, "high": 0 if patched_paths else 5, "medium": 0, "low": 0}
        if method == "POST" and path.endswith("/agent-arr/vulnerabilities/patch"):
            raise arcane.ArcaneAPIError("Not Found", status_code=404)
        if method == "GET" and path.endswith("/images"):
            return {
                "data": [
                    {"id": "sha256:vuln01", "repoTags": ["lscr.io/linuxserver/sonarr:latest"], "repoDigests": ["lscr.io/linuxserver/sonarr@sha256:1"]},
                    {"id": "sha256:hello02", "repoTags": ["hello-world:latest"], "repoDigests": ["hello-world@sha256:2"]},
                    {"id": "sha256:patched03", "repoTags": ["lscr.io/linuxserver/sonarr:latest-patched"], "repoDigests": []},
                ]
            }
        if method == "POST" and path.endswith("/images/vulnerabilities/summaries"):
            return map_payload
        if method == "POST" and "/images/" in path and path.endswith("/vulnerabilities/patch"):
            assert "hello02" not in path, f"Must not patch clean hello-world:latest: {path}"
            assert "patched03" not in path, f"Must not re-patch already -patched image: {path}"
            patched_paths.append(path)
            return {"ok": True}
        if method == "POST" and path.endswith("/vulnerabilities/scan-all"):
            return {"ok": True}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_gomap_req
    res_map = client.patch_agent_vulnerabilities("agent-arr", patch_delay=0.0, reconnect_grace=0.2, reconnect_poll=0.05)
    assert res_map["status"] == "success"
    assert res_map["warning"] is False
    assert res_map["patched_images"] == 1
    assert len(patched_paths) == 1 and "sha256:vuln01" in patched_paths[0]

    # 2. Clean agent (0 CVEs in pre-patch summary) does NOT fall back to blasting all images
    def fake_clean_req(method, path, body=None, **kw):
        if method == "GET" and path.endswith("/vulnerabilities/summary"):
            return {"critical": 0, "high": 0, "medium": 0, "low": 0}
        if method == "POST" and path.endswith("/agent-arr/vulnerabilities/patch"):
            raise arcane.ArcaneAPIError("Not Found", status_code=404)
        if method == "GET" and path.endswith("/images"):
            return {"data": [{"id": "sha256:hello02", "repoTags": ["hello-world:latest"], "repoDigests": ["hello-world@sha256:2"]}]}
        if method == "POST" and path.endswith("/images/vulnerabilities/summaries"):
            raise arcane.ArcaneAPIError("Not Found", status_code=404)
        raise AssertionError(f"Clean host must not invoke per-image patch: {method} {path}")

    client.request = fake_clean_req
    res_clean = client.patch_agent_vulnerabilities("agent-arr", patch_delay=0.0, reconnect_grace=0.2, reconnect_poll=0.05)
    assert res_clean["status"] == "success"
    assert res_clean["warning"] is False
    assert res_clean["patched_images"] == 0
    assert "No patchable OS CVEs found" in res_clean["message"]

    # 3. Transient ARCANE_UNREACHABLE (connection refused) mid-patch waits for reconnect and succeeds
    flaky_state = {"patch_attempts": 0, "list_calls": 0}
    reconnect_logs: list[str] = []

    def flaky_list_agents(force=False):
        flaky_state["list_calls"] += 1
        if flaky_state["list_calls"] == 2:
            raise arcane.ArcaneAPIError("connection refused", code="ARCANE_UNREACHABLE")
        return [{"id": "agent-arr", "name": "docker-arr", "status": "online"}]

    client.list_agents = flaky_list_agents

    def fake_transient_disconnect_req(method, path, body=None, **kw):
        if method == "GET" and path.endswith("/vulnerabilities/summary"):
            return {"critical": 1, "high": 0, "medium": 0, "low": 0}
        if method == "POST" and path.endswith("/agent-arr/vulnerabilities/patch"):
            raise arcane.ArcaneAPIError("Not Found", status_code=404)
        if method == "GET" and path.endswith("/images"):
            return {
                "data": [
                    {"id": "sha256:vuln01", "repoTags": ["lscr.io/linuxserver/sonarr:latest"], "repoDigests": ["lscr.io/linuxserver/sonarr@sha256:1"]},
                    {"id": "sha256:vuln02", "repoTags": ["lscr.io/linuxserver/radarr:latest"], "repoDigests": ["lscr.io/linuxserver/radarr@sha256:2"]},
                ]
            }
        if method == "POST" and path.endswith("/images/vulnerabilities/summaries"):
            return {
                "data": {
                    "sha256:vuln01": {"critical": 1, "high": 0},
                    "sha256:vuln02": {"critical": 1, "high": 0},
                }
            }
        if method == "POST" and "/images/" in path and path.endswith("/vulnerabilities/patch"):
            flaky_state["patch_attempts"] += 1
            if flaky_state["patch_attempts"] == 2:
                raise arcane.ArcaneAPIError("port 3552: connection refused", code="ARCANE_UNREACHABLE")
            return {"ok": True}
        if method == "POST" and path.endswith("/vulnerabilities/scan-all"):
            return {"ok": True}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_transient_disconnect_req
    res_rec = client.patch_agent_vulnerabilities(
        "agent-arr",
        log_fn=reconnect_logs.append,
        patch_delay=0.0,
        reconnect_grace=1.0,
        reconnect_poll=0.05,
    )
    assert res_rec["status"] == "success"
    assert res_rec["warning"] is False
    assert res_rec["patched_images"] == 2
    assert any("Reconnected to Arcane Manager" in line for line in reconnect_logs)

    # 4. Persistent ARCANE_UNREACHABLE mid-patch raises ARCANE_UNREACHABLE (never false OK or Copacetic warning)
    client.list_agents = lambda force=False: (_ for _ in ()).throw(
        arcane.ArcaneAPIError("port 3552: connection refused", code="ARCANE_UNREACHABLE")
    )
    pers_state = {"calls": 0}

    def fake_persistent_disconnect_req(method, path, body=None, **kw):
        if method == "GET" and path.endswith("/vulnerabilities/summary"):
            return {"critical": 2, "high": 0, "medium": 0, "low": 0}
        if method == "POST" and path.endswith("/agent-arr/vulnerabilities/patch"):
            raise arcane.ArcaneAPIError("Not Found", status_code=404)
        if method == "GET" and path.endswith("/images"):
            return {
                "data": [
                    {"id": "sha256:vuln01", "repoTags": ["lscr.io/linuxserver/sonarr:latest"], "repoDigests": ["lscr.io/linuxserver/sonarr@sha256:1"]},
                    {"id": "sha256:vuln02", "repoTags": ["lscr.io/linuxserver/radarr:latest"], "repoDigests": ["lscr.io/linuxserver/radarr@sha256:2"]},
                ]
            }
        if method == "POST" and path.endswith("/images/vulnerabilities/summaries"):
            return {"data": {"sha256:vuln01": {"critical": 1}, "sha256:vuln02": {"critical": 1}}}
        if method == "POST" and "/images/" in path and path.endswith("/vulnerabilities/patch"):
            pers_state["calls"] += 1
            if pers_state["calls"] == 1:
                return {"ok": True}
            raise arcane.ArcaneAPIError("port 3552: connection refused", code="ARCANE_UNREACHABLE")
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_persistent_disconnect_req
    try:
        client.patch_agent_vulnerabilities("agent-arr", patch_delay=0.0, reconnect_grace=0.15, reconnect_poll=0.05)
        raise AssertionError("Expected ARCANE_UNREACHABLE to be raised when Arcane Manager stays down")
    except arcane.ArcaneAPIError as err:
        assert err.code == "ARCANE_UNREACHABLE"
        assert "1/2" in str(err)
        assert "Ensure Copacetic patching" not in str(err)

    # 5. scan_agent_vulnerabilities re-raises ARCANE_UNREACHABLE instead of falling back to per-image scans
    def fake_scan_down_req(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/vulnerabilities/scan-all"):
            raise arcane.ArcaneAPIError("port 3552: connection refused", code="ARCANE_UNREACHABLE")
        raise AssertionError(f"Should not fall back to per-image scan when manager is unreachable: {method} {path}")

    client.request = fake_scan_down_req
    try:
        client.scan_agent_vulnerabilities("agent-arr")
        raise AssertionError("Expected ARCANE_UNREACHABLE from scan_agent_vulnerabilities")
    except arcane.ArcaneAPIError as err:
        assert err.code == "ARCANE_UNREACHABLE"

    # 6. Copacetic/containerd error mentioning 'local image' must NOT be misclassified as local_skipped
    #    and must NOT be overwritten by a 404 from the legacy /patch fallback endpoint.
    client.list_agents = lambda force=False: [{"id": "agent-immich", "name": "immich", "status": "online"}]
    err_logs: list[str] = []

    def fake_containerd_local_img_err(method, path, body=None, **kw):
        if method == "GET" and path.endswith("/vulnerabilities/summary"):
            return {"critical": 4, "high": 61, "medium": 0, "low": 0}
        if method == "POST" and path.endswith("/agent-immich/vulnerabilities/patch"):
            raise arcane.ArcaneAPIError("Not Found", status_code=404)
        if method == "GET" and path.endswith("/images"):
            return {
                "data": [
                    {
                        "id": "sha256:pg01",
                        "repoTags": ["ghcr.io/immich-app/postgres:14-vectorchord0.4.3-pgvectors0.2.0"],
                        "repoDigests": ["ghcr.io/immich-app/postgres@sha256:abc"],
                    }
                ]
            }
        if method == "POST" and path.endswith("/images/vulnerabilities/summaries"):
            return {"data": {"sha256:pg01": {"critical": 4, "high": 61}}}
        if method == "POST" and path.endswith("/vulnerabilities/patch"):
            raise arcane.ArcaneAPIError(
                "cannot patch local image without containerd image store enabled",
                status_code=400,
                code="ARCANE_HTTP_ERROR",
            )
        if method == "POST" and path.endswith("/patch"):
            raise AssertionError("Must not overwrite 400 error by calling legacy /patch fallback")
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_containerd_local_img_err
    res_cd = client.patch_agent_vulnerabilities(
        "agent-immich",
        log_fn=err_logs.append,
        patch_delay=0.0,
        reconnect_grace=0.1,
        reconnect_poll=0.05,
    )
    assert res_cd["warning"] is True, f"Expected warning for containerd prerequisite error: {res_cd}"
    assert res_cd["local_skipped_images"] == []
    assert "containerd image store" in res_cd["message"]
    assert any("containerd image store" in line for line in err_logs)

    # 7. :local tags are always treated as locally built even when containerd populates repoDigests
    assert arcane._is_local_image({
        "id": "sha256:loc1",
        "repoTags": ["mediarr-onboard:local"],
        "repoDigests": ["mediarr-onboard@sha256:abcdef0123456789"],
    }) is True

    # 8. UI CSS/JS removes job progress bars on completion, prevents stale out-of-order job polls,
    #    reconciles finished logs, and backend reads Arcane job state after slow systemd job listing
    server_src = (ROOT / "web-ui" / "server.py").read_text(encoding="utf-8")
    assert ".job-progress[hidden], .job-diagnostic[hidden], .log-actions[hidden] { display:none !important; }" in server_src
    assert "else if(pWrap){pWrap.remove()}" in server_src
    assert "arcaneJobsFetchSeq" in server_src
    assert "=== Job finished (" in server_src
    assert "if(latest&&latest.summary){notice(latest.summary" in server_src
    jobs_handler_idx = server_src.index("def handle_arcane_jobs_list(self):")
    jobs_handler_snippet = server_src[jobs_handler_idx:jobs_handler_idx + 1200]
    assert jobs_handler_snippet.index("self.jobs()") < jobs_handler_snippet.index("manager.list_jobs("), (
        "handle_arcane_jobs_list must read Arcane jobs AFTER self.jobs() so slow systemctl calls cannot return stale progress"
    )


def test_updater_zero_updated_fallback_and_honest_reporting():
    # 1. Allowlist permits POST /images/pull and POST /projects/{pid}/pull
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/images/pull")
    assert arcane.is_allowed_request("POST", "/api/environments/agent-105/images/pull")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/projects/proj-arr/pull")
    assert not arcane.is_allowed_request("POST", "/api/agents/agent-105/images/pull/extra")

    # 2. Image ref splitting & outdated extraction helpers handle ports, digests, maps, and updateInfo
    assert arcane._split_image_ref("localhost:5000/ns/app:1.2@sha256:aaa") == ("localhost:5000/ns/app", "1.2")
    assert arcane._split_image_ref("nginx") == ("nginx", "latest")
    refs, ids = arcane._extract_outdated_images_from_payload({
        "data": {
            "sha256:old1": {"hasUpdate": True, "repository": "lscr.io/linuxserver/sonarr", "tag": "latest"},
            "sha256:cur2": {"hasUpdate": False, "repository": "nginx", "tag": "latest"},
        }
    })
    assert refs == ["lscr.io/linuxserver/sonarr:latest"]
    assert ids == ["sha256:old1"]

    # 3. Scenario A: updater/run returns checked=0, updated=0 with 2 pending updates:
    #    one container running :latest-patched in an Arcane project, plus one unused cached image.
    client = arcane.ArcaneClient("http://127.0.0.1:3552", "arc_test_key_1234567890", verify_tls=False)
    client._resource_prefix = "agents"
    client._resource_prefix_detected = True
    client.list_agents = lambda force=False: [{"id": "agent-arr", "name": "docker-arr", "status": "online"}]
    client.fetch_agent_vulnerabilities = lambda aid, **kw: {"counts": {"critical": 1, "high": 5, "medium": 0, "low": 0, "unknown": 0}}
    client._scan_agent_images = lambda aid, **kw: 2

    pulled_bodies: list[dict] = []
    redeployed_paths: list[str] = []
    state_a = {"available": 2}

    def fake_check_a(aid, **kw):
        if state_a["available"] > 0:
            return {
                "available": 2,
                "total": 100,
                "outdated_refs": [
                    "lscr.io/linuxserver/sonarr:latest",
                    "ghcr.io/seerr-team/seerr:latest",
                ],
            }
        return {"available": 0, "total": 100}

    client.check_agent_updates = fake_check_a

    def fake_req_a(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"data": {"checked": 0, "updated": 0, "skipped": 0, "failed": 0, "duration": "26.6ms"}}
        if method == "GET" and path.endswith("/images"):
            return {
                "data": [
                    {
                        "id": "sha256:sonarr-base",
                        "repoTags": ["lscr.io/linuxserver/sonarr:latest"],
                        "inUse": False,
                        "updateInfo": {"hasUpdate": True},
                    },
                    {
                        "id": "sha256:seerr-base",
                        "repoTags": ["ghcr.io/seerr-team/seerr:latest"],
                        "inUse": False,
                        "updateInfo": {"hasUpdate": True},
                    },
                ]
            }
        if method == "GET" and path.endswith("/containers"):
            return {
                "data": [
                    {
                        "id": "c-sonarr",
                        "name": "sonarr",
                        "image": "lscr.io/linuxserver/sonarr:latest-patched",
                        "labels": {"com.docker.compose.project": "media-arr"},
                    }
                ]
            }
        if method == "GET" and path.endswith("/projects"):
            return {"data": [{"id": "proj-arr", "name": "media-arr"}]}
        if method == "POST" and path.endswith("/projects/proj-arr/pull"):
            redeployed_paths.append(path)
            return {"ok": True}
        if method == "POST" and path.endswith("/projects/proj-arr/redeploy"):
            redeployed_paths.append(path)
            state_a["available"] = max(0, state_a["available"] - 1)
            return {"ok": True}
        if method == "POST" and path.endswith("/images/pull"):
            pulled_bodies.append(dict(body or {}))
            state_a["available"] = 0
            return {"done": True}
        if method == "GET" and ("/images?updates=" in path or path.endswith("/updater/overview")):
            return {"data": []}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": state_a["available"], "imagesUpToDate": 100}
        raise AssertionError(f"Unexpected request in Scenario A: {method} {path}")

    client.request = fake_req_a
    logs_a: list[str] = []
    res_a = client.run_coordinated_update(
        "agent-arr",
        block_on="high",
        block_mode="warn",
        poll_interval=0.1,
        log_fn=logs_a.append,
    )
    assert res_a["updates_after"] == 0, f"Expected updates_after to drop to 0: {res_a}"
    assert any(p.endswith("/projects/proj-arr/redeploy") for p in redeployed_paths)
    assert pulled_bodies == [{"imageName": "ghcr.io/seerr-team/seerr", "tag": "latest"}]
    assert "Redeployed 1 Arcane project(s) and pulled 1 image(s)" in res_a["message"]

    # 4. Scenario B: External stack (no Arcane projects) with container on -patched tag;
    #    images/pull succeeds, but 0 containers are recreated -> honest warning naming container
    pulled_b: list[dict] = []
    state_b = {"available": 1}

    def fake_check_b(aid, **kw):
        return (
            {"available": 1, "total": 50, "outdated_refs": ["lscr.io/linuxserver/radarr:latest"]}
            if state_b["available"] > 0
            else {"available": 0, "total": 50}
        )

    client.check_agent_updates = fake_check_b

    def fake_req_b(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"data": {"checked": 0, "updated": 0, "skipped": 0, "failed": 0, "duration": "15ms"}}
        if method == "GET" and path.endswith("/images"):
            return {"data": [{"id": "sha256:rad1", "repoTags": ["lscr.io/linuxserver/radarr:latest"], "inUse": False}]}
        if method == "GET" and ("/images?updates=" in path or path.endswith("/updater/overview")):
            return {"data": []}
        if method == "GET" and path.endswith("/containers"):
            return {"data": [{"id": "c-rad", "name": "radarr", "image": "lscr.io/linuxserver/radarr:latest-patched", "labels": {}}]}
        if method == "GET" and path.endswith("/projects"):
            return {"data": []}
        if method == "POST" and path.endswith("/images/pull"):
            pulled_b.append(dict(body or {}))
            state_b["available"] = 0
            return {"done": True}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": state_b["available"], "imagesUpToDate": 50}
        raise AssertionError(f"Unexpected request in Scenario B: {method} {path}")

    client.request = fake_req_b
    res_b = client.run_coordinated_update("agent-arr", block_on="high", block_mode="warn", log_fn=lambda _m: None)
    assert res_b["warning"] is True
    assert res_b["updates_after"] == 0
    assert pulled_b == [{"imageName": "lscr.io/linuxserver/radarr", "tag": "latest"}]
    assert "Docker containers updated" not in res_b["message"]
    assert "Pulled 1 outdated image(s)" in res_b["message"]
    assert "radarr" in res_b["message"]

    # 5. Scenario C: updater/run returns checked=0, updated=0 and /images/pull returns 404 ->
    #    must NEVER claim "Docker containers updated", must warn with actionable reason
    client.check_agent_updates = lambda aid, **kw: {
        "available": 2,
        "total": 100,
        "outdated_refs": ["lscr.io/linuxserver/prowlarr:latest"],
    }

    def fake_req_c(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"data": {"checked": 0, "updated": 0, "skipped": 0, "failed": 0, "duration": "22ms"}}
        if method == "GET" and path.endswith("/images"):
            return {"data": [{"id": "sha256:p1", "repoTags": ["lscr.io/linuxserver/prowlarr:latest"], "inUse": False}]}
        if method == "GET" and ("/images?updates=" in path or path.endswith("/updater/overview")):
            return {"data": []}
        if method == "GET" and path.endswith("/containers"):
            return {"data": [{"id": "c-p1", "name": "prowlarr", "image": "lscr.io/linuxserver/prowlarr:latest-patched", "labels": {}}]}
        if method == "GET" and path.endswith("/projects"):
            return {"data": []}
        if method == "POST" and path.endswith("/images/pull"):
            raise arcane.ArcaneAPIError("not found", status_code=404, code="ARCANE_HTTP_ERROR")
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 2, "imagesUpToDate": 98}
        raise AssertionError(f"Unexpected request in Scenario C: {method} {path}")

    client.request = fake_req_c
    res_c = client.run_coordinated_update("agent-arr", block_on="high", block_mode="warn", log_fn=lambda _m: None)
    assert res_c["warning"] is True
    assert "Docker containers updated" not in res_c["message"]
    assert "updated 0 containers" in res_c["message"]
    assert "prowlarr" in res_c["message"]
    assert "-patched" in res_c["message"]

    # 6. Scenario D: check payload has no refs, /images has no updateInfo, but /images?updates=has_update returns the outdated image
    assert arcane.is_allowed_request("GET", "/api/agents/agent-105/images?updates=has_update")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/images/prune")
    assert arcane.ARCANE_JOB_ID_RE.fullmatch("arcane-prune-20261219-223000-abcdef")
    assert 'id="arcane-bulk-prune"' in server_mod.PAGE

    pulled_d: list[dict] = []
    state_d = {"available": 1}
    client.check_agent_updates = lambda aid, **kw: {"available": state_d["available"], "total": 137}

    def fake_req_d(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"data": {"checked": 0, "updated": 0, "skipped": 0, "failed": 0, "duration": "20ms"}}
        if method == "GET" and path.endswith("/images"):
            return {
                "data": [
                    {"id": "sha256:i1", "repoTags": ["lscr.io/linuxserver/sabnzbd:latest"], "inUse": False},
                    {"id": "sha256:i2", "repoTags": ["lscr.io/linuxserver/sabnzbd:latest-patched"], "inUse": True},
                ]
            }
        if method == "GET" and path.endswith("/images?updates=has_update"):
            return {"data": [{"id": "sha256:i1", "repoTags": ["lscr.io/linuxserver/sabnzbd:latest"], "inUse": False}]}
        if method == "GET" and path.endswith("/containers"):
            return {"data": [{"id": "c1", "name": "sabnzbd", "image": "lscr.io/linuxserver/sabnzbd:latest-patched", "labels": {}}]}
        if method == "GET" and (path.endswith("/projects") or path.endswith("/updater/overview")):
            return {"data": []}
        if method == "POST" and path.endswith("/images/pull"):
            pulled_d.append(dict(body or {}))
            state_d["available"] = 0
            return {"done": True}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": state_d["available"], "imagesUpToDate": 137}
        raise AssertionError(f"Unexpected request in Scenario D: {method} {path}")

    client.request = fake_req_d
    res_d = client.run_coordinated_update("agent-arr", block_on="high", block_mode="warn", log_fn=lambda _m: None)
    assert pulled_d == [{"imageName": "lscr.io/linuxserver/sabnzbd", "tag": "latest"}]
    assert res_d["updates_after"] == 0

    # 7. Scenario E: prune_agent_images removes unused images and refreshes counts
    prune_bodies: list[dict] = []

    def fake_req_prune(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/images/prune"):
            prune_bodies.append(dict(body or {}))
            return {"data": {"imagesDeleted": ["sha256:a", "sha256:b", "sha256:c"], "spaceReclaimed": 157286400}}
        raise AssertionError(f"Unexpected prune request: {method} {path}")

    client.request = fake_req_prune
    client.check_agent_updates = lambda aid, **kw: {"available": 0, "total": 14}
    client.fetch_agent_vulnerabilities = lambda aid, **kw: {"counts": {"critical": 0, "high": 2, "medium": 0, "low": 0, "unknown": 0}}
    prune_res = client.prune_agent_images("agent-arr", log_fn=lambda _m: None)
    assert prune_bodies == [{"all": True, "dangling": False}]
    assert prune_res["deleted_images"] == 3
    assert prune_res["updates_after"] == 0
    assert "Pruned 3 unused image(s)" in prune_res["message"]
    assert "150.0 MB reclaimed" in prune_res["message"]


def test_cve_fixability_and_auto_reopening_ignores():
    from datetime import datetime, timedelta, timezone

    # 1. Allowlist permits paginated /vulnerabilities/all
    assert arcane.is_allowed_request("GET", "/api/agents/agent-105/vulnerabilities/all?limit=500")
    assert arcane.is_allowed_request("GET", "/api/environments/agent-105/vulnerabilities/all?start=500&limit=500")
    assert arcane.is_allowed_request("GET", "/api/agents/agent-105/vulnerabilities/all?page=2&limit=500")
    assert not arcane.is_allowed_request("GET", "/api/agents/agent-105/vulnerabilities/all?foo=bar")

    # 2. Classification: OS-fixable (both Critical & High), App-only (gomod/npm/pip), and Unfixed
    os_crit = arcane.classify_vulnerability_item({
        "vulnerabilityId": "CVE-2025-1001",
        "severity": "CRITICAL",
        "pkgName": "openssl",
        "pkgType": "debian",
        "installedVersion": "3.0.11-1",
        "fixedVersion": "3.0.15-1",
        "imageName": "lscr.io/linuxserver/sonarr:latest",
    })
    assert os_crit and os_crit["category"] == "os_fixable" and os_crit["fixable"] is True

    os_high = arcane.classify_vulnerability_item({
        "vulnerabilityId": "CVE-2025-1002",
        "severity": "HIGH",
        "pkgName": "libcurl4",
        "pkgType": "alpine",
        "installedVersion": "8.5.0-r0",
        "fixedVersion": "8.11.0-r0",
        "imageName": "lscr.io/linuxserver/sonarr:latest",
    })
    assert os_high and os_high["category"] == "os_fixable" and os_high["fixable"] is True

    app_go = arcane.classify_vulnerability_item({
        "vulnerabilityId": "CVE-2025-2001",
        "severity": "HIGH",
        "pkgName": "golang.org/x/net",
        "pkgType": "gomod",
        "installedVersion": "v0.25.0",
        "fixedVersion": "v0.33.0",
        "imageName": "ghcr.io/getarcaneapp/agent:latest",
    })
    assert app_go and app_go["category"] == "app_fixable" and app_go["fixable"] is False

    app_npm = arcane.classify_vulnerability_item({
        "vulnerabilityId": "CVE-2025-2002",
        "severity": "CRITICAL",
        "pkgName": "lodash",
        "pkgPath": "/app/node_modules/lodash/package.json",
        "installedVersion": "4.17.20",
        "fixedVersion": "4.17.21",
        "imageName": "louislam/dockge:1",
    })
    assert app_npm and app_npm["category"] == "app_fixable" and app_npm["fixable"] is False

    unfixed_os = arcane.classify_vulnerability_item({
        "vulnerabilityId": "CVE-2025-3001",
        "severity": "HIGH",
        "pkgName": "zlib1g",
        "pkgType": "debian",
        "installedVersion": "1.2.13",
        "fixedVersion": "",
        "status": "will_not_fix",
        "imageName": "lscr.io/linuxserver/sonarr:latest",
    })
    assert unfixed_os and unfixed_os["category"] == "unfixed" and unfixed_os["fixable"] is False

    # 3. Persistence roundtrip & independence from save_config
    with tempfile.TemporaryDirectory() as tmp:
        conf_path = Path(tmp) / "arcane.conf"
        ign_path = arcane.cve_ignores_path(conf_path)
        assert ign_path.name == "arcane-cve-ignores.json"
        rule, rules = arcane.add_cve_ignore_rule(ign_path, {
            "scope": "cve",
            "agent_id": "agent-arr",
            "agent_name": "docker-arr",
            "cve_id": "CVE-2025-3001",
            "image": "lscr.io/linuxserver/sonarr:latest",
            "acknowledged_fixed_version": "",
            "acknowledged_category": "unfixed",
            "acknowledged_updates_available": 0,
            "snooze_days": 30,
        })
        assert rule["id"].startswith("ign-")
        assert len(rules) == 1
        assert (ign_path.stat().st_mode & 0o777) == 0o600

        # Saving arcane.conf must never touch arcane-cve-ignores.json
        arcane.save_config(conf_path, {
            "enabled": True,
            "url": "http://192.168.1.124:3552",
            "api_key": "arc_key_abc1234567890",
        })
        assert len(arcane.load_cve_ignores(ign_path)) == 1

        # Removing rule works cleanly
        removed, rem_rules = arcane.remove_cve_ignore_rule(ign_path, rule["id"])
        assert removed is True and rem_rules == []

    # 4. Auto-reopen evaluation: all 4 triggers
    now = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
    base_rule = {
        "id": "ign-111111111111",
        "scope": "cve",
        "agent_id": "agent-arr",
        "agent_name": "docker-arr",
        "cve_id": "CVE-2025-3001",
        "image": "lscr.io/linuxserver/sonarr:latest",
        "reason": "No upstream fix yet",
        "created_at": "2026-12-19T12:00:00Z",
        "expires_at": "2027-01-18T12:00:00Z",
        "acknowledged_fixed_version": "",
        "acknowledged_category": "unfixed",
        "acknowledged_updates_available": 0,
        "acknowledged_high_plus_count": 1,
        "acknowledged_cve_ids": ["CVE-2025-3001"],
    }
    # 4a. Still unfixed, 0 updates, before expiry -> actively suppressed (0 actionable)
    ev_quiet = arcane.evaluate_agent_vulnerabilities(
        "agent-arr",
        {"critical": 0, "high": 1, "medium": 0, "low": 0, "unknown": 0},
        [unfixed_os],
        updates_available=0,
        rules=[base_rule],
        now=now,
    )
    assert ev_quiet["active_cve_counts"] == {"critical": 0, "high": 0}
    assert ev_quiet["cve_breakdown"]["acknowledged_count"] == 1
    assert ev_quiet["cve_breakdown"]["reopened_count"] == 0

    # 4b. Trigger 1: fixedVersion appears -> auto-reopens!
    now_fixed = dict(unfixed_os, fixed_version="1.2.14", category="os_fixable", fixable=True)
    ev_fixed = arcane.evaluate_agent_vulnerabilities(
        "agent-arr",
        {"critical": 0, "high": 1, "medium": 0, "low": 0, "unknown": 0},
        [now_fixed],
        updates_available=0,
        rules=[base_rule],
        now=now,
    )
    assert ev_fixed["cve_breakdown"]["reopened_count"] == 1
    assert any("Fix available for CVE-2025-3001 (1.2.14)" in r for r in ev_fixed["cve_breakdown"]["reopened_reasons"])
    assert ev_fixed["active_cve_counts"]["high"] == 1

    # 4c. Trigger 2: new upstream image update arrives -> auto-reopens!
    ev_upd = arcane.evaluate_agent_vulnerabilities(
        "agent-arr",
        {"critical": 0, "high": 1, "medium": 0, "low": 0, "unknown": 0},
        [unfixed_os],
        updates_available=1,
        rules=[base_rule],
        now=now,
    )
    assert ev_upd["cve_breakdown"]["reopened_count"] == 1
    assert any("New upstream image update available" in r for r in ev_upd["cve_breakdown"]["reopened_reasons"])

    # 4d. Trigger 3: review/snooze period expires -> auto-reopens!
    ev_exp = arcane.evaluate_agent_vulnerabilities(
        "agent-arr",
        {"critical": 0, "high": 1, "medium": 0, "low": 0, "unknown": 0},
        [unfixed_os],
        updates_available=0,
        rules=[base_rule],
        now=now + timedelta(days=45),
    )
    assert ev_exp["cve_breakdown"]["reopened_count"] == 1
    assert any("Review period expired" in r for r in ev_exp["cve_breakdown"]["reopened_reasons"])

    # 4e. Trigger 4: summary-only fallback (no /vulnerabilities/all) -> agent_unfixable quiets until CVE count increases
    agent_rule = dict(base_rule, id="ign-222222222222", scope="agent_unfixable", cve_id="", image="", acknowledged_high_plus_count=9)
    ev_sum_quiet = arcane.evaluate_agent_vulnerabilities(
        "agent-arr",
        {"critical": 1, "high": 8, "medium": 0, "low": 0, "unknown": 0},
        [],
        updates_available=0,
        rules=[agent_rule],
        now=now,
    )
    assert ev_sum_quiet["active_cve_counts"] == {"critical": 0, "high": 0}
    assert ev_sum_quiet["cve_breakdown"]["acknowledged_count"] == 9
    assert ev_sum_quiet["cve_breakdown"]["reopened_count"] == 0

    ev_sum_reop = arcane.evaluate_agent_vulnerabilities(
        "agent-arr",
        {"critical": 2, "high": 8, "medium": 0, "low": 0, "unknown": 0},
        [],
        updates_available=0,
        rules=[agent_rule],
        now=now,
    )
    assert ev_sum_reop["cve_breakdown"]["reopened_count"] == 1
    assert ev_sum_reop["active_cve_counts"] == {"critical": 2, "high": 8}

    # 5. End-to-end summarize_mapped_targets with /vulnerabilities/all separates actionable vs unfixable
    client = arcane.ArcaneClient("http://127.0.0.1:3552", "arc_test_key_1234567890", verify_tls=False)
    client._resource_prefix = "agents"
    client._resource_prefix_detected = True
    client.list_agents = lambda force=False: [
        {"id": "agent-patchable", "name": "docker-arr", "status": "online"},
        {"id": "agent-upstream-only", "name": "dockge", "status": "online"},
    ]

    def fake_summary_req(method, path, body=None, **kw):
        if method == "GET" and path.endswith("/containers"):
            return {"data": [{"name": "app", "image": "app:latest", "state": "running"}]}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": 0, "imagesUpToDate": 5}
        if method == "GET" and path.endswith("/images"):
            return {"data": []}
        if method == "GET" and "/agent-patchable/" in path and path.endswith("/vulnerabilities/summary"):
            return {"counts": {"critical": 1, "high": 2, "medium": 0, "low": 0, "unknown": 0}}
        if method == "GET" and "/agent-patchable/" in path and "vulnerabilities/all" in path:
            return {"data": [
                {"vulnerabilityId": "CVE-2025-1001", "severity": "CRITICAL", "pkgName": "openssl", "pkgType": "debian", "fixedVersion": "3.0.15-1", "imageName": "sonarr:latest"},
                {"vulnerabilityId": "CVE-2025-2001", "severity": "HIGH", "pkgName": "golang.org/x/net", "pkgType": "gomod", "fixedVersion": "v0.33.0", "imageName": "sonarr:latest"},
                {"vulnerabilityId": "CVE-2025-3001", "severity": "HIGH", "pkgName": "zlib1g", "pkgType": "debian", "fixedVersion": "", "imageName": "sonarr:latest"},
            ]}
        if method == "GET" and "/agent-upstream-only/" in path and path.endswith("/vulnerabilities/summary"):
            return {"counts": {"critical": 0, "high": 2, "medium": 0, "low": 0, "unknown": 0}}
        if method == "GET" and "/agent-upstream-only/" in path and "vulnerabilities/all" in path:
            return {"data": [
                {"vulnerabilityId": "CVE-2025-2002", "severity": "HIGH", "pkgName": "lodash", "pkgType": "npm", "fixedVersion": "4.17.21", "imageName": "louislam/dockge:1"},
                {"vulnerabilityId": "CVE-2025-3002", "severity": "HIGH", "pkgName": "libfoo", "pkgType": "debian", "fixedVersion": "", "imageName": "louislam/dockge:1"},
            ]}
        raise AssertionError(f"Unexpected request: {method} {path}")

    client.request = fake_summary_req
    cfg = {"enabled": True, "url": "http://127.0.0.1:3552", "api_key": "arc_test_key_1234567890", "mappings": {}}
    summary = client.summarize_mapped_targets(cfg, force=True, ignore_rules=[])
    totals = summary["totals"]
    assert totals["actionable_critical_cves"] == 1
    assert totals["actionable_high_cves"] == 0
    assert totals["unfixable_cves"] == 4
    # Only agent-patchable needs attention; agent-upstream-only has 0 OS-fixable CVEs and 0 updates
    assert totals["needs_attention"] == 1

    # 6. UI markers for fixability & acknowledge controls
    assert 'id="arcane-ignores-bar"' in server_mod.PAGE
    assert 'id="arcane-kpi-cves-sub"' in server_mod.PAGE
    assert "Acknowledge until fixed" in server_mod.PAGE
    assert "Ignore until fixed" in server_mod.PAGE
    assert "/api/arcane/ignores/add" in server_mod.PAGE
    assert "/api/arcane/ignores/remove" in server_mod.PAGE


def test_auto_prune_compose_and_container_update_fallbacks():
    # 1. Strict allowlist permits container update + filtered image queries, rejects dangerous endpoints
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/containers/c1a2b3c4/update")
    assert arcane.is_allowed_request("POST", "/api/environments/agent-105/containers/c1a2b3c4/update")
    assert arcane.is_allowed_request("GET", "/api/agents/agent-105/images?hasUpdate=true")
    assert arcane.is_allowed_request("GET", "/api/agents/agent-105/images?updates=available")
    assert not arcane.is_allowed_request("POST", "/api/agents/agent-105/containers/c1a2b3c4/exec")
    assert not arcane.is_allowed_request("POST", "/api/agents/agent-105/containers/c1a2b3c4/attach")
    assert not arcane.is_allowed_request("DELETE", "/api/agents/agent-105/containers/c1a2b3c4")

    # 2. ARCANE_AUTO_PRUNE config persistence & UI toggle marker
    with tempfile.TemporaryDirectory() as tmp:
        conf_path = Path(tmp) / "arcane.conf"
        assert arcane.load_config(conf_path)["auto_prune"] is True
        saved_off = arcane.save_config(conf_path, {
            "enabled": True,
            "url": "http://192.168.1.124:3552",
            "api_key": "arc_key_abc1234567890",
            "auto_prune": False,
        })
        assert saved_off["auto_prune"] is False
        assert arcane.load_config(conf_path)["auto_prune"] is False
        assert arcane.public_config_view(saved_off)["auto_prune"] is False
        saved_on = arcane.save_config(conf_path, {
            "enabled": True,
            "url": "http://192.168.1.124:3552",
            "auto_prune": True,
        })
        assert saved_on["auto_prune"] is True
        assert arcane.load_config(conf_path)["auto_prune"] is True
    assert 'id="arcane-auto-prune"' in server_mod.PAGE

    # 3. build_local_compose_update_script generates valid bash and rejects traversal
    script = arcane.build_local_compose_update_script(["/opt/immich", "/opt/arr"], prune_after=True)
    assert "/opt/immich" in script and "/opt/arr" in script
    assert "docker image prune -f" in script
    syntax = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
    assert syntax.returncode == 0, f"Generated compose update script failed bash -n: {syntax.stderr}"
    try:
        arcane.build_local_compose_update_script(["/opt/../etc"], prune_after=False)
        raise AssertionError("Expected ArcaneConfigError for path traversal working_dir")
    except arcane.ArcaneConfigError:
        pass

    # 4. Digest-diff detection in _extract_outdated_images_from_payload
    refs_diff, _ids_diff = arcane._extract_outdated_images_from_payload([
        {
            "id": "sha256:aaa111",
            "repoTags": ["ghcr.io/immich-app/immich-server:release"],
            "updateInfo": {"currentDigest": "sha256:old1", "latestDigest": "sha256:new2"},
        },
        {
            "id": "sha256:bbb222",
            "repoTags": ["redis:7-alpine"],
            "currentDigest": "sha256:same",
            "latestDigest": "sha256:same",
        },
    ])
    assert refs_diff == ["ghcr.io/immich-app/immich-server:release"]

    # 5. Scenario F: Phantom unused updates auto-cleared via POST /images/prune
    client = arcane.ArcaneClient("http://127.0.0.1:3552", "arc_test_key_1234567890", verify_tls=False)
    client._resource_prefix = "agents"
    client._resource_prefix_detected = True
    client.list_agents = lambda force=False: []
    state_f = {"available": 3, "pruned": False}
    client.check_agent_updates = lambda aid, **kw: {"available": state_f["available"], "total": 61}
    client.fetch_agent_vulnerabilities = lambda aid, **kw: {
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    }
    client._scan_agent_images = lambda aid, **kw: {"done": True}

    def fake_req_f(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"data": {"checked": 0, "updated": 0, "skipped": 0, "failed": 0, "duration": "15ms"}}
        if method == "GET" and path.endswith("/images"):
            return {"data": [
                {"id": "sha256:u1", "repoTags": ["old/img1:latest"], "inUse": False},
                {"id": "sha256:u2", "repoTags": ["old/img2:latest"], "inUse": False},
                {"id": "sha256:r1", "repoTags": ["active/app:latest"], "inUse": True},
            ]}
        if method == "GET" and "/images?" in path:
            return {"data": []}
        if method == "GET" and path.endswith("/containers"):
            return {"data": [{"id": "c1", "name": "app", "image": "active/app:latest", "state": "running", "labels": {}}]}
        if method == "GET" and (path.endswith("/projects") or path.endswith("/updater/overview")):
            return {"data": []}
        if method == "POST" and path.endswith("/images/prune"):
            state_f["pruned"] = True
            state_f["available"] = 0
            return {"data": {"imagesDeleted": ["sha256:u1", "sha256:u2"], "spaceReclaimed": 52428800}}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": state_f["available"], "imagesUpToDate": 16}
        raise AssertionError(f"Unexpected request in Scenario F: {method} {path}")

    client.request = fake_req_f
    res_f = client.run_coordinated_update(
        "agent-arr",
        block_on="high",
        block_mode="warn",
        auto_prune=True,
        log_fn=lambda _m: None,
    )
    assert state_f["pruned"] is True
    assert res_f["status"] == "success"
    assert res_f["warning"] is False
    assert res_f["updates_after"] == 0
    assert "Pruned 2 unused cached image(s)" in res_f["message"]
    assert "phantom pending updates cleared" in res_f["message"]

    # 6. Scenario G: External Docker Compose stack fallback via mapped target_spec
    state_g = {"available": 1, "pruned": False, "exec_calls": []}
    client.check_agent_updates = lambda aid, **kw: {"available": state_g["available"], "total": 12}

    def fake_req_g(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"data": {"checked": 0, "updated": 0, "skipped": 0, "failed": 0, "duration": "12ms"}}
        if method == "GET" and path.endswith("/images"):
            return {"data": [
                {"id": "sha256:old", "repoTags": ["old/cache:1"], "inUse": False},
                {"id": "sha256:im1", "repoTags": ["ghcr.io/immich-app/immich-server:release"], "inUse": True},
            ]}
        if method == "GET" and "/images?" in path:
            return {"data": []}
        if method == "GET" and path.endswith("/containers"):
            return {"data": [{
                "id": "c-immich",
                "name": "immich_server",
                "image": "ghcr.io/immich-app/immich-server:release",
                "state": "running",
                "labels": {"com.docker.compose.project.working_dir": "/opt/immich"},
            }]}
        if method == "GET" and (path.endswith("/projects") or path.endswith("/updater/overview")):
            return {"data": []}
        if method == "POST" and path.endswith("/images/prune"):
            state_g["pruned"] = True
            return {"data": {"imagesDeleted": ["sha256:old"], "spaceReclaimed": 10485760}}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": state_g["available"], "imagesUpToDate": 12}
        raise AssertionError(f"Unexpected request in Scenario G: {method} {path}")

    def fake_executor_g(target_spec, script_text, log_fn=None, timeout=600):
        state_g["exec_calls"].append((target_spec["canonical_id"], script_text))
        assert "/opt/immich" in script_text
        if callable(log_fn):
            log_fn("[PorkMox Update] UPDATED: /opt/immich (2 container(s))")
        state_g["available"] = 0
        return 0

    client.request = fake_req_g
    res_g = client.run_coordinated_update(
        "agent-immich",
        block_on="high",
        block_mode="warn",
        auto_prune=True,
        target_spec={"canonical_id": "777", "display_name": "777 (docker-immich)", "runner_kind": "lxc"},
        executor=fake_executor_g,
        log_fn=lambda _m: None,
    )
    assert state_g["pruned"] is True
    assert len(state_g["exec_calls"]) == 1
    assert res_g["status"] == "success"
    assert res_g["warning"] is False
    assert res_g["updates_after"] == 0
    assert "Updated 1 external Compose stack(s) (2 container(s))" in res_g["message"]

    # 7. Scenario H: Unmapped external Compose stack emits clear mapping guidance
    state_h = {"available": 1}
    client.check_agent_updates = lambda aid, **kw: {"available": state_h["available"], "total": 12}

    def fake_req_h(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"data": {"checked": 0, "updated": 0, "skipped": 0, "failed": 0, "duration": "10ms"}}
        if method == "GET" and path.endswith("/images"):
            return {"data": [
                {"id": "sha256:im1", "repoTags": ["ghcr.io/immich-app/immich-server:release"], "inUse": True},
            ]}
        if method == "GET" and "/images?" in path:
            return {"data": []}
        if method == "GET" and path.endswith("/containers"):
            return {"data": [{
                "id": "c-immich",
                "name": "immich_server",
                "image": "ghcr.io/immich-app/immich-server:release",
                "state": "running",
                "labels": {"com.docker.compose.project.working_dir": "/opt/immich"},
            }]}
        if method == "GET" and (path.endswith("/projects") or path.endswith("/updater/overview")):
            return {"data": []}
        if method == "POST" and path.endswith("/containers/c-immich/update"):
            raise arcane.ArcaneAPIError("Not found", status_code=404, code="ARCANE_HTTP_ERROR")
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": state_h["available"], "imagesUpToDate": 11}
        raise AssertionError(f"Unexpected request in Scenario H: {method} {path}")

    client.request = fake_req_h
    res_h = client.run_coordinated_update(
        "agent-immich",
        block_on="none",
        auto_prune=True,
        target_spec=None,
        log_fn=lambda _m: None,
    )
    assert res_h["warning"] is True
    assert "/opt/immich" in res_h["message"]
    assert "Arcane Settings" in res_h["message"]

    # 8. Scenario I: Targeted standalone container update fallback via POST /containers/{cid}/update
    state_i = {"available": 1, "updated_cids": []}
    client.check_agent_updates = lambda aid, **kw: {"available": state_i["available"], "total": 4}

    def fake_req_i(method, path, body=None, **kw):
        if method == "POST" and path.endswith("/updater/run"):
            return {"data": {"checked": 0, "updated": 0, "skipped": 0, "failed": 0, "duration": "9ms"}}
        if method == "GET" and path.endswith("/images"):
            return {"data": [{"id": "sha256:s1", "repoTags": ["zoraxy/zoraxy:latest"], "inUse": True}]}
        if method == "GET" and "/images?" in path:
            return {"data": []}
        if method == "GET" and path.endswith("/containers"):
            return {"data": [
                {"id": "c-agent", "name": "arcane-agent", "image": "ghcr.io/getarcaneapp/agent:latest", "state": "running", "labels": {}},
                {"id": "c-zoraxy", "name": "zoraxy", "image": "zoraxy/zoraxy:latest", "state": "running", "labels": {}},
            ]}
        if method == "GET" and (path.endswith("/projects") or path.endswith("/updater/overview")):
            return {"data": []}
        if method == "POST" and "/containers/" in path and path.endswith("/update"):
            cid = path.split("/containers/", 1)[1].split("/", 1)[0]
            state_i["updated_cids"].append(cid)
            state_i["available"] = 0
            return {"data": {"updated": True}}
        if method == "GET" and path.endswith("/images/updates/summary"):
            return {"imagesWithUpdates": state_i["available"], "imagesUpToDate": 4}
        raise AssertionError(f"Unexpected request in Scenario I: {method} {path}")

    client.request = fake_req_i
    res_i = client.run_coordinated_update(
        "agent-zoraxy",
        block_on="none",
        auto_prune=False,
        target_spec=None,
        log_fn=lambda _m: None,
    )
    # Non-self container 'zoraxy' must be updated before self 'arcane-agent'
    assert state_i["updated_cids"][0] == "c-zoraxy"
    assert res_i["status"] == "success"
    assert res_i["warning"] is False
    assert res_i["updates_after"] == 0
    assert "Updated " in res_i["message"] and "container(s)" in res_i["message"]

    # 9. Scenario J: HTTP route handle_arcane_job_run resolves target_specs_by_agent for action="update"
    with tempfile.TemporaryDirectory() as tmp:
        conf_path = Path(tmp) / "arcane.conf"
        arcane.save_config(conf_path, {
            "enabled": True,
            "url": "http://127.0.0.1:3552",
            "api_key": "arc_test_key_1234567890",
            "mappings": [{"target_id": "777", "agent_id": "agent-immich"}],
        })
        captured_start_kwargs: dict = {}

        class _FakeManager:
            def start_job(self, cfg, **kwargs):
                captured_start_kwargs.update(kwargs)
                return {"id": "arcane-update-test", "action": kwargs["action"], "action_label": "Update", "target_summary": "1 agent"}

        class _FakeHandler(server_mod.IntegrationRoutesMixin):
            def __init__(self):
                self.sent = None
                self.server = type("Srv", (), {"status_file": Path(tmp) / "status.json", "arcane_config_file": conf_path})()

            def _server_module(self):
                return server_mod

            def _arcane_config_path(self):
                return conf_path

            def _arcane_job_manager(self):
                return _FakeManager()

            def _resolve_arcane_target_transport(self, tid):
                return {"canonical_id": tid, "display_name": f"{tid} (docker-immich)", "runner_kind": "lxc"}

            def current_session(self):
                return {"user": "root@pam"}

            def send_json(self, body, status=200):
                self.sent = (status, body)

        handler = _FakeHandler()
        handler.handle_arcane_job_run({"action": "update", "agent_ids": ["agent-immich"]})
        assert handler.sent is not None and handler.sent[0] == 202
        assert captured_start_kwargs["action"] == "update"
        assert "agent-immich" in captured_start_kwargs["target_specs_by_agent"]
        assert captured_start_kwargs["target_specs_by_agent"]["agent-immich"]["canonical_id"] == "777"


if __name__ == "__main__":
    test_config_security_and_roundtrip()
    test_strict_route_allowlist()
    test_phase1_phase2_phase3_end_to_end()
    test_port_override_html_response_and_legacy_environments()
    test_job_runner_snapshot_and_state_and_status_model()
    test_server_api_v1_diagnostics_and_ui_js()
    test_http400_check_fallback_scan_patch_and_job_manager()
    test_phase4_agent_enrollment_and_redaction()
    test_arcane_v33_action_update_check_openapi_and_503()
    test_remove_offline_arcane_agent()
    test_security_gate_guidance_and_bypass()
    test_rebuild_local_images_and_allowlist()
    test_patch_classification_compose_paths_and_fuzzy_mapping()
    test_rebuild_false_positive_filtering_and_mapping_mismatch()
    test_guided_cve_remediation_action_and_ui()
    test_paginated_images_and_untagged_patch_skip()
    test_updater_reconnect_resilience()
    test_patch_gomap_summaries_clean_skip_and_reconnect_handling()
    test_updater_zero_updated_fallback_and_honest_reporting()
    test_cve_fixability_and_auto_reopening_ignores()
    test_auto_prune_compose_and_container_update_fallbacks()
    print("OK: all Arcane integration tests passed")




