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
        self.redirect_to_other_origin = False
        self.return_html = False
        self.legacy_environments_only = False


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
                    ]
                })
            elif path == "/api/roles/permissions":
                self._send(200, {"data": ["agents:read", "updater:run", "vulnerabilities:scan"]})
            elif path == f"{prefix}/agent-105/containers":
                self._send(200, {
                    "data": [
                        {"id": "c1", "name": "plex", "state": "running"},
                        {"id": "c2", "name": "jellyfin", "state": "running"},
                        {"id": "c3", "name": "stopped-helper", "state": "exited"},
                    ]
                })
            elif path == f"{prefix}/agent-105/images/updates/summary":
                self._send(200, {"data": {"updatesAvailable": state.updates_available}})
            elif path == f"{prefix}/agent-105/images/vulnerabilities/summaries":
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
            elif path == f"{prefix}/agent-105/projects":
                self._send(200, {"data": [{"id": "proj-media", "name": "media-stack"}]})
            elif path == f"{prefix}/agent-105/images":
                self._send(200, {"data": [{"id": "sha256:abc123", "repoTags": ["ghcr.io/demo/app:latest"]}]})
            elif path == f"{prefix}/agent-105/updater/status":
                self._send(200, {"data": {"running": False, "state": "completed", "updated": 2}})
            else:
                self._send(404, {"error": f"not found: {path}"})

        def do_POST(self):  # noqa: N802
            if not self._check_auth():
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            path = urlsplit(self.path).path
            state.calls.append(("POST", path, dict(self.headers)))
            if path == "/api/agents/agent-105/images/updates/check":
                self._send(200, {"data": {"checked": True, "updatesAvailable": state.updates_available}})
            elif path == "/api/agents/agent-105/projects/proj-media/backups":
                state.backup_calls.append(path)
                self._send(200, {"data": {"backupId": "bk-1"}})
            elif path.endswith("/vulnerabilities/scan"):
                state.scan_calls.append(path)
                self._send(200, {"data": {"scanned": True}})
            elif path == "/api/agents/agent-105/updater/run":
                state.updater_run_count += 1
                self._send(200, {"data": {"started": True}})
            else:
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
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/updater/run")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/projects/proj-1/backups")
    assert arcane.is_allowed_request("POST", "/api/agents/agent-105/images/sha256%3Aabc/vulnerabilities/scan")

    # Blocked dangerous / non-allowlisted routes
    for method, path in (
        ("POST", "/api/agents/agent-105/containers/c1/exec"),
        ("GET", "/api/agents/agent-105/containers/c1/attach"),
        ("GET", "/api/agents/agent-105/terminal"),
        ("GET", "/api/users"),
        ("POST", "/api/api-keys"),
        ("DELETE", "/api/agents/agent-105"),
        ("GET", "/api/agents/../users"),
        ("GET", "/api/agents?all=1"),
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
        'id="arcane-agents-overview"',
        'id="arcane-settings-card"',
        'id="arcane-settings-open"',
        'id="arcane-port"',
        'id="arcane-effective-url"',
        "docker-badge",
        "renderArcaneDetailSection",
        "safeArcaneHref",
        "DOCKER (ARCANE)",
        "Test &amp; Discover Agents",
    ):
        assert marker in page, f"Missing UI marker in PAGE: {marker}"

    scripts = re.findall(r"<script[^>]*>(.*?)</script>", page, flags=re.DOTALL | re.IGNORECASE)
    assert scripts, "Expected inline <script> blocks in PAGE"
    for idx, script in enumerate(scripts):
        if not script.strip():
            continue
        check = subprocess.run(["node", "--check"], input=script, text=True, capture_output=True)
        assert check.returncode == 0, f"JS syntax error in script block #{idx}:\n{check.stderr}"


if __name__ == "__main__":
    test_config_security_and_roundtrip()
    test_strict_route_allowlist()
    test_phase1_phase2_phase3_end_to_end()
    test_port_override_html_response_and_legacy_environments()
    test_job_runner_snapshot_and_state_and_status_model()
    test_server_api_v1_diagnostics_and_ui_js()
    print("OK: all Arcane integration tests passed")
