#!/usr/bin/env python3
"""Melodious hub updates: settings, versions, safety gates and package checks."""

import hashlib
import importlib.util
import io
import json
import stat
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("melodious_hubs", root / "web-ui" / "melodious_hubs.py")
mel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mel)

hub_state = {"version": "2.1.0", "activity": "-1", "bundle": {"files": {"a": 1}}}


class Hub(BaseHTTPRequestHandler):
    def do_GET(self):
        body = {"/api/version": {"product": "melodious", "version": hub_state["version"]},
                "/api/state": {"reply": json.dumps({"data": {"activityId": hub_state["activity"]}})},
                "/export/bundle": hub_state["bundle"]}[self.path]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *_args):
        pass


server = HTTPServer(("127.0.0.1", 0), Hub)
threading.Thread(target=server.serve_forever, daemon=True).start()
mel.HUB_WEB_PORT = server.server_port


def rejected(function, *args, **kwargs):
    try:
        function(*args, **kwargs)
    except mel.MelodiousError as error:
        return str(error)
    raise AssertionError("expected a rejection")


assert mel.version_tuple("2.6.0-rc6") < mel.version_tuple("2.6.0") < mel.version_tuple("2.10.0")
for bad in ("8.8.8.8", "-oProxyCommand=x", "a b", "host/../x", "999.1.1.1", "", "x;id"):
    rejected(mel.normalize_hubs, [{"name": "Hub", "host": bad}])
rejected(mel.normalize_hubs, [{"name": "A", "host": "10.0.0.1"}, {"name": "B", "host": "10.0.0.1"}])

with tempfile.TemporaryDirectory() as folder:
    base = Path(folder)
    config, state = base / "melodious.json", base / "state"
    assert mel.load_hubs(config) == []
    hubs = mel.save_hubs(config, [{"name": "Den", "host": "127.0.0.1"}, {"name": "den", "host": "10.0.0.2"}])
    assert [hub["id"] for hub in hubs] == ["den", "den-2"]
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    rejected(mel.job_log, state, "../../etc/passwd")

    # In-use hubs need explicit confirmation, before anything is started.
    mel.latest_release = lambda force=False: {"version": "2.6.0"}
    hub_state["activity"] = "123"
    assert "In use" in rejected(mel.start_job, config, state, ["den"])
    rejected(mel.start_job, config, state, ["unknown"])

    calls, verdict, result = [], ["verdict=ALLOWED"], [0]

    def installer(_script, _host, _key, _log, *extra):
        calls.append(extra)
        if not extra and result[0] == 0:
            hub_state["version"] = "2.6.0"
        return (0, verdict[0]) if extra else (result[0], "")

    mel._installer = installer
    mel._package = lambda *_args: Path("installer")

    def run(number, allow=False, force=False):
        job_id = f"mel-20260101000000-{number:08x}"
        path = mel._job_file(state, job_id, "json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"id": job_id, "state": "running", "version": "2.6.0", "started_at": "x",
                                    "finished_at": None, "allow_in_use": allow or force, "force": force,
                                    "hubs": [dict(hubs[0])]}))
        calls.clear()
        code = mel.run_job(config, state, job_id)
        return code, json.loads(path.read_text())["hubs"][0]

    code, hub = run(1)
    assert code == 1 and "in use" in hub["message"] and not calls
    hub_state["activity"] = "-1"
    hub_state["bundle"] = {"files": {}}
    code, hub = run(2)
    assert code == 1 and "backup" in hub["message"] and not calls
    hub_state["bundle"] = {"files": {"a": 1}}
    verdict[0] = "verdict=BLOCKED_FLASH"
    code, hub = run(3)
    assert code == 1 and calls == [("--preflight-only",)]
    verdict[0], result[0] = "verdict=ALLOWED", 1
    code, hub = run(4)
    assert code == 1 and hub["state"] == "failed" and hub_state["version"] == "2.1.0"
    result[0] = 0
    code, hub = run(5)
    assert code == 0 and hub["state"] == "completed" and calls == [("--preflight-only",), ()]
    backups = list((state / "backups" / "den").glob("*.json"))
    assert backups and all(stat.S_IMODE(item.stat().st_mode) == 0o600 for item in backups)
    code, hub = run(6)
    assert code == 0 and hub["state"] == "skipped" and not calls

    # Force update bypasses falsely marked "in use" AND already-up-to-date skip,
    # while still enforcing backup and flash safety preflight.
    hub_state["activity"] = "999"
    hub_state["version"] = "2.6.0"
    verdict[0] = "verdict=BLOCKED_FLASH"
    code, hub = run(7, force=True)
    assert code == 1 and calls == [("--preflight-only",)]
    verdict[0] = "verdict=ALLOWED"
    code, hub = run(8, force=True)
    assert code == 0 and hub["state"] == "completed" and "Reinstalled 2.6.0 (forced)" in hub["message"]
    assert calls == [("--preflight-only",), ()]

    # start_job with force=True must bypass the pre-start in_use block.
    import subprocess as _sp
    started_cmds = []
    orig_sp_run = mel.subprocess.run
    try:
        def _fake_systemd_run(cmd, **_kwargs):
            started_cmds.append(cmd)
            return _sp.CompletedProcess(cmd, 0, stdout="", stderr="")
        mel.subprocess.run = _fake_systemd_run
        forced_job = mel.start_job(config, state, ["den"], allow_in_use=False, force=True)
    finally:
        mel.subprocess.run = orig_sp_run
    assert forced_job["force"] is True and forced_job["allow_in_use"] is True
    assert started_cmds and forced_job["id"] in started_cmds[0]

    # SSH setup script: host sanitization, key_present, valid bash syntax, injection safety.
    assert mel.sanitize_server_host("192.168.1.124:8080") == "192.168.1.124"
    assert mel.sanitize_server_host("porkmox.local:8443") == "porkmox.local"
    assert mel.sanitize_server_host("192.168.1.1; rm -rf /") == ""
    assert mel.sanitize_server_host("$(whoami)") == ""
    assert mel.key_present(config) is False
    script = mel.build_ssh_setup_script(config, server_host="192.168.1.124:8080")
    assert "PORKMOX_HOST=192.168.1.124" in script
    assert "HUB_HOSTS=(127.0.0.1 10.0.0.2)" in script
    assert "umask 077" in script and "--copy-key" in script and "--authorize-hubs" in script
    import subprocess as _sp
    syntax_check = _sp.run(["bash", "-n"], input=script, text=True, capture_output=True)
    assert syntax_check.returncode == 0, f"bash -n failed: {syntax_check.stderr}"

    # Malicious Host header falls back cleanly without injecting into the script.
    bad_script = mel.build_ssh_setup_script(config, server_host="evil.com; id")
    assert "PORKMOX_HOST=YOUR_PORKMOX_IP" in bad_script
    assert "evil.com" not in bad_script

# Packages must match the published checksum and stay inside their folder.
spec.loader.exec_module(mel)


def package(members, good=True):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name in members:
            bundle.writestr(name, "x")
    data = buffer.getvalue()
    digest = hashlib.sha256(data if good else b"other").hexdigest()
    mel._read_url = lambda url, *_args: (f"{digest}  melodious-hub-2.6.0.zip\n".encode()
                                         if url.endswith(".txt") else data)
    with tempfile.TemporaryDirectory() as folder:
        return mel._package("2.6.0", Path(folder), lambda _line: None).name


assert package(["hub/install_webui.py"]) == "install_webui.py"
assert "checksum" in rejected(package, ["hub/install_webui.py"], good=False)
assert "unsafe" in rejected(package, ["hub/install_webui.py", "../../evil"])
print("Melodious hub tests: PASS")
