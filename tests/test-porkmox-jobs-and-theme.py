#!/usr/bin/env python3
"""Regression coverage for PorkMox Updater branding, pig theme, job visibility, stop, and queue clear."""

import importlib.util
import subprocess
from http import HTTPStatus
from pathlib import Path
from types import SimpleNamespace

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ultimate_updater_web", root / "web-ui" / "server.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
page = module.PAGE

# PorkMox Updater branding and default pig theme
assert "<title>PorkMox Updater</title>" in page
assert 'alt="PorkMox Updater"' in page
assert '<h1 class="visually-hidden">PorkMox Updater</h1>' in page
assert "PorkMox Updater version" in page
assert "https://github.com/volcan96/Proxmox" in page
assert 'html[data-theme="porkmox"]' in page
assert '<option value="porkmox">PorkMox (Pig)</option>' in page

# Jobs auto-expand, graceful stop button on every active job row, and clear queue buttons
assert "jobsUserCollapsed" in page
assert "isActiveJob" in page
assert "if(runningCount>0&&!jobsUserCollapsed)jobsExpanded=true" in page
assert 'id="jobs-clear-finished"' in page
assert 'id="jobs-clear-all"' in page
assert "data-stop-job" in page
assert "stopJobByUnit" in page
assert "clearJobQueue" in page
assert "/api/jobs/clear" in page

# Backend handler tests for handle_jobs_clear and expanded handle_job_cancel states
responses = []
commands = []


def make_handler(run_result, job_record=None):
    handler = object.__new__(module.StatusHandler)
    handler.server = SimpleNamespace(job_runner=Path("/tmp/fake-job-runner.sh"))
    handler.direct_job_record = lambda unit: job_record
    handler.run_command = lambda cmd, timeout=15: (commands.append((cmd, timeout)), run_result)[1]
    handler.send_json = lambda payload, status=HTTPStatus.OK: responses.append((status, payload))
    return handler


# 1. Clear finished only
responses.clear()
commands.clear()
h = make_handler(subprocess.CompletedProcess([], 0, stdout="cleared=2\nstopped=0\nremaining=1\n", stderr=""))
h.handle_jobs_clear({"include_running": False})
assert commands[-1][0] == ["/tmp/fake-job-runner.sh", "clear"]
assert responses[-1][0] == HTTPStatus.OK
assert responses[-1][1]["cleared"] == 2
assert responses[-1][1]["stopped"] == 0
assert responses[-1][1]["remaining"] == 1

# 2. Stop & clear all
responses.clear()
commands.clear()
h = make_handler(subprocess.CompletedProcess([], 0, stdout="cleared=3\nstopped=1\nremaining=0\n", stderr=""))
h.handle_jobs_clear({"include_running": True})
assert commands[-1][0] == ["/tmp/fake-job-runner.sh", "clear", "--include-running"]
assert responses[-1][0] == HTTPStatus.OK
assert responses[-1][1]["cleared"] == 3
assert responses[-1][1]["stopped"] == 1
assert responses[-1][1]["remaining"] == 0
assert "Stopped 1 running job" in responses[-1][1]["message"]

# 3. Cancel accepts pending/starting/unresolved/running states (including check jobs)
for state in ("running", "pending", "starting", "unresolved"):
    responses.clear()
    commands.clear()
    h = make_handler(
        subprocess.CompletedProcess([], 0, stdout="cancelled\n", stderr=""),
        job_record={"unit": "ultimate-updater-check-all-1", "state": state, "type": "check"},
    )
    h.handle_job_cancel("ultimate-updater-check-all-1")
    assert responses[-1][0] == HTTPStatus.ACCEPTED, state
    assert commands[-1][0] == ["/tmp/fake-job-runner.sh", "cancel", "ultimate-updater-check-all-1"]

# 4. PNG assets exist and have valid PNG signatures
for asset_name in ("ultimate-updater-header.png", "ultimate-updater-icon.png", "favicon.png"):
    data = (root / "web-ui" / "assets" / asset_name).read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n"), asset_name

print("PorkMox jobs, clear queue, and theme tests: PASS")
