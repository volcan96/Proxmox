#!/usr/bin/env python3
"""Regression coverage for PorkMox Updater branding, light/dark pig themes, job progress, stop/clear queue, clear-errors API, and APT lock-retry."""

import importlib.util
import json
import os
import subprocess
import tempfile
from http import HTTPStatus
from pathlib import Path
from types import SimpleNamespace

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ultimate_updater_web", root / "web-ui" / "server.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
page = module.PAGE

# 1. PorkMox Updater branding and Light/Dark pig theme + dashboard toggle
assert "<title>PorkMox Updater</title>" in page
assert 'alt="PorkMox Updater"' in page
assert '<h1 class="visually-hidden">PorkMox Updater</h1>' in page
assert "PorkMox Updater version" in page
assert "https://github.com/volcan96/Proxmox" in page
assert 'html[data-theme="porkmox"]' in page
assert 'html[data-theme="porkmox-light"]' in page
assert '<option value="porkmox">PorkMox (Dark)</option>' in page
assert '<option value="porkmox-light">PorkMox (Light)</option>' in page
assert 'id="theme-quick-toggle"' in page
assert "toggleLightDarkTheme" in page

# 2. Jobs auto-expand, graceful stop button on every active job row, clear queue, and progress percentage UI
assert "jobsUserCollapsed" in page
assert "isActiveJob" in page
assert "if(runningCount>0&&!jobsUserCollapsed)jobsExpanded=true" in page
assert 'id="jobs-clear-finished"' in page
assert 'id="jobs-clear-all"' in page
assert "data-stop-job" in page
assert "stopJobByUnit" in page
assert "clearJobQueue" in page
assert "/api/jobs/clear" in page
assert "job-progress-fill" in page
assert "job-progress-pct" in page
assert 'role="progressbar"' in page
assert "renderRunningIndicator" in page

# 3. Clear errors UI & API hooks
assert 'id="clear-errors-btn"' in page
assert "data-clear-target-error" in page
assert "/api/status/clear-errors" in page
assert "clearTargetErrors" in page

# 4. Backend handler tests for handle_jobs_clear, handle_job_cancel, read_job_progress, and handle_status_clear_errors
responses = []
commands = []


def make_handler(run_result=None, job_record=None, jobs_dir=None, status_file=None):
    handler = object.__new__(module.StatusHandler)
    handler.server = SimpleNamespace(
        job_runner=Path("/tmp/fake-job-runner.sh"),
        jobs_dir=jobs_dir,
        status_file=status_file,
    )
    handler.direct_job_record = lambda unit: job_record
    handler.run_command = lambda cmd, timeout=15: (commands.append((cmd, timeout)), run_result)[1]
    handler.send_json = lambda payload, status=HTTPStatus.OK: responses.append((status, payload))
    return handler


# 4a. Clear finished only
responses.clear()
commands.clear()
h = make_handler(subprocess.CompletedProcess([], 0, stdout="cleared=2\nstopped=0\nremaining=1\n", stderr=""))
h.handle_jobs_clear({"include_running": False})
assert commands[-1][0] == ["/tmp/fake-job-runner.sh", "clear"]
assert responses[-1][0] == HTTPStatus.OK
assert responses[-1][1]["cleared"] == 2
assert responses[-1][1]["stopped"] == 0
assert responses[-1][1]["remaining"] == 1

# 4b. Stop & clear all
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

# 4c. Cancel accepts pending/starting/unresolved/running states (including check jobs)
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

# 4d. Sidecar progress file parsing and bounds clamping
with tempfile.TemporaryDirectory() as tmpdir:
    jobs_dir = Path(tmpdir)
    unit = "ultimate-updater-check-all-42"
    (jobs_dir / f"{unit}.progress").write_text(
        "completed=12\ntotal=29\npercent=41\nlabel=Checking VM 108 (ubuntu-gui)…\n",
        encoding="utf-8",
    )
    h = make_handler(jobs_dir=jobs_dir)
    progress = h.read_job_progress(unit)
    assert progress == {
        "completed": 12,
        "total": 29,
        "percent": 41,
        "label": "Checking VM 108 (ubuntu-gui)…",
    }, progress
    assert h.read_job_progress("ultimate-updater-check-missing-1") is None
    assert h.read_job_progress("../escape") is None

# 4e. POST /api/status/clear-errors clears a single target or all error targets atomically
with tempfile.TemporaryDirectory() as tmpdir:
    status_path = Path(tmpdir) / "status.json"
    initial_payload = {
        "schema_version": 2,
        "targets": [
            {
                "id": "108",
                "name": "ubuntu-gui",
                "type": "vm",
                "check_status": "error",
                "error": "Could not determine APT update counts for VM 108 (exit 100: E: Could not get lock)",
                "error_code": "apt_refresh_failed",
                "error_message": "Could not get lock",
            },
            {
                "id": "204",
                "name": "dns-lxc",
                "type": "lxc",
                "check_status": "error",
                "error": "APT refresh failed",
            },
            {
                "id": "100",
                "name": "ok-vm",
                "type": "vm",
                "check_status": "checked",
                "error": None,
            },
        ],
    }
    status_path.write_text(json.dumps(initial_payload), encoding="utf-8")

    # Clear one target only
    responses.clear()
    h = make_handler(status_file=status_path)
    h.handle_status_clear_errors({"target_id": "108"})
    assert responses[-1][0] == HTTPStatus.OK, responses[-1]
    assert responses[-1][1]["cleared"] == 1
    assert responses[-1][1]["remaining_errors"] == 1
    after_one = json.loads(status_path.read_text(encoding="utf-8"))
    by_id = {t["id"]: t for t in after_one["targets"]}
    assert by_id["108"]["error"] is None
    assert by_id["108"]["check_status"] == "not_checked"
    assert "error_code" not in by_id["108"]
    assert "error_message" not in by_id["108"]
    assert by_id["204"]["error"] == "APT refresh failed"
    assert by_id["204"]["check_status"] == "error"
    assert by_id["100"]["check_status"] == "checked"

    # Clear all remaining errors
    responses.clear()
    h.handle_status_clear_errors({})
    assert responses[-1][0] == HTTPStatus.OK, responses[-1]
    assert responses[-1][1]["cleared"] == 1
    assert responses[-1][1]["remaining_errors"] == 0
    after_all = json.loads(status_path.read_text(encoding="utf-8"))
    by_id = {t["id"]: t for t in after_all["targets"]}
    assert by_id["204"]["error"] is None
    assert by_id["204"]["check_status"] == "not_checked"

# 5. APT_COUNT_REMOTE_COMMAND retries transient lock errors and writes stderr on permanent failure with empty stdout
with tempfile.TemporaryDirectory() as tmpdir:
    bin_dir = Path(tmpdir) / "bin"
    bin_dir.mkdir()
    counter_file = Path(tmpdir) / "attempts"
    fake_apt = bin_dir / "apt-get"
    fake_apt.write_text(
        f"""#!/bin/bash
count=0
[[ -f "{counter_file}" ]] && count=$(cat "{counter_file}")
count=$((count + 1))
printf '%s' "$count" > "{counter_file}"
if [[ "${{1:-}}" == "update" ]]; then
  if [[ "$count" -eq 1 ]]; then
    echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 912 (apt-get)" >&2
    exit 100
  fi
  exit 0
fi
echo "Inst curl [1.0] (1.1 Ubuntu:24.04/noble-security [amd64])"
""",
        encoding="utf-8",
    )
    fake_apt.chmod(0o755)
    # Also fake sleep so the retry finishes immediately in tests, and fake python3 without python-apt
    fake_sleep = bin_dir / "sleep"
    fake_sleep.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
    fake_sleep.chmod(0o755)
    fake_python3 = bin_dir / "python3"
    fake_python3.write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")
    fake_python3.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["LOCAL_FILES"] = str(root)
    retry_cmd = f'source "{root}/target-runtime.sh"; cmd=$(APT_COUNT_REMOTE_COMMAND) || exit 99; sh -c "$cmd"'
    res = subprocess.run(["bash", "-c", retry_cmd], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)
    assert res.stdout.startswith("APT_COUNTS|1|0|1|true"), repr(res.stdout)
    assert counter_file.read_text(encoding="utf-8").strip() == "3", counter_file.read_text(encoding="utf-8")

    # Permanent failure keeps stdout empty and exposes error on stderr
    fake_apt.write_text(
        """#!/bin/bash
echo "E: The repository 'http://broken.example noble Release' does not have a Release file." >&2
exit 100
""",
        encoding="utf-8",
    )
    res_fail = subprocess.run(["bash", "-c", retry_cmd], env=env, capture_output=True, text=True, check=False)
    assert res_fail.returncode == 100, res_fail.returncode
    assert res_fail.stdout == "", repr(res_fail.stdout)
    assert "does not have a Release file" in res_fail.stderr, repr(res_fail.stderr)

# 6. PNG assets exist and have valid PNG signatures
for asset_name in ("ultimate-updater-header.png", "ultimate-updater-icon.png", "favicon.png"):
    data = (root / "web-ui" / "assets" / asset_name).read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n"), asset_name

print("PorkMox jobs, progress, clear errors, APT lock retry, and light/dark theme tests: PASS")
