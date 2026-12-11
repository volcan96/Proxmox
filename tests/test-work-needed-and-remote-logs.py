#!/usr/bin/env python3
"""Regression tests for:
1. Dashboard Work Needed breakdown grouped by Proxmox host/node & external targets.
2. Remote node job log capture, local fallback, parent-cluster fallback, and notification click routing.
3. Journald rate-limit disablement (LogRateLimitIntervalSec=0 / LogRateLimitBurst=0),
   ERROR() stderr emission, and headless INCLUDE_PHASED_UPDATES support.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import tempfile
import types

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_web_module():
    spec = importlib.util.spec_from_file_location("uu_web_work_needed_test", ROOT / "web-ui" / "server.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_job_runner_remote_log_local_and_parent_fallback() -> None:
    """`job-runner.sh remote-log` / `remote-log-full` must serve locally persisted
    per-node log files first, and fall back to parent_unit journal if remote
    journalctl returns empty output.
    """
    with tempfile.TemporaryDirectory(prefix="uu-remote-log-test-") as tmp:
        tmp_path = pathlib.Path(tmp)
        jobs_dir = tmp_path / "jobs"
        bin_dir = tmp_path / "bin"
        jobs_dir.mkdir()
        bin_dir.mkdir()

        remote_unit = "ultimate-updater-update-node-beelink3-12345-678"
        parent_unit = "ultimate-updater-update-all-systems-20261211-213212-111111111-999"

        # Mock ssh to return empty output (simulating a direct-SSH node job that
        # never had a remote systemd unit) and mock journalctl for parent fallback.
        ssh_bin = bin_dir / "ssh"
        ssh_bin.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        ssh_bin.chmod(0o755)

        journalctl_bin = bin_dir / "journalctl"
        journalctl_bin.write_text(
            f"""#!/usr/bin/env bash
if [[ " $* " == *" {parent_unit} "* ]]; then
  printf 'Parent cluster log line for beelink3\\n'
  exit 0
fi
exit 0
""",
            encoding="utf-8",
        )
        journalctl_bin.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["UU_JOB_STATE_DIR"] = str(jobs_dir)
        env["UU_JOB_UNIT"] = parent_unit

        # Register remote ref with parent_unit
        res_rec = subprocess.run(
            [
                str(ROOT / "job-runner.sh"),
                "record-remote",
                remote_unit,
                "node-beelink3",
                "beelink3",
                "192.168.1.64",
                "22",
                "/tmp/ultimate-updater-update-node-1-2-3",
                parent_unit,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        ref_content = (jobs_dir / "remote" / f"{remote_unit}.ref").read_text(encoding="utf-8")
        assert f"parent_unit={parent_unit}" in ref_content, f"missing parent_unit in ref: {ref_content}"

        # 1. Without a local log file, remote-log falls back to parent_unit journal
        res_parent = subprocess.run(
            [str(ROOT / "job-runner.sh"), "remote-log", remote_unit],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert f"[Showing parent cluster job log: {parent_unit}]" in res_parent.stdout
        assert "Parent cluster log line for beelink3" in res_parent.stdout

        # 2. With a local captured log file, remote-log and remote-log-full serve it directly
        local_log = jobs_dir / f"{remote_unit}.log"
        lines = [f"beelink3 line {i}" for i in range(1, 251)]
        local_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

        res_tail = subprocess.run(
            [str(ROOT / "job-runner.sh"), "remote-log", remote_unit],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        tail_lines = res_tail.stdout.strip().splitlines()
        assert len(tail_lines) == 200, f"expected 200 tail lines, got {len(tail_lines)}"
        assert tail_lines[0] == "beelink3 line 51"
        assert tail_lines[-1] == "beelink3 line 250"

        res_full = subprocess.run(
            [str(ROOT / "job-runner.sh"), "remote-log-full", remote_unit],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert len(res_full.stdout.strip().splitlines()) == 250


def test_job_runner_rate_limit_property_enabled_even_in_debug() -> None:
    """prepare_systemd_log_filters must add LogRateLimitIntervalSec=0 and
    LogRateLimitBurst=0 when systemd >= 240, even when DEBUG=true.
    """
    with tempfile.TemporaryDirectory(prefix="uu-rate-limit-test-") as tmp:
        tmp_path = pathlib.Path(tmp)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        systemd_bin = bin_dir / "systemd"
        systemd_bin.write_text("#!/usr/bin/env bash\nprintf 'systemd 252 (252.36-1~deb12u1)\\n'\n", encoding="utf-8")
        systemd_bin.chmod(0o755)
        conf = tmp_path / "update.conf"
        conf.write_text('DEBUG="true"\n', encoding="utf-8")

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["UU_UPDATE_CONFIG_FILE"] = str(conf)

        script = f"""
set -euo pipefail
UPDATE_CONFIG_FILE={str(conf)!r}
SYSTEMD_LOG_FILTER_ARGS=()
eval "$(awk '/^configured_debug_enabled\\(\\) \\{{/ {{p=1}} /^state_file\\(\\) \\{{/ {{p=0}} p' {str(ROOT / 'job-runner.sh')!r})"
prepare_systemd_log_filters
printf '%s\\n' "${{SYSTEMD_LOG_FILTER_ARGS[@]}}"
"""
        res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=True)
        assert "--property=LogRateLimitIntervalSec=0" in res.stdout
        assert "--property=LogRateLimitBurst=0" in res.stdout
        assert "LogFilterPatterns" not in res.stdout


def test_update_sh_error_stderr_and_headless_phased_updates() -> None:
    """ERROR() must write to ERROR_LOG_FILE and emit a diagnostic error to stderr,
    and update.sh must respect INCLUDE_PHASED_UPDATES in headless host & LXC branches.
    """
    update_src = (ROOT / "update.sh").read_text(encoding="utf-8")
    assert 'if [[ "$INCLUDE_PHASED_UPDATES" != "true" ]]; then' in update_src
    assert update_src.count("Always-Include-Phased-Updates=true") >= 6

    with tempfile.TemporaryDirectory(prefix="uu-error-fn-test-") as tmp:
        tmp_path = pathlib.Path(tmp)
        err_log = tmp_path / "error.log"
        script = f"""
set -euo pipefail
ERROR_LOG_FILE={str(err_log)!r}
ID="100"
NAME="GymMane"
ERROR_CODE="100"
ERROR_MSG="E: Sub-process /usr/bin/dpkg returned an error code (1)"
eval "$(awk '/^ERROR \\(\\) \\{{/ {{p=1}} /^UPDATE_FINAL_RC\\(\\)/ {{p=0}} p' {str(ROOT / 'update.sh')!r})"
ERROR
"""
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
        assert "[ERROR] 100 : GymMane (exit code: 100)" in res.stderr
        assert "Sub-process /usr/bin/dpkg returned an error code (1)" in res.stderr
        logged = err_log.read_text(encoding="utf-8")
        assert "100 : GymMane" in logged
        assert "Error code:   100" in logged


def test_web_ui_work_needed_and_remote_fallback_helpers() -> None:
    """Verify web-ui/server.py renders the Work Needed breakdown, wires clickable
    notifications/KPI, and resolves local & parent-cluster remote job logs.
    """
    mod = load_web_module()
    page = mod.PAGE

    required_tokens = [
        'id="dashboard-work-needed"',
        "function targetNeedsAttention(t)",
        "function describeTargetWork(t)",
        "function renderWorkNeeded(data=currentStatus)",
        "function focusWorkNeeded()",
        "function selectPrimaryTerminalJob(candidates)",
        "dataset.workNode",
        "data-work-repair",
        "data-work-update",
        "data-work-reboot",
        "data-work-check",
        "data-work-details",
        ".work-needed-panel",
        'html[data-theme="porkmox-light"] .work-needed-panel',
        "notice-job-btn",
    ]
    for token in required_tokens:
        assert token in page, f"missing expected UI token: {token}"

    # Verify backend helper methods directly with a temporary jobs_dir
    with tempfile.TemporaryDirectory(prefix="uu-web-fallback-") as tmp:
        jobs_dir = pathlib.Path(tmp)
        (jobs_dir / "remote").mkdir()
        remote_unit = "ultimate-updater-update-node-beelink3-2222-333"
        parent_unit = "ultimate-updater-update-all-systems-20261211-213212-123456-777"
        (jobs_dir / f"{remote_unit}.log").write_text("line1\nline2\nline3\n", encoding="utf-8")
        (jobs_dir / "remote" / f"{remote_unit}.ref").write_text(
            f"unit={remote_unit}\nparent_unit={parent_unit}\n",
            encoding="utf-8",
        )

        handler = object.__new__(mod.StatusHandler)
        handler.server = types.SimpleNamespace(jobs_dir=jobs_dir)
        assert handler.read_local_job_log(remote_unit, tail_lines=2) == "line2\nline3\n"
        assert handler.read_local_job_log(remote_unit) == "line1\nline2\nline3\n"

        # 1. Parent lookup via .ref parent_unit
        found = handler.find_parent_cluster_job({"unit": remote_unit, "remote": True, "type": "update"})
        assert found == parent_unit, f"expected {parent_unit}, got {found}"

        # 2. Parent lookup via timestamp window when .ref has no parent_unit
        legacy_unit = "ultimate-updater-update-node-beelink3-9999-111"
        handler.jobs = lambda reconcile=False: [
            {
                "unit": parent_unit,
                "target": "all-systems",
                "type": "update",
                "remote": False,
                "started_at": "2026-12-11T21:32:12Z",
                "finished_at": "2026-12-11T21:40:00Z",
            },
            {
                "unit": legacy_unit,
                "target": "node-beelink3",
                "type": "update",
                "remote": True,
                "started_at": "2026-12-11T21:34:00Z",
                "finished_at": "2026-12-11T21:35:10Z",
            },
        ]
        found_legacy = handler.find_parent_cluster_job(
            {
                "unit": legacy_unit,
                "remote": True,
                "type": "update",
                "started_at": "2026-12-11T21:34:00Z",
            }
        )
        assert found_legacy == parent_unit, f"expected timestamp-matched parent {parent_unit}, got {found_legacy}"


if __name__ == "__main__":
    test_job_runner_remote_log_local_and_parent_fallback()
    test_job_runner_rate_limit_property_enabled_even_in_debug()
    test_update_sh_error_stderr_and_headless_phased_updates()
    test_web_ui_work_needed_and_remote_fallback_helpers()
    print("work-needed dashboard & remote log regression tests: PASS")
