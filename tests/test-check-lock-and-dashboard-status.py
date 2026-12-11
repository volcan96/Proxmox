#!/usr/bin/env python3
"""Regression tests for:
1. Read-only APT lock fallback (isolated Dir::State::lists) during check jobs.
2. Stale local running-job reconciliation in `job-runner.sh list --cached`.
3. Dashboard live job status banner, button sync, and polling safeguards in web-ui/server.py.
"""

from __future__ import annotations

import datetime
import importlib.util
import os
import pathlib
import stat
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_apt_lock_fallback_local_and_remote() -> None:
    """When /var/lib/apt/lists/lock is persistently held, check-only paths
    must fall back to a temporary isolated Dir::State::lists directory,
    pass UU_APT_LISTS_DIR into apt-count, return valid counts, and clean up.
    """
    with tempfile.TemporaryDirectory(prefix="uu-lock-fallback-test-") as tmp:
        tmp_path = pathlib.Path(tmp)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        tmp_lists_root = tmp_path / "tmpwork"
        tmp_lists_root.mkdir()
        log_file = tmp_path / "apt-calls.log"

        # Fast sleep so retry loop finishes instantly during tests.
        sleep_bin = bin_dir / "sleep"
        sleep_bin.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        sleep_bin.chmod(0o755)

        # Mock apt-get:
        # - For `update`: always fail with /var/lib/apt/lists/lock contention unless
        #   `-o Dir::State::lists=<isolated>` is provided.
        # - For `-s dist-upgrade`: require `-o Dir::State::lists=<isolated>` and
        #   return 2 normal + 1 security package.
        apt_get_bin = bin_dir / "apt-get"
        apt_get_bin.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> {str(log_file)!r}
lists_dir=""
for arg in "$@"; do
  case "$arg" in
    Dir::State::lists=*) lists_dir="${{arg#Dir::State::lists=}}" ;;
  esac
done
if [[ " $* " == *" update "* ]]; then
  if [[ -n "$lists_dir" && "$lists_dir" != "/var/lib/apt/lists" ]]; then
    mkdir -p "$lists_dir/partial"
    touch "$lists_dir/mock_Packages"
    exit 0
  fi
  echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 28255 (apt-get)" >&2
  echo "E: Unable to lock directory /var/lib/apt/lists/" >&2
  exit 100
fi
if [[ " $* " == *" -s "* ]]; then
  if [[ -z "$lists_dir" ]]; then
    echo "missing isolated Dir::State::lists in simulation" >&2
    exit 1
  fi
  cat <<'SIM'
Inst openssl [3.0.1-1] (3.0.2-1 Debian-Security:12/stable-security [amd64])
Inst curl [7.88.1-1] (7.88.1-2 Debian:12/stable [amd64])
Inst git [2.39.1-1] (2.39.2-1 Debian:12/stable [amd64])
SIM
  exit 0
fi
exit 0
""",
            encoding="utf-8",
        )
        apt_get_bin.chmod(0o755)

        # Force apt-count.sh shell fallback (hide python3 apt module) so apt-get -s is exercised
        fake_python = bin_dir / "python3"
        fake_python.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
        fake_python.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["TMPDIR"] = str(tmp_lists_root)

        # 1. Test local READ_APT_UPDATE_COUNTS from target-runtime.sh
        local_script = f"""
set -euo pipefail
LOCAL_FILES={str(ROOT)!r}
source "$LOCAL_FILES/target-runtime.sh"
READ_APT_UPDATE_COUNTS
printf 'LOCAL_PARSED=%s|%s|%s\\n' "$APT_COUNTS_TOTAL" "$NORMAL_APT_UPDATES" "$SECURITY_APT_UPDATES"
"""
        res = subprocess.run(
            ["bash", "-c", local_script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, f"local READ_APT_UPDATE_COUNTS failed: {res.stdout}\n{res.stderr}"
        assert "LOCAL_PARSED=3|2|1" in res.stdout, f"unexpected local counts: {res.stdout}"
        leftovers = list(tmp_lists_root.glob("uu-apt-lists.*"))
        assert not leftovers, f"temporary lists dir leaked locally: {leftovers}"

        # 2. Test remote APT_COUNT_REMOTE_COMMAND from target-runtime.sh (LXC/VM check path)
        remote_script = f"""
set -euo pipefail
LOCAL_FILES={str(ROOT)!r}
source "$LOCAL_FILES/target-runtime.sh"
cmd=$(APT_COUNT_REMOTE_COMMAND)
bash -c "$cmd"
"""
        res_remote = subprocess.run(
            ["bash", "-c", remote_script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_remote.returncode == 0, f"remote APT_COUNT_REMOTE_COMMAND failed: {res_remote.stdout}\n{res_remote.stderr}"
        assert "APT_COUNTS|3|2|1|true" in res_remote.stdout, f"unexpected remote counts: {res_remote.stdout}"
        leftovers = list(tmp_lists_root.glob("uu-apt-lists.*"))
        assert not leftovers, f"temporary lists dir leaked remotely: {leftovers}"

        # 3. Verify fail-closed on non-lock repo/network error
        apt_get_bin.write_text(
            """#!/usr/bin/env bash
echo "E: The repository 'http://example.invalid stable Release' does not have a Release file." >&2
exit 100
""",
            encoding="utf-8",
        )
        apt_get_bin.chmod(0o755)
        res_fail = subprocess.run(
            ["bash", "-c", remote_script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_fail.returncode != 0, "real repo failure must still fail closed"


def test_cached_job_list_reconciles_stale_running_units() -> None:
    """`job-runner.sh list --cached` must reconcile local state=running files
    whose systemd unit already exited, while preserving safety if systemctl fails.
    """
    with tempfile.TemporaryDirectory(prefix="uu-job-reconcile-test-") as tmp:
        tmp_path = pathlib.Path(tmp)
        bin_dir = tmp_path / "bin"
        jobs_dir = tmp_path / "jobs"
        bin_dir.mkdir()
        jobs_dir.mkdir()

        # Start timestamp 30 seconds in the past (past the 10s reconciliation grace)
        past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=30)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

        failed_unit = "ultimate-updater-check-allsystems-20261211-210128-111111111-1001"
        inactive_unit = "ultimate-updater-check-100-20261211-210128-222222222-1002"

        (jobs_dir / f"{failed_unit}.state").write_text(
            f"unit={failed_unit}\ntype=check\ntarget=all-systems\nstate=running\nstarted_at={past}\nfinished_at=\nexit_code=\n",
            encoding="utf-8",
        )
        (jobs_dir / f"{inactive_unit}.state").write_text(
            f"unit={inactive_unit}\ntype=check\ntarget=100\nstate=running\nstarted_at={past}\nfinished_at=\nexit_code=\n",
            encoding="utf-8",
        )

        # Mock systemctl reporting failed exit-code for unit 1 and inactive for unit 2
        systemctl_bin = bin_dir / "systemctl"
        systemctl_bin.write_text(
            f"""#!/usr/bin/env bash
unit="$2"
case "$unit" in
  {failed_unit}*)
    printf 'LoadState=loaded\\nActiveState=failed\\nSubState=failed\\nResult=exit-code\\nExecMainStatus=1\\n'
    exit 0
    ;;
  {inactive_unit}*)
    printf 'LoadState=not-found\\nActiveState=inactive\\nSubState=dead\\nResult=success\\nExecMainStatus=0\\n'
    exit 0
    ;;
esac
exit 1
""",
            encoding="utf-8",
        )
        systemctl_bin.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["UU_JOB_STATE_DIR"] = str(jobs_dir)

        res = subprocess.run(
            [str(ROOT / "job-runner.sh"), "list", "--cached"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        lines = {line.split("\t")[0]: line.split("\t") for line in res.stdout.strip().splitlines() if line.strip()}
        assert lines[failed_unit][2] == "failed", f"expected failed_unit to reconcile to failed, got: {lines[failed_unit]}"
        assert lines[inactive_unit][2] == "interrupted", f"expected inactive_unit to reconcile to interrupted, got: {lines[inactive_unit]}"

        # Now test safety when systemctl is unavailable (returns exit 1)
        still_running_unit = "ultimate-updater-check-101-20261211-210128-333333333-1003"
        (jobs_dir / f"{still_running_unit}.state").write_text(
            f"unit={still_running_unit}\ntype=check\ntarget=101\nstate=running\nstarted_at={past}\nfinished_at=\nexit_code=\n",
            encoding="utf-8",
        )
        systemctl_bin.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
        systemctl_bin.chmod(0o755)
        res2 = subprocess.run(
            [str(ROOT / "job-runner.sh"), "list", "--cached"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        lines2 = {line.split("\t")[0]: line.split("\t") for line in res2.stdout.strip().splitlines() if line.strip()}
        assert lines2[still_running_unit][2] == "running", (
            f"unavailable systemctl must keep running state safely, got: {lines2[still_running_unit]}"
        )


def test_dashboard_live_job_status_ui() -> None:
    """Verify web-ui/server.py includes dashboard live status panel, button sync,
    outcome updates, sequence guard, and tab visibility refresh.
    """
    spec = importlib.util.spec_from_file_location("uu_server_test", ROOT / "web-ui/server.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    page = mod.PAGE

    required_tokens = [
        'id="dashboard-job-status"',
        "function renderDashboardJobStatus()",
        "function syncGlobalActionButtons()",
        "function jobOutcomeMessage(job)",
        "jobsRequestSeq",
        "lastStartedJobUnit",
        "refreshOnTabVisible",
        "document.addEventListener('visibilitychange',refreshOnTabVisible)",
        "pollTimer=setTimeout(()=>loadJobs(generation)",
        "['check','update','repair','reboot']",
        ".dashboard-job-card",
        'html[data-theme="porkmox-light"] .dashboard-job-card',
    ]
    for token in required_tokens:
        assert token in page, f"missing expected dashboard live-status token: {token}"


if __name__ == "__main__":
    test_apt_lock_fallback_local_and_remote()
    test_cached_job_list_reconciles_stale_running_units()
    test_dashboard_live_job_status_ui()
    print("APT lock fallback, stale job reconciliation, and dashboard live status tests: PASS")
