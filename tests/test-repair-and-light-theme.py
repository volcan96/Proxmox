"""Regression and behavioral tests for per-target repair actions and PorkMox Light theme."""

from pathlib import Path
import importlib.util
import os
import stat
import subprocess
import tempfile
import textwrap


ROOT = Path(__file__).parents[1]
SERVER_PATH = ROOT / "web-ui" / "server.py"
RUNNER_PATH = ROOT / "job-runner.sh"

spec = importlib.util.spec_from_file_location("uu_server", SERVER_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

server_src = SERVER_PATH.read_text(encoding="utf-8")
runner_src = RUNNER_PATH.read_text(encoding="utf-8")
page = mod.PAGE

# 1. Job regex and job type parsing support repair & reboot cleanly
assert mod.JOB_RE.fullmatch("ultimate-updater-repair-104-20261211-120000-000-123")
assert mod.JOB_RE.fullmatch("ultimate-updater-reboot-host-pve1-20261211-120000-000-123")
parsed_repair = mod.parse_state_line(
    "ultimate-updater-repair-104-1\t104\trunning\t2026-12-11T12:00:00Z\t\t\trepair\t\trepair:full-repair\tfalse\tfalse"
)
assert parsed_repair["type"] == "repair", parsed_repair
parsed_reboot = mod.parse_state_line(
    "ultimate-updater-reboot-104-1\t104\tcompleted\t2026-12-11T12:00:00Z\t2026-12-11T12:00:05Z\t0\treboot\t\t\tfalse\tfalse"
)
assert parsed_reboot["type"] == "reboot", parsed_reboot

# 2. Server-side repair route & allowlist checks
expected_actions = {
    "full-repair",
    "dpkg-configure",
    "apt-fix-broken",
    "clear-apt-locks",
    "apt-refresh-clock",
    "apt-clean",
}
assert set(mod.REPAIR_ACTIONS.keys()) == expected_actions
assert 'parts[3] == "repair"' in server_src
assert "def action_repair(self, target_id, payload):" in server_src
assert "INVALID_REPAIR_ACTION" in server_src
assert '"start-repair"' in server_src

# 3. UI repair controls per host, container/VM, and details panel
assert 'id="repair-modal"' in page
assert "openRepairModal(t)" in page
assert "openRepairModal(host)" in page
assert "class=\"repair-detail-section\"" in page
assert "node-fix" in page
assert "target-fix" in page
assert "/api/targets/${encodeURIComponent(t.id)}/repair" in page

# 4. Redesigned PorkMox Light theme: crisp neutral surfaces, high-contrast ink, no dark-bleed bugs
assert 'html[data-theme="porkmox-light"]' in page
assert "--bg:#f1f5f9;" in page
assert "--text:#0f172a;" in page
assert "--muted:#475569;" in page
assert 'html[data-theme="porkmox-light"] .dashboard-kpis .metric strong' in page
assert 'html[data-theme="porkmox-light"] .target-row .target-name' in page
assert 'html[data-theme="porkmox-light"] .node-group .group-header' in page
assert 'html[data-theme="porkmox-light"] .row-actions button' in page
assert 'html[data-theme="porkmox-light"] .global-actions-copy strong' in page
assert 'html[data-theme="porkmox-light"] .systems-panel > .section-title h2' in page
# Ensure garish pink light-theme washes were removed
for old_pink in ("#fdf4f7", "#ffd6e5", "#f8e6ee", "#fff4f8"):
    assert old_pink not in page, f"Old pink light-theme color still present: {old_pink}"

# 5. End-to-end job-runner.sh repair execution tests
with tempfile.TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    jobs_dir = tmp_path / "jobs"
    bin_dir = tmp_path / "bin"
    jobs_dir.mkdir()
    bin_dir.mkdir()

    # Stub dpkg and pct so run-repair executes hermetically
    dpkg_log = tmp_path / "dpkg.log"
    dpkg_stub = bin_dir / "dpkg"
    dpkg_stub.write_text(
        textwrap.dedent(f"""\
            #!/usr/bin/env bash
            printf 'dpkg %s\\n' "$*" >> {str(dpkg_log)!r}
            exit 0
        """),
        encoding="utf-8",
    )
    dpkg_stub.chmod(0o755)

    pct_log = tmp_path / "pct.log"
    pct_stub = bin_dir / "pct"
    pct_stub.write_text(
        textwrap.dedent(f"""\
            #!/usr/bin/env bash
            if [[ "$1" == "status" ]]; then
              echo "status: running"
              exit 0
            fi
            if [[ "$1" == "exec" ]]; then
              ct="$2"
              shift 2
              [[ "$1" == "--" ]] && shift
              printf 'pct-exec %s: %s\\n' "$ct" "$*" >> {str(pct_log)!r}
              # Read stdin script and verify apt-get update clock-skew flags
              cat >> {str(pct_log)!r}
              exit 0
            fi
            exit 1
        """),
        encoding="utf-8",
    )
    pct_stub.chmod(0o755)

    env = dict(os.environ)
    env["UU_JOB_STATE_DIR"] = str(jobs_dir)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

    # 5a. Reject unsupported action (prevents arbitrary command execution)
    bad_unit = "ultimate-updater-repair-pve1-20261211-120000-000-1"
    (jobs_dir / f"{bad_unit}.state").write_text(
        f"schema_version=1\nunit={bad_unit}\ntarget=host\nstate=running\nstarted_at=2026-12-11T12:00:00Z\ntype=repair\n",
        encoding="utf-8",
    )
    bad_res = subprocess.run(
        ["bash", str(RUNNER_PATH), "run-repair", bad_unit, "host", "host", "rm -rf /", "", "root", "22", "", "true"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert bad_res.returncode == 2, bad_res

    # 5b. Run dpkg-configure on local host
    host_unit = "ultimate-updater-repair-pve1-20261211-120000-000-2"
    (jobs_dir / f"{host_unit}.state").write_text(
        f"schema_version=1\nunit={host_unit}\ntarget=host\nstate=running\nstarted_at=2026-12-11T12:00:00Z\ntype=repair\n",
        encoding="utf-8",
    )
    host_res = subprocess.run(
        ["bash", str(RUNNER_PATH), "run-repair", host_unit, "host", "host", "dpkg-configure", "", "root", "22", "", "true"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert host_res.returncode == 0, host_res.stderr + host_res.stdout
    assert "dpkg --configure -a --force-confdef --force-confold" in dpkg_log.read_text(encoding="utf-8")
    host_state = (jobs_dir / f"{host_unit}.state").read_text(encoding="utf-8")
    assert "state=completed" in host_state and "type=repair" in host_state

    # 5c. Run apt-refresh-clock on LXC container 104
    lxc_unit = "ultimate-updater-repair-104-20261211-120000-000-3"
    (jobs_dir / f"{lxc_unit}.state").write_text(
        f"schema_version=1\nunit={lxc_unit}\ntarget=104\nstate=running\nstarted_at=2026-12-11T12:00:00Z\ntype=repair\n",
        encoding="utf-8",
    )
    lxc_res = subprocess.run(
        ["bash", str(RUNNER_PATH), "run-repair", lxc_unit, "104", "lxc", "apt-refresh-clock", "", "root", "22", "", "true"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert lxc_res.returncode == 0, lxc_res.stderr + lxc_res.stdout
    pct_recorded = pct_log.read_text(encoding="utf-8")
    assert "pct-exec 104:" in pct_recorded
    assert "Acquire::Check-Date=false" in pct_recorded
    assert "Acquire::Max-FutureTime=604800" in pct_recorded
    assert "DPkg::Lock::Timeout=60" in pct_recorded

    # 5d. Verify clear-apt-locks refuses to remove actively locked files
    assert "ACTIVE LOCK:" in runner_src
    assert "Refusing to remove." in runner_src
    assert "exit 75" in runner_src

    # 5e. Stopped LXC container 108 is auto-started, repaired, and shut back down
    lxc_state_file = tmp_path / "lxc_108_state"
    lxc_state_file.write_text("stopped", encoding="utf-8")
    lxc_events = tmp_path / "lxc_events.log"
    pct_stub.write_text(
        textwrap.dedent(f"""\
            #!/usr/bin/env bash
            state_file={str(lxc_state_file)!r}
            events={str(lxc_events)!r}
            case "$1" in
              status)
                echo "status: $(cat "$state_file")"
                exit 0
                ;;
              start)
                echo "start $2" >> "$events"
                echo "running" > "$state_file"
                exit 0
                ;;
              shutdown)
                echo "shutdown $2" >> "$events"
                echo "stopped" > "$state_file"
                exit 0
                ;;
              exec)
                ct="$2"
                shift 2
                [[ "$1" == "--" ]] && shift
                if [[ "$1" == "true" ]]; then
                  echo "ready-probe $ct" >> "$events"
                  [[ "$(cat "$state_file")" == "running" ]]
                  exit $?
                fi
                echo "exec $ct" >> "$events"
                cat >/dev/null
                exit 0
                ;;
            esac
            exit 1
        """),
        encoding="utf-8",
    )
    pct_stub.chmod(0o755)
    env["UU_REPAIR_START_WAIT"] = "5"

    stopped_lxc_unit = "ultimate-updater-repair-108-20261212-120000-000-4"
    (jobs_dir / f"{stopped_lxc_unit}.state").write_text(
        f"schema_version=1\nunit={stopped_lxc_unit}\ntarget=108\nstate=running\nstarted_at=2026-12-12T12:00:00Z\ntype=repair\n",
        encoding="utf-8",
    )
    stopped_lxc_res = subprocess.run(
        ["bash", str(RUNNER_PATH), "run-repair", stopped_lxc_unit, "108", "lxc", "full-repair", "", "root", "22", "", "true"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert stopped_lxc_res.returncode == 0, stopped_lxc_res.stderr + stopped_lxc_res.stdout
    lxc_seq = lxc_events.read_text(encoding="utf-8").splitlines()
    assert lxc_seq == ["start 108", "ready-probe 108", "exec 108", "shutdown 108"], lxc_seq
    assert lxc_state_file.read_text(encoding="utf-8").strip() == "stopped"

    # 5f. Already-running LXC container is NOT shut down after repair
    lxc_state_file.write_text("running", encoding="utf-8")
    lxc_events.write_text("", encoding="utf-8")
    running_lxc_unit = "ultimate-updater-repair-108-20261212-120001-000-5"
    (jobs_dir / f"{running_lxc_unit}.state").write_text(
        f"schema_version=1\nunit={running_lxc_unit}\ntarget=108\nstate=running\nstarted_at=2026-12-12T12:00:01Z\ntype=repair\n",
        encoding="utf-8",
    )
    running_lxc_res = subprocess.run(
        ["bash", str(RUNNER_PATH), "run-repair", running_lxc_unit, "108", "lxc", "dpkg-configure", "", "root", "22", "", "true"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert running_lxc_res.returncode == 0, running_lxc_res.stderr + running_lxc_res.stdout
    assert lxc_events.read_text(encoding="utf-8").splitlines() == ["exec 108"]
    assert lxc_state_file.read_text(encoding="utf-8").strip() == "running"

    # 5g. Stopped VM 108 is auto-started, waited for QGA ping, repaired via qm guest exec, and shut back down
    vm_state_file = tmp_path / "vm_108_state"
    vm_state_file.write_text("stopped", encoding="utf-8")
    vm_events = tmp_path / "vm_events.log"
    qm_stub = bin_dir / "qm"
    qm_stub.write_text(
        textwrap.dedent(f"""\
            #!/usr/bin/env bash
            state_file={str(vm_state_file)!r}
            events={str(vm_events)!r}
            case "$1" in
              status)
                echo "status: $(cat "$state_file")"
                exit 0
                ;;
              start)
                echo "start $2" >> "$events"
                echo "running" > "$state_file"
                exit 0
                ;;
              agent)
                echo "agent-ping $2" >> "$events"
                [[ "$(cat "$state_file")" == "running" ]]
                exit $?
                ;;
              guest)
                if [[ "$2" == "exec" ]]; then
                  echo "guest-exec $3" >> "$events"
                  printf '%s\\n' '{{"exitcode": 0, "out-data": "repaired ok\\n", "err-data": ""}}'
                  exit 0
                fi
                ;;
              shutdown)
                echo "shutdown $2" >> "$events"
                echo "stopped" > "$state_file"
                exit 0
                ;;
            esac
            exit 1
        """),
        encoding="utf-8",
    )
    qm_stub.chmod(0o755)

    stopped_vm_unit = "ultimate-updater-repair-108-20261212-120002-000-6"
    (jobs_dir / f"{stopped_vm_unit}.state").write_text(
        f"schema_version=1\nunit={stopped_vm_unit}\ntarget=108\nstate=running\nstarted_at=2026-12-12T12:00:02Z\ntype=repair\n",
        encoding="utf-8",
    )
    stopped_vm_res = subprocess.run(
        ["bash", str(RUNNER_PATH), "run-repair", stopped_vm_unit, "108", "vm", "full-repair", "", "root", "22", "", "true"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert stopped_vm_res.returncode == 0, stopped_vm_res.stderr + stopped_vm_res.stdout
    vm_seq = vm_events.read_text(encoding="utf-8").splitlines()
    assert vm_seq == ["start 108", "agent-ping 108", "guest-exec 108", "shutdown 108"], vm_seq
    assert vm_state_file.read_text(encoding="utf-8").strip() == "stopped"
    assert "repaired ok" in stopped_vm_res.stdout

    # 5h. Stopped VM/LXC targets are allowed in server-side action_repair (not rejected as TARGET_OFFLINE)
    assert 'if kind in {"host", "external"} and target.get("check_status") == "offline":' in server_src
    assert "This guest is currently stopped; the repair job will start it automatically and shut it back down when finished." in page

print("repair actions and PorkMox Light theme tests: PASS")
