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


def test_scope_annotation_marks_excluded_targets_skipped_and_preview_status() -> None:
    """Excluded targets (such as 103 in Settings) must be annotated as skipped in
    /api/status (never offline/error/attention) and marked status='skipped' in target_preview.
    """
    mod = load_web_module()
    sample_payload = {
        "schema_version": 1,
        "generated_at": "2026-12-11T22:36:15Z",
        "targets": [
            {
                "id": "host:beelink",
                "type": "host",
                "name": "beelink",
                "transport": "local",
                "reachable": True,
                "check_status": "ok",
                "health_state": "known",
                "updater": "apt",
                "security_split_supported": True,
                "normal_updates": 0,
                "security_updates": 0,
                "updates": {"available": 0},
                "reboot_required": False,
                "last_check": "2026-12-11T22:35:00Z",
            },
            {
                "id": "101",
                "type": "lxc",
                "node": "beelink",
                "name": "pihole",
                "status": "running",
                "transport": "pct",
                "reachable": True,
                "check_status": "updates_available",
                "health_state": "known",
                "updater": "apt",
                "security_split_supported": True,
                "normal_updates": 3,
                "security_updates": 2,
                "updates": {"available": 5},
                "reboot_required": False,
                "last_check": "2026-12-11T22:35:00Z",
            },
            {
                "id": "103",
                "type": "vm",
                "node": "beelink",
                "name": "excluded-vm",
                "status": "running",
                "transport": "qga",
                "reachable": False,
                "check_status": "offline",
                "health_state": "attention",
                "updater": "apt",
                "security_split_supported": True,
                "normal_updates": 10,
                "security_updates": 5,
                "updates": {"available": 15},
                "reboot_required": True,
                "last_check": "2026-12-11T20:00:00Z",
            },
        ],
    }

    with tempfile.TemporaryDirectory(prefix="uu-scope-annotate-") as tmp:
        tag_filter = pathlib.Path(tmp) / "tag-filter.sh"
        tag_filter.write_text(
            """#!/bin/bash
apply_only_exclude_tags() {
  :
}
""",
            encoding="utf-8",
        )
        tag_filter.chmod(0o755)

        # 1. Proxmox-tag / config EXCLUDE mode (103 excluded from both check and update)
        cfg = {
            "USE_INTERNAL_TARGET_SELECTION": False,
            "ONLY_UPDATE_CHECK": "",
            "EXCLUDE_UPDATE_CHECK": "103",
            "ONLY": "",
            "EXCLUDE": "103",
            "CHECK_WITH_HOST": True,
            "CHECK_WITH_LXC": True,
            "CHECK_WITH_VM": True,
            "WITH_HOST": True,
            "WITH_LXC": True,
            "WITH_VM": True,
        }
        annotated = mod.annotate_target_scope(sample_payload, cfg, tag_filter, [])
        by_id = {t["id"]: t for t in annotated["targets"]}
        assert by_id["103"]["excluded_from_check"] is True
        assert by_id["103"]["excluded_from_update"] is True
        assert by_id["103"]["skipped"] is True
        assert by_id["103"]["check_status"] == "skipped"
        assert by_id["103"]["health_state"] == "unknown"
        assert isinstance(by_id["103"].get("skip_reason"), dict)
        assert by_id["101"]["skipped"] is False
        assert by_id["host:beelink"]["skipped"] is False

        # target_preview marks 103 in excluded with status='skipped'
        preview = mod.target_preview(sample_payload, cfg, tag_filter, [])
        assert preview["effective_count"] == 2
        assert len(preview["excluded"]) == 1
        assert preview["excluded"][0]["id"] == "103"
        assert preview["excluded"][0]["status"] == "skipped"

        # 2. Internal target-selection mode (103 excluded for both check & update)
        internal_cfg = {**cfg, "USE_INTERNAL_TARGET_SELECTION": True, "EXCLUDE_UPDATE_CHECK": "", "EXCLUDE": ""}
        internal_sel = {"check": {"103": "exclude"}, "update": {"103": "exclude"}}
        annotated_internal = mod.annotate_target_scope(
            sample_payload, internal_cfg, tag_filter, [], internal_selection=internal_sel
        )
        by_id_int = {t["id"]: t for t in annotated_internal["targets"]}
        assert by_id_int["103"]["skipped"] is True
        assert by_id_int["103"]["check_status"] == "skipped"
        assert by_id_int["103"]["health_state"] == "unknown"
        assert by_id_int["101"]["skipped"] is False


def test_dashboard_kpi_systems_alignment_and_skipped_omission() -> None:
    """Execute the real dashboard JS helpers from server.PAGE in Node.js to prove:
    - Skipped targets (like 103) are omitted from KPIs, Work Needed, and Systems rollups.
    - Top KPI counts match the exact sum across Systems (Proxmox nodes + active guests + external).
    - statusTone displays 'Skipped' and Settings filter preview displays a 'Skipped' badge.
    - Expanded node view includes the Proxmox host row first and orders attention guests first.
    """
    mod = load_web_module()
    page = mod.PAGE

    # Static structural assertions for expanded host+guest view & Settings Skipped status
    for token in [
        "const isSkippedTarget=",
        "const visibleTargets=",
        "Excluded targets (skipped)",
        'filter-preview-status skipped',
        "if(host)listEl.appendChild(targetRow(host))",
        "sortTargetsByAttention(guests).forEach",
        "node-attention-summary",
        "target-attention-hint",
        "row.classList.add('host-row')",
    ]:
        assert token in page, f"missing expected alignment/skipped UI token: {token}"

    # Extract key runtime functions from server.PAGE and execute them in Node.js
    import re
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", page, re.S)
    all_scripts = "\n".join(scripts)

    def extract(start_marker: str, end_marker: str) -> str:
        s = all_scripts.index(start_marker)
        e = all_scripts.index(end_marker, s)
        return all_scripts[s:e]

    helpers_js = "\n".join([
        extract("const knownUpdates=", "const isWindowsTarget="),
        extract("function targetNeedsAttention(", "function workTargetTypeTag("),
        extract("const aggregateField=", "const renderWithSplitSummary="),
        extract("const sortTargetsByAttention=", "targetRow=function("),
    ])
    node_test = f"""
const labels={{ok:['Healthy','good'],updates_available:['Updates available','warn'],offline:['Offline','bad'],error:['Error','bad'],skipped:['Skipped','neutral'],stopped:['Stopped','neutral'],not_checked:['Not checked','neutral'],unknown:['Unknown','neutral']}};
const statusLabel=s=>labels[s]||labels.unknown;
const esc=v=>String(v??'').replace(/[&<>\"']/g,m=>({{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}}[m]));
const text=(v,f='Unknown')=>v===null||v===undefined||v===''?f:String(v);
const detailError=t=>[t.error||'None',t.error?'bad':'good'];
const nodeLabel=t=>String(t.id||'').replace(/^host:/,'');
const friendlyTarget=t=>t.type==='host'?nodeLabel(t):((t.type==='lxc'||t.type==='vm')&&t.name?`${{t.id}} · ${{t.name}}`:String(t.name||t.id||''));
const nodeNameOrder=new Intl.Collator(undefined,{{numeric:true,sensitivity:'base'}});
const isProxmoxNode=t=>t&&t.type==='host'&&String(t.id||'').startsWith('host:');
const targetSelection={{enabled:false,check:{{}},update:{{}}}};
const selectionKey=t=>String(t.type||'').toLowerCase()==='host'?`host:${{String(t.id||'').replace(/^host:/,'')}}`:String(t.id||'');
const statusIcon=kind=>`<svg data-icon="${{kind}}"></svg>`;
let currentStatus={{targets:[]}};

{helpers_js}

currentStatus = {{
  targets: [
    {{id:'host:beelink',type:'host',name:'beelink',reachable:true,check_status:'ok',health_state:'known',updater:'apt',security_split_supported:true,normal_updates:0,security_updates:0,updates:{{available:0}},reboot_required:false,last_check:'2026-12-11T22:35:00Z'}},
    {{id:'101',type:'lxc',node:'beelink',name:'pihole',reachable:true,check_status:'updates_available',health_state:'known',updater:'apt',security_split_supported:true,normal_updates:3,security_updates:2,updates:{{available:5}},reboot_required:false,last_check:'2026-12-11T22:35:00Z'}},
    {{id:'102',type:'lxc',node:'beelink',name:'healthy-ct',reachable:true,check_status:'ok',health_state:'known',updater:'apt',security_split_supported:true,normal_updates:0,security_updates:0,updates:{{available:0}},reboot_required:false,last_check:'2026-12-11T22:35:00Z'}},
    {{id:'103',type:'vm',node:'beelink',name:'excluded-vm',reachable:false,check_status:'skipped',health_state:'unknown',skipped:true,excluded_from_check:true,excluded_from_update:true,updater:'apt',security_split_supported:true,normal_updates:10,security_updates:5,updates:{{available:15}},reboot_required:true,last_check:'2026-12-11T20:00:00Z'}},
    {{id:'host:beelink4',type:'host',name:'beelink4',reachable:true,check_status:'ok',health_state:'known',updater:'apt',security_split_supported:true,normal_updates:0,security_updates:0,updates:{{available:0}},reboot_required:true,last_check:'2026-12-11T22:35:00Z'}},
    {{id:'nas',type:'external',name:'nas',reachable:true,check_status:'updates_available',health_state:'known',updater:'windows_update',security_split_supported:false,updates:{{available:4}},reboot_required:false,last_check:'2026-12-11T22:35:00Z'}}
  ]
}};

const visible = visibleTargets(currentStatus);
if (visible.length !== 5) throw new Error('Expected 5 visible targets (103 omitted), got ' + visible.length);
if (visible.some(t => t.id === '103')) throw new Error('Skipped target 103 leaked into visibleTargets');

const kpiNormal = aggregateField('normal_updates');
const kpiSecurity = aggregateFieldComplete('security_updates');
const kpiOther = aggregateTotalOnly();
const kpiAttention = visible.filter(targetNeedsAttention);

if (kpiNormal !== 3) throw new Error('Expected KPI normal=3, got ' + kpiNormal);
if (kpiSecurity !== 2) throw new Error('Expected KPI security=2, got ' + kpiSecurity);
if (kpiOther !== 4) throw new Error('Expected KPI other=4, got ' + kpiOther);
if (kpiAttention.map(t => t.id).sort().join(',') !== '101,host:beelink4,nas') {{
  throw new Error('Unexpected attention targets: ' + kpiAttention.map(t => t.id).join(','));
}}

// Node card rollup for beelink must equal host + active guests (ignoring 103)
const beelinkTargets = visible.filter(t => t.id === 'host:beelink' || t.node === 'beelink');
if (updateSummary(beelinkTargets) !== '3 normal · 2 security') {{
  throw new Error('Unexpected beelink summary: ' + updateSummary(beelinkTargets));
}}

// Attention ordering puts 101 ahead of healthy 102
const beelinkGuests = visible.filter(t => t.node === 'beelink');
const ordered = sortTargetsByAttention(beelinkGuests);
if (ordered[0].id !== '101' || ordered[1].id !== '102') {{
  throw new Error('Expected attention guest 101 first, got ' + ordered.map(t => t.id).join(','));
}}

// Skipped target renders Skipped pill with skipped icon and never needs attention
const target103 = currentStatus.targets.find(t => t.id === '103');
if (targetNeedsAttention(target103) !== false) throw new Error('103 must not need attention');
const pill103 = statusTone(target103);
if (!pill103.includes('data-icon="skipped"') || !pill103.includes('Skipped</span>')) {{
  throw new Error('103 statusTone must show Skipped: ' + pill103);
}}
console.log('NODE_JS_ALIGNMENT_TEST_OK');
"""
    res = subprocess.run(["node", "-e", node_test], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"Node alignment test failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    assert "NODE_JS_ALIGNMENT_TEST_OK" in res.stdout


if __name__ == "__main__":
    test_job_runner_remote_log_local_and_parent_fallback()
    test_job_runner_rate_limit_property_enabled_even_in_debug()
    test_update_sh_error_stderr_and_headless_phased_updates()
    test_web_ui_work_needed_and_remote_fallback_helpers()
    test_scope_annotation_marks_excluded_targets_skipped_and_preview_status()
    test_dashboard_kpi_systems_alignment_and_skipped_omission()
    print("work-needed dashboard & remote log regression tests: PASS")

