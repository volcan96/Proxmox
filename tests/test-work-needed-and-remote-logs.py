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


def test_reboot_only_work_needed_and_external_reboot_support() -> None:
    """Targets with 0 updates and reboot_required=true (even when check_status is
    'updates_available', as emitted by external-apt.sh) must show ONLY 'Reboot required'
    (never 'Updates available'), and external Linux targets must support manual & auto reboots.
    """
    mod = load_web_module()
    page = mod.PAGE

    # Static checks for external reboot support in WebUI, job-runner, helper, bootstrap, external-apt
    assert "['host','lxc','vm','external'].includes(t.type)&&t.reboot_required===true&&!isWindowsTarget(t)" in page
    assert "['host','lxc','vm','external'].includes(t.type)" in page

    runner_src = (ROOT / "job-runner.sh").read_text(encoding="utf-8")
    assert '[[ "$kind" == host || "$kind" == lxc || "$kind" == vm || "$kind" == external ]]' in runner_src
    assert 'elif [[ "$kind" == external ]]; then' in runner_src

    helper_src = (ROOT / "external-helper.sh").read_text(encoding="utf-8")
    assert "reboot_system()" in helper_src
    assert "  reboot)\n" in helper_src and "    reboot_system\n" in helper_src

    bootstrap_src = (ROOT / "external-bootstrap.sh").read_text(encoding="utf-8")
    assert "%s reboot" in bootstrap_src

    ext_apt_src = (ROOT / "external-apt.sh").read_text(encoding="utf-8")
    assert "remote_reboot_if_needed()" in ext_apt_src
    assert "remote_reboot_if_needed || true" in ext_apt_src

    # Execute describeTargetWork & targetNeedsAttention in Node.js for rpi-181/rpi-234/beelink4 case
    import re
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", page, re.S)
    all_scripts = "\n".join(scripts)
    s = all_scripts.index("const knownUpdates=")
    e = all_scripts.index("const isWindowsTarget=", s)
    part1 = all_scripts[s:e]
    s2 = all_scripts.index("function targetNeedsAttention(")
    e2 = all_scripts.index("function workTargetTypeTag(", s2)
    part2 = all_scripts[s2:e2]

    node_test = f"""
const esc=v=>String(v??'').replace(/[&<>\"']/g,m=>({{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}}[m]));
const targetSelection={{enabled:false,check:{{}},update:{{}}}};
const selectionKey=t=>String(t.type||'').toLowerCase()==='host'?`host:${{String(t.id||'').replace(/^host:/,'')}}`:String(t.id||'');
{part1}
{part2}

const rpi181={{id:'rpi-181',type:'external',name:'rpi-181',reachable:true,check_status:'updates_available',health_state:'known',updater:'apt',security_split_supported:true,normal_updates:0,security_updates:0,updates:{{available:0}},reboot_required:true}};
const beelink4={{id:'host:beelink4',type:'host',name:'beelink4',reachable:true,check_status:'ok',health_state:'known',updater:'apt',security_split_supported:true,normal_updates:0,security_updates:0,updates:{{available:0}},reboot_required:true}};
const unknownCountExt={{id:'nas',type:'external',name:'nas',reachable:true,check_status:'updates_available',health_state:'known',updater:'windows_update',security_split_supported:false,updates:{{}},reboot_required:false}};

const wRpi = describeTargetWork(rpi181);
if (!targetNeedsAttention(rpi181)) throw new Error('rpi-181 must need attention due to reboot');
if (wRpi.hasUpdates !== false) throw new Error('rpi-181 has 0 updates, hasUpdates must be false');
if (wRpi.reboot !== true) throw new Error('rpi-181 reboot must be true');
if (wRpi.reasons.map(r=>r.label).join('|') !== 'Reboot required') throw new Error('Unexpected rpi-181 reasons: ' + JSON.stringify(wRpi.reasons));

const wHost = describeTargetWork(beelink4);
if (!targetNeedsAttention(beelink4)) throw new Error('beelink4 must need attention due to reboot');
if (wHost.hasUpdates !== false || wHost.reboot !== true) throw new Error('beelink4 must be reboot-only');
if (wHost.reasons.map(r=>r.label).join('|') !== 'Reboot required') throw new Error('Unexpected beelink4 reasons: ' + JSON.stringify(wHost.reasons));

const wNas = describeTargetWork(unknownCountExt);
if (wNas.hasUpdates !== true) throw new Error('Target with check_status=updates_available and unknown count must still report hasUpdates');
console.log('REBOOT_ONLY_WORK_TEST_OK');
"""
    res = subprocess.run(["node", "-e", node_test], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"Node reboot-only test failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    assert "REBOOT_ONLY_WORK_TEST_OK" in res.stdout


def test_fetch_remote_version_no_debug_body_dump() -> None:
    """FETCH_REMOTE_VERSION must not load the entire downloaded file into a shell variable
    (which floods job logs when DEBUG=true / set -x is active).
    """
    with tempfile.TemporaryDirectory(prefix="uu-fetch-ver-") as tmp:
        tmp_path = pathlib.Path(tmp)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        fake_curl = bin_dir / "curl"
        fake_curl.write_text(
            """#!/usr/bin/env bash
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
{
  printf '#!/usr/bin/env bash\\n'
  printf 'VERSION="5.0.1"\\n'
  for i in $(seq 1 200); do
    printf '# filler line %d SENTINEL_SHOULD_NOT_LEAK\\n' "$i"
  done
} > "$out"
printf '200'
""",
            encoding="utf-8",
        )
        fake_curl.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        script = f"""
set -euo pipefail
source {str(ROOT / 'tag-filter.sh')!r}
set -x
ver=$(FETCH_REMOTE_VERSION "https://example.invalid/update.sh" {str(tmp_path)!r})
set +x
printf 'VER=%s\\n' "$ver"
"""
        res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=True)
        assert "VER=5.0.1" in res.stdout
        assert "SENTINEL_SHOULD_NOT_LEAK" not in res.stderr, "FETCH_REMOTE_VERSION leaked downloaded body into xtrace!"


def test_tui_ascii_welcome_banner_is_pink() -> None:
    """The TUI ASCII banner 'The ULTIMATE UPDATER for Proxmox VE' in update.sh and
    install.sh must render in pink when color is enabled and emit no ANSI when NO_COLOR=1.
    """
    for script_name, extra_env in [
        ("update.sh", {"UU_COLOR": "always", "TERM": "xterm-256color"}),
        ("update.sh", {"UU_COLOR": "always", "TERM": "xterm"}),
        ("update.sh", {"NO_COLOR": "1", "UU_COLOR": "auto", "TERM": "xterm-256color"}),
    ]:
        env = os.environ.copy()
        env.pop("NO_COLOR", None)
        env.pop("COLORTERM", None)
        env.update(extra_env)
        cmd = f"""
set -euo pipefail
export LOCAL_FILES={str(ROOT)!r}
source {str(ROOT / 'status-model.sh')!r}
STATUS_MODEL_CONFIGURE_CLI_COLORS
CLEAR_UPDATE_HEADER() {{ :; }}
CHECK_ROOT() {{ :; }}
CHECK_INTERNET() {{ :; }}
INFO=false
CHECK_VERSION=false
eval "$(awk '/^HEADER_INFO \\(\\) \\{{/ {{p=1}} p {{print}} /^\\}}$/ && p {{exit}}' {str(ROOT / script_name)!r})"
HEADER_INFO
"""
        res = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True, check=False)
        assert res.returncode == 0, f"update.sh HEADER_INFO failed (rc={res.returncode}):\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
        assert "for Proxmox VE" in res.stdout
        if "NO_COLOR" in extra_env:
            assert "\x1b" not in res.stdout, "NO_COLOR leaked ANSI escape into update.sh HEADER_INFO"
        elif extra_env["TERM"] == "xterm-256color":
            assert "\x1b[1;38;5;212m" in res.stdout, "Expected 256-color pink in update.sh HEADER_INFO"
            assert "\x1b[0m" in res.stdout
        else:
            assert "\x1b[1;95m" in res.stdout, "Expected bright-magenta pink fallback in update.sh HEADER_INFO"
            assert "\x1b[0m" in res.stdout

    # Also verify install.sh HEADER_INFO pink styling & NO_COLOR suppression
    for extra_env in [
        {"TERM": "xterm-256color"},
        {"TERM": "xterm"},
        {"NO_COLOR": "1", "TERM": "xterm-256color"},
    ]:
        env = os.environ.copy()
        env.pop("NO_COLOR", None)
        env.pop("COLORTERM", None)
        env.update(extra_env)
        cmd = f"""
set -euo pipefail
UU_REPO_SLUG="example/repo"
CLEAR_INSTALLER_HEADER() {{ :; }}
CHECK_ROOT() {{ :; }}
eval "$(awk '/^#Colors$/ {{p=1}} /^#Check root$/ {{exit}} p {{print}}' {str(ROOT / 'install.sh')!r})"
HEADER_INFO
"""
        res = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True, check=True)
        assert "for Proxmox VE" in res.stdout
        if "NO_COLOR" in extra_env:
            assert "\x1b" not in res.stdout, "NO_COLOR leaked ANSI escape into install.sh HEADER_INFO"
        elif extra_env["TERM"] == "xterm-256color":
            assert "\x1b[1;38;5;212m" in res.stdout, "Expected 256-color pink in install.sh HEADER_INFO"
        else:
            assert "\x1b[1;95m" in res.stdout, "Expected bright-magenta pink fallback in install.sh HEADER_INFO"


def test_reboot_clears_reboot_required_and_reconciles() -> None:
    """Verify that:
    1. STATUS_MODEL_CLEAR_REBOOT_REQUIRED atomically clears reboot_required in status.json
       and resets check_status to 'ok' when 0 updates remain (while keeping 'updates_available'
       when pending updates > 0).
    2. job-runner.sh run-reboot clears status.json for both external targets and local-host.
    3. web-ui/server.py reconcile_reboot_status() clears stale reboot_required flags using
       completed reboot jobs and local host boot time, without false clears.
    """
    import json
    from datetime import datetime, timezone

    with tempfile.TemporaryDirectory(prefix="uu-reboot-clear-") as tmp:
        tmp_path = pathlib.Path(tmp)
        status_file = tmp_path / "status.json"
        jobs_dir = tmp_path / "jobs"
        bin_dir = tmp_path / "bin"
        jobs_dir.mkdir()
        bin_dir.mkdir()

        local_host = subprocess.run(
            ["bash", "-c", "hostname -s 2>/dev/null || hostname"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()

        initial_status = {
            "schema_version": 1,
            "generated_at": "2026-12-11T22:50:00Z",
            "targets": [
                {
                    "id": f"host:{local_host}",
                    "type": "host",
                    "name": local_host,
                    "reachable": True,
                    "check_status": "updates_available",
                    "updates": {"available": 0},
                    "normal_updates": 0,
                    "security_updates": 0,
                    "reboot_required": True,
                    "last_check": "2026-12-11T22:50:00Z",
                    "last_update": {"status": "success", "reboot_required": True, "timestamp": "2026-12-11T22:51:00Z"},
                },
                {
                    "id": "rpi-181",
                    "type": "external",
                    "name": "rpi-181",
                    "reachable": True,
                    "check_status": "updates_available",
                    "updates": {"available": 0},
                    "normal_updates": 0,
                    "security_updates": 0,
                    "reboot_required": True,
                    "last_check": "2026-12-11T22:50:00Z",
                },
                {
                    "id": "rpi-234",
                    "type": "external",
                    "name": "rpi-234",
                    "reachable": True,
                    "check_status": "updates_available",
                    "updates": {"available": 3},
                    "normal_updates": 2,
                    "security_updates": 1,
                    "reboot_required": True,
                    "last_check": "2026-12-11T22:50:00Z",
                },
            ],
        }
        status_file.write_text(json.dumps(initial_status, indent=2) + "\n", encoding="utf-8")

        # 1. Test job-runner.sh run-reboot for external rpi-181 and local-host
        ssh_bin = bin_dir / "ssh"
        ssh_bin.write_text("#!/usr/bin/env bash\nprintf 'External reboot initiated\\n'\nexit 0\n", encoding="utf-8")
        ssh_bin.chmod(0o755)
        systemctl_bin = bin_dir / "systemctl"
        # Verify status.json was ALREADY cleared BEFORE systemctl reboot runs!
        systemctl_bin.write_text(
            f"""#!/usr/bin/env bash
python3 - {str(status_file)!r} {f'host:{local_host}'!r} <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
host = next(t for t in data["targets"] if t["id"] == sys.argv[2])
assert host["reboot_required"] is False, f"expected reboot_required=False before systemctl reboot, got {{host}}"
assert host["check_status"] == "ok", f"expected check_status=ok, got {{host}}"
PY
exit 0
""",
            encoding="utf-8",
        )
        systemctl_bin.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["UU_JOB_STATE_DIR"] = str(jobs_dir)
        env["UU_STATUS_MODEL_SCRIPT"] = str(ROOT / "status-model.sh")
        env["UU_STATUS_MODEL_FILE"] = str(status_file)
        env["UU_LOCAL_FILES"] = str(tmp_path)

        ext_unit = "ultimate-updater-reboot-rpi-181-20261211-230000-111111111-101"
        (jobs_dir / f"{ext_unit}.state").write_text(
            f"unit={ext_unit}\ntarget=rpi-181\ntype=reboot\nstate=running\nstarted_at=2026-12-11T23:00:00Z\n",
            encoding="utf-8",
        )
        subprocess.run(
            [str(ROOT / "job-runner.sh"), "run-reboot", ext_unit, "rpi-181", "external", "192.168.1.181", "pi", "22", "", "false"],
            env=env, capture_output=True, text=True, check=True,
        )

        host_unit = "ultimate-updater-reboot-local-host-20261211-230100-111111111-102"
        (jobs_dir / f"{host_unit}.state").write_text(
            f"unit={host_unit}\ntarget=local-host\ntype=reboot\nstate=running\nstarted_at=2026-12-11T23:01:00Z\n",
            encoding="utf-8",
        )
        subprocess.run(
            [str(ROOT / "job-runner.sh"), "run-reboot", host_unit, "local-host", "host", "", "root", "22", "", "true"],
            env=env, capture_output=True, text=True, check=True,
        )

        # Also test STATUS_MODEL_CLEAR_REBOOT_REQUIRED directly on rpi-234 (which still has 3 updates)
        subprocess.run(
            [
                "bash", "-c",
                f"set -euo pipefail; export LOCAL_FILES={str(tmp_path)!r} STATUS_MODEL_FILE={str(status_file)!r}; "
                f"source {str(ROOT / 'status-model.sh')!r}; STATUS_MODEL_CLEAR_REBOOT_REQUIRED rpi-234 external",
            ],
            capture_output=True, text=True, check=True,
        )

        after = {t["id"]: t for t in json.loads(status_file.read_text(encoding="utf-8"))["targets"]}
        assert after[f"host:{local_host}"]["reboot_required"] is False
        assert after[f"host:{local_host}"]["check_status"] == "ok"
        assert after[f"host:{local_host}"]["last_update"]["reboot_required"] is False
        assert after["rpi-181"]["reboot_required"] is False
        assert after["rpi-181"]["check_status"] == "ok"
        assert after["rpi-234"]["reboot_required"] is False
        assert after["rpi-234"]["check_status"] == "updates_available", "rpi-234 still has 3 updates"

    # 2. Test web-ui/server.py reconcile_reboot_status()
    mod = load_web_module()
    stale_payload = {
        "schema_version": 1,
        "generated_at": "2026-12-11T22:50:00Z",
        "targets": [
            {
                "id": "host:beelink4",
                "type": "host",
                "name": "beelink4",
                "check_status": "updates_available",
                "updates": {"available": 0},
                "normal_updates": 0,
                "security_updates": 0,
                "reboot_required": True,
                "last_check": "2026-12-11T22:50:00Z",
            },
            {
                "id": "rpi-181",
                "type": "external",
                "name": "rpi-181",
                "check_status": "updates_available",
                "updates": {"available": 0},
                "normal_updates": 0,
                "security_updates": 0,
                "reboot_required": True,
                "last_check": "2026-12-11T22:50:00Z",
            },
            {
                "id": "rpi-234",
                "type": "external",
                "name": "rpi-234",
                "check_status": "updates_available",
                "updates": {"available": 0},
                "normal_updates": 0,
                "security_updates": 0,
                "reboot_required": True,
                "last_check": "2026-12-11T23:10:00Z",  # newer check AFTER reboot job
            },
        ],
    }
    completed_jobs = [
        {"type": "reboot", "state": "completed", "target": "rpi-181", "finished_at": "2026-12-11T23:00:00Z"},
        {"type": "reboot", "state": "completed", "target": "rpi-234", "finished_at": "2026-12-11T23:00:00Z"},
        {"type": "reboot", "state": "completed", "target": "local-host", "finished_at": "2026-12-11T23:01:00Z"},
    ]
    reconciled = mod.reconcile_reboot_status(
        stale_payload,
        jobs=completed_jobs,
        local_node="beelink4",
        boot_time=datetime(2026, 12, 11, 22, 0, 0, tzinfo=timezone.utc),
        local_reboot_marker=False,
    )
    by_id = {t["id"]: t for t in reconciled["targets"]}
    assert by_id["host:beelink4"]["reboot_required"] is False
    assert by_id["host:beelink4"]["check_status"] == "ok"
    assert by_id["rpi-181"]["reboot_required"] is False
    assert by_id["rpi-181"]["check_status"] == "ok"
    # rpi-234 had a check AFTER the reboot job that still said reboot_required=True -> must remain True!
    assert by_id["rpi-234"]["reboot_required"] is True

    # Local host rebooted via SSH (no reboot job, boot_time > last_check, no reboot marker)
    ssh_rebooted = mod.reconcile_reboot_status(
        stale_payload,
        jobs=[],
        local_node="beelink4",
        boot_time=datetime(2026, 12, 11, 23, 5, 0, tzinfo=timezone.utc),
        local_reboot_marker=False,
    )
    by_id_ssh = {t["id"]: t for t in ssh_rebooted["targets"]}
    assert by_id_ssh["host:beelink4"]["reboot_required"] is False
    assert by_id_ssh["host:beelink4"]["check_status"] == "ok"
    assert by_id_ssh["rpi-181"]["reboot_required"] is True

    # If /var/run/reboot-required STILL exists on local host, do NOT clear via boot_time
    marker_present = mod.reconcile_reboot_status(
        stale_payload,
        jobs=[],
        local_node="beelink4",
        boot_time=datetime(2026, 12, 11, 23, 5, 0, tzinfo=timezone.utc),
        local_reboot_marker=True,
    )
    assert marker_present["targets"][0]["reboot_required"] is True


def test_post_update_reboot_race_generation_and_pending_packages() -> None:
    """Verify:
    1. STATUS_MODEL_CAPTURE_TARGET_GENERATION emits '0 false ' for a brand-new external target
       in a valid status.json (so first check isn't marked package_data_invalidated=True).
    2. STATUS_MODEL_CLEAR_REBOOT_REQUIRED(..., 'post_update') resets pending counts & reboot_required,
       and STATUS_MODEL_PRESERVE_UPDATE_RESULTS prevents a racing post-update full check (offline or
       pre-reboot) from clobbering an external target that initiated a reboot during the same run.
    3. reconcile_reboot_status() recomputes health_state and clears via rebooted_at.
    4. Frontend describeTargetWork() and pendingPackagesSection() surface pending package names
       and version transitions (e.g., tailscale: 1.106.4 -> 1.106.5).
    """
    import json
    import re
    from datetime import datetime, timezone

    with tempfile.TemporaryDirectory(prefix="uu-post-reboot-race-") as tmp:
        tmp_path = pathlib.Path(tmp)
        status_file = tmp_path / "status.json"
        before_file = tmp_path / "before.json"

        # 1. Brand-new external target generation capture on valid status.json
        status_file.write_text(
            json.dumps({"schema_version": 1, "generated_at": "2026-12-11T23:00:00Z", "targets": []}) + "\n",
            encoding="utf-8",
        )
        gen_res = subprocess.run(
            [
                "bash", "-c",
                f"set -euo pipefail; export LOCAL_FILES={str(tmp_path)!r} STATUS_MODEL_FILE={str(status_file)!r}; "
                f"source {str(ROOT / 'status-model.sh')!r}; STATUS_MODEL_CAPTURE_TARGET_GENERATION rpi-new; "
                f"printf '%s|%s|%s\\n' \"$STATUS_MODEL_CHECK_GENERATION\" \"$STATUS_MODEL_CHECK_STARTED_DURING_MUTATION\" \"$STATUS_MODEL_CHECK_OPERATION_ID\"",
            ],
            capture_output=True, text=True, check=True,
        )
        assert gen_res.stdout.strip() == "0|false|", f"unexpected generation capture: {gen_res.stdout!r}"

        # 2. STATUS_MODEL_CLEAR_REBOOT_REQUIRED post_update mode + STATUS_MODEL_PRESERVE_UPDATE_RESULTS
        before_payload = {
            "schema_version": 1,
            "generated_at": "2026-12-11T23:00:00Z",
            "targets": [
                {
                    "id": "rpi-181",
                    "type": "external",
                    "reachable": True,
                    "check_status": "updates_available",
                    "updates": {"available": 2},
                    "normal_updates": 2,
                    "security_updates": 0,
                    "security_split_supported": True,
                    "reboot_required": True,
                    "packages": [{"name": "linux-image", "old_version": "6.1", "new_version": "6.2"}],
                    "last_check": "2026-12-11T22:50:00Z",
                    "last_update": {"status": "success", "timestamp": "2026-12-11T23:01:00Z", "reboot_required": True},
                },
                {
                    "id": "rpi-234",
                    "type": "external",
                    "reachable": True,
                    "check_status": "updates_available",
                    "updates": {"available": 1},
                    "normal_updates": 1,
                    "security_updates": 0,
                    "security_split_supported": True,
                    "reboot_required": True,
                    "last_check": "2026-12-11T22:50:00Z",
                    "last_update": {"status": "success", "timestamp": "2026-12-11T23:01:05Z", "reboot_required": True},
                },
            ],
        }
        status_file.write_text(json.dumps(before_payload, indent=2) + "\n", encoding="utf-8")
        subprocess.run(
            [
                "bash", "-c",
                f"set -euo pipefail; export LOCAL_FILES={str(tmp_path)!r} STATUS_MODEL_FILE={str(status_file)!r}; "
                f"source {str(ROOT / 'status-model.sh')!r}; "
                f"STATUS_MODEL_CLEAR_REBOOT_REQUIRED rpi-181 external post_update; "
                f"STATUS_MODEL_CLEAR_REBOOT_REQUIRED rpi-234 external post_update",
            ],
            capture_output=True, text=True, check=True,
        )
        post_clear = {t["id"]: t for t in json.loads(status_file.read_text(encoding="utf-8"))["targets"]}
        assert post_clear["rpi-181"]["reboot_required"] is False
        assert post_clear["rpi-181"]["check_status"] == "ok"
        assert post_clear["rpi-181"]["updates"]["available"] == 0
        assert post_clear["rpi-181"]["normal_updates"] == 0
        assert post_clear["rpi-181"]["packages"] == []
        rebooted_181 = post_clear["rpi-181"]["last_update"]["rebooted_at"]
        rebooted_234 = post_clear["rpi-234"]["last_update"]["rebooted_at"]
        assert rebooted_181 and rebooted_234

        # Snapshot this clean post-update state as `before.json`, then simulate a racing global
        # post-update check marking rpi-181 offline and rpi-234 still reboot_required=True.
        before_file.write_text(status_file.read_text(encoding="utf-8"), encoding="utf-8")
        raced_payload = {
            "schema_version": 1,
            "generated_at": rebooted_181,
            "targets": [
                {
                    "id": "rpi-181",
                    "type": "external",
                    "reachable": False,
                    "check_status": "offline",
                    "error": {"code": "SSH_CONNECTION_FAILED", "message": "Connection refused"},
                    "updates": {"available": None},
                    "normal_updates": None,
                    "security_updates": None,
                    "security_split_supported": True,
                    "reboot_required": None,
                    "last_check": rebooted_181,
                },
                {
                    "id": "rpi-234",
                    "type": "external",
                    "reachable": True,
                    "check_status": "updates_available",
                    "error": None,
                    "updates": {"available": 0},
                    "normal_updates": 0,
                    "security_updates": 0,
                    "security_split_supported": True,
                    "reboot_required": True,
                    "last_check": rebooted_234,
                },
            ],
        }
        status_file.write_text(json.dumps(raced_payload, indent=2) + "\n", encoding="utf-8")
        subprocess.run(
            [
                "bash", "-c",
                f"set -euo pipefail; export LOCAL_FILES={str(tmp_path)!r} STATUS_MODEL_FILE={str(status_file)!r}; "
                f"source {str(ROOT / 'status-model.sh')!r}; "
                f"STATUS_MODEL_PRESERVE_UPDATE_RESULTS {str(before_file)!r} '2026-12-11T23:00:00Z'",
            ],
            capture_output=True, text=True, check=True,
        )
        preserved = {t["id"]: t for t in json.loads(status_file.read_text(encoding="utf-8"))["targets"]}
        for tid in ("rpi-181", "rpi-234"):
            assert preserved[tid]["reboot_required"] is False, f"{tid} race not protected: {preserved[tid]}"
            assert preserved[tid]["check_status"] == "ok", f"{tid} check_status not ok: {preserved[tid]}"
            assert preserved[tid]["reachable"] is True
            assert preserved[tid]["error"] is None
            assert preserved[tid]["updates"]["available"] == 0

    # 3. reconcile_reboot_status() recomputes health_state & honors rebooted_at
    mod = load_web_module()
    payload_with_rebooted_at = {
        "schema_version": 1,
        "generated_at": "2026-12-11T23:00:00Z",
        "targets": [
            {
                "id": "host:beelink4",
                "type": "host",
                "name": "beelink4",
                "reachable": True,
                "check_status": "updates_available",
                "health_state": "attention",
                "updater": "apt",
                "security_split_supported": True,
                "updates": {"available": 0},
                "normal_updates": 0,
                "security_updates": 0,
                "reboot_required": True,
                "last_check": "2026-12-11T22:50:00Z",
                "last_update": {
                    "status": "success",
                    "timestamp": "2026-12-11T22:51:00Z",
                    "rebooted_at": "2026-12-11T22:55:00Z",
                },
            }
        ],
    }
    rec = mod.reconcile_reboot_status(
        payload_with_rebooted_at,
        jobs=[],
        local_node="beelink4",
        boot_time=datetime(2026, 12, 11, 20, 0, 0, tzinfo=timezone.utc),
        local_reboot_marker=False,
    )
    t_rec = rec["targets"][0]
    assert t_rec["reboot_required"] is False
    assert t_rec["check_status"] == "ok"
    assert t_rec["health_state"] == "known"

    # 4. Frontend pending package names & version diffs in describeTargetWork + pendingPackagesSection
    page = mod.PAGE
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", page, re.S)
    all_scripts = "\n".join(scripts)
    part1 = all_scripts[all_scripts.index("const knownUpdates="):all_scripts.index("const isWindowsTarget=")]
    part2 = all_scripts[all_scripts.index("function targetNeedsAttention("):all_scripts.index("function workTargetTypeTag(")]
    node_test = f"""
const esc=v=>String(v??'').replace(/[&<>\"']/g,m=>({{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}}[m]));
const detailError=t=>['None','good'];
const targetSelection={{enabled:false,check:{{}},update:{{}}}};
const selectionKey=t=>String(t.id||'');
{part1}
{part2}

const host={{id:'host:beelink4',type:'host',name:'beelink4',reachable:true,check_status:'updates_available',health_state:'known',updater:'apt',security_split_supported:true,normal_updates:1,security_updates:0,updates:{{available:1}},reboot_required:false,packages:[{{name:'tailscale',old_version:'1.106.4',new_version:'1.106.5'}}]}};
const work = describeTargetWork(host);
if (!work.reasons[0].label.includes('tailscale')) throw new Error('Expected package name in Work Needed label: ' + work.reasons[0].label);
if (!work.reasons[0].title.includes('1.106.4 → 1.106.5')) throw new Error('Expected version diff in tooltip: ' + work.reasons[0].title);
const detailsHtml = pendingPackagesSection(host);
if (!detailsHtml.includes('<code>tailscale</code>') || !detailsHtml.includes('1.106.4 → 1.106.5')) {{
  throw new Error('Unexpected pendingPackagesSection HTML: ' + detailsHtml);
}}
console.log('PENDING_PACKAGES_UI_TEST_OK');
"""
    res = subprocess.run(["node", "-e", node_test], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"Pending packages UI test failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    assert "PENDING_PACKAGES_UI_TEST_OK" in res.stdout


def test_node_update_exit_code_and_job_diagnostics_and_copy_log() -> None:
    """Verify:
    1. update.sh UPDATE_FINAL_RC returns 0 (not warning 10) when a multi-target node run
       updates one target (pending>0) and checks already-up-to-date targets (pending=0),
       while still returning 10 for pure no-op runs and real warnings (UPDATE_WARNING_REAL=true).
    2. web-ui/server.py extract_job_diagnostic() surfaces clear error summaries and fix hints
       for stopped VMs, APT/dpkg errors, locks, clock skew, QGA failures, and clean exit-10 node runs.
    3. Jobs section and live terminal modal include the Copy log button alongside Download full log.
    """
    # 1. Test RECORD_UPDATE_RESULT + UPDATE_FINAL_RC directly from update.sh
    script = f"""
set -euo pipefail
UPDATE_WARNING_RC=10
declare -A UPDATE_PENDING_BEFORE=([host:beelink2]=1 [117]=0 [130]=0 [131]=2)
CAPTURE_UPDATE_PENDING_BEFORE() {{ :; }}
STATUS_MODEL_UPDATE_RESULT() {{ return 0; }}
eval "$(awk '/^RECORD_UPDATE_RESULT\\(\\) \\{{/ {{p=1}} p {{print}} /^\\}}$/ && p {{exit}}' {str(ROOT / 'update.sh')!r})"
eval "$(awk '/^UPDATE_FINAL_RC\\(\\) \\{{/ {{p=1}} p {{print}} /^\\}}$/ && p {{exit}}' {str(ROOT / 'update.sh')!r})"

# Case A: host updated (pending=1), then LXC had 0 updates -> should be rc=0
UPDATE_FAILURE=false; UPDATE_WARNING=false; UPDATE_WARNING_REAL=false; UPDATE_POSITIVE_MUTATION=false; SAFETY_FAILURE=false
RECORD_UPDATE_RESULT host:beelink2 success 0
RECORD_UPDATE_RESULT 117 success 0
rc_a=0; UPDATE_FINAL_RC 0 || rc_a=$?

# Case B: all targets had 0 updates (pure no-op) -> should be rc=10
UPDATE_FAILURE=false; UPDATE_WARNING=false; UPDATE_WARNING_REAL=false; UPDATE_POSITIVE_MUTATION=false; SAFETY_FAILURE=false
RECORD_UPDATE_RESULT 117 success 0
RECORD_UPDATE_RESULT 130 success 0
rc_b=0; UPDATE_FINAL_RC 0 || rc_b=$?

# Case C: host updated (pending=1), then another target hit a real warning -> should be rc=10
UPDATE_FAILURE=false; UPDATE_WARNING=false; UPDATE_WARNING_REAL=false; UPDATE_POSITIVE_MUTATION=false; SAFETY_FAILURE=false
RECORD_UPDATE_RESULT host:beelink2 success 0
RECORD_UPDATE_RESULT 117 completed_with_warnings 0
rc_c=0; UPDATE_FINAL_RC 0 || rc_c=$?

# Case D: host updated (pending=1), then another target failed -> should be rc=1
UPDATE_FAILURE=false; UPDATE_WARNING=false; UPDATE_WARNING_REAL=false; UPDATE_POSITIVE_MUTATION=false; SAFETY_FAILURE=false
RECORD_UPDATE_RESULT host:beelink2 success 0
UPDATE_FAILURE=true
RECORD_UPDATE_RESULT 131 failed 100
rc_d=0; UPDATE_FINAL_RC 0 || rc_d=$?

printf '%s|%s|%s|%s\\n' "$rc_a" "$rc_b" "$rc_c" "$rc_d"
"""
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
    assert res.stdout.strip() == "0|10|10|1", f"Unexpected UPDATE_FINAL_RC matrix: {res.stdout!r}"

    # 2. Test extract_job_diagnostic() across failure & warning categories
    mod = load_web_module()

    stopped_vm_log = (
        "Target: 108 (vm)\n"
        "Action: Full APT/dpkg repair (full-repair)\n"
        "VM 108 is not running; start it before running package repair.\n"
        "ultimate-updater-repair-108-1.service: Main process exited, code=exited, status=1/FAILURE\n"
    )
    d_stopped = mod.extract_job_diagnostic(
        {"unit": "ultimate-updater-repair-108-1", "target": "108", "type": "repair", "state": "failed", "exit_code": 1},
        log_text=stopped_vm_log,
    )
    assert d_stopped and "VM 108 is not running" in d_stopped["summary"], d_stopped
    assert d_stopped["repair_action"] == "full-repair" and d_stopped["repair_target_id"] == "108"
    assert "started automatically" in d_stopped["fix_hint"]

    noop_node_log = (
        "+ UPDATE_FINAL_RC 0\n"
        "Updating Host : 192.168.1.107 | (beelink2)\n"
        "Updating LXC 117 : pbs\n"
        "LXC 117 is up to date\n"
    )
    d_noop = mod.extract_job_diagnostic(
        {"unit": "ultimate-updater-update-node-beelink2-1-2", "target": "node-beelink2", "type": "update", "state": "completed_with_warnings", "exit_code": 10},
        log_text=noop_node_log,
    )
    assert d_noop and d_noop["severity"] == "info", d_noop
    assert "No action is required" in d_noop["fix_hint"]
    assert any("beelink2" in item for item in d_noop["details"]), d_noop

    # Non-debug clean exit-10 log should also classify cleanly as info
    d_noop_nondebug = mod.extract_job_diagnostic(
        {"unit": "ultimate-updater-update-node-beelink3-1-2", "target": "node-beelink3", "type": "update", "state": "completed_with_warnings", "exit_code": 10},
        log_text="Updating Host : 192.168.1.64 | (beelink3)\nHost is up to date\n",
    )
    assert d_noop_nondebug and d_noop_nondebug["severity"] == "info", d_noop_nondebug

    d_dpkg = mod.extract_job_diagnostic(
        {"unit": "ultimate-updater-update-105-1", "target": "105", "type": "update", "state": "failed", "exit_code": 100},
        log_text="E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem.\n",
    )
    assert d_dpkg and d_dpkg["repair_action"] == "full-repair", d_dpkg
    assert "dpkg" in d_dpkg["summary"].lower()

    d_lock = mod.extract_job_diagnostic(
        {"unit": "ultimate-updater-update-105-2", "target": "105", "type": "update", "state": "failed", "exit_code": 100},
        log_text="E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234\n",
    )
    assert d_lock and d_lock["repair_action"] == "clear-apt-locks", d_lock

    d_qga = mod.extract_job_diagnostic(
        {"unit": "ultimate-updater-repair-108-2", "target": "108", "type": "repair", "state": "failed", "exit_code": 1},
        log_text="VM 108 started, but QEMU Guest Agent did not become ready within 180s.\n",
    )
    assert d_qga and "QEMU Guest Agent" in d_qga["summary"], d_qga

    # 3. Verify UI Copy log & job diagnostics markup/functions
    page = mod.PAGE
    for token in [
        "async function copyTextToClipboard(",
        "async function copyJobLog(",
        'id="interactive-terminal-copy"',
        "className='job-copy'",
        "job-diagnostic",
        "dashboard-job-fix",
        "skipped:'No updates needed'",
        "Open Repair",
    ]:
        assert token in page, f"Missing expected jobs diagnostic / copy log token: {token}"


if __name__ == "__main__":
    test_job_runner_remote_log_local_and_parent_fallback()
    test_job_runner_rate_limit_property_enabled_even_in_debug()
    test_update_sh_error_stderr_and_headless_phased_updates()
    test_web_ui_work_needed_and_remote_fallback_helpers()
    test_scope_annotation_marks_excluded_targets_skipped_and_preview_status()
    test_dashboard_kpi_systems_alignment_and_skipped_omission()
    test_reboot_only_work_needed_and_external_reboot_support()
    test_fetch_remote_version_no_debug_body_dump()
    test_tui_ascii_welcome_banner_is_pink()
    test_reboot_clears_reboot_required_and_reconciles()
    test_post_update_reboot_race_generation_and_pending_packages()
    test_node_update_exit_code_and_job_diagnostics_and_copy_log()
    print("work-needed dashboard & remote log regression tests: PASS")

