#!/usr/bin/env bash
# Regression tests for Ultimate Updater 5.2 beta session bugfixes
# (Bugs 2, 3, 4/11, 6a, 7a, 7b, 7c, 8, 9, 10a+10b, and GNU awk quoting warning).
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

extract_fn() {
  local file=$1 header=$2 out=$3
  awk -v hdr="$header" 'index($0, hdr) == 1 {f=1} f {print} f && /^}$/ {exit}' "$file" > "$out"
  [[ -s "$out" ]] || { echo "Failed to extract $header from $file" >&2; return 1; }
}

# ---------------------------------------------------------------------------
# 1. GNU awk cosmetic warning in ultimate-updater: configured_headless
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/awk-test"
printf 'IN_HEADLESS_MODE="true"\n' > "$WORK_DIR/awk-test/update.conf"
extract_fn "$ROOT_DIR/ultimate-updater" 'configured_headless() {' "$WORK_DIR/awk-test/fn.sh"
# Verify raw awk expression emits zero stderr (even without 2>/dev/null)
awk_stderr="$WORK_DIR/awk-test/stderr"
awk_expr=$(grep -o "awk [^)]*" "$WORK_DIR/awk-test/fn.sh" | head -n 1)
! grep -Fq '\"' <<< "$awk_expr"
LOCAL_FILES="$WORK_DIR/awk-test" bash -c '
  source "$1"
  configured_headless
' _ "$WORK_DIR/awk-test/fn.sh" 2>"$awk_stderr"
[[ ! -s "$awk_stderr" ]]

# ---------------------------------------------------------------------------
# 2. Bug 2: print_global_check_summary treats exit 10 as warning, not failure
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/bug2"
cat > "$WORK_DIR/bug2/status.json" <<'JSON'
{"targets":[{"id":"guest:102","check_status":"error"}]}
JSON
cat > "$WORK_DIR/bug2/run-meta" <<'META'
run_id=check-1
started_at=2026-08-18T00:00:00Z
META
extract_fn "$ROOT_DIR/ultimate-updater" 'print_global_check_summary() {' "$WORK_DIR/bug2/fn.sh"

run_bug2_summary() {
  local check_rc=$1 ext_rc=$2 meta=$3
  bash -c '
    STATUS_FILE="$1"
    source "$2"
    print_global_check_summary "$3" "$4" "$5"
  ' _ "$WORK_DIR/bug2/status.json" "$WORK_DIR/bug2/fn.sh" "$check_rc" "$ext_rc" "$meta"
}

out_meta_warn=$(run_bug2_summary 10 0 "$WORK_DIR/bug2/run-meta")
grep -Fq 'CHECK all systems completed with warnings' <<< "$out_meta_warn"
! grep -Fq 'CHECK all systems failed' <<< "$out_meta_warn"

out_meta_fail=$(run_bug2_summary 1 10 "$WORK_DIR/bug2/run-meta")
grep -Fq 'CHECK all systems failed' <<< "$out_meta_fail"

out_fallback_warn=$(run_bug2_summary 0 10 "")
grep -Fq 'CHECK all systems completed with warnings' <<< "$out_fallback_warn"

out_fallback_fail=$(run_bug2_summary 1 10 "")
grep -Fq 'CHECK all systems failed' <<< "$out_fallback_fail"

# ---------------------------------------------------------------------------
# 3. Bug 3: -s sets IN_HEADLESS_MODE/EXTRA_IN_HEADLESS; UPDATE_HOST propagates
#    UU_NONINTERACTIVE=true for local node
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/bug3"
cat > "$WORK_DIR/bug3/update.conf" <<'CONF'
IN_HEADLESS_MODE="false"
HEADLESS="false"
CONF
extract_fn "$ROOT_DIR/update.sh" 'ARGUMENTS () {' "$WORK_DIR/bug3/arguments.sh"
extract_fn "$ROOT_DIR/update.sh" 'READ_CONFIG () {' "$WORK_DIR/bug3/read_config.sh"
extract_fn "$ROOT_DIR/update.sh" 'UPDATE_HOST () {' "$WORK_DIR/bug3/update_host.sh"

bug3_out=$(
  bash -c '
    CONFIG_FILE="$1"
    LOCAL_FILES="$2"
    HEADLESS=false
    IN_HEADLESS_MODE=false
    EXTRA_IN_HEADLESS=false
    source "$3"
    ARGUMENTS -s
    printf "ARGS:%s:%s:%s\n" "$HEADLESS" "$IN_HEADLESS_MODE" "$EXTRA_IN_HEADLESS"
  ' _ "$WORK_DIR/bug3/update.conf" "$WORK_DIR/bug3" "$WORK_DIR/bug3/arguments.sh"
)
grep -Fxq 'ARGS:true:true:true' <<< "$bug3_out"

bug3_cfg_out=$(
  bash -c '
    CONFIG_FILE="$1"
    LOCAL_FILES="$2"
    HEADLESS=true
    source "$3"
    READ_CONFIG
    printf "CFG:%s:%s\n" "$IN_HEADLESS_MODE" "$EXTRA_IN_HEADLESS"
  ' _ "$WORK_DIR/bug3/update.conf" "$WORK_DIR/bug3" "$WORK_DIR/bug3/read_config.sh"
)
grep -Fxq 'CFG:true:true' <<< "$bug3_cfg_out"

bug3_host_log="$WORK_DIR/bug3/host.log"
UU_BUG3_LOG="$bug3_host_log" bash -c '
  HOSTNAME=pve1
  HOST=pve1
  HOST_NODE=pve1
  LOCAL_FILES="$1"
  TEMP_STATE_DIR="$1/state"
  mkdir -p "$TEMP_STATE_DIR"
  UU_NONINTERACTIVE=true
  UU_API_ACTION=""
  SSH_PORT=22
  COMMAND="update"
  RUN_FROM_CRON=false
  ARGUMENTS=""
  UPDATE_RESULT_RECORDED=false
  UPDATE_MUTATION_OBSERVED=false
  EFFECTIVE_HEADLESS() { return 0; }
  cluster_target_local_node() { printf '\''pve1'\''; }
  HOST_SSH_NODE_TARGET() { printf "%s" "$1"; }
  HOST_IP_LOOKUP() { printf "%s" "$1"; }
  HOST_CANONICAL_NODE_NAME() { printf "%s" "$1"; }
  UPDATE_SCRIPT_PATH() { printf "%s/fake-update.sh" "$LOCAL_FILES"; }
  STATUS_MODEL_NEW_OPERATION_ID() { printf "op-local-1"; }
  REQUIRE_PACKAGE_DATA_INVALIDATION() { :; }
  MARK_PACKAGE_DATA_INVALIDATED() { :; }
  RUN_LOCAL_OR_REMOTE() { :; }
  ssh() { printf "SSH:%s\n" "$*" >> "$UU_BUG3_LOG"; return 0; }
  source "$2"
  UPDATE_HOST pve1
' "$WORK_DIR/bug3/update_host.sh" "$WORK_DIR/bug3" "$WORK_DIR/bug3/update_host.sh"
grep -Fq 'UU_NONINTERACTIVE=true' "$bug3_host_log"

# ---------------------------------------------------------------------------
# 4. Bugs 4 & 11: global-update.sh exit-10 handling for external-linux
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/bug4/bin" "$WORK_DIR/bug4/local"
cat > "$WORK_DIR/bug4/local/update.sh" <<'EOF'
#!/usr/bin/env bash
exit "${FAKE_CORE_RC:-0}"
EOF
cat > "$WORK_DIR/bug4/local/target-inventory.sh" <<'EOF'
TARGET_INVENTORY_VALIDATE() {
  TARGET_NAMES=(ext1)
  declare -gA TARGET_TRANSPORT=([ext1]=ssh)
  return 0
}
EOF
cat > "$WORK_DIR/bug4/local/external-apt.sh" <<'EOF'
#!/usr/bin/env bash
exit "${FAKE_EXT_RC:-0}"
EOF
chmod +x "$WORK_DIR/bug4/local/update.sh" "$WORK_DIR/bug4/local/external-apt.sh"
cat > "$WORK_DIR/bug4/local/update.conf" <<'CONF'
EXIT_ON_ERROR="true"
CONF

# Case A: core=0, ext=10 (no-op) -> skipped message, exit 0
out_4a=$(
  FAKE_CORE_RC=0 FAKE_EXT_RC=10 UU_LOCAL_FILES="$WORK_DIR/bug4/local" \
    "$ROOT_DIR/global-update.sh" 2>&1
)
grep -Fq 'UPDATE external-linux: ext1 skipped (no updates required)' <<< "$out_4a"
! grep -Fq 'UPDATE external-linux: ext1 failed' <<< "$out_4a"

# Case B: core=10, ext=10 -> all no-op -> exit 10
set +e
out_4b=$(
  FAKE_CORE_RC=10 FAKE_EXT_RC=10 UU_LOCAL_FILES="$WORK_DIR/bug4/local" \
    "$ROOT_DIR/global-update.sh" 2>&1
)
rc_4b=$?
set -e
[[ "$rc_4b" -eq 10 ]]
grep -Fq 'UPDATE external-linux: ext1 skipped (no updates required)' <<< "$out_4b"

# Case C: core=10, ext=0 -> external mutated -> exit 0
out_4c=$(
  FAKE_CORE_RC=10 FAKE_EXT_RC=0 UU_LOCAL_FILES="$WORK_DIR/bug4/local" \
    "$ROOT_DIR/global-update.sh" 2>&1
)
grep -Fq 'UPDATE external-linux: ext1 selected' <<< "$out_4c"
! grep -Fq 'UPDATE external-linux: ext1 failed' <<< "$out_4c"

# Case D: core=0, ext=7 -> real failure -> exit 7
set +e
out_4d=$(
  FAKE_CORE_RC=0 FAKE_EXT_RC=7 UU_LOCAL_FILES="$WORK_DIR/bug4/local" \
    "$ROOT_DIR/global-update.sh" 2>&1
)
rc_4d=$?
set -e
[[ "$rc_4d" -eq 7 ]]
grep -Fq 'UPDATE external-linux: ext1 failed (exit code 7)' <<< "$out_4d"

# ---------------------------------------------------------------------------
# 5. Bug 6a: CHECK_VM / CHECK_CONTAINER accept explicit $1 without temp/var,
#    and UPDATE_CHECK runs check-updates.sh locally for CVM=true
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/bug6a/local/temp"
cat > "$WORK_DIR/bug6a/local/check-updates.sh" <<'EOF'
#!/usr/bin/env bash
printf 'LOCAL_CHECK:%s\n' "$*" >> "$UU_BUG6A_LOG"
exit 0
EOF
chmod +x "$WORK_DIR/bug6a/local/check-updates.sh"
extract_fn "$ROOT_DIR/update.sh" 'UPDATE_CHECK () {' "$WORK_DIR/bug6a/update_check.sh"
extract_fn "$ROOT_DIR/check-updates.sh" 'CHECK_CONTAINER () {' "$WORK_DIR/bug6a/check_ct.sh"
extract_fn "$ROOT_DIR/check-updates.sh" 'CHECK_VM () {' "$WORK_DIR/bug6a/check_vm.sh"

bug6a_log="$WORK_DIR/bug6a/log"
UU_BUG6A_LOG="$bug6a_log" bash -c '
  LOCAL_FILES="$1"
  CVM=true
  CCONTAINER=false
  CHOST=false
  VM=205
  HOSTNAME=pve1
  SSH_PORT=22
  WELCOME_SCREEN=true
  RECORD_UPDATE_RESULT() { :; }
  ssh() { printf "UNEXPECTED_SSH:%s\n" "$*" >> "$UU_BUG6A_LOG"; return 99; }
  source "$2"
  UPDATE_CHECK
' _ "$WORK_DIR/bug6a/local" "$WORK_DIR/bug6a/update_check.sh"
grep -Fxq 'LOCAL_CHECK:-u cvm 205' "$bug6a_log"
! grep -Fq 'UNEXPECTED_SSH' "$bug6a_log"

bug6a_check_stderr="$WORK_DIR/bug6a/check.stderr"
bug6a_check_out=$(
  bash -c '
    RDU=true
    LOCAL_FILES="$1"
    UU_TEMP_STATE_DIR="$1/temp"
    STATUS_MODEL_CAPTURE_TARGET_GENERATION() { printf "CAPTURED:%s\n" "$1"; }
    CHECK_CONTAINER_FAILURE() { return 0; }
    CHECK_VM_FAILURE() { return 0; }
    pct() { return 1; }
    qm() { return 1; }
    source "$2"
    source "$3"
    CHECK_CONTAINER 101 || true
    CHECK_VM 205 || true
  ' _ "$WORK_DIR/bug6a/local" "$WORK_DIR/bug6a/check_ct.sh" "$WORK_DIR/bug6a/check_vm.sh" 2>"$bug6a_check_stderr"
)
grep -Fxq 'CAPTURED:101' <<< "$bug6a_check_out"
grep -Fxq 'CAPTURED:205' <<< "$bug6a_check_out"
! grep -Fq 'cannot open' "$bug6a_check_stderr"

# ---------------------------------------------------------------------------
# 6. Bugs 7a, 7b, 7c: VM boot wait before baseline, ERROR_CODE reset per VM,
#    and running VM fresh baseline capture before invalidation
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/bug7/local/VMs"
extract_fn "$ROOT_DIR/update.sh" 'VM_UPDATE_START () {' "$WORK_DIR/bug7/vm_update_start.sh"
extract_fn "$ROOT_DIR/update.sh" 'UPDATE_VM () {' "$WORK_DIR/bug7/update_vm.sh"
bug7_log="$WORK_DIR/bug7/order.log"

UU_BUG7_LOG="$bug7_log" bash -c '
  LOCAL_FILES="$1"
  ONLY=""
  EXCLUDED=""
  SINGLE_UPDATE=false
  STOPPED_VM=true
  RUNNING_VM=true
  VM_START_DELAY=1
  SINGLE_TARGET_EXECUTED=false
  ERROR_CODE=""
  guest_id_matches() { return 1; }
  REQUIRE_PACKAGE_DATA_INVALIDATION() { return 0; }
  MARK_PACKAGE_DATA_INVALIDATED() { return 0; }
  MARK_PACKAGE_DATA_MUTATION_COMPLETE() { :; }
  CAPTURE_POST_UPDATE_STATUS() { :; }
  qm() {
    if [[ "$1" == list ]]; then
      printf "      VMID NAME                 STATUS\n"
      printf "       301 vm301                stopped\n"
      printf "       302 vm302                stopped\n"
    elif [[ "$1" == status ]]; then
      printf "status: stopped\n"
    elif [[ "$1" == config ]]; then
      printf "agent: 1\n"
    else
      printf "QM:%s\n" "$*" >> "$UU_BUG7_LOG"
    fi
  }
  RUN_PROXMOX_COMMAND() { printf "PROXMOX:%s\n" "$*" >> "$UU_BUG7_LOG"; }
  QGA_CONFIG_ENABLED() { return 0; }
  WAIT_FOR_QGA() {
    printf "WAIT_QGA:%s:START_WAITING=%s\n" "$VM" "$START_WAITING" >> "$UU_BUG7_LOG"
    [[ "$VM" == 302 ]]
  }
  CAPTURE_STARTED_GUEST_UPDATE_PENDING_BEFORE() {
    printf "CAPTURE_BASELINE:%s:START_WAITING=%s:ERROR_CODE=%s\n" "$1" "$START_WAITING" "$ERROR_CODE" >> "$UU_BUG7_LOG"
    return 0
  }
  RECORD_UPDATE_RESULT() { printf "RECORD:%s:%s:%s\n" "$1" "$2" "$3" >> "$UU_BUG7_LOG"; }
  ERROR() { printf "ERROR_CALLED:%s:%s\n" "$ID" "$ERROR_CODE" >> "$UU_BUG7_LOG"; }
  UPDATE_VM() {
    printf "UPDATE_VM:%s:START_WAITING=%s:ERROR_CODE=%s\n" "$VM" "$START_WAITING" "$ERROR_CODE" >> "$UU_BUG7_LOG"
  }
  source "$2"
  VM_UPDATE_START
' _ "$WORK_DIR/bug7/local" "$WORK_DIR/bug7/vm_update_start.sh"

grep -Fxq 'WAIT_QGA:301:START_WAITING=true' "$bug7_log"
grep -Fxq 'RECORD:301:failed:96' "$bug7_log"
grep -Fxq 'PROXMOX:qm shutdown 301' "$bug7_log"
! grep -Fq 'UPDATE_VM:301' "$bug7_log"
! grep -Fq 'CAPTURE_BASELINE:301' "$bug7_log"
grep -Fxq 'WAIT_QGA:302:START_WAITING=true' "$bug7_log"
grep -Fxq 'CAPTURE_BASELINE:302:START_WAITING=false:ERROR_CODE=' "$bug7_log"
grep -Fxq 'UPDATE_VM:302:START_WAITING=false:ERROR_CODE=' "$bug7_log"
wait_line=$(grep -n '^WAIT_QGA:302:' "$bug7_log" | cut -d: -f1)
cap_line=$(grep -n '^CAPTURE_BASELINE:302:' "$bug7_log" | cut -d: -f1)
[[ "$wait_line" -lt "$cap_line" ]]

bug7c_log="$WORK_DIR/bug7/bug7c.log"
cat > "$WORK_DIR/bug7/fake-check.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$WORK_DIR/bug7/fake-check.sh"

set +e
UU_BUG7C_LOG="$bug7c_log" bash -c '
  declare -A UPDATE_PENDING_BEFORE=()
  VM=303
  NAME="vm303"
  LOCAL_FILES="$1"
  TEMP_STATE_DIR="$1/state"
  mkdir -p "$TEMP_STATE_DIR"
  CHECK_SCRIPT="$2"
  UU_API_ACTION=""
  ERROR_CODE=""
  qm() { printf "name: vm303\n"; }
  CAPTURE_UPDATE_PENDING_BEFORE() { :; }
  VM_UPDATE_CAPABILITY_SKIP() { return 1; }
  VM_IS_WINDOWS() { return 1; }
  CAPTURE_STARTED_GUEST_UPDATE_PENDING_BEFORE() {
    printf "FRESH_BASELINE:%s:%s\n" "$1" "$2" >> "$UU_BUG7C_LOG"
    return 1
  }
  RECORD_UPDATE_RESULT() { printf "RECORD:%s:%s:%s\n" "$1" "$2" "$3" >> "$UU_BUG7C_LOG"; }
  ERROR() { printf "ERROR:%s:%s\n" "$ID" "$ERROR_CODE" >> "$UU_BUG7C_LOG"; }
  REQUIRE_PACKAGE_DATA_INVALIDATION() { printf "INVALIDATION_CALLED\n" >> "$UU_BUG7C_LOG"; }
  MARK_PACKAGE_DATA_INVALIDATED() { printf "MARK_INVALIDATED_CALLED\n" >> "$UU_BUG7C_LOG"; }
  source "$3"
  UPDATE_VM 303
' _ "$WORK_DIR/bug7/local" "$WORK_DIR/bug7/fake-check.sh" "$WORK_DIR/bug7/update_vm.sh"
rc_7c=$?
set -e
[[ "$rc_7c" -eq 96 ]]
grep -Fxq 'FRESH_BASELINE:303:vm' "$bug7c_log"
grep -Fxq 'RECORD:303:failed:96' "$bug7c_log"
! grep -Fq 'INVALIDATION_CALLED' "$bug7c_log"
! grep -Fq 'MARK_INVALIDATED_CALLED' "$bug7c_log"

# ---------------------------------------------------------------------------
# 7. Bugs 8 & 9: Host no-op classification maps host/node-NAME -> host:NODE
#    and preserves $UU_REMOTE_WORK_DIR when status.json is non-empty
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/bug89/jobs" "$WORK_DIR/bug89/remote-ws"
cat > "$WORK_DIR/bug89/update-host-noop.sh" <<'EOF'
#!/usr/bin/env bash
cat > "$UU_STATUS_MODEL_FILE" <<JSON
{
  "targets": [
    {
      "id": "host:beelink",
      "type": "host",
      "node": "beelink",
      "name": "beelink",
      "check_status": "up_to_date",
      "updates": {"available": 0},
      "last_update": {
        "status": "skipped",
        "pending_before": 0,
        "exit_code": 10,
        "timestamp": "2026-08-18T00:01:00Z"
      }
    }
  ]
}
JSON
exit 10
EOF
chmod +x "$WORK_DIR/bug89/update-host-noop.sh"

unit89=ultimate-updater-update-node-beelink-test
cat > "$WORK_DIR/bug89/jobs/$unit89.state" <<EOF
schema_version=1
unit=$unit89
target=host
state=running
started_at=2026-08-18T00:00:00Z
finished_at=
exit_code=
type=update
message=
source=
EOF

set +e
STATUS_MODEL_NODE=beelink UU_REMOTE_WORK_DIR="$WORK_DIR/bug89/remote-ws" \
  UU_STATUS_MODEL_FILE="$WORK_DIR/bug89/remote-ws/status.json" \
  UU_JOB_STATE_DIR="$WORK_DIR/bug89/jobs" \
  UU_UPDATE_SCOPE=host \
  "$ROOT_DIR/job-runner.sh" run "$unit89" host "$WORK_DIR/bug89/update-host-noop.sh" >/dev/null 2>&1
rc_89=$?
set -e
[[ "$rc_89" -eq 10 ]]
grep -Fxq 'state=skipped' "$WORK_DIR/bug89/jobs/$unit89.state"
grep -Fxq 'exit_code=10' "$WORK_DIR/bug89/jobs/$unit89.state"
[[ -d "$WORK_DIR/bug89/remote-ws" ]]
[[ -s "$WORK_DIR/bug89/remote-ws/status.json" ]]

# ---------------------------------------------------------------------------
# 8. Bugs 10a & 10b end-to-end: controller reconciles remote node-NAME ref
#    whose worker .state has target=host, imports status.json, clears
#    package_mutation_in_progress/invalidated, cleans workspace, syncs last_update
# ---------------------------------------------------------------------------
remote_ws="/tmp/ultimate-updater-update-node-$$-${RANDOM}-${RANDOM}"
trap 'rm -rf -- "$WORK_DIR" "$remote_ws"' EXIT
mkdir -p "$WORK_DIR/bug10/jobs/remote" "$WORK_DIR/bug10/bin" "$remote_ws" "$WORK_DIR/bug10/remote-node/jobs"

cat > "$WORK_DIR/bug10/cluster-target.sh" <<'EOF'
cluster_target_node_host_verified() {
  [[ "$1" == remotenode ]] && printf '10.0.0.2\n'
}
EOF

unit10=ultimate-updater-update-node-remotenode-e2e
op10=uu-op-20260818T000000Z-e2e1

cat > "$WORK_DIR/bug10/status.json" <<JSON
{
  "schema_version": 1,
  "generated_at": "2026-08-18T00:00:00Z",
  "targets": [
    {
      "id": "host:remotenode",
      "type": "host",
      "node": "remotenode",
      "name": "remotenode",
      "check_status": "ok",
      "os": "Debian",
      "reboot_required": false,
      "reachable": true,
      "updates": {"available": 0},
      "package_data_invalidated": true,
      "package_mutation_in_progress": true,
      "package_mutation_generation": 1,
      "package_mutation_operation_id": "$op10",
      "last_update": null
    }
  ]
}
JSON

cat > "$WORK_DIR/bug10/jobs/remote/$unit10.ref" <<EOF
schema_version=1
unit=$unit10
target=node-remotenode
owner_node=remotenode
owner_host=10.0.0.2
port=22
workspace=$remote_ws
registered_at=2026-08-18T00:00:00Z
status_refresh=pending
EOF

cat > "$WORK_DIR/bug10/remote-node/jobs/$unit10.state" <<EOF
schema_version=1
unit=$unit10
target=host
state=skipped
started_at=2026-08-18T00:00:00Z
finished_at=2026-08-18T00:01:00Z
exit_code=10
type=update
message=Update skipped; no package mutation was required.
source=
EOF

cat > "$remote_ws/status.json" <<JSON
{
  "schema_version": 1,
  "generated_at": "2026-08-18T00:01:00Z",
  "targets": [
    {
      "id": "host:remotenode",
      "type": "host",
      "node": "remotenode",
      "name": "remotenode",
      "check_status": "ok",
      "os": "Debian",
      "reboot_required": false,
      "reachable": true,
      "updates": {"available": 0},
      "package_checked_at": "2026-08-18T00:01:00Z",
      "last_checked": "2026-08-18T00:01:00Z",
      "package_data_invalidated": false,
      "package_mutation_in_progress": false,
      "package_mutation_generation": 0,
      "package_mutation_operation_id": "$op10",
      "last_update": {
        "status": "skipped",
        "pending_before": 0,
        "exit_code": 10,
        "timestamp": "2026-08-18T00:01:00Z"
      }
    }
  ]
}
JSON

cat > "$WORK_DIR/bug10/bin/ssh" <<'EOF'
#!/usr/bin/env bash
cmd="${!#}"
bash -c "$cmd"
EOF
cat > "$WORK_DIR/bug10/bin/scp" <<'EOF'
#!/usr/bin/env bash
src="${@: -2:1}"
dst="${@: -1:1}"
src="${src#*:}"
cp -- "$src" "$dst"
EOF
chmod +x "$WORK_DIR/bug10/bin/ssh" "$WORK_DIR/bug10/bin/scp"

PATH="$WORK_DIR/bug10/bin:$PATH" \
  UU_CHECK_CLI="$ROOT_DIR/ultimate-updater" \
  UU_JOB_STATE_DIR="$WORK_DIR/bug10/jobs" \
  UU_REMOTE_JOB_STATE_DIR="$WORK_DIR/bug10/remote-node/jobs" \
  UU_CLUSTER_TARGET_SCRIPT="$WORK_DIR/bug10/cluster-target.sh" \
  UU_STATUS_MODEL_SCRIPT="$ROOT_DIR/status-model.sh" \
  UU_STATUS_MODEL_FILE="$WORK_DIR/bug10/status.json" \
  STATUS_MODEL_FILE="$WORK_DIR/bug10/status.json" \
  UU_LOCAL_FILES="$WORK_DIR/bug10" \
  "$ROOT_DIR/job-runner.sh" reconcile-remote "$unit10" >/dev/null

grep -Fxq 'status_refresh=done' "$WORK_DIR/bug10/jobs/remote/$unit10.ref"
[[ ! -d "$remote_ws" ]]
python3 - "$WORK_DIR/bug10/status.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
by_id = {t["id"]: t for t in data["targets"]}
host = by_id["host:remotenode"]
assert host.get("package_mutation_in_progress") is False, host
assert host.get("package_data_invalidated") is False, host
assert host.get("last_update") is not None, host
assert host["last_update"].get("exit_code") == 10, host["last_update"]
PY

echo 'beta session bugfix regression tests: PASS'
