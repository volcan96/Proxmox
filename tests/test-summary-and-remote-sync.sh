#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

# 1) exit/error.sh must have grammatical, actionable copy.
error_hook_out=$(bash "$ROOT_DIR/exit/error.sh")
if grep -Fqi 'There are an error' <<<"$error_hook_out"; then
  echo "exit/error.sh still contains ungrammatical copy: $error_hook_out" >&2
  exit 1
fi
grep -Fqi 'errors during the update' <<<"$error_hook_out"

# 2) CLEAN_LOGFILE must preserve a real first line (not silently drop line 1),
#    while still stripping a blank or pure ANSI-clear first line.
(
  set -euo pipefail
  export RICM=false
  TEMP_STATE_DIR="$WORK_DIR/log-state"
  LOCAL_FILES="$WORK_DIR/log-files"
  mkdir -p "$TEMP_STATE_DIR" "$LOCAL_FILES"
  # shellcheck disable=SC1090
  source <(sed -n '/^# Logging$/,/^# Error handling$/ { /^# Error handling$/d; p; }' "$ROOT_DIR/update.sh")

  LOG_FILE="$WORK_DIR/real-first-line.log"
  printf '\033[31mIMPORTANT_FIRST_LINE\033[0m\nSECOND_LINE\n' > "$LOG_FILE"
  chmod 640 "$LOG_FILE"
  CLEAN_LOGFILE
  grep -Fxq 'IMPORTANT_FIRST_LINE' "$LOG_FILE" || {
    echo "CLEAN_LOGFILE dropped a real first line:" >&2
    cat "$LOG_FILE" >&2
    exit 1
  }
  grep -Fxq 'SECOND_LINE' "$LOG_FILE"
  ! grep -q $'\033' "$LOG_FILE"

  LOG_FILE="$WORK_DIR/blank-first-line.log"
  printf '\033[2J\033[H\nREAL_SECOND_LINE\n' > "$LOG_FILE"
  chmod 640 "$LOG_FILE"
  CLEAN_LOGFILE
  [[ "$(head -n 1 "$LOG_FILE")" == 'REAL_SECOND_LINE' ]] || {
    echo "CLEAN_LOGFILE did not drop ANSI-clear first line:" >&2
    cat "$LOG_FILE" >&2
    exit 1
  }
)

# 3) Consolidated summary in global-update.sh must render ONCE AFTER external
#    Linux targets complete, include both Proxmox + external targets, and
#    preserve 0 / 10 / 1 exit semantics.
mkdir -p "$WORK_DIR/global"
cat > "$WORK_DIR/global/update.conf" <<'CONF'
ONLY=""
EXCLUDE="skipped-ext"
EXIT_ON_ERROR="false"
CONF
cat > "$WORK_DIR/global/targets.conf" <<'CONF'
[ext-ok]
host=192.0.2.10
transport=ssh
user=root
[skipped-ext]
host=192.0.2.11
transport=ssh
user=root
CONF
cat > "$WORK_DIR/global/target-inventory.sh" <<'SH'
#!/usr/bin/env bash
declare -a TARGET_NAMES=()
declare -A TARGET_TRANSPORT=()
TARGET_INVENTORY_VALIDATE() {
  TARGET_NAMES=(ext-ok skipped-ext)
  TARGET_TRANSPORT[ext-ok]=ssh
  TARGET_TRANSPORT[skipped-ext]=ssh
}
SH
cat > "$WORK_DIR/global/update.sh" <<SH
#!/usr/bin/env bash
source "$ROOT_DIR/run-summary.sh"
[[ "\${UU_DEFER_RUN_SUMMARY:-false}" == true ]] || { echo "UU_DEFER_RUN_SUMMARY was not set" >&2; exit 9; }
printf 'CORE_STEP_DONE\\n'
UU_RUN_SUMMARY_RECORD pve1 108 ubuntu-gui "\${CORE_SUMMARY_STATUS:-updated}" "\${CORE_SUMMARY_CODE:-}" "\${CORE_SUMMARY_HINT:-}"
exit "\${CORE_EXIT_RC:-0}"
SH
cat > "$WORK_DIR/global/external-apt.sh" <<'SH'
#!/usr/bin/env bash
printf 'EXTERNAL_STEP_DONE %s\n' "$1"
exit "${EXT_EXIT_RC:-0}"
SH
chmod +x "$WORK_DIR/global"/{target-inventory.sh,update.sh,external-apt.sh}

run_global_summary() {
  UU_LOCAL_FILES="$WORK_DIR/global" \
    UU_UPDATE_SCRIPT="$WORK_DIR/global/update.sh" \
    UU_INVENTORY_SCRIPT="$WORK_DIR/global/target-inventory.sh" \
    UU_EXTERNAL_SCRIPT="$WORK_DIR/global/external-apt.sh" \
    UU_RUN_SUMMARY_SCRIPT="$ROOT_DIR/run-summary.sh" \
    "$ROOT_DIR/global-update.sh"
}

# 3a) Clean success (rc=0), summary printed ONCE and strictly after EXTERNAL_STEP_DONE
out_ok=$(run_global_summary)
[[ "$(grep -c '=== Update Run Summary ===' <<<"$out_ok")" -eq 1 ]] || {
  echo "expected summary once, got:" >&2
  printf '%s\n' "$out_ok" >&2
  exit 1
}
ext_line=$(grep -n 'EXTERNAL_STEP_DONE ext-ok' <<<"$out_ok" | cut -d: -f1)
sum_line=$(grep -n '=== Update Run Summary ===' <<<"$out_ok" | cut -d: -f1)
(( sum_line > ext_line )) || {
  echo "summary appeared before external targets finished:" >&2
  printf '%s\n' "$out_ok" >&2
  exit 1
}
grep -Fq '[pve1] 108 (ubuntu-gui) — updated' <<<"$out_ok"
grep -Fq '[external] ext-ok — updated' <<<"$out_ok"
grep -Fq '[external] skipped-ext — skipped_filter [FILTERED]' <<<"$out_ok"

# 3b) Real warning from core update yields exit 10 even if external target updated
set +e
out_warn=$(CORE_SUMMARY_STATUS=warning CORE_SUMMARY_CODE=CLOCK_SKEW_RECOVERED CORE_EXIT_RC=10 run_global_summary)
warn_rc=$?
set -e
[[ "$warn_rc" -eq 10 ]] || {
  echo "expected exit 10 on warning summary, got $warn_rc" >&2
  exit 1
}
grep -Fq 'Warnings: 1' <<<"$out_warn"
grep -Fq '[CLOCK_SKEW_RECOVERED]' <<<"$out_warn"

# 3c) Failure yields non-zero exit code and shows failure in summary
set +e
out_fail=$(EXT_EXIT_RC=1 run_global_summary 2>&1)
fail_rc=$?
set -e
[[ "$fail_rc" -eq 1 ]] || {
  echo "expected exit 1 on failure, got $fail_rc" >&2
  exit 1
}
grep -Fq 'Failed: 1' <<<"$out_fail"
grep -Fq '[EXTERNAL_UPDATE_FAILED]' <<<"$out_fail"

# 4) UPDATE_HOST uses single multiplexed tar-over-SSH staging and aborts node
#    cleanly with actionable error & summary entry if sync fails.
awk '/^MARK_PACKAGE_DATA_INVALIDATED\(\) \{/{copy=1} /^CLEAR_PACKAGE_MUTATION_RESERVATIONS\(\) \{/{if(copy) exit} copy' \
  "$ROOT_DIR/update.sh" > "$WORK_DIR/update-host-funcs.sh"
awk '/^UPDATE_HOST \(\) \{/{copy=1} copy{print} copy && /^}/ {exit}' \
  "$ROOT_DIR/update.sh" >> "$WORK_DIR/update-host-funcs.sh"

(
  set -euo pipefail
  export LOCAL_FILES="$WORK_DIR/sync-local"
  export STATUS_MODEL_FILE="$WORK_DIR/sync-status.json"
  export UU_RUN_SUMMARY_FILE="$WORK_DIR/sync-summary.tsv"
  mkdir -p "$LOCAL_FILES/VMs" "$WORK_DIR/sync-extracted"
  printf 'PRODUCT_VERSION="5.2"\n' > "$LOCAL_FILES/product-metadata.sh"
  printf 'DEBUG="false"\n' > "$LOCAL_FILES/update.conf"
  printf 'sample-vm\n' > "$LOCAL_FILES/VMs/101"
  cat > "$STATUS_MODEL_FILE" <<'JSON'
{"schema_version":1,"targets":[
 {"id":"host:node2","type":"host","node":"node2","reachable":true,"check_status":"ok","updates":{"available":0},"last_check":"2026-01-01T00:00:00Z","package_checked_at":"2026-01-01T00:00:00Z","package_data_invalidated":false,"package_mutation_in_progress":false}
]}
JSON

  # shellcheck source=/dev/null
  source "$ROOT_DIR/status-model.sh"
  # shellcheck source=/dev/null
  source "$ROOT_DIR/run-summary.sh"
  # shellcheck source=/dev/null
  source "$WORK_DIR/update-host-funcs.sh"

  # shellcheck disable=SC2034 # consumed by sourced MARK_PACKAGE_DATA_INVALIDATED/COMPLETE
  declare -A PACKAGE_MUTATION_KEYS=()
  # shellcheck disable=SC2034 # consumed by sourced MARK_PACKAGE_DATA_INVALIDATED/COMPLETE
  declare -A PACKAGE_MUTATION_OPERATIONS=()
  # shellcheck disable=SC2034 # consumed by sourced MARK_PACKAGE_DATA_INVALIDATED/COMPLETE
  declare -a PACKAGE_MUTATION_TARGETS=()
  export UPDATE_FAILURE=false
  export SSH_PORT=22
  export WELCOME_SCREEN=false
  export UPDATE_WARNING_RC=10
  export SCRIPT_DIR="$ROOT_DIR"
  export REMOTE_UPDATE_STATUS=""
  export USE_INTERNAL_TARGET_SELECTION=false
  export HOST_NODE=node2
  export RD="" CL=""
  SCP_CALLS="$WORK_DIR/scp.calls"
  SSH_CALLS="$WORK_DIR/ssh.calls"
  : > "$SCP_CALLS"
  : > "$SSH_CALLS"

  hostname() { printf 'node1\n'; }
  REQUIRE_PACKAGE_DATA_INVALIDATION() { return 0; }
  EFFECTIVE_HEADLESS() { return 0; }
  scp() { printf '%s\n' "$*" >> "$SCP_CALLS"; return 0; }

  # 4a) Successful multiplexed tar-over-SSH sync: 0 scp calls, tar stream verified
  ssh() {
    printf '%s\n' "$*" >> "$SSH_CALLS"
    if [[ "$*" == *"tar -xzf - -C"* ]]; then
      tar -xzf - -C "$WORK_DIR/sync-extracted"
      return 0
    fi
    return 0
  }
  UPDATE_HOST 10.9.9.2
  [[ ! -s "$SCP_CALLS" ]] || {
    echo "UPDATE_HOST still invoked sequential scp:" >&2
    cat "$SCP_CALLS" >&2
    exit 1
  }
  [[ -f "$WORK_DIR/sync-extracted/product-metadata.sh" ]]
  [[ -f "$WORK_DIR/sync-extracted/update.conf" ]]
  [[ -f "$WORK_DIR/sync-extracted/VMs/101" ]]

  # 4b) Failed remote sync must abort before bash -s, emit clear error, set
  #     UPDATE_FAILURE=true, record REMOTE_SYNC_FAILED, and release reservation.
  : > "$SSH_CALLS"
  : > "$UU_RUN_SUMMARY_FILE"
  UPDATE_FAILURE=false
  ssh() {
    printf '%s\n' "$*" >> "$SSH_CALLS"
    if [[ "$*" == *"tar -xzf - -C"* ]]; then
      printf 'tar: /etc/ultimate-updater: No space left on device\n' >&2
      return 2
    fi
    return 0
  }
  SYNC_ERR_OUT="$WORK_DIR/sync-fail.out"
  set +e
  UPDATE_HOST 10.9.9.2 >"$SYNC_ERR_OUT" 2>&1
  sync_fail_rc=$?
  set -e
  [[ "$sync_fail_rc" -eq 2 ]] || { echo "expected sync failure rc=2, got $sync_fail_rc" >&2; exit 1; }
  [[ "$UPDATE_FAILURE" == true ]] || { echo "expected UPDATE_FAILURE=true on sync failure" >&2; exit 1; }
  grep -Fq 'Failed to sync updater scripts to node2 (10.9.9.2):' "$SYNC_ERR_OUT"
  grep -Fq 'No space left on device' "$SYNC_ERR_OUT"
  grep -Fq 'REMOTE_SYNC_FAILED' "$UU_RUN_SUMMARY_FILE"
  if grep -Fq 'bash -s' "$SSH_CALLS"; then
    echo "UPDATE_HOST proceeded to run bash -s after sync failure!" >&2
    exit 1
  fi
  python3 - "$STATUS_MODEL_FILE" <<'PY'
import json
import sys

payload = json.load(open(sys.argv[1], encoding="utf-8"))
rec = next(item for item in payload["targets"] if item["id"] == "host:node2")
assert rec["package_mutation_in_progress"] is False, rec
PY
)

echo 'End-of-run summary, CLEAN_LOGFILE safety, and multiplexed remote sync tests: PASS'
