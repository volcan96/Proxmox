#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

extract_fn() {
  local source_file="$1" header="$2" out="$3"
  awk -v h="$header" '
    index($0, h) == 1 { copy=1 }
    copy { print }
    copy && $0 == "}" { exit }
  ' "$source_file" > "$out"
  [[ -s "$out" ]] || { echo "Failed to extract $header from $source_file" >&2; exit 1; }
}

extract_fn "$ROOT_DIR/update.sh" 'UPDATE_CHECK () {' "$WORK_DIR/update_check.sh"
extract_fn "$ROOT_DIR/update.sh" 'CAPTURE_POST_UPDATE_STATUS() {' "$WORK_DIR/capture.sh"

# (a) Succeeded update + failing post-check yields completed_with_warnings (rc=10)
#     with POST_CHECK_UNVERIFIED and NEVER sets UPDATE_FAILURE=true.
(
  LOCAL_FILES="$WORK_DIR/case-a"
  TEMP_STATE_DIR="$LOCAL_FILES/temp"
  mkdir -p "$TEMP_STATE_DIR"
  : > "$LOCAL_FILES/status-model.sh"
  cat > "$LOCAL_FILES/check-updates.sh" <<'EOF'
#!/usr/bin/env bash
printf 'CHECK_CALL:%s|timeout=%s|delay=%s\n' "$*" "${UU_GUEST_PREFLIGHT_TIMEOUT:-}" "${UU_PROBE_RETRY_DELAY:-}" >> "$UU_TEST_LOG"
exit 1
EOF
  chmod 750 "$LOCAL_FILES/check-updates.sh"

  export UU_TEST_LOG="$WORK_DIR/case-a.log"
  : > "$UU_TEST_LOG"

  export CHECK_SCRIPT="$LOCAL_FILES/check-updates.sh" WELCOME_SCREEN=true CHOST=false CCONTAINER=true CVM=false CONTAINER=777 WILL_STOP=false
  export UPDATE_FAILURE=false UPDATE_WARNING=false UPDATE_WARNING_REAL=false UPDATE_WARNING_RC=10 UU_POST_CHECK_RETRY_DELAY=0

  sleep() { printf 'SLEEP:%s\n' "$1" >> "$UU_TEST_LOG"; }
  RECORD_UPDATE_RESULT() {
    printf 'RECORD:%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "${7:-}" "${8:-}" >> "$UU_TEST_LOG"
    return 0
  }
  MARK_PACKAGE_DATA_MUTATION_COMPLETE() {
    printf 'MUTATION_DONE:%s|%s\n' "$1" "$2" >> "$UU_TEST_LOG"
    return 0
  }

  # shellcheck disable=SC1091 # extracted above
  source "$WORK_DIR/update_check.sh"
  # shellcheck disable=SC1091 # extracted above
  source "$WORK_DIR/capture.sh"

  UPDATE_CHECK >"$WORK_DIR/case-a.out" 2>&1
  # Follow-up CAPTURE_POST_UPDATE_STATUS must be deduplicated (no extra check)
  CAPTURE_POST_UPDATE_STATUS 777 ccontainer

  [[ "$UPDATE_FAILURE" == false ]] || { echo "UPDATE_FAILURE was wrongly set to true" >&2; exit 1; }
  [[ "$UPDATE_WARNING" == true && "$UPDATE_WARNING_REAL" == true ]] || { echo "UPDATE_WARNING flags not set" >&2; exit 1; }
  grep -Fq 'RECORD:777|completed_with_warnings|10|POST_CHECK_UNVERIFIED|' "$UU_TEST_LOG"
  grep -Fq 'timeout=15' "$UU_TEST_LOG"
  grep -Fq 'SLEEP:0' "$UU_TEST_LOG"
  grep -Fq 'MUTATION_DONE:777|lxc' "$UU_TEST_LOG"
  # 2 calls total (1 initial + 1 retry inside UPDATE_CHECK), 0 additional calls from CAPTURE_POST_UPDATE_STATUS
  call_count=$(grep -Fc 'CHECK_CALL:' "$UU_TEST_LOG")
  [[ "$call_count" -eq 2 ]] || { echo "Expected 2 check calls (initial + 1 retry), got $call_count" >&2; exit 1; }
  grep -Fq 'package counts will refresh on next check' "$WORK_DIR/case-a.out"
)

# (b) Healthy post-check runs check-updates.sh AT MOST ONCE across UPDATE_CHECK + CAPTURE_POST_UPDATE_STATUS
(
  LOCAL_FILES="$WORK_DIR/case-b"
  TEMP_STATE_DIR="$LOCAL_FILES/temp"
  mkdir -p "$TEMP_STATE_DIR"
  : > "$LOCAL_FILES/status-model.sh"
  cat > "$LOCAL_FILES/check-updates.sh" <<'EOF'
#!/usr/bin/env bash
printf 'CHECK_CALL:%s\n' "$*" >> "$UU_TEST_LOG"
exit 0
EOF
  chmod 750 "$LOCAL_FILES/check-updates.sh"

  export UU_TEST_LOG="$WORK_DIR/case-b.log"
  : > "$UU_TEST_LOG"

  export CHECK_SCRIPT="$LOCAL_FILES/check-updates.sh" WELCOME_SCREEN=true CHOST=false CCONTAINER=true CVM=false CONTAINER=105 WILL_STOP=false
  export UPDATE_FAILURE=false UPDATE_WARNING=false UPDATE_WARNING_REAL=false

  RECORD_UPDATE_RESULT() {
    printf 'RECORD:%s|%s|%s\n' "$1" "$2" "$3" >> "$UU_TEST_LOG"
    return 0
  }
  STATUS_MODEL_VALIDATE_TARGET_FILE() { return 0; }

  # shellcheck disable=SC1091 # extracted above
  source "$WORK_DIR/update_check.sh"
  # shellcheck disable=SC1091 # extracted above
  source "$WORK_DIR/capture.sh"

  UPDATE_CHECK >/dev/null 2>&1
  CAPTURE_POST_UPDATE_STATUS 105 ccontainer

  call_count=$(grep -Fc 'CHECK_CALL:' "$UU_TEST_LOG")
  [[ "$call_count" -eq 1 ]] || { echo "Expected exactly 1 check-updates.sh call, got $call_count" >&2; exit 1; }
  grep -Fq 'RECORD:105|success|0' "$UU_TEST_LOG"
  grep -Fxq '0' "$TEMP_STATE_DIR/post-update-status.rc"
)

echo 'post-update decouple & deduplication tests: PASS'
