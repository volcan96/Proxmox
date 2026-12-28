#!/usr/bin/env bash
# After a successful External update the target's package data must not stay
# invalidated until the next scheduled check.  refresh_after_update re-captures
# the post-mutation generation from the live status file and runs one check,
# which clears the flag through the ordinary local-generation rule.  A failed
# refresh leaves the flag set and never changes the update result.
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

# Extract refresh_after_update and check_target from external-apt.sh without
# running its main entry point or loading SSH/inventory dependencies.
awk '/^refresh_after_update\(\) \{/,/^}/' "$ROOT_DIR/external-apt.sh" > "$WORK_DIR/refresh.sh"
awk '/^check_target\(\) \{/,/^}/' "$ROOT_DIR/external-apt.sh" > "$WORK_DIR/check.sh"
grep -q 'refresh_after_update' "$WORK_DIR/refresh.sh"
grep -q 'check_target' "$WORK_DIR/check.sh"
# The success path must call it before the optional reboot.
awk '/^update_target\(\) \{/,/^}/' "$ROOT_DIR/external-apt.sh" |
  awk '/refresh_after_update/{r=NR} /remote_reboot_if_needed/{b=NR} END{exit !(r && b && r < b)}'

run_case() { # run_case <name> <remote_check result or FAIL>
  local dir="$WORK_DIR/$1"
  mkdir -p "$dir"
  printf '{"schema_version":1,"targets":[{"id":"rpi-1","type":"external","node":null,"transport":"ssh","reachable":true,"updater":"apt","check_status":"ok","updates":{"available":4},"normal_updates":3,"security_updates":1,"package_checked_at":"2026-12-28T19:01:51.759034Z","package_mutation_generation":2,"package_mutation_in_progress":false}]}\n' \
    > "$dir/status.json"
  (
    export LOCAL_FILES="$dir" STATUS_MODEL_FILE="$dir/status.json" STATUS_MODEL_RECORD_FILE="$dir/records"
    # shellcheck disable=SC1091
    source "$ROOT_DIR/status-model.sh"
    # shellcheck disable=SC1091
    source "$WORK_DIR/check.sh"
    # shellcheck disable=SC1091
    source "$WORK_DIR/refresh.sh"
    export EXTERNAL_TARGET=rpi-1
    CLASSIFY_SSH_EXIT() { printf 'REMOTE_COMMAND_FAILED'; }
    record_check_error() { printf 'UNEXPECTED_RECORD_CHECK_ERROR\n' >&2; return 99; }
    if [[ "$2" == FAIL ]]; then
      remote_check() {
        [[ "${UU_APT_COUNT_SKIP_REFRESH:-false}" == true ]] || { printf 'MISSING_SKIP_REFRESH\n' >&2; return 98; }
        printf 'connection refused'
        return 1
      }
    else
      remote_check() {
        [[ "${UU_APT_COUNT_SKIP_REFRESH:-false}" == true ]] || { printf 'MISSING_SKIP_REFRESH\n' >&2; return 98; }
        printf '%s\n' "$REMOTE_RESULT"
      }
    fi
    export REMOTE_RESULT="$2"
    # Capture before the update (stale generation), then mutate.
    STATUS_MODEL_CAPTURE_TARGET_GENERATION rpi-1
    op=$(STATUS_MODEL_NEW_OPERATION_ID)
    STATUS_MODEL_INVALIDATE_PACKAGE_DATA rpi-1 external "" "$op"
    STATUS_MODEL_COMPLETE_PACKAGE_MUTATION rpi-1 external "" "$op"
    refresh_after_update
  ) > "$dir/output" 2>&1 || { cat "$dir/output" >&2; return 1; }
}

field() {
  python3 - "$WORK_DIR/$1/status.json" "$2" <<'PY'
import json
import sys

print(json.dumps(json.load(open(sys.argv[1], encoding="utf-8"))["targets"][0].get(sys.argv[2])))
PY
}

# 1. A successful refresh clears the flag and stores the post-update counts.
run_case ok 'UU_RESULT|ok|Debian GNU/Linux 13 (trixie)|13|0|false|apt|||0|0|true|'
test "$(field ok package_data_invalidated)" = false
test "$(field ok updates)" = '{"available": 0}'
test "$(field ok security_updates)" = 0
test "$(field ok package_checked_at)" != '"2026-12-28T19:01:51.759034Z"'

# 2. A failed refresh keeps the flag, preserves existing status, and reports without failing.
run_case fail FAIL
test "$(field fail package_data_invalidated)" = true
test "$(field fail check_status)" = '"ok"'
test "$(field fail reachable)" = true
test "$(field fail updates)" = '{"available": 4}'
grep -Fq 'post-update package refresh failed' "$WORK_DIR/fail/output"
if grep -Fq 'UNEXPECTED_RECORD_CHECK_ERROR' "$WORK_DIR/fail/output"; then exit 1; fi

printf '%s\n' 'external post-update refresh: PASS'
