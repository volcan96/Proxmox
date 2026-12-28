#!/usr/bin/env bash
# A guest on another node keeps package_data_invalidated=true on the
# controller forever when the controller's reservation is gone (no active
# mutation, no matching operation ID) but an old package_checked_at remains.
# Every later check from the controller imports the owning node's fresh,
# validated result and was rejected, so the dashboard kept showing package
# counts from before the last update (seen on a 5-node cluster: 9 guests
# stuck with 5-day-old counts).
#
# A remote result may now replace such a record when it is provably newer
# than both the invalidation and the recorded update result.  Reservations
# without a recorded update result, active mutations and observations taken
# before the update result keep the strict rules.
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

import_case() {
  local dir="$WORK_DIR/$1"
  mkdir -p "$dir"
  printf '{"schema_version":1,"targets":[%s]}\n' "$2" > "$dir/status.json"
  printf '{"schema_version":1,"targets":[%s]}\n' "$3" > "$dir/remote.json"
  (
    export LOCAL_FILES="$dir" STATUS_MODEL_FILE="$dir/status.json" STATUS_MODEL_RECORD_FILE="$dir/records" \
      STATUS_MODEL_NODE=ctl
    # shellcheck disable=SC1091
    source "$ROOT_DIR/status-model.sh"
    STATUS_MODEL_INIT
    STATUS_MODEL_IMPORT_FILE "$dir/remote.json"
    STATUS_MODEL_PARTIAL=true STATUS_MODEL_FINISH
  ) > "$dir/output" 2>&1 || { cat "$dir/output" >&2; return 1; }
}

field() {
  python3 - "$WORK_DIR/$1/status.json" "$2" <<'PY'
import json
import sys

record = json.load(open(sys.argv[1], encoding="utf-8"))["targets"][0]
print(json.dumps(record.get(sys.argv[2])))
PY
}

GUEST='"id":"777","type":"lxc","node":"other","transport":"pct","updater":"debian","reachable":true'
# Controller record as found in production: invalidated on Dec 23, the
# reservation completed (no active mutation, no operation ID), the last update
# result recorded at 19:28:52, package counts still from before Dec 23.
STUCK="{$GUEST,\"check_status\":\"ok\",\"updates\":{\"available\":1},\"normal_updates\":0,\"security_updates\":1,\"package_checked_at\":\"2026-12-23T17:53:56.270588Z\",\"package_data_invalidated\":true,\"package_data_invalidated_at\":\"2026-12-23T18:12:04.625703Z\",\"package_mutation_generation\":0,\"package_mutation_in_progress\":false,\"package_mutation_operation_id\":null,\"last_update\":{\"status\":\"skipped\",\"timestamp\":\"2026-12-28T19:28:52Z\",\"exit_code\":10}}"
remote() { # remote <package_checked_at> <extra json fields>
  printf '{%s,"check_status":"ok","updates":{"available":0},"normal_updates":0,"security_updates":0,"reboot_required":false,"package_checked_at":"%s","package_mutation_generation":46,"package_mutation_in_progress":false,"package_mutation_operation_id":"uu-op-20261228T192709624683741-715100-27291","packages":[]%s}' "$GUEST" "$1" "$2"
}
FRESH=2026-12-28T19:28:52.797587Z

# 1. The bug: the owning node's post-update result replaces the stuck record.
import_case clears "$STUCK" "$(remote "$FRESH" ',"package_data_invalidated":false')"
test "$(field clears package_data_invalidated)" = false
test "$(field clears package_checked_at)" = "\"$FRESH\""
test "$(field clears security_updates)" = 0
test "$(field clears updates)" = '{"available": 0}'
test "$(field clears package_data_invalidated_at)" = null
test "$(field clears package_mutation_generation)" = 0

# 2. A stale operation ID from an older, finished reservation does not block it
#    and is cleared once the stale invalidation recovers.
OLD_OP=${STUCK/\"package_mutation_operation_id\":null/\"package_mutation_operation_id\":\"uu-op-20261212T144214212214364-1362670-31783\"}
import_case old-op "$OLD_OP" "$(remote "$FRESH" ',"package_data_invalidated":false')"
test "$(field old-op package_data_invalidated)" = false
test "$(field old-op package_mutation_operation_id)" = null

# 3. An observation taken before the recorded update result is kept out.
import_case before-update "$STUCK" "$(remote 2026-12-28T19:20:00.000000Z ',"package_data_invalidated":false')"
test "$(field before-update package_data_invalidated)" = true
test "$(field before-update security_updates)" = 1

# 4. Without a recorded update result the reservation keeps the strict rule.
NO_RESULT=${STUCK/,\"last_update\":\{\"status\":\"skipped\",\"timestamp\":\"2026-12-28T19:28:52Z\",\"exit_code\":10\}/}
import_case no-result "$NO_RESULT" "$(remote "$FRESH" ',"package_data_invalidated":false')"
test "$(field no-result package_data_invalidated)" = true

# 5. An update result older than the invalidation proves nothing.
OLD_RESULT=${STUCK/2026-12-28T19:28:52Z/2026-12-20T00:00:00Z}
import_case old-result "$OLD_RESULT" "$(remote "$FRESH" ',"package_data_invalidated":false')"
test "$(field old-result package_data_invalidated)" = true

# 6. An active mutation, a remote result taken during a mutation, a remote
#    result that is itself invalidated, or one without provenance stays out.
ACTIVE=${STUCK/\"package_mutation_in_progress\":false/\"package_mutation_in_progress\":true}
import_case active "$ACTIVE" "$(remote "$FRESH" ',"package_data_invalidated":false')"
test "$(field active package_data_invalidated)" = true
import_case during "$STUCK" "$(remote "$FRESH" ',"package_data_invalidated":false' | sed 's/"package_mutation_in_progress":false/"package_mutation_in_progress":true/')"
test "$(field during package_data_invalidated)" = true
import_case remote-invalid "$STUCK" "$(remote "$FRESH" ',"package_data_invalidated":true')"
test "$(field remote-invalid package_data_invalidated)" = true
import_case no-provenance "$STUCK" "$(remote "$FRESH" '')"
test "$(field no-provenance package_data_invalidated)" = true

# 7. Small cross-node clock skew (<=5s) is tolerated when still newer than
#    invalidation, while larger skew (>5s) stays rejected.
import_case small-skew "$STUCK" "$(remote 2026-12-28T19:28:49.500000Z ',"package_data_invalidated":false')"
test "$(field small-skew package_data_invalidated)" = false
import_case large-skew "$STUCK" "$(remote 2026-12-28T19:28:42.000000Z ',"package_data_invalidated":false')"
test "$(field large-skew package_data_invalidated)" = true

# 8. Non-terminal last_update statuses must not trigger finished_reservation_clear.
RUNNING_RESULT=${STUCK/\"status\":\"skipped\"/\"status\":\"running\"}
import_case non-terminal "$RUNNING_RESULT" "$(remote "$FRESH" ',"package_data_invalidated":false')"
test "$(field non-terminal package_data_invalidated)" = true

printf '%s\n' 'stale invalidation clearable by a newer post-update remote result: PASS'
