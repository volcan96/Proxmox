#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/uu-force-all-test.XXXXXX")"
trap 'rm -rf -- "$WORK_DIR"' EXIT

# 1. external_selection_allows respects EXCLUDE normally and bypasses when UU_FORCE_ALL=true
cat > "$WORK_DIR/update.conf" <<'EOF'
EXCLUDE_UPDATE_CHECK="ext-box"
EXCLUDE="ext-box"
ONLY_UPDATE_CHECK=""
ONLY=""
USE_INTERNAL_TARGET_SELECTION="false"
EOF

bash -c '
  set -euo pipefail
  export EXTERNAL_SELECTION_CONFIG_FILE="$1/update.conf"
  source "$2/external-selection.sh"
  if external_selection_allows check ext-box; then
    echo "expected ext-box to be excluded from check by default" >&2
    exit 1
  fi
  if external_selection_allows update ext-box; then
    echo "expected ext-box to be excluded from update by default" >&2
    exit 1
  fi
  UU_FORCE_ALL=true external_selection_allows check ext-box
  UU_FORCE_ALL=true external_selection_allows update ext-box
  if UU_FORCE_ALL=true external_selection_allows bogus ext-box; then
    echo "expected invalid mode to fail even with UU_FORCE_ALL=true" >&2
    exit 1
  fi
' _ "$WORK_DIR" "$ROOT_DIR"

# 2. APPLY_FORCE_ALL_OVERRIDE in check-updates.sh clears filters and keeps stopped opt-in
sed -n '/^APPLY_FORCE_ALL_OVERRIDE () {/,/^}/p' "$ROOT_DIR/check-updates.sh" > "$WORK_DIR/check-override.sh"
[[ -s "$WORK_DIR/check-override.sh" ]]
bash -c '
  set -euo pipefail
  source "$1"
  EXCLUDED="106 777"
  ONLY="100"
  USE_INTERNAL_TARGET_SELECTION=true
  WITH_HOST=false
  WITH_LXC=false
  WITH_VM=false
  STOPPED=false
  STOPPED_VM=false
  PAUSED_VM=false
  UU_FORCE_ALL=true
  UU_FORCE_INCLUDE_STOPPED=false
  TAG_OUTPUT=true
  out=$(APPLY_FORCE_ALL_OVERRIDE)
  [[ "$out" == *"Force check active: bypassing include/exclude filters"* ]]
  APPLY_FORCE_ALL_OVERRIDE >/dev/null
  [[ -z "$EXCLUDED" && -z "$ONLY" ]]
  [[ "$USE_INTERNAL_TARGET_SELECTION" == false ]]
  [[ "$WITH_HOST" == true && "$WITH_LXC" == true && "$WITH_VM" == true ]]
  [[ "$STOPPED" == false && "$STOPPED_VM" == false && "$PAUSED_VM" == false ]]

  UU_FORCE_INCLUDE_STOPPED=true
  UU_FORCE_BANNER_SHOWN=false
  out2=$(APPLY_FORCE_ALL_OVERRIDE)
  [[ "$out2" == *"including stopped/paused guests"* ]]
  APPLY_FORCE_ALL_OVERRIDE >/dev/null
  [[ "$STOPPED" == true && "$STOPPED_VM" == true && "$PAUSED_VM" == true ]]
' _ "$WORK_DIR/check-override.sh"

# 3. APPLY_FORCE_ALL_OVERRIDE in update.sh clears filters and keeps stopped opt-in
sed -n '/^APPLY_FORCE_ALL_OVERRIDE () {/,/^}/p' "$ROOT_DIR/update.sh" > "$WORK_DIR/update-override.sh"
[[ -s "$WORK_DIR/update-override.sh" ]]
bash -c '
  set -euo pipefail
  source "$1"
  EXCLUDED="777"
  ONLY="100"
  USE_INTERNAL_TARGET_SELECTION=true
  WITH_HOST=false
  WITH_LXC=false
  WITH_VM=false
  STOPPED_CONTAINER=false
  STOPPED_VM=false
  UU_FORCE_ALL=true
  UU_FORCE_INCLUDE_STOPPED=false
  out=$(APPLY_FORCE_ALL_OVERRIDE)
  [[ "$out" == *"Force update active: bypassing include/exclude filters"* ]]
  APPLY_FORCE_ALL_OVERRIDE >/dev/null
  [[ -z "$EXCLUDED" && -z "$ONLY" && "$USE_INTERNAL_TARGET_SELECTION" == false ]]
  [[ "$WITH_HOST" == true && "$WITH_LXC" == true && "$WITH_VM" == true ]]
  [[ "$STOPPED_CONTAINER" == false && "$STOPPED_VM" == false ]]

  UU_FORCE_INCLUDE_STOPPED=true
  UU_FORCE_BANNER_SHOWN=false
  APPLY_FORCE_ALL_OVERRIDE >/dev/null
  [[ "$STOPPED_CONTAINER" == true && "$STOPPED_VM" == true ]]
' _ "$WORK_DIR/update-override.sh"

# 4. Remote propagation & job-runner wiring contracts
grep -Fq 'UU_FORCE_ALL=true' "$ROOT_DIR/check-updates.sh"
grep -Fq 'UU_FORCE_INCLUDE_STOPPED=true' "$ROOT_DIR/check-updates.sh"
grep -Fq "remote_update_env+='UU_FORCE_ALL=true '" "$ROOT_DIR/update.sh"
grep -Fq "remote_update_env+='UU_FORCE_INCLUDE_STOPPED=true '" "$ROOT_DIR/update.sh"
grep -Fq -- '--setenv=UU_FORCE_ALL=true' "$ROOT_DIR/job-runner.sh"
grep -Fq -- '--setenv=UU_FORCE_INCLUDE_STOPPED=true' "$ROOT_DIR/job-runner.sh"
grep -Fq -- '--setenv=UU_STALE_MAX_AGE_HOURS=' "$ROOT_DIR/job-runner.sh"
grep -Fq 'check-stale --max-age-hours' "$ROOT_DIR/job-runner.sh"

# 5. ultimate-updater list_stale_targets accurately selects stale, failed, skipped, and optional stopped targets
python3 - "$WORK_DIR/status.json" <<'PY'
import json, sys, time
from datetime import datetime, timezone

now = time.time()
iso = lambda dt: datetime.fromtimestamp(dt, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
payload = {
    "schema_version": 2,
    "generated_at": iso(now),
    "targets": [
        {"id": "host:pve1", "type": "host", "node": "pve1", "check_status": "ok", "package_checked_at": iso(now - 300)},
        {"id": "guest:777", "type": "lxc", "name": "docker-immich", "check_status": "updates_available", "package_checked_at": iso(now - 5 * 86400)},
        {"id": "guest:106", "type": "lxc", "name": "docker-flacarr", "check_status": "error", "package_checked_at": iso(now - 300)},
        {"id": "guest:222", "type": "lxc", "name": "cdb", "check_status": "skipped", "package_checked_at": iso(now - 300)},
        {"id": "guest:300", "type": "vm", "name": "stopped-vm", "check_status": "stopped", "package_checked_at": iso(now - 10 * 86400)},
        {"id": "external:backup-box", "type": "external", "name": "backup-box", "check_status": "not_checked", "package_checked_at": None},
    ],
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(payload, fh)
PY

sed -n '/^list_stale_targets() {/,/^}/p' "$ROOT_DIR/ultimate-updater" > "$WORK_DIR/list-stale.sh"
[[ -s "$WORK_DIR/list-stale.sh" ]]
stale_default=$(bash -c 'source "$1"; list_stale_targets "$2" 24 false' _ "$WORK_DIR/list-stale.sh" "$WORK_DIR/status.json")
grep -Fq 'lxc|777|777 docker-immich|age=' <<<"$stale_default"
grep -Fq 'lxc|106|106 docker-flacarr|status=error' <<<"$stale_default"
grep -Fq 'lxc|222|222 cdb|status=skipped' <<<"$stale_default"
grep -Fq 'external|backup-box|backup-box|status=not_checked' <<<"$stale_default"
if grep -Fq 'pve1' <<<"$stale_default"; then
  echo "fresh host pve1 should not be listed as stale" >&2
  exit 1
fi
if grep -Fq '300' <<<"$stale_default"; then
  echo "stopped VM 300 should not be listed unless include_stopped=true" >&2
  exit 1
fi
stale_with_stopped=$(bash -c 'source "$1"; list_stale_targets "$2" 24 true' _ "$WORK_DIR/list-stale.sh" "$WORK_DIR/status.json")
grep -Fq 'vm|300|300 stopped-vm|status=stopped' <<<"$stale_with_stopped"

# 6. CLI validation for check-stale invalid max-age-hours
if UU_LOCAL_FILES="$WORK_DIR" bash "$ROOT_DIR/ultimate-updater" check-stale --max-age-hours 0 >/dev/null 2>&1; then
  echo "expected check-stale --max-age-hours 0 to fail" >&2
  exit 1
fi
if UU_LOCAL_FILES="$WORK_DIR" bash "$ROOT_DIR/ultimate-updater" check-stale --max-age-hours nope >/dev/null 2>&1; then
  echo "expected check-stale --max-age-hours nope to fail" >&2
  exit 1
fi

# 7. welcome-screen.sh shows refresh tip only when stale targets lag behind recent checks
cat > "$WORK_DIR/update.sh" <<'EOF'
VERSION="5.2"
EOF
cat > "$WORK_DIR/update.conf" <<'EOF'
USED_BRANCH="master"
CHECK_WITH_HOST="true"
CHECK_WITH_LXC="true"
CHECK_WITH_VM="true"
CHECK_RUNNING_CONTAINER="true"
CHECK_STOPPED_CONTAINER="true"
EXCLUDE_UPDATE_CHECK="777"
ONLY_UPDATE_CHECK=""
USE_INTERNAL_TARGET_SELECTION="false"
EOF
cp "$ROOT_DIR/tag-filter.sh" "$WORK_DIR/tag-filter.sh"
cp "$ROOT_DIR/target-selection.sh" "$WORK_DIR/target-selection.sh"
cp "$ROOT_DIR/status-model.sh" "$WORK_DIR/status-model.sh"

welcome_stale=$(LOCAL_FILES="$WORK_DIR" VERSION_CACHE_FILE="$WORK_DIR/no-cache" bash "$ROOT_DIR/welcome-screen.sh")
grep -Fq 'most recent' <<<"$welcome_stale"
grep -Fq "ultimate-updater check --force-all" <<<"$welcome_stale"

# Fresh status should NOT emit the stale refresh tip
python3 - "$WORK_DIR/status.json" <<'PY'
import json, sys, time
from datetime import datetime, timezone
now = time.time()
iso = lambda dt: datetime.fromtimestamp(dt, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
payload = {
    "schema_version": 2,
    "generated_at": iso(now),
    "targets": [
        {"id": "host:pve1", "type": "host", "node": "pve1", "check_status": "ok", "package_checked_at": iso(now - 120)},
        {"id": "guest:777", "type": "lxc", "name": "docker-immich", "check_status": "ok", "package_checked_at": iso(now - 60)},
    ],
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(payload, fh)
PY
welcome_fresh=$(LOCAL_FILES="$WORK_DIR" VERSION_CACHE_FILE="$WORK_DIR/no-cache" bash "$ROOT_DIR/welcome-screen.sh")
if grep -Fq "ultimate-updater check --force-all" <<<"$welcome_fresh"; then
  echo "welcome-screen.sh should not emit stale tip when all targets are fresh" >&2
  exit 1
fi

printf '%s\n' 'force-all & stale refresh tests: PASS'
