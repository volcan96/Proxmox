#!/bin/bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

# Extract the production decision functions.  The fixture never sources
# update.sh's command runner and never invokes qm, pct, systemd, or a guest.
awk '/^UPDATE_REBOOT_STATUS_FRESH\(\) \{/{copy=1} copy{print} /^\}\n?$/{if(copy && seen++){exit}} /^AUTO_REBOOT_GUEST\(\) \{/{seen=0}' \
  "$ROOT_DIR/update.sh" > "$WORK_DIR/reboot-functions.sh"
awk '/^QUEUE_AUTO_REBOOT_HOST\(\) \{/{copy=1} copy{print} /^\}\n?$/{if(copy && seen++){exit}} /^EXECUTE_PENDING_HOST_REBOOT\(\) \{/{seen=0}' \
  "$ROOT_DIR/update.sh" >> "$WORK_DIR/reboot-functions.sh"

cat > "$WORK_DIR/harness.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
source "$1"
STATUS_MODEL_FILE="$2/status.json"
UPDATE_RUN_STARTED_AT=2026-10-17T10:00:00Z
REBOOT_IF_NEEDED=true
REBOOT_CALLS="$2/reboots"
HOST_REBOOT_CALLS="$2/host-reboots"
CLEARED_CALLS="$2/cleared"
FAILURE_FILE="$2/reboot-failure"
: > "$REBOOT_CALLS"
: > "$HOST_REBOOT_CALLS"
: > "$CLEARED_CALLS"
RUN_PROXMOX_COMMAND() { printf '%s\n' "$*" >> "$REBOOT_CALLS"; return "${REBOOT_RC:-0}"; }
RUN_HOST_REBOOT_COMMAND() { printf '%s\n' "$*" >> "$HOST_REBOOT_CALLS"; return 0; }
STATUS_MODEL_CLEAR_REBOOT_REQUIRED() { printf '%s\n' "$*" >> "$CLEARED_CALLS"; return 0; }
ERROR() { return 0; }
STATUS_MODEL_REBOOT_FAILURE() { printf '%s\n' "$*" >> "$FAILURE_FILE"; }

write_status() {
  local status="$1" timestamp="$2" reboot_required="$3"
  cat > "$STATUS_MODEL_FILE" <<JSON
{"targets":[{"id":"986","last_update":{"status":"$status","timestamp":"$timestamp","reboot_required":$reboot_required}}]}
JSON
}

# A fresh successful update may request exactly one supported guest reboot.
write_status success 2026-10-17T10:01:00Z true
AUTO_REBOOT_GUEST vm 986 false
[[ "$(cat "$REBOOT_CALLS")" == 'qm reboot 986' ]]

# Linux LXC/VM updates confirm reboot_required at top level via post-update check.
: > "$REBOOT_CALLS"
cat > "$STATUS_MODEL_FILE" <<'JSON'
{"targets":[{"id":"100","reboot_required":true,"last_check":"2026-10-17T10:01:05Z","last_update":{"status":"success","timestamp":"2026-10-17T10:01:00Z","exit_code":0,"pending_before":2}}]}
JSON
AUTO_REBOOT_GUEST vm 100 false
[[ "$(cat "$REBOOT_CALLS")" == 'qm reboot 100' ]]

# Already-updated target (NO_UPDATES_AVAILABLE) with fresh reboot_required=true also auto-reboots.
: > "$REBOOT_CALLS"
cat > "$STATUS_MODEL_FILE" <<'JSON'
{"targets":[{"id":"100","reboot_required":true,"last_check":"2026-10-17T10:01:05Z","last_update":{"status":"skipped","timestamp":"2026-10-17T10:01:00Z","exit_code":10,"pending_before":0,"skip_reason":{"code":"NO_UPDATES_AVAILABLE","message":"No package updates were available."}}}]}
JSON
AUTO_REBOOT_GUEST vm 100 false
[[ "$(cat "$REBOOT_CALLS")" == 'qm reboot 100' ]]

# Stale top-level last_check (before run start) must NOT trigger a reboot.
: > "$REBOOT_CALLS"
cat > "$STATUS_MODEL_FILE" <<'JSON'
{"targets":[{"id":"100","reboot_required":true,"last_check":"2026-10-17T09:58:00Z","last_update":{"status":"success","timestamp":"2026-10-17T10:01:00Z","exit_code":0,"pending_before":1}}]}
JSON
AUTO_REBOOT_GUEST vm 100 false
[[ ! -s "$REBOOT_CALLS" ]]

# API updates are denied even when the global setting is true.
: > "$REBOOT_CALLS"
UU_API_ACTION=update AUTO_REBOOT_GUEST vm 986 false
[[ ! -s "$REBOOT_CALLS" ]]
unset UU_API_ACTION

# Disabled, stale, failed, unknown, and originally stopped cases do not reboot.
for mode in disabled stale failed unknown stopped; do
  : > "$REBOOT_CALLS"
  case "$mode" in
    disabled) REBOOT_IF_NEEDED=false; write_status success 2026-10-17T10:01:00Z true; AUTO_REBOOT_GUEST vm 986 false; REBOOT_IF_NEEDED=true ;;
    stale) write_status success 2026-10-17T09:59:00Z true; AUTO_REBOOT_GUEST vm 986 false ;;
    failed) write_status failed 2026-10-17T10:01:00Z true; AUTO_REBOOT_GUEST vm 986 false ;;
    unknown) write_status success 2026-10-17T10:01:00Z false; AUTO_REBOOT_GUEST vm 986 false ;;
    stopped) write_status success 2026-10-17T10:01:00Z true; AUTO_REBOOT_GUEST vm 986 true ;;
  esac
  [[ ! -s "$REBOOT_CALLS" ]]
done

# A failed controlled reboot is not silently reported as a successful update.
write_status success 2026-10-17T10:01:00Z true
: > "$REBOOT_CALLS"
set +e
REBOOT_RC=7 AUTO_REBOOT_GUEST lxc 986 false
rc=$?
set -e
[[ $rc -eq 7 ]]
[[ "$(cat "$REBOOT_CALLS")" == 'pct reboot 986' ]]

# Host auto-reboot queues and executes after run completion with proper delay and status clearing.
cat > "$STATUS_MODEL_FILE" <<'JSON'
{"targets":[{"id":"host:beelink4","type":"host","reboot_required":true,"last_check":"2026-10-17T10:01:05Z","last_update":{"status":"success","timestamp":"2026-10-17T10:01:00Z","exit_code":0,"pending_before":3}}]}
JSON
AUTO_REBOOT_HOST_PENDING=false
: > "$HOST_REBOOT_CALLS"
: > "$CLEARED_CALLS"
QUEUE_AUTO_REBOOT_HOST host:beelink4
[[ "$AUTO_REBOOT_HOST_PENDING" == true ]]
EXECUTE_PENDING_HOST_REBOOT 0 10
[[ "$(cat "$HOST_REBOOT_CALLS")" == 'host:beelink4 5' ]]
grep -Fq 'host:beelink4 host' "$CLEARED_CALLS"

# Remote node handoff uses longer 15s delay; failed runs and API updates never reboot host.
AUTO_REBOOT_HOST_PENDING=false
: > "$HOST_REBOOT_CALLS"
QUEUE_AUTO_REBOOT_HOST host:beelink4
UU_REMOTE_NODE_HANDOFF=true EXECUTE_PENDING_HOST_REBOOT 0 10
[[ "$(cat "$HOST_REBOOT_CALLS")" == 'host:beelink4 15' ]]

AUTO_REBOOT_HOST_PENDING=false
: > "$HOST_REBOOT_CALLS"
UU_API_ACTION=update QUEUE_AUTO_REBOOT_HOST host:beelink4
[[ "$AUTO_REBOOT_HOST_PENDING" == false ]]
QUEUE_AUTO_REBOOT_HOST host:beelink4
UPDATE_FAILURE=true EXECUTE_PENDING_HOST_REBOOT 0 10
[[ ! -s "$HOST_REBOOT_CALLS" ]]
UPDATE_FAILURE=false

printf 'reboot-if-needed decision tests: PASS\n'
EOF
chmod 750 "$WORK_DIR/harness.sh"

bash "$WORK_DIR/harness.sh" "$WORK_DIR/reboot-functions.sh" "$WORK_DIR"
grep -Fq 'REBOOT_IF_NEEDED="false"' "$ROOT_DIR/update.conf.dist"
grep -Fq 'UU_API_REBOOT_ALLOWED=false' "$ROOT_DIR/update.sh"
grep -Fq 'REBOOT_CONFIRMATION_REQUIRED' "$ROOT_DIR/web-ui/server.py"

echo 'reboot-if-needed policy tests: PASS'
