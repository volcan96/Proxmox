#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

# 1. job-runner.sh detects systemd version via systemctl when `systemd` is not
#    in PATH (standard Debian/Proxmox layout where systemd is under /usr/lib/systemd).
mkdir -p "$WORK_DIR/bin-no-systemd"
cat > "$WORK_DIR/bin-no-systemd/systemctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
  printf 'systemd %s (%s.4-1)\n' "${UU_TEST_SYSTEMD_VERSION:-257}" "${UU_TEST_SYSTEMD_VERSION:-257}"
  exit 0
fi
exit 1
EOF
chmod 755 "$WORK_DIR/bin-no-systemd/systemctl"

cat > "$WORK_DIR/update.conf" <<'EOF'
DEBUG="true"
EOF

# Build a minimal PATH that contains bash/awk/systemctl mock but NOT any `systemd` binary.
SAFE_PATH="$WORK_DIR/bin-no-systemd:/usr/bin:/bin"
args_257_debug=$(PATH="$SAFE_PATH" UU_TEST_SYSTEMD_VERSION=257 UPDATE_CONFIG_FILE="$WORK_DIR/update.conf" bash -c '
  set -euo pipefail
  SYSTEMD_LOG_FILTER_ARGS=()
  eval "$(awk "/^configured_debug_enabled\(\) \{/ {p=1} /^state_file\(\) \{/ {p=0} p" "$1")"
  prepare_systemd_log_filters
  printf "%s\n" "${SYSTEMD_LOG_FILTER_ARGS[@]}"
' _ "$ROOT_DIR/job-runner.sh")
grep -Fqx -- '--property=LogRateLimitIntervalSec=0' <<<"$args_257_debug"
grep -Fqx -- '--property=LogRateLimitBurst=0' <<<"$args_257_debug"
if grep -Fq -- 'LogFilterPatterns' <<<"$args_257_debug"; then
  echo 'DEBUG=true unexpectedly enabled LogFilterPatterns via systemctl fallback' >&2
  exit 1
fi

printf 'DEBUG="false"\n' > "$WORK_DIR/update.conf"
args_257_normal=$(PATH="$SAFE_PATH" UU_TEST_SYSTEMD_VERSION=257 UPDATE_CONFIG_FILE="$WORK_DIR/update.conf" bash -c '
  set -euo pipefail
  SYSTEMD_LOG_FILTER_ARGS=()
  eval "$(awk "/^configured_debug_enabled\(\) \{/ {p=1} /^state_file\(\) \{/ {p=0} p" "$1")"
  prepare_systemd_log_filters
  printf "%s\n" "${SYSTEMD_LOG_FILTER_ARGS[@]}"
' _ "$ROOT_DIR/job-runner.sh")
grep -Fqx -- '--property=LogRateLimitIntervalSec=0' <<<"$args_257_normal"
grep -Fqx -- '--property=LogRateLimitBurst=0' <<<"$args_257_normal"
grep -Fq -- '--property=LogFilterPatterns=' <<<"$args_257_normal"

args_252_normal=$(PATH="$SAFE_PATH" UU_TEST_SYSTEMD_VERSION=252 UPDATE_CONFIG_FILE="$WORK_DIR/update.conf" bash -c '
  set -euo pipefail
  SYSTEMD_LOG_FILTER_ARGS=()
  eval "$(awk "/^configured_debug_enabled\(\) \{/ {p=1} /^state_file\(\) \{/ {p=0} p" "$1")"
  prepare_systemd_log_filters
  printf "%s\n" "${SYSTEMD_LOG_FILTER_ARGS[@]}"
' _ "$ROOT_DIR/job-runner.sh")
grep -Fqx -- '--property=LogRateLimitIntervalSec=0' <<<"$args_252_normal"
grep -Fqx -- '--property=LogRateLimitBurst=0' <<<"$args_252_normal"
if grep -Fq -- 'LogFilterPatterns' <<<"$args_252_normal"; then
  echo 'systemd 252 unexpectedly enabled LogFilterPatterns via systemctl fallback' >&2
  exit 1
fi

# 2. STATUS_MODEL_FINISH accepts live-migrated Proxmox guests (LXC & VM) during
#    a global cluster check (even with STATUS_MODEL_PARTIAL=true due to excludes),
#    while keeping fail-closed rejection for type, host, missing-node, and
#    active-reservation non-global mismatches.
cat > "$WORK_DIR/status.json" <<'JSON'
{"schema_version":1,"targets":[
  {"id":"105","type":"lxc","node":"beelink4","name":"app-lxc","check_status":"ok","reachable":true,"updates":{"available":1},"package_checked_at":"2026-12-15T10:00:00Z","package_data_invalidated":false,"package_mutation_generation":0,"package_mutation_in_progress":false},
  {"id":"205","type":"vm","node":"beelink4","name":"app-vm","check_status":"ok","reachable":true,"updates":{"available":2},"package_checked_at":"2026-12-15T10:00:00Z","package_data_invalidated":false,"package_mutation_generation":0,"package_mutation_in_progress":false},
  {"id":"host:beelink4","type":"host","node":"beelink4","name":"beelink4","check_status":"ok","reachable":true,"updates":{"available":0},"package_checked_at":"2026-12-15T10:00:00Z","package_data_invalidated":false,"package_mutation_generation":0,"package_mutation_in_progress":false}
]}
JSON

cat > "$WORK_DIR/remote-beelink69.json" <<'JSON'
{"schema_version":1,"targets":[
  {"id":"105","type":"lxc","node":"beelink69","name":"app-lxc","os":"Debian GNU/Linux 13 (trixie)","updater":"apt","check_status":"ok","reachable":true,"updates":{"available":0},"reboot_required":false,"package_checked_at":"2026-12-16T15:18:00Z","package_data_invalidated":false,"package_mutation_generation":0,"package_mutation_in_progress":false},
  {"id":"205","type":"vm","node":"beelink69","name":"app-vm","os":"Ubuntu 24.04","updater":"apt","check_status":"updates_available","reachable":true,"updates":{"available":3},"reboot_required":false,"package_checked_at":"2026-12-16T15:18:00Z","package_data_invalidated":false,"package_mutation_generation":0,"package_mutation_in_progress":false}
]}
JSON

LOCAL_FILES="$WORK_DIR" STATUS_MODEL_FILE="$WORK_DIR/status.json" \
  STATUS_MODEL_RECORD_FILE="$WORK_DIR/migrate.records" \
  STATUS_MODEL_GENERATION_FILE="$WORK_DIR/migrate.generations" \
  STATUS_MODEL_PARTIAL=true UU_GLOBAL_CHECK=true bash -c '
    source "$1/status-model.sh"
    STATUS_MODEL_INIT
    STATUS_MODEL_IMPORT_FILE "$2"
    STATUS_MODEL_FINISH
  ' _ "$ROOT_DIR" "$WORK_DIR/remote-beelink69.json"

python3 - "$WORK_DIR/status.json" <<'PY'
import json, sys
targets = {item["id"]: item for item in json.load(open(sys.argv[1], encoding="utf-8"))["targets"]}
assert targets["105"]["node"] == "beelink69", targets["105"]
assert targets["105"]["updates"]["available"] == 0, targets["105"]
assert targets["205"]["node"] == "beelink69", targets["205"]
assert targets["205"]["updates"]["available"] == 3, targets["205"]
assert targets["host:beelink4"]["node"] == "beelink4", targets["host:beelink4"]
PY

# Host node mismatch must still fail closed.
cp "$WORK_DIR/status.json" "$WORK_DIR/status.before-host-mismatch"
if LOCAL_FILES="$WORK_DIR" STATUS_MODEL_FILE="$WORK_DIR/status.json" \
  STATUS_MODEL_RECORD_FILE="$WORK_DIR/host-mismatch.records" \
  STATUS_MODEL_GENERATION_FILE="$WORK_DIR/host-mismatch.generations" \
  UU_GLOBAL_CHECK=true bash -c '
    source "$1/status-model.sh"
    STATUS_MODEL_INIT
    STATUS_MODEL_RECORD "host:beelink4" host local true "Debian" apt 0 false ok "" "" beelink69 beelink4 0 0 "" now
    STATUS_MODEL_FINISH
  ' _ "$ROOT_DIR" 2>"$WORK_DIR/host-mismatch.err"; then
  echo 'host node mismatch unexpectedly succeeded' >&2
  exit 1
fi
grep -Fq 'target identity mismatch for host:beelink4: node' "$WORK_DIR/host-mismatch.err"
cmp -s "$WORK_DIR/status.json" "$WORK_DIR/status.before-host-mismatch"

# Active mutation reservation on old node must still reject non-global node change.
cat > "$WORK_DIR/reserved.json" <<'JSON'
{"schema_version":1,"targets":[
  {"id":"305","type":"vm","node":"beelink4","name":"busy-vm","check_status":"ok","reachable":true,"updates":{"available":2},"package_checked_at":"2026-12-15T10:00:00Z","package_data_invalidated":true,"package_mutation_generation":1,"package_mutation_in_progress":true,"package_mutation_operation_id":"uu-op-reserved-305-20261216"}
]}
JSON
cp "$WORK_DIR/reserved.json" "$WORK_DIR/reserved.before"
if LOCAL_FILES="$WORK_DIR" STATUS_MODEL_FILE="$WORK_DIR/reserved.json" \
  STATUS_MODEL_RECORD_FILE="$WORK_DIR/reserved.records" \
  STATUS_MODEL_GENERATION_FILE="$WORK_DIR/reserved.generations" \
  STATUS_MODEL_PARTIAL=true UU_GLOBAL_CHECK=false bash -c '
    source "$1/status-model.sh"
    STATUS_MODEL_INIT
    STATUS_MODEL_RECORD 305 vm qga true Debian apt 0 false ok "" "" beelink69 busy-vm 0 0 "" now false 1 false uu-op-reserved-305-20261216
    STATUS_MODEL_FINISH
  ' _ "$ROOT_DIR" 2>"$WORK_DIR/reserved.err"; then
  echo 'active-reservation node change unexpectedly succeeded' >&2
  exit 1
fi
grep -Fq 'target identity mismatch for 305: node' "$WORK_DIR/reserved.err"
cmp -s "$WORK_DIR/reserved.json" "$WORK_DIR/reserved.before"

# 3. CENTRAL_REMOTE_PHASE must emit once (not twice) to stderr when DEBUG=true
#    and STATUS_MODEL_DIAGNOSTICS_FILE is empty.
awk '
  /^STATUS_MODEL_DIAGNOSTIC\(\)/ {copy=1}
  /^# Tag filter/ {if (copy) exit}
  copy {print}
' "$ROOT_DIR/check-updates.sh" > "$WORK_DIR/diag-fns.sh"

phase_err=$(DEBUG=true STATUS_MODEL_DIAGNOSTICS_FILE="" bash -c '
  source "$1"
  CENTRAL_REMOTE_PHASE "CENTRAL_REMOTE_START node=beelink69 host=192.168.1.129"
' _ "$WORK_DIR/diag-fns.sh" 2>&1)
phase_count=$(grep -Fc 'CENTRAL_REMOTE_START node=beelink69 host=192.168.1.129' <<<"$phase_err")
[[ "$phase_count" -eq 1 ]] || {
  echo "expected 1 CENTRAL_REMOTE_PHASE line, got $phase_count: $phase_err" >&2
  exit 1
}

# 4. STATUS_MODEL_RECORD preserves xtrace state without spamming STATUS_MODEL_B64.
xtrace_err=$(LOCAL_FILES="$WORK_DIR" STATUS_MODEL_FILE="$WORK_DIR/status.json" \
  STATUS_MODEL_RECORD_FILE="$WORK_DIR/xtrace.records" bash -c '
    source "$1/status-model.sh"
    set -x
    STATUS_MODEL_RECORD 999 lxc pct true Debian apt 0 false ok "" "" beelink4 test-999 0 0 "" now
    echo "AFTER_RECORD_XTRACE_CHECK"
  ' _ "$ROOT_DIR" 2>&1)
if grep -Fq 'STATUS_MODEL_B64' <<<"$xtrace_err"; then
  echo 'STATUS_MODEL_RECORD leaked STATUS_MODEL_B64 into xtrace' >&2
  exit 1
fi
grep -Fq '+ echo AFTER_RECORD_XTRACE_CHECK' <<<"$xtrace_err"

# 5. Static check: STATUS_MODEL_FINISH failures always emit an error to stderr.
grep -Fq 'Status model finalization failed (exit %s): %s' "$ROOT_DIR/check-updates.sh"
grep -Fq 'REMOTE_CHECK_TIMEOUT' "$ROOT_DIR/check-updates.sh"

echo 'cluster check log suppression and guest migration regression tests: PASS'
