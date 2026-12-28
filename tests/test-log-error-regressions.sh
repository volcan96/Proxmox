#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

# 1. Syntax check all modified scripts
bash -n \
  "$ROOT_DIR/update.sh" \
  "$ROOT_DIR/target-runtime.sh" \
  "$ROOT_DIR/check-updates.sh" \
  "$ROOT_DIR/external-apt.sh"
sh -n "$ROOT_DIR/external-helper.sh"

# 2. DPKG_REPAIR_PREPARE must NOT false-fail when bash xtrace (DEBUG=true / set -x) is active
awk '
  /^# Optional dpkg repair is deliberately/ { capture=1 }
  /^# Tag filter/ { capture=0 }
  capture
' "$ROOT_DIR/update.sh" > "$WORK_DIR/dpkg-repair.sh"

cat > "$WORK_DIR/test-dpkg-xtrace.sh" <<'HARNESS'
#!/usr/bin/env bash
set -euo pipefail
source "$1"

APT_AUTO_REPAIR_DPKG=true
declare -A DPKG_REPAIR_CHECKED=()
MOCK_STATE=clean
MOCK_LOG="$2/dpkg-xtrace.log"
: > "$MOCK_LOG"

mock_runner() {
  local action="$1"
  printf '%s\n' "$action" >> "$MOCK_LOG"
  case "$action" in
    audit)
      if [[ "$MOCK_STATE" == broken ]]; then
        printf 'The following packages have been unpacked but not configured.\n'
      fi
      return 0
      ;;
    repair)
      MOCK_STATE=clean
      return 0
      ;;
  esac
}

set -x
# Clean target under set -x must NOT trigger repair or fail
DPKG_REPAIR_PREPARE lxc:115 'LXC 115' mock_runner > "$2/clean.out" 2>"$2/clean.err"
[[ $- == *x* ]] || { echo 'xtrace was not restored after clean audit' >&2; exit 1; }
set +x

[[ "$(wc -l < "$MOCK_LOG")" -eq 1 ]] || { echo "unexpected repair calls on clean target under set -x: $(cat "$MOCK_LOG")" >&2; exit 1; }
! grep -Fq 'DPKG_REPAIR_BEGIN' "$2/clean.out"
! grep -Fq 'DPKG_REPAIR_FAILED' "$2/clean.err"

# Broken target under set -x must repair once and pass post-repair audit
DPKG_REPAIR_CHECKED=()
: > "$MOCK_LOG"
MOCK_STATE=broken
set -x
DPKG_REPAIR_PREPARE lxc:200 'VM 200' mock_runner > "$2/broken.out" 2>"$2/broken.err"
[[ $- == *x* ]] || { echo 'xtrace was not restored after broken repair' >&2; exit 1; }
set +x

[[ "$(grep -c '^repair$' "$MOCK_LOG")" -eq 1 ]] || { echo "expected 1 repair under set -x" >&2; exit 1; }
[[ "$(grep -c '^audit$' "$MOCK_LOG")" -eq 2 ]] || { echo "expected 2 audits under set -x" >&2; exit 1; }
grep -Fq 'DPKG_REPAIR_BEGIN: VM 200' "$2/broken.out"
grep -Fq 'DPKG_REPAIR_COMPLETE: VM 200' "$2/broken.out"
HARNESS
bash "$WORK_DIR/test-dpkg-xtrace.sh" "$WORK_DIR/dpkg-repair.sh" "$WORK_DIR"
echo 'dpkg repair under set -x: PASS'

# 3. APT refresh clock-skew retry (Check-Date=false / Max-FutureTime=604800) and extended lock retry (>3 attempts)
mkdir -p "$WORK_DIR/fake-bin"
cat > "$WORK_DIR/fake-bin/sleep" <<'SH'
#!/usr/bin/env bash
exit 0
SH
cat > "$WORK_DIR/fake-bin/id" <<'SH'
#!/usr/bin/env bash
[[ "${1:-}" == -u ]] && printf '0\n' || /usr/bin/id "$@"
SH
cat > "$WORK_DIR/fake-bin/apt-get" <<'SH'
#!/usr/bin/env bash
count_file="$APT_STATE_FILE"
n=0
[[ -f "$count_file" ]] && n=$(cat "$count_file")
n=$((n + 1))
printf '%s\n' "$n" > "$count_file"
printf '%s\n' "$*" >> "$APT_ARGS_LOG"
case "${APT_SCENARIO:-ok}" in
  clock_skew)
    if [[ "$*" == *"Acquire::Check-Date=false"* && "$*" == *"Acquire::Max-FutureTime=604800"* ]]; then
      exit 0
    fi
    printf 'E: Release file for http://security.ubuntu.com/ubuntu/dists/noble-security/InRelease is not valid yet (invalid for another 7h 11min 41s). Updates for this repository will not be applied.\n' >&2
    exit 100
    ;;
  lock_contention)
    if (( n < 5 )); then
      printf 'E: Could not get lock /var/lib/apt/lists/lock. It is held by process 28255 (apt-get)\n' >&2
      printf 'E: Unable to lock directory /var/lib/apt/lists/\n' >&2
      exit 100
    fi
    exit 0
    ;;
  *) exit 0 ;;
esac
SH
chmod 755 "$WORK_DIR/fake-bin"/{sleep,id,apt-get}

cat > "$WORK_DIR/apt-count.sh" <<'SH'
#!/usr/bin/env sh
printf 'APT_COUNTS|0|0|0|true\n'
SH
cat > "$WORK_DIR/apt-count.py" <<'PY'
print("APT_COUNTS|0|0|0|true")
PY
chmod 755 "$WORK_DIR/apt-count.sh"

(
  export PATH="$WORK_DIR/fake-bin:$PATH"
  export LOCAL_FILES="$WORK_DIR"
  export APT_COUNT_SCRIPT="$WORK_DIR/apt-count.py"
  export APT_COUNT_SHELL_SCRIPT="$WORK_DIR/apt-count.sh"
  source "$ROOT_DIR/target-runtime.sh"

  # Local REFRESH_APT_PACKAGE_LISTS clock skew recovery
  export APT_SCENARIO=clock_skew APT_STATE_FILE="$WORK_DIR/c1" APT_ARGS_LOG="$WORK_DIR/a1"
  : > "$APT_ARGS_LOG"
  REFRESH_APT_PACKAGE_LISTS
  grep -Fq 'Acquire::Check-Date=false' "$APT_ARGS_LOG"
  grep -Fq 'Acquire::Max-FutureTime=604800' "$APT_ARGS_LOG"
  [[ "$(cat "$APT_STATE_FILE")" -eq 2 ]]

  # Local REFRESH_APT_PACKAGE_LISTS lock contention recovery (5 attempts > old limit of 3)
  export APT_SCENARIO=lock_contention APT_STATE_FILE="$WORK_DIR/c2" APT_ARGS_LOG="$WORK_DIR/a2"
  : > "$APT_ARGS_LOG"
  REFRESH_APT_PACKAGE_LISTS
  [[ "$(cat "$APT_STATE_FILE")" -eq 5 ]]

  # Remote APT_COUNT_REMOTE_COMMAND clock skew recovery
  remote_cmd=$(APT_COUNT_REMOTE_COMMAND)
  export APT_SCENARIO=clock_skew APT_STATE_FILE="$WORK_DIR/c3" APT_ARGS_LOG="$WORK_DIR/a3"
  : > "$APT_ARGS_LOG"
  out=$(bash -c "$remote_cmd")
  [[ "$out" == 'APT_COUNTS|0|0|0|true' ]]
  grep -Fq 'Acquire::Check-Date=false' "$APT_ARGS_LOG"
  grep -Fq 'Acquire::Max-FutureTime=604800' "$APT_ARGS_LOG"

  # Remote APT_COUNT_REMOTE_COMMAND lock contention recovery (5 attempts)
  export APT_SCENARIO=lock_contention APT_STATE_FILE="$WORK_DIR/c4" APT_ARGS_LOG="$WORK_DIR/a4"
  : > "$APT_ARGS_LOG"
  out=$(bash -c "$remote_cmd")
  [[ "$out" == 'APT_COUNTS|0|0|0|true' ]]
  [[ "$(cat "$APT_STATE_FILE")" -eq 5 ]]
)
echo 'APT clock skew & lock contention recovery: PASS'

# 4. CLEAR_PACKAGE_MUTATION_RESERVATIONS skips already-completed targets
awk '
  /^MARK_PACKAGE_DATA_MUTATION_COMPLETE\(\) \{/ { capture=1 }
  /^INTERNAL_SSH_FILE=/ { capture=0 }
  capture
' "$ROOT_DIR/update.sh" > "$WORK_DIR/reservations.sh"

(
  source "$WORK_DIR/reservations.sh"
  # shellcheck disable=SC2034 # read by sourced CLEAR_PACKAGE_MUTATION_RESERVATIONS
  declare -a PACKAGE_MUTATION_TARGETS=('100|lxc|node1' '104|lxc|node1')
  # shellcheck disable=SC2034 # read by sourced CLEAR_PACKAGE_MUTATION_RESERVATIONS
  declare -A PACKAGE_MUTATION_OPERATIONS=(['104|lxc|node1']='op-104')
  COMPLETED_LOG="$WORK_DIR/completed.log"
  : > "$COMPLETED_LOG"
  STATUS_MODEL_COMPLETE_PACKAGE_MUTATION() {
    printf '%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" >> "$COMPLETED_LOG"
    return 0
  }
  CLEAR_PACKAGE_MUTATION_RESERVATIONS
  [[ "$(wc -l < "$COMPLETED_LOG")" -eq 1 ]]
  grep -Fxq '104|lxc|node1|op-104' "$COMPLETED_LOG"
)
echo 'CLEAR_PACKAGE_MUTATION_RESERVATIONS skips completed targets: PASS'

# 5. external-apt.sh remote_update uses 3600s default SSH timeout & keepalives
grep -Fq 'update_timeout="${UU_EXTERNAL_UPDATE_TIMEOUT:-${UU_SSH_COMMAND_TIMEOUT:-3600}}"' "$ROOT_DIR/external-apt.sh"
grep -Fq 'ServerAliveInterval=30' "$ROOT_DIR/target-runtime.sh"
grep -Fq 'ServerAliveCountMax=6' "$ROOT_DIR/target-runtime.sh"

# 6. Per-node RICM=true Apprise suppression and UU_DEFER_UPDATE_MAIL forwarding
grep -Fq "remote_update_env+='UU_DEFER_UPDATE_MAIL=true '" "$ROOT_DIR/update.sh"
[[ "$(grep -Fc '"$RICM" != true && "${SELF_UPDATE_RUN:-false}" != true' "$ROOT_DIR/update.sh")" -eq 3 ]]

# 7. APT 404 stale-index recovery refreshes lists without cache and retries once
awk '
  /^APT_OUTPUT_IS_STALE_FETCH\(\) \{/ { capture=1 }
  capture { print; if (/^\}$/) { capture=0 } }
' "$ROOT_DIR/update.sh" > "$WORK_DIR/stale-fetch-helper.sh"

awk '
  /^UPDATE_CONTAINER \(\) \{/ { copy=1 }
  /^# VM Update Start/ { if (copy) exit }
  copy
' "$ROOT_DIR/update.sh" > "$WORK_DIR/update-container.sh"

(
  set +u
  source "$WORK_DIR/stale-fetch-helper.sh"
  source "$WORK_DIR/update-container.sh"

  # Unit assertions on APT_OUTPUT_IS_STALE_FETCH
  APT_OUTPUT_IS_STALE_FETCH "E: Failed to fetch http://archive.ubuntu.com/ubuntu/pool/main/v/vim/vim.deb  404  Not Found"
  APT_OUTPUT_IS_STALE_FETCH "E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?"
  APT_OUTPUT_IS_STALE_FETCH "E: Hash Sum mismatch"
  ! APT_OUTPUT_IS_STALE_FETCH "dpkg: error processing package foo (--configure): subprocess returned error exit status 1"

  # Mocked LXC 100 dist-upgrade: 1st dist-upgrade fails 404, cache-busting update + 2nd dist-upgrade succeeds
  TEMP_STATE_DIR="$WORK_DIR/state"
  mkdir -p "$TEMP_STATE_DIR"
  export CHECK_DIST=false HEADLESS=true IN_HEADLESS_MODE=true INCLUDE_PHASED_UPDATES=false
  export DPKG_OPTIONS_STRING="-o Dpkg::Options::=--force-confdef" ERROR_CODE="" OS="ubuntu" UNIFI=""
  DIST_COUNT_FILE="$WORK_DIR/dist-attempts"
  printf '0\n' > "$DIST_COUNT_FILE"
  PCT_LOG="$WORK_DIR/pct-stale.log"
  : > "$PCT_LOG"

  EFFECTIVE_HEADLESS() { return 0; }
  APT_FRONTEND_PREFIX() { printf 'DEBIAN_FRONTEND=noninteractive '; }
  CONTAINER_BACKUP() { return 0; }
  SCRIPT_ONLY_ENABLED() { return 1; }
  API_UPDATE_REJECT_UNSAFE_SCRIPT_PATH() { return 0; }
  REQUIRE_PACKAGE_DATA_INVALIDATION() { return 0; }
  MARK_PACKAGE_DATA_INVALIDATED() { return 0; }
  UPDATE_GUEST_INTERNET_RETRY() { return 0; }
  CAPTURE_STARTED_GUEST_UPDATE_PENDING_BEFORE() { return 0; }
  DPKG_REPAIR_PREPARE() { return 0; }
  EXTRAS() { return 0; }
  TRIM_FILESYSTEM() { return 0; }
  UPDATE_CHECK() { return 0; }
  RECORD_UPDATE_RESULT() { return 0; }
  MARK_PACKAGE_DATA_MUTATION_COMPLETE() { return 0; }
  ERROR() { printf 'UNEXPECTED_ERROR:%s:%s\n' "$ERROR_CODE" "$ERROR_MSG" >> "$PCT_LOG"; }
  RUN_UPDATE_COMMAND() {
    local rc=0
    # shellcheck disable=SC2034 # inspected by sourced UPDATE_CONTAINER stale-fetch check
    UPDATE_STEP_OUTPUT=$("$@" 2>&1) || rc=$?
    return "$rc"
  }
  pct() {
    if [[ "${1:-}" == config ]]; then
      printf 'ostype: ubuntu\n'
      return 0
    fi
    if [[ "${3:-}" == hostname ]]; then
      printf 'GymMane\n'
      return 0
    fi
    local cmd="${6:-}"
    printf '%s\n' "$cmd" >> "$PCT_LOG"
    if [[ "$cmd" == *"grep -rnw /etc/apt -e unifi"* ]]; then
      return 1
    elif [[ "$cmd" == *"dist-upgrade"* ]]; then
      local n
      n=$(cat "$DIST_COUNT_FILE")
      n=$((n + 1))
      printf '%s\n' "$n" > "$DIST_COUNT_FILE"
      if [[ "$n" -eq 1 ]]; then
        printf 'E: Failed to fetch http://archive.ubuntu.com/ubuntu/pool/main/r/rsync/rsync_3.2.8.deb  404  Not Found\nE: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?\n'
        return 100
      fi
      return 0
    fi
    return 0
  }

  UPDATE_CONTAINER 100 >/dev/null
  [[ -z "$ERROR_CODE" ]] || { echo "expected LXC 100 stale-404 retry to succeed, got ERROR_CODE=$ERROR_CODE" >&2; exit 1; }
  [[ "$(cat "$DIST_COUNT_FILE")" -eq 2 ]] || { echo "expected 2 dist-upgrade attempts, got $(cat "$DIST_COUNT_FILE")" >&2; exit 1; }
  grep -Fq 'Acquire::http::No-Cache=true' "$PCT_LOG"
  grep -Fq 'find /var/lib/apt/lists -maxdepth 1 -type f -delete' "$PCT_LOG"
  ! grep -Fq 'UNEXPECTED_ERROR:' "$PCT_LOG"

  # Non-fetch error (e.g. exit 100 broken dep) must NOT retry and must preserve exit code 100
  ERROR_CODE=""
  printf '0\n' > "$DIST_COUNT_FILE"
  : > "$PCT_LOG"
  pct() {
    if [[ "${1:-}" == config ]]; then
      printf 'ostype: ubuntu\n'
      return 0
    fi
    if [[ "${3:-}" == hostname ]]; then
      printf 'GymMane\n'
      return 0
    fi
    local cmd="${6:-}"
    printf '%s\n' "$cmd" >> "$PCT_LOG"
    if [[ "$cmd" == *"grep -rnw /etc/apt -e unifi"* ]]; then
      return 1
    elif [[ "$cmd" == *"dist-upgrade"* ]]; then
      local n
      n=$(cat "$DIST_COUNT_FILE")
      n=$((n + 1))
      printf '%s\n' "$n" > "$DIST_COUNT_FILE"
      printf 'E: Sub-process /usr/bin/dpkg returned an error code (1)\n'
      return 100
    fi
    return 0
  }
  UPDATE_CONTAINER 100 >/dev/null
  [[ "$(cat "$DIST_COUNT_FILE")" -eq 1 ]] || { echo "non-fetch error must not retry, got $(cat "$DIST_COUNT_FILE") attempts" >&2; exit 1; }
  [[ "$ERROR_CODE" == "100" ]] || { echo "expected preserved exit code 100, got $ERROR_CODE" >&2; exit 1; }
)
echo 'APT 404 stale-index retry recovery: PASS'

echo 'All log error regression tests: PASS'
