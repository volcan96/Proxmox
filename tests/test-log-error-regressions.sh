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
  declare -a PACKAGE_MUTATION_TARGETS=('100|lxc|node1' '104|lxc|node1')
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

echo 'All log error regression tests: PASS'
