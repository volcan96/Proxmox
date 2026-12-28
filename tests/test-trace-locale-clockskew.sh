#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

# 1) RUN_UPDATE_COMMAND must emit output exactly once even when xtrace (set -x)
#    is active, and must restore xtrace on return.
sed -n '/^RUN_UPDATE_COMMAND() {/,/^}/p' "$ROOT_DIR/update.sh" > "$WORK_DIR/run-update-cmd.sh"
sed -n '/^UPDATE_NOTE_CLOCK_SKEW_WARNING() {/,/^}/p' "$ROOT_DIR/update.sh" > "$WORK_DIR/clock-helpers.sh"
sed -n '/^RUN_APT_UPDATE_CMD_WITH_CLOCK_RECOVERY() {/,/^}/p' "$ROOT_DIR/update.sh" >> "$WORK_DIR/clock-helpers.sh"
sed -n '/^RUN_APT_UPDATE_QGA_WITH_CLOCK_RECOVERY() {/,/^}/p' "$ROOT_DIR/update.sh" >> "$WORK_DIR/clock-helpers.sh"

(
  # shellcheck source=/dev/null
  source "$WORK_DIR/run-update-cmd.sh"
  EFFECTIVE_HEADLESS() { return 0; }
  emit_apt_block() { printf 'APT_UNIQUE_LINE_12345\n'; }
  COMBINED="$WORK_DIR/xtrace-combined.log"
  (
    set -x
    RUN_UPDATE_COMMAND emit_apt_block
    [[ $- == *x* ]] || { echo "xtrace was not restored after RUN_UPDATE_COMMAND" >&2; exit 1; }
  ) >"$COMBINED" 2>&1
  count=$(grep -c 'APT_UNIQUE_LINE_12345' "$COMBINED")
  [[ "$count" -eq 1 ]] || {
    echo "expected APT_UNIQUE_LINE_12345 exactly once under set -x, got $count" >&2
    cat "$COMBINED" >&2
    exit 1
  }
)

# 2) QEMU_GUEST_EXEC_DURABLE polling must not amplify xtrace lines across polls.
(
  # shellcheck source=/dev/null
  source "$ROOT_DIR/qga-guest-exec.sh"
  POLL_STATE="$WORK_DIR/qga-poll-count"
  printf '0\n' > "$POLL_STATE"
  sleep() { :; }
  qm() {
    local sub="$2"
    if [[ "$sub" == exec ]]; then
      printf '{"pid": 4242}\n'
      return 0
    fi
    if [[ "$sub" == exec-status ]]; then
      local n
      n=$(cat "$POLL_STATE")
      n=$((n + 1))
      printf '%s\n' "$n" > "$POLL_STATE"
      if [[ "$n" -le 4 ]]; then
        printf '{"exited": 0}\n'
      else
        printf '{"exited": 1, "exitcode": 0, "out-data": "OK\\n__UU_GUEST_EXIT__0", "err-data": ""}\n'
      fi
      return 0
    fi
    return 1
  }
  QGA_TRACE="$WORK_DIR/qga-xtrace.log"
  (
    set -x
    QEMU_GUEST_EXEC_DURABLE 108 --timeout 30 -- echo ok
    [[ $- == *x* ]] || { echo "xtrace was not restored after QEMU_GUEST_EXEC_DURABLE" >&2; exit 1; }
  ) >"$QGA_TRACE" 2>&1
  if grep -Fq 'qm guest exec-status' "$QGA_TRACE"; then
    echo "QGA polling loop leaked xtrace lines into stderr" >&2
    cat "$QGA_TRACE" >&2
    exit 1
  fi
)

# 3) RUN_PCT_COMMAND must enforce C locale inside LXC guests.
(
  # shellcheck source=/dev/null
  source "$ROOT_DIR/target-runtime.sh"
  PCT_ARGS="$WORK_DIR/pct-args.log"
  timeout() { shift; "$@"; }
  pct() { printf '%s\n' "$*" > "$PCT_ARGS"; }
  RUN_PCT_COMMAND 106 sh -c 'echo hi'
  grep -Fq 'exec 106 -- env LC_ALL=C LANG=C sh -c echo hi' "$PCT_ARGS" || {
    echo "RUN_PCT_COMMAND did not prefix env LC_ALL=C LANG=C:" >&2
    cat "$PCT_ARGS" >&2
    exit 1
  }
)

# 4) job-runner.sh must not pass bash -x by default and must pass
#    UU_JOB_TRACE_FILE=<job>.trace.log when DEBUG=true is configured.
mkdir -p "$WORK_DIR/bin" "$WORK_DIR/jobs"
awk '/Starting check jobs requires root/ { print "  :"; next } { print }' \
  "$ROOT_DIR/job-runner.sh" > "$WORK_DIR/job-runner.sh"
chmod 750 "$WORK_DIR/job-runner.sh"
cat > "$WORK_DIR/bin/systemd-run" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$SYSTEMD_ARGS_FILE"
printf 'Running as unit: test-unit\n'
SH
chmod 750 "$WORK_DIR/bin/systemd-run"
printf '#!/usr/bin/env bash\nexit 0\n' > "$WORK_DIR/check-cli"
chmod 750 "$WORK_DIR/check-cli"

printf 'DEBUG="false"\n' > "$WORK_DIR/update.conf"
SYSTEMD_ARGS_FILE="$WORK_DIR/args-default.txt" \
  UU_UPDATE_CONFIG_FILE="$WORK_DIR/update.conf" \
  UU_JOB_STATE_DIR="$WORK_DIR/jobs-default" \
  PATH="$WORK_DIR/bin:$PATH" \
  bash "$WORK_DIR/job-runner.sh" start-check all-systems "$WORK_DIR/check-cli" all >/dev/null
if grep -Fq -- 'bash -x' "$WORK_DIR/args-default.txt"; then
  echo "job-runner unexpectedly enabled bash -x by default" >&2
  exit 1
fi
if grep -Fq -- '--setenv=UU_JOB_TRACE_FILE=' "$WORK_DIR/args-default.txt"; then
  echo "job-runner unexpectedly set UU_JOB_TRACE_FILE when DEBUG=false" >&2
  exit 1
fi

printf 'DEBUG="true"\n' > "$WORK_DIR/update.conf"
SYSTEMD_ARGS_FILE="$WORK_DIR/args-debug.txt" \
  UU_UPDATE_CONFIG_FILE="$WORK_DIR/update.conf" \
  UU_JOB_STATE_DIR="$WORK_DIR/jobs-debug" \
  PATH="$WORK_DIR/bin:$PATH" \
  bash "$WORK_DIR/job-runner.sh" start-check all-systems "$WORK_DIR/check-cli" all >/dev/null
grep -Eq -- '^--setenv=UU_JOB_TRACE_FILE=.+\.trace\.log$' "$WORK_DIR/args-debug.txt" || {
  echo "job-runner did not pass UU_JOB_TRACE_FILE when DEBUG=true:" >&2
  cat "$WORK_DIR/args-debug.txt" >&2
  exit 1
}

# Verify BASH_XTRACEFD routing keeps stderr clean in update.sh and check-updates.sh.
grep -Fq 'export BASH_XTRACEFD="$UU_XTRACE_FD"' "$ROOT_DIR/update.sh"
grep -Fq 'export BASH_XTRACEFD="$UU_XTRACE_FD"' "$ROOT_DIR/check-updates.sh"

# 5) Graceful APT clock-skew auto-recovery suppresses raw E: spam, emits one
#    NTP warning, and records non-fatal warning state.
(
  declare -A UU_TARGET_CLOCK_SKEW_WARNING=()
  UPDATE_WARNING=false
  UPDATE_WARNING_REAL=false
  export OR="" CL=""
  # shellcheck source=/dev/null
  source "$WORK_DIR/run-update-cmd.sh"
  # shellcheck source=/dev/null
  source "$WORK_DIR/clock-helpers.sh"
  EFFECTIVE_HEADLESS() { return 0; }

  # Case A: command-based (LXC / SSH VM) clock-skew recovery
  fake_apt() {
    if [[ "$*" == *"Acquire::Check-Date=false"* ]]; then
      printf 'Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\nReading package lists...\n'
      return 0
    fi
    printf 'E: Release file for http://security.ubuntu.com/ubuntu/dists/noble-security/InRelease is not valid yet (invalid for another 5h 12min 0s). Updates for this repository will not be applied.\n' >&2
    return 100
  }
  OUT_CMD="$WORK_DIR/clock-cmd.out"
  RUN_APT_UPDATE_CMD_WITH_CLOCK_RECOVERY 108 "VM 108 (ubuntu-gui)" \
    fake_apt base --uu-clock-retry-- fake_apt -o Acquire::Check-Date=false >"$OUT_CMD" 2>&1
  [[ "$UPDATE_WARNING" == true && "$UPDATE_WARNING_REAL" == true ]] || {
    echo "clock-skew recovery did not set UPDATE_WARNING flags" >&2
    exit 1
  }
  [[ -n "${UU_TARGET_CLOCK_SKEW_WARNING[108]:-}" ]] || {
    echo "clock-skew recovery did not record target warning for 108" >&2
    exit 1
  }
  grep -Fq 'verify NTP / systemd-timesyncd' "$OUT_CMD" || {
    echo "missing actionable NTP warning:" >&2
    cat "$OUT_CMD" >&2
    exit 1
  }
  if grep -Fq 'E: Release file' "$OUT_CMD"; then
    echo "raw E: Release file error leaked during graceful clock-skew recovery:" >&2
    cat "$OUT_CMD" >&2
    exit 1
  fi

  # Case B: QGA-based (VM 108) clock-skew recovery
  UPDATE_WARNING=false
  UPDATE_WARNING_REAL=false
  unset 'UU_TARGET_CLOCK_SKEW_WARNING[108]'
  QEMU_GUEST_EXEC() {
    export QEMU_EXEC_TRANSPORT_RC=0
    export QEMU_EXEC_EXITCODE=100
    export QEMU_EXEC_STDOUT=""
    export QEMU_EXEC_STDERR="E: Release file for http://security.ubuntu.com/ubuntu/dists/noble-security/InRelease is not valid yet"
    export QEMU_EXEC_OUTPUT="$QEMU_EXEC_STDERR"
    return 0
  }
  RUN_QEMU_COMMAND() {
    [[ "$*" == *"Acquire::Check-Date=false"* ]] || return 1
    printf 'Reading package lists...\n'
    return 0
  }
  OUT_QGA="$WORK_DIR/clock-qga.out"
  RUN_APT_UPDATE_QGA_WITH_CLOCK_RECOVERY 108 "VM 108 (ubuntu-gui)" \
    "apt-get update -y" \
    "apt-get update -y -o Acquire::Check-Date=false" >"$OUT_QGA" 2>&1
  [[ "$UPDATE_WARNING" == true && -n "${UU_TARGET_CLOCK_SKEW_WARNING[108]:-}" ]] || {
    echo "QGA clock-skew recovery did not record warning" >&2
    exit 1
  }
  grep -Fq 'verify NTP / systemd-timesyncd' "$OUT_QGA"
  ! grep -Fq 'E: Release file' "$OUT_QGA"
)

echo 'Trace hygiene, C-locale LXC exec, and APT clock-skew recovery tests: PASS'
