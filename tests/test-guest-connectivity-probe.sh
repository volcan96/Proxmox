#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=$(mktemp -d)
trap 'rm -rf -- "$WORK_DIR"' EXIT

# shellcheck source=../guest-connectivity.sh
source "$ROOT_DIR/guest-connectivity.sh"

# Helper to build an isolated minimal PATH containing only basic POSIX tools
# plus whichever mock binaries a test case installs into $case_bin.
make_isolated_bin() {
  local dir="$1"
  mkdir -p "$dir"
  local tool path
  for tool in sh awk printf rm tr cat; do
    path=$(command -v "$tool" 2>/dev/null || true)
    if [[ -n "$path" ]]; then
      ln -sf "$path" "$dir/$tool"
    fi
  done
}

# (a) Missing ping binary falls back to curl, wget, or bash /dev/tcp
case_a="$WORK_DIR/case-missing-ping-curl"
make_isolated_bin "$case_a"
cat > "$case_a/curl" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "$case_a/curl"

probe_cmd=$(UU_GUEST_CONNECTIVITY_BUILD_PROBE ping google.com)
out=$(PATH="$case_a" sh -c "$probe_cmd")
rc=$?
[[ "$rc" -eq 0 ]] || { echo "missing-ping curl fallback exited $rc" >&2; exit 1; }
UU_GUEST_CONNECTIVITY_PARSE_RESULT "$out" "$rc" google.com
[[ "$UU_GUEST_CONNECTIVITY_STATUS" == "ok" ]]
[[ "$UU_GUEST_CONNECTIVITY_METHOD" == "curl" ]]
[[ "$UU_GUEST_CONNECTIVITY_NOTE" == *"ping binary not found"* ]]

# Missing ping + missing curl falls back to wget
case_a2="$WORK_DIR/case-missing-ping-wget"
make_isolated_bin "$case_a2"
cat > "$case_a2/wget" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "$case_a2/wget"

out=$(PATH="$case_a2" sh -c "$probe_cmd")
rc=$?
[[ "$rc" -eq 0 ]] || { echo "missing-ping wget fallback exited $rc" >&2; exit 1; }
UU_GUEST_CONNECTIVITY_PARSE_RESULT "$out" "$rc" google.com
[[ "$UU_GUEST_CONNECTIVITY_STATUS" == "ok" ]]
[[ "$UU_GUEST_CONNECTIVITY_METHOD" == "wget" ]]

# (b) ICMP permission denied (cap_net_raw blocked) falls back cleanly to curl
case_b="$WORK_DIR/case-icmp-denied"
make_isolated_bin "$case_b"
cat > "$case_b/ping" <<'EOF'
#!/bin/sh
echo "ping: socket: Operation not permitted" >&2
exit 2
EOF
cat > "$case_b/curl" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "$case_b/ping" "$case_b/curl"

out=$(PATH="$case_b" sh -c "$probe_cmd")
rc=$?
[[ "$rc" -eq 0 ]] || { echo "icmp-denied fallback exited $rc" >&2; exit 1; }
UU_GUEST_CONNECTIVITY_PARSE_RESULT "$out" "$rc" google.com
[[ "$UU_GUEST_CONNECTIVITY_STATUS" == "ok" ]]
[[ "$UU_GUEST_CONNECTIVITY_METHOD" == "curl" ]]
[[ "$UU_GUEST_CONNECTIVITY_NOTE" == *"ICMP blocked"* ]]

# (c) DNS failure classification distinguishes DNS_FAILED and gives actionable guidance
case_c="$WORK_DIR/case-dns-failed"
make_isolated_bin "$case_c"
cat > "$case_c/ping" <<'EOF'
#!/bin/sh
echo "ping: google.com: Temporary failure in name resolution" >&2
exit 2
EOF
cat > "$case_c/getent" <<'EOF'
#!/bin/sh
exit 2
EOF
chmod 755 "$case_c/ping" "$case_c/getent"

set +e
out=$(PATH="$case_c" sh -c "$probe_cmd")
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "dns failure unexpectedly succeeded" >&2; exit 1; }
if UU_GUEST_CONNECTIVITY_PARSE_RESULT "$out" "$rc" google.com; then
  echo "dns failure parsed as ok" >&2
  exit 1
fi
[[ "$UU_GUEST_CONNECTIVITY_CODE" == "DNS_FAILED" ]]
[[ "$(UU_GUEST_CONNECTIVITY_REASON_CODE)" == "DNS_FAILED" ]]
msg=$(UU_GUEST_CONNECTIVITY_FORMAT_MESSAGE LXC 106 docker-flacarr google.com)
[[ "$msg" == *"LXC 106 (docker-flacarr): skipped — DNS lookup failed for google.com"* ]]
[[ "$msg" == *"/etc/resolv.conf"* ]]

# Timeout (rc=124) classification
if UU_GUEST_CONNECTIVITY_PARSE_RESULT "" 124 google.com; then
  echo "timeout parsed as ok" >&2
  exit 1
fi
[[ "$UU_GUEST_CONNECTIVITY_CODE" == "TIMEOUT" ]]
[[ "$(UU_GUEST_CONNECTIVITY_REASON_CODE)" == "CONNECTIVITY_FAILED" ]]

# (d) Connectivity skip in update.sh records result explicitly once and skips CAPTURE_POST_UPDATE_STATUS
awk '
  /^UPDATE_GUEST_INTERNET_COMMAND\(\)/ { copy=1 }
  /^ARGUMENTS \(\) \{/ { if (copy) exit }
  copy
' "$ROOT_DIR/update.sh" > "$WORK_DIR/update-connectivity.sh"

awk '
  /^CONTAINER_UPDATE_START \(\) \{/ { copy=1 }
  /^# VM Update Start/ { if (copy) exit }
  copy
' "$ROOT_DIR/update.sh" > "$WORK_DIR/update-container-flow.sh"

(
  set +u
  # shellcheck source=../target-runtime.sh
  source "$ROOT_DIR/target-runtime.sh"
  # shellcheck source=../guest-connectivity.sh
  source "$ROOT_DIR/guest-connectivity.sh"
  # shellcheck disable=SC1091 # generated dynamically above
  source "$WORK_DIR/update-connectivity.sh"
  # shellcheck disable=SC1091 # generated dynamically above
  source "$WORK_DIR/update-container-flow.sh"

  export LOCAL_FILES="$WORK_DIR" TEMP_STATE_DIR="$WORK_DIR/state"
  mkdir -p "$TEMP_STATE_DIR"
  export CHECK_URL="google.com" CHECK_URL_EXE="ping" CHECK_DIST=false
  export RUNNING_CONTAINER=true STOPPED_CONTAINER=false ONLY=106 EXCLUDED=""
  export USE_INTERNAL_TARGET_SELECTION=false HOSTNAME="pve-node1"
  export UPDATE_FAILURE=false SINGLE_UPDATE=true

  EVENT_LOG="$WORK_DIR/events.log"
  : > "$EVENT_LOG"

  sleep() { :; }
  guest_id_matches() { [[ "$1" == *"$2"* ]]; }
  pct() {
    case "${1:-}" in
      list) printf 'VMID Status Lock Name\n106 running docker-flacarr\n' ;;
      status) printf 'status: running\n' ;;
      config) printf 'ostype: debian\n' ;;
      exec)
        if [[ "${3:-}" == hostname ]]; then
          printf 'docker-flacarr\n'
          return 0
        fi
        return 1
        ;;
    esac
  }
  RUN_PCT_COMMAND() {
    printf 'RUN_PCT_COMMAND:%s\n' "$1" >> "$EVENT_LOG"
    printf 'FAIL|DNS_FAILED|DNS lookup failed for google.com (check /etc/resolv.conf or bridge network)\n'
    return 1
  }
  API_UPDATE_REJECT_UNSAFE_SCRIPT_PATH() { return 0; }
  REQUIRE_PACKAGE_DATA_INVALIDATION() { return 0; }
  MARK_PACKAGE_DATA_INVALIDATED() { return 0; }
  MARK_PACKAGE_DATA_MUTATION_COMPLETE() {
    printf 'MUTATION_COMPLETE:%s\n' "$1" >> "$EVENT_LOG"
    return 0
  }
  STATUS_MODEL_RECORD() {
    printf 'STATUS_MODEL_RECORD:%s|%s|%s|%s\n' "$1" "$9" "${10}" "${11}" >> "$EVENT_LOG"
    return 0
  }
  RECORD_UPDATE_RESULT() {
    printf 'RECORD_UPDATE_RESULT:%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "${7:-}" "${8:-}" >> "$EVENT_LOG"
    return 0
  }
  CAPTURE_POST_UPDATE_STATUS() {
    printf 'CAPTURE_POST_UPDATE_STATUS:%s\n' "$1" >> "$EVENT_LOG"
    return 0
  }
  AUTO_REBOOT_GUEST() {
    printf 'AUTO_REBOOT_GUEST:%s\n' "$2" >> "$EVENT_LOG"
    return 0
  }

  CONTAINER_UPDATE_START >"$WORK_DIR/stdout.log" 2>&1

  [[ "$UPDATE_FAILURE" == true ]] || { echo "UPDATE_FAILURE not set" >&2; exit 1; }
  grep -Fq 'LXC 106 (docker-flacarr): skipped — DNS lookup failed for google.com' "$WORK_DIR/stdout.log"
  grep -Fq 'RECORD_UPDATE_RESULT:106|failed|1|DNS_FAILED|' "$EVENT_LOG"
  grep -Fq 'STATUS_MODEL_RECORD:106|error|DNS_FAILED|' "$EVENT_LOG"
  if grep -Fq 'CAPTURE_POST_UPDATE_STATUS:' "$EVENT_LOG"; then
    echo "CAPTURE_POST_UPDATE_STATUS was unexpectedly called after connectivity skip" >&2
    exit 1
  fi
  if grep -Fq 'AUTO_REBOOT_GUEST:' "$EVENT_LOG"; then
    echo "AUTO_REBOOT_GUEST was unexpectedly called after connectivity skip" >&2
    exit 1
  fi
)

echo 'multi-tier guest connectivity probe & skip recording tests: PASS'
