#!/bin/bash

# Small shared runtime helpers for the Target -> Transport -> Updater split.
# These wrappers only select an existing transport; they do not add retries,
# lifecycle handling, authentication, or update policy.

# Retry one bounded, read-only guest probe once after a transient failure.
# Callers retain responsibility for validating local probe configuration before
# invoking this helper.  Keeping the retry here makes check and update paths
# use the same attempt count and delay without retrying lifecycle or mutation
# commands.
UU_RETRY_READONLY_PROBE() {
  local probe="${1:-}"
  shift || true
  [[ -n "$probe" ]] || return 1
  declare -F "$probe" >/dev/null 2>&1 || return 1
  if "$probe" "$@"; then
    return 0
  fi
  sleep "${UU_PROBE_RETRY_DELAY:-1}"
  "$probe" "$@"
}

# Return success when the Proxmox VM configuration enables the QEMU Guest
# Agent.  Proxmox supports both the legacy shorthand (`agent: 1`) and the
# property form (`agent: enabled=1`), with optional comma-separated settings.
# This intentionally checks configuration only; runtime readiness is still
# established by the existing qm agent/guest-exec probes.
QGA_CONFIG_ENABLED() {
  local vmid="${1:-}" agent_value primary
  [[ "$vmid" =~ ^[0-9]+$ ]] || return 1
  agent_value=$(qm config "$vmid" 2>/dev/null |
    awk -F: '$1 ~ /^[[:space:]]*agent[[:space:]]*$/ {
      value=$2
      sub(/^[[:space:]]*/, "", value)
      print value
      exit
    }') || return 1
  primary=${agent_value%%,*}
  case "$primary" in
    1|enabled=1) return 0 ;;
    *) return 1 ;;
  esac
}

RUN_LOCAL_COMMAND() {
  "$@"
}

RUN_PCT_COMMAND() {
  local target_id="$1"
  shift
  timeout "${UU_CHECK_PCT_COMMAND_TIMEOUT:-120}" pct exec "$target_id" -- env LC_ALL=C LANG=C "$@"
}

RUN_SSH_COMMAND() {
  local host="$1" port="$2" user="$3"
  shift 3
  local identity_file="${RUN_SSH_IDENTITY_FILE:-}"
  local -a ssh_options=(-q -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=30 -o ServerAliveCountMax=6)
  if [[ -n "$identity_file" ]]; then
    ssh_options+=(-o IdentitiesOnly=yes -i "$identity_file")
  fi
  timeout "${UU_SSH_COMMAND_TIMEOUT:-120}" ssh "${ssh_options[@]}" -p "$port" "$user@$host" "$@"
}

REFRESH_APT_PACKAGE_LISTS() {
  local refresh_output refresh_rc lock_attempt=1 dns_attempt=1 clock_retried=0 _apt_had_xtrace=false
  local tmp_lists="" sandbox_opt=""
  local -a extra_opts=()
  UU_APT_LISTS_DIR=""
  while :; do
    _apt_had_xtrace=false
    if [[ $- == *x* ]]; then
      _apt_had_xtrace=true
      set +x
    fi
    refresh_rc=0
    refresh_output=$(RUN_LOCAL_COMMAND timeout "${UU_CHECK_APT_UPDATE_TIMEOUT:-120}" \
      env DEBIAN_FRONTEND=noninteractive apt-get update -y -o DPkg::Lock::Timeout=60 "${extra_opts[@]}" 2>&1) || refresh_rc=$?
    if [[ "$_apt_had_xtrace" == true ]]; then set -x; fi
    if [[ "$refresh_rc" -eq 0 ]]; then
      [[ "${DEBUG:-false}" == true && -n "$refresh_output" ]] &&
        printf '%s\n' "$refresh_output"
      return 0
    fi
    case "$refresh_output" in
      *"is not valid yet"*)
        if [[ "$clock_retried" -eq 0 ]]; then
          clock_retried=1
          printf '⚠️  Host/guest clock appears behind repository metadata; retrying apt-get update with relaxed date checks — verify NTP / systemd-timesyncd\n' >&2
          extra_opts=(-o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false -o Acquire::Max-FutureTime=604800)
          continue
        fi
        ;;
      *"Could not get lock"*|*"Unable to lock"*|*"Unable to acquire"*|*"is held by process"*)
        if [[ "$lock_attempt" -lt 6 ]]; then
          lock_attempt=$((lock_attempt + 1))
          sleep 5
          continue
        fi
        # Another process still holds /var/lib/apt/lists/lock.  For a read-only
        # check we do not need the shared lists lock: refresh into a private
        # temporary lists directory so counts remain live and accurate.
        tmp_lists=$(mktemp -d "${TMPDIR:-/tmp}/uu-apt-lists.XXXXXX" 2>/dev/null) || tmp_lists=""
        if [[ -n "$tmp_lists" ]]; then
          chmod 0755 "$tmp_lists" 2>/dev/null || true
          mkdir -p "$tmp_lists/partial" 2>/dev/null || true
          chmod 0777 "$tmp_lists/partial" 2>/dev/null || true
          sandbox_opt=""
          [[ "$(id -u 2>/dev/null || printf '1')" -eq 0 ]] && sandbox_opt="-o APT::Sandbox::User=root"
          _apt_had_xtrace=false
          if [[ $- == *x* ]]; then
            _apt_had_xtrace=true
            set +x
          fi
          refresh_rc=0
          # shellcheck disable=SC2086
          refresh_output=$(RUN_LOCAL_COMMAND timeout "${UU_CHECK_APT_UPDATE_TIMEOUT:-120}" \
            env DEBIAN_FRONTEND=noninteractive apt-get update -y \
            -o "Dir::State::lists=$tmp_lists" \
            -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= \
            $sandbox_opt "${extra_opts[@]}" 2>&1) || refresh_rc=$?
          if [[ "$_apt_had_xtrace" == true ]]; then set -x; fi
          if [[ "$refresh_rc" -eq 0 ]]; then
            UU_APT_LISTS_DIR="$tmp_lists"
            [[ "${DEBUG:-false}" == true && -n "$refresh_output" ]] &&
              printf '%s\n' "$refresh_output"
            return 0
          fi
          rm -rf -- "$tmp_lists" 2>/dev/null || true
          tmp_lists=""
        fi
        ;;
      *"Temporary failure resolving"*|*"Could not resolve"*)
        if [[ "$dns_attempt" -lt 3 ]]; then
          dns_attempt=$((dns_attempt + 1))
          sleep 5
          continue
        fi
        ;;
    esac
    SECURITY_APT_UPDATES=null
    NORMAL_APT_UPDATES=null
    APT_COUNTS_TOTAL=null
    [[ "${DEBUG:-false}" == true && -n "$refresh_output" ]] &&
      printf '%s\n' "$refresh_output"
    return "$refresh_rc"
  done
}

READ_APT_UPDATE_COUNTS() {
  local script="${APT_COUNT_SHELL_SCRIPT:-${LOCAL_FILES:-/etc/ultimate-updater}/apt-count.sh}"
  local python_script="${APT_COUNT_SCRIPT:-${LOCAL_FILES:-/etc/ultimate-updater}/apt-count.py}"
  local result lists_dir="" count_rc=0
  UU_APT_LISTS_DIR=""
  REFRESH_APT_PACKAGE_LISTS || return 1
  lists_dir="${UU_APT_LISTS_DIR:-}"
  if [[ ! -f "$script" ]]; then
    result=$(UU_APT_LISTS_DIR="$lists_dir" UU_PACKAGE_DETAILS=1 UU_INCLUDE_PHASED_UPDATES="${INCLUDE_PHASED_UPDATES:-false}" python3 "$python_script") || count_rc=$?
  else
    result=$(UU_APT_LISTS_DIR="$lists_dir" UU_PACKAGE_DETAILS=1 UU_INCLUDE_PHASED_UPDATES="${INCLUDE_PHASED_UPDATES:-false}" APT_COUNT_PYTHON_SCRIPT="$python_script" sh "$script") || count_rc=$?
  fi
  if [[ -n "$lists_dir" ]]; then
    rm -rf -- "$lists_dir" 2>/dev/null || true
    UU_APT_LISTS_DIR=""
  fi
  if [[ "$count_rc" -ne 0 || -z "$result" ]]; then
    SECURITY_APT_UPDATES=null
    NORMAL_APT_UPDATES=null
    APT_COUNTS_TOTAL=null
    return 1
  fi
  PARSE_APT_UPDATE_COUNTS "$result"
}

PARSE_APT_UPDATE_COUNTS() {
  local result="$1" total normal security known details
  IFS='|' read -r _ total normal security known details _ <<<"$result"
  if [[ ! "$total" =~ ^[0-9]+$ || ! "$normal" =~ ^[0-9]+$ ||
    ! "$security" =~ ^[0-9]+$ || "$known" != true ]]; then
    SECURITY_APT_UPDATES=null
    NORMAL_APT_UPDATES=null
    APT_COUNTS_TOTAL=null
    return 1
  fi
  # shellcheck disable=SC2034
  APT_COUNTS_TOTAL="$total"
  # shellcheck disable=SC2034
  NORMAL_APT_UPDATES="$normal"
  # shellcheck disable=SC2034
  SECURITY_APT_UPDATES="$security"
  PARSE_PACKAGE_DETAILS "$details" "$total"
  [[ $((normal + security)) -eq $total ]]
}

PARSE_PACKAGE_DETAILS() {
  local _pd_had_xtrace=false
  if [[ $- == *x* ]]; then
    _pd_had_xtrace=true
    set +x
  fi
  local encoded="${1:-}" total="${2:-}" normalized
  PACKAGE_DETAILS_JSON=""
  if [[ "$total" == 0 ]]; then
    PACKAGE_DETAILS_JSON='[]'
  fi
  if [[ -z "$encoded" ]]; then
    if [[ "$_pd_had_xtrace" == true ]]; then set -x; fi
    return 0
  fi
  normalized=$(printf '%s' "$encoded" | python3 -c '
import base64
import json
import sys

try:
    total = int(sys.argv[1])
    raw = base64.b64decode(sys.stdin.buffer.read().strip(), validate=True)
    items = json.loads(raw.decode("utf-8"))
    if not isinstance(items, list) or len(items) != total or len(items) > 10000:
        raise ValueError("package detail count mismatch")
    normalized = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"name", "old_version", "new_version"}:
            raise ValueError("invalid package detail object")
        values = {key: item[key] for key in ("name", "old_version", "new_version")}
        if any(not isinstance(value, str) or not value or len(value) > 512 or
               any(ord(char) < 32 for char in value) for value in values.values()):
            raise ValueError("invalid package detail value")
        normalized.append(values)
    print(json.dumps(normalized, ensure_ascii=False, separators=(",", ":")))
except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, base64.binascii.Error):
    raise SystemExit(1)
' "$total" 2>/dev/null) || {
    if [[ "$_pd_had_xtrace" == true ]]; then set -x; fi
    return 0
  }
  # shellcheck disable=SC2034  # consumed by the caller after parsing
  PACKAGE_DETAILS_JSON="$normalized"
  if [[ "$_pd_had_xtrace" == true ]]; then set -x; fi
}

APT_COUNT_REMOTE_COMMAND() {
  local _apt_cmd_had_xtrace=false
  if [[ $- == *x* ]]; then
    _apt_cmd_had_xtrace=true
    set +x
  fi
  local shell_script="${APT_COUNT_SHELL_SCRIPT:-${LOCAL_FILES:-/etc/ultimate-updater}/apt-count.sh}"
  local python_script="${APT_COUNT_SCRIPT:-${LOCAL_FILES:-/etc/ultimate-updater}/apt-count.py}"
  local shell_encoded python_encoded refresh_command phased_flag=false
  [[ "${INCLUDE_PHASED_UPDATES:-}" == true ]] && phased_flag=true
  if [[ "${UU_APT_COUNT_SKIP_REFRESH:-false}" == true ]]; then
    refresh_command=':'
  else
    # APT metadata refresh needs write access to /var/lib/apt/lists.  Keep
    # non-root SSH users fail-closed unless their existing non-interactive
    # sudo policy explicitly permits apt-get update.  Wait on APT/dpkg locks
    # (including /var/lib/apt/lists/lock, which DPkg::Lock::Timeout does not
    # cover).  If another process still holds /var/lib/apt/lists/lock after the
    # wait window, fall back to a lock-free temporary Dir::State::lists
    # directory for this read-only check so live update counts still succeed
    # without interfering with the concurrent apt process.
    # shellcheck disable=SC2016  # intentionally defer expansion to the remote shell
    refresh_command='_uu_la=1; _uu_da=1; _uu_clk=0; _uu_extra=""; _uu_tmp_lists=""; UU_APT_LISTS_DIR=""; trap '\''[ -n "${_uu_tmp_lists:-}" ] && rm -rf -- "$_uu_tmp_lists"'\'' EXIT; while :; do if [ "$(id -u)" -eq 0 ]; then _uu_out=$(DEBIAN_FRONTEND=noninteractive apt-get update -y -o DPkg::Lock::Timeout=60 $_uu_extra 2>&1); elif command -v sudo >/dev/null 2>&1; then _uu_out=$(sudo -n apt-get update -y -o DPkg::Lock::Timeout=60 $_uu_extra 2>&1); else exit 126; fi; _uu_rc=$?; [ "$_uu_rc" -eq 0 ] && break; case "$_uu_out" in *"is not valid yet"*) if [ "$_uu_clk" -eq 0 ]; then _uu_clk=1; _uu_extra="-o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false -o Acquire::Max-FutureTime=604800"; continue; fi ;; *"Could not get lock"*|*"Unable to lock"*|*"Unable to acquire"*|*"is held by process"*) if [ "$_uu_la" -lt 6 ]; then _uu_la=$((_uu_la + 1)); sleep 5; continue; fi; _uu_tmp_lists=$(mktemp -d "${TMPDIR:-/tmp}/uu-apt-lists.XXXXXX" 2>/dev/null || true); if [ -n "$_uu_tmp_lists" ]; then chmod 0755 "$_uu_tmp_lists" 2>/dev/null || true; mkdir -p "$_uu_tmp_lists/partial" 2>/dev/null || true; chmod 0777 "$_uu_tmp_lists/partial" 2>/dev/null || true; if [ "$(id -u)" -eq 0 ]; then _uu_out=$(DEBIAN_FRONTEND=noninteractive apt-get update -y -o Dir::State::lists="$_uu_tmp_lists" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o APT::Sandbox::User=root $_uu_extra 2>&1); else _uu_out=$(sudo -n apt-get update -y -o Dir::State::lists="$_uu_tmp_lists" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= $_uu_extra 2>&1); fi; _uu_rc=$?; if [ "$_uu_rc" -eq 0 ]; then UU_APT_LISTS_DIR="$_uu_tmp_lists"; export UU_APT_LISTS_DIR; break; fi; rm -rf -- "$_uu_tmp_lists" 2>/dev/null || true; _uu_tmp_lists=""; fi ;; *"Temporary failure resolving"*|*"Could not resolve"*) if [ "$_uu_da" -lt 3 ]; then _uu_da=$((_uu_da + 1)); sleep 5; continue; fi ;; esac; [ -n "$_uu_out" ] && printf "%s\n" "$_uu_out" | tail -n 6 >&2; exit "$_uu_rc"; done'
  fi
  if [[ ! -f "$shell_script" ]]; then
    if ! python_encoded=$(base64 -w0 "$python_script"); then
      if [[ "$_apt_cmd_had_xtrace" == true ]]; then set -x; fi
      return 1
    fi
    printf '%s && UU_APT_LISTS_DIR="${UU_APT_LISTS_DIR:-}" UU_PACKAGE_DETAILS=1 UU_INCLUDE_PHASED_UPDATES='"$phased_flag"' python3 -c %q' \
      "$refresh_command" "import base64;exec(base64.b64decode('$python_encoded'))"
    if [[ "$_apt_cmd_had_xtrace" == true ]]; then set -x; fi
    return 0
  fi
  if ! shell_encoded=$(base64 -w0 "$shell_script") || ! python_encoded=$(base64 -w0 "$python_script"); then
    if [[ "$_apt_cmd_had_xtrace" == true ]]; then set -x; fi
    return 1
  fi
  printf '%s && printf %%s %q | base64 -d | UU_APT_LISTS_DIR="${UU_APT_LISTS_DIR:-}" UU_PACKAGE_DETAILS=1 UU_INCLUDE_PHASED_UPDATES='"$phased_flag"' APT_COUNT_PYTHON_B64=%q sh -s' \
    "$refresh_command" "$shell_encoded" "$python_encoded"
  if [[ "$_apt_cmd_had_xtrace" == true ]]; then set -x; fi
}

READ_RPM_UPDATE_COUNTS() {
  local script="${RPM_COUNT_SCRIPT:-${LOCAL_FILES:-/etc/ultimate-updater}/rpm-count.py}"
  local result
  result=$(UU_PACKAGE_DETAILS=1 python3 "$script") || {
    RPM_COUNTS_TOTAL=null
    RPM_SECURITY_UPDATES=null
    RPM_NORMAL_UPDATES=null
    return 1
  }
  PARSE_RPM_UPDATE_COUNTS "$result"
}

PARSE_RPM_UPDATE_COUNTS() {
  local result="$1" marker status total normal security known details
  IFS='|' read -r marker status total normal security known details _ <<<"$result"
  if [[ "$marker" != UU_RPM_COUNTS || "$status" != ok ||
    ! "$total" =~ ^[0-9]+$ || "$normal" != null || "$security" != null ||
    "$known" != false ]]; then
    RPM_COUNTS_TOTAL=null
    RPM_SECURITY_UPDATES=null
    RPM_NORMAL_UPDATES=null
    return 1
  fi
  # shellcheck disable=SC2034
  RPM_COUNTS_TOTAL="$total"
  # shellcheck disable=SC2034
  RPM_SECURITY_UPDATES=null
  # shellcheck disable=SC2034
  RPM_NORMAL_UPDATES=null
  PARSE_PACKAGE_DETAILS "$details" "$total"
}

RPM_COUNT_REMOTE_COMMAND() {
  local _rpm_cmd_had_xtrace=false
  if [[ $- == *x* ]]; then
    _rpm_cmd_had_xtrace=true
    set +x
  fi
  local script="${RPM_COUNT_SCRIPT:-${LOCAL_FILES:-/etc/ultimate-updater}/rpm-count.py}"
  local encoded
  if ! encoded=$(base64 -w0 "$script"); then
    if [[ "$_rpm_cmd_had_xtrace" == true ]]; then set -x; fi
    return 1
  fi
  printf 'python3 -c %q' "import base64;exec(base64.b64decode('$encoded'))"
  if [[ "$_rpm_cmd_had_xtrace" == true ]]; then set -x; fi
}

PARSE_PACKAGE_UPDATE_COUNTS() {
  local result="$1" marker status manager total normal security known details
  IFS='|' read -r marker status manager total normal security known details _ <<<"$result"
  if [[ "$marker" != UU_PACKAGE_COUNTS || "$status" != ok ||
    ! "$total" =~ ^[0-9]+$ || "$normal" != null || "$security" != null ||
    "$known" != false ]]; then
    PACKAGE_COUNTS_TOTAL=null
    PACKAGE_NORMAL_UPDATES=null
    PACKAGE_SECURITY_UPDATES=null
    return 1
  fi
  # shellcheck disable=SC2034
  PACKAGE_COUNTS_TOTAL="$total"
  # shellcheck disable=SC2034
  PACKAGE_NORMAL_UPDATES=null
  # shellcheck disable=SC2034
  PACKAGE_SECURITY_UPDATES=null
  PARSE_PACKAGE_DETAILS "$details" "$total"
}

PACKAGE_COUNT_REMOTE_COMMAND() {
  local _pkg_cmd_had_xtrace=false
  if [[ $- == *x* ]]; then
    _pkg_cmd_had_xtrace=true
    set +x
  fi
  local manager="$1" script="${PACKAGE_COUNT_SCRIPT:-${LOCAL_FILES:-/etc/ultimate-updater}/package-count.sh}"
  local encoded
  if ! encoded=$(base64 -w0 "$script"); then
    if [[ "$_pkg_cmd_had_xtrace" == true ]]; then set -x; fi
    return 1
  fi
  printf 'printf %%s %q | base64 -d | sh -s -- %q' "$encoded" "$manager"
  if [[ "$_pkg_cmd_had_xtrace" == true ]]; then set -x; fi
}

CLASSIFY_SSH_EXIT() {
  case "$1" in
    0) printf 'SSH_OK' ;;
    124) printf 'SSH_TIMEOUT' ;;
    255) printf 'SSH_CONNECTION_FAILED' ;;
    *) printf 'REMOTE_COMMAND_FAILED' ;;
  esac
}

# Proxmox commands are noisy because the API prints task/UPID progress. Keep
# that implementation detail out of normal user logs while retaining the
# exact command output and return code for DEBUG and caller-side diagnostics.
RUN_PROXMOX_COMMAND() {
  if [[ "${DEBUG:-false}" == true ]]; then
    "$@"
  else
    "$@" >/dev/null 2>&1
  fi
}

RUN_PROXMOX_CAPTURE() {
  local rc
  PROXMOX_CAPTURE_OUTPUT=$("$@" 2>&1)
  rc=$?
  if [[ "${DEBUG:-false}" == true && -n "$PROXMOX_CAPTURE_OUTPUT" ]]; then
    printf '%s\n' "$PROXMOX_CAPTURE_OUTPUT"
  fi
  return "$rc"
}

UU_JOB_PROGRESS_WRITE() {
  local file="${UU_JOB_PROGRESS_FILE:-}"
  [[ -n "$file" ]] || return 0
  local completed="${1:-0}" total="${2:-0}" label="${3:-}" max_pct="${4:-99}" percent=0 tmp
  [[ "$completed" =~ ^[0-9]+$ ]] || completed=0
  [[ "$total" =~ ^[0-9]+$ ]] || total=0
  [[ "$max_pct" =~ ^[0-9]+$ ]] || max_pct=99
  if [[ "$total" -gt 0 ]]; then
    if (( completed > total )); then
      total="$completed"
    fi
    percent=$(( completed * 100 / total ))
    if (( percent > max_pct )); then
      percent="$max_pct"
    fi
  fi
  label=${label//$'\n'/ }
  label=${label//$'\r'/ }
  tmp="${file}.tmp.$$"
  if printf 'completed=%s\ntotal=%s\npercent=%s\nlabel=%s\n' \
    "$completed" "$total" "$percent" "$label" >"$tmp" 2>/dev/null; then
    chmod 0644 "$tmp" 2>/dev/null || true
    mv -f -- "$tmp" "$file" 2>/dev/null || rm -f -- "$tmp" 2>/dev/null || true
  else
    rm -f -- "$tmp" 2>/dev/null || true
  fi
}

UU_JOB_PROGRESS_INIT() {
  local total="${1:-0}" label="${2:-Starting…}"
  [[ "$total" =~ ^[0-9]+$ ]] || total=0
  UU_PROGRESS_COMPLETED=0
  UU_PROGRESS_TOTAL="$total"
  UU_JOB_PROGRESS_WRITE 0 "$total" "$label" 99
}

UU_JOB_PROGRESS_LABEL() {
  [[ -n "${UU_JOB_PROGRESS_FILE:-}" ]] || return 0
  local label="${1:-}"
  UU_JOB_PROGRESS_WRITE "${UU_PROGRESS_COMPLETED:-0}" "${UU_PROGRESS_TOTAL:-0}" "$label" 99
}

UU_JOB_PROGRESS_STEP() {
  [[ -n "${UU_JOB_PROGRESS_FILE:-}" ]] || return 0
  local delta="${1:-1}" label="${2:-}"
  [[ "$delta" =~ ^[0-9]+$ ]] || delta=1
  UU_PROGRESS_COMPLETED=$(( ${UU_PROGRESS_COMPLETED:-0} + delta ))
  if [[ "${UU_PROGRESS_TOTAL:-0}" =~ ^[0-9]+$ ]] && (( UU_PROGRESS_TOTAL > 0 && UU_PROGRESS_COMPLETED > UU_PROGRESS_TOTAL )); then
    UU_PROGRESS_TOTAL="$UU_PROGRESS_COMPLETED"
  fi
  UU_JOB_PROGRESS_WRITE "$UU_PROGRESS_COMPLETED" "${UU_PROGRESS_TOTAL:-0}" "$label" 99
}

