#!/bin/bash

# Session-independent execution boundary for the existing updater.
# Only the fixed "run" action is executed by systemd; target validation and
# update policy remain in the regular CLI/updater scripts.

set -o pipefail

JOB_STATE_DIR="${UU_JOB_STATE_DIR:-/var/lib/ultimate-updater/jobs}"
REMOTE_REF_DIR="$JOB_STATE_DIR/remote"
JOB_PREFIX="ultimate-updater-update-"
CHECK_PREFIX="ultimate-updater-check-"
REBOOT_PREFIX="ultimate-updater-reboot-"
REPAIR_PREFIX="ultimate-updater-repair-"
ARCANE_PREFIX="ultimate-updater-arcane-update-"
CHECK_WARNING_RC="${UU_CHECK_WARNING_RC:-10}"
UPDATE_WARNING_RC="${UU_UPDATE_WARNING_RC:-10}"
UPDATE_UNSUPPORTED_RC="${UU_UPDATE_UNSUPPORTED_RC:-21}"
MAX_COMPLETED_JOBS="${UU_MAX_COMPLETED_JOBS:-50}"
CHECK_SCRIPT="${UU_CHECK_SCRIPT:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/check-updates.sh}"
CHECK_CLI="${UU_CHECK_CLI:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/ultimate-updater}"
STATUS_MODEL_SCRIPT="${UU_STATUS_MODEL_SCRIPT:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/status-model.sh}"
STATUS_MODEL_FILE="${UU_STATUS_MODEL_FILE:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/status.json}"
UPDATE_CONFIG_FILE="${UU_UPDATE_CONFIG_FILE:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/update.conf}"
ARCANE_CONFIG_FILE="${UU_ARCANE_CONFIG_FILE:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/arcane.conf}"
ARCANE_CLIENT="${UU_ARCANE_CLIENT:-$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/web-ui/arcane_client.py}"
CLUSTER_TARGET_FILE="${UU_CLUSTER_TARGET_FILE:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/cluster-target.sh}"
INTERACTIVE_RUNTIME_DIR="${UU_INTERACTIVE_RUNTIME_DIR:-/run/ultimate-updater/jobs}"
PTY_BRIDGE="${UU_PTY_BRIDGE:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/job-pty-bridge.py}"
REMOTE_JOB_STATE_DIR="${UU_REMOTE_JOB_STATE_DIR:-/var/lib/ultimate-updater/jobs}"
RUNNER_PATH=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/$(basename -- "$0")
SYSTEMD_LOG_FILTER_ARGS=()

append_apprise_runtime_env() {
  local -n options="$1"
  local key value
  for key in UU_APPRISE_URLS_FILE UU_APPRISE_STATE_FILE UU_APPRISE_HELPER UU_APPRISE_PYTHON \
    UU_HEARTBEAT_URL_FILE UU_HEARTBEAT_TOKEN_FILE UU_HEARTBEAT_STATE_FILE; do
    value="${!key-}"
    [[ -n "$value" ]] || continue
    [[ "$value" == /* ]] || {
      printf 'Apprise runtime paths must be absolute.\n' >&2
      return 78
    }
    options+=("--setenv=$key=$value")
  done
}

# Remote job handback must use the same node-specific SSH policy as the
# forward update path.  Keep the helper optional for legacy installations
# that do not ship internal-ssh.sh.
REMOTE_INTERNAL_SSH_FILE="${UU_INTERNAL_SSH_FILE:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/internal-ssh.sh}"
if [[ -f "$REMOTE_INTERNAL_SSH_FILE" ]]; then
  # shellcheck disable=SC2034
  INTERNAL_SSH_CONFIG_FILE="${UU_INTERNAL_SSH_CONFIG_FILE:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/internal-ssh.conf}"
  # shellcheck disable=SC1090
  source "$REMOTE_INTERNAL_SSH_FILE"
fi
if [[ -f "$CLUSTER_TARGET_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$CLUSTER_TARGET_FILE"
fi

remote_node_ssh() {
  local owner_node="$1" owner_host="$2" port="$3" remote_command="$4"
  if declare -f INTERNAL_SSH_RESOLVE_NODE >/dev/null 2>&1; then
    INTERNAL_SSH_RESOLVE_NODE "$owner_node" "$owner_host" "$port" || return 1
    [[ "${INTERNAL_SSH_ENABLED:-true}" == true ]] || return 1
    INTERNAL_SSH_USE_IDENTITY || return 1
    ssh -q "${INTERNAL_SSH_ARGS[@]}" -p "$INTERNAL_SSH_PORT" \
      "${INTERNAL_SSH_USER}@${INTERNAL_SSH_HOST}" "$remote_command"
  else
    ssh -q -o BatchMode=yes -o ConnectTimeout=5 -p "$port" \
      "$owner_host" "$remote_command"
  fi
}

# A remote reference stores the canonical node identity separately from the
# SSH transport address.  Destructive workspace cleanup must verify both
# values against the cluster inventory before it can connect anywhere.
remote_owner_identity_valid() {
  local owner_node="$1" owner_host="$2" port="$3" canonical_host
  valid_remote_value "$owner_node" || return 1
  valid_remote_value "$owner_host" || return 1
  [[ "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ]] || return 1
  declare -f cluster_target_node_host_verified >/dev/null 2>&1 || return 1
  canonical_host=$(cluster_target_node_host_verified "$owner_node") || return 1
  if declare -f INTERNAL_SSH_RESOLVE_NODE >/dev/null 2>&1; then
    INTERNAL_SSH_RESOLVE_NODE "$owner_node" "$canonical_host" "$port" || return 1
    [[ "${INTERNAL_SSH_ENABLED:-true}" == true ]] || return 1
    [[ "$owner_host" == "$canonical_host" || "$owner_host" == "${INTERNAL_SSH_HOST:-}" ]] || return 1
    return 0
  fi
  [[ "$owner_host" == "$canonical_host" ]]
}

usage() {
  printf 'Usage: %s start UPDATE_SCRIPT TARGET | start-global UPDATE_SCRIPT | start-check TARGET CLI MODE | start-selfupdate UPDATE_SCRIPT BRANCH | start-reboot TARGET KIND HOST USER PORT IDENTITY LOCAL | start-repair TARGET KIND ACTION HOST USER PORT IDENTITY LOCAL | run UNIT TARGET UPDATE_SCRIPT | recover UNIT | recover-local UNIT TARGET UPDATE_SCRIPT | run-global UNIT UPDATE_SCRIPT | run-check UNIT TARGET CLI MODE | run-selfupdate UNIT BRANCH UPDATE_SCRIPT | run-reboot UNIT TARGET KIND HOST USER PORT IDENTITY LOCAL | run-repair UNIT TARGET KIND ACTION HOST USER PORT IDENTITY LOCAL | attach UNIT | cancel UNIT | clear [--include-running] | list [--cached|--target TARGET] | show UNIT | reconcile-remote UNIT | reconcile-remote-all\n' "$0"
}

valid_target() {
  case "$1" in
    host|local-host|[A-Za-z0-9][A-Za-z0-9_.-]*) return 0 ;;
    *) return 1 ;;
  esac
}

valid_global_target() {
  [[ "$1" == all-systems ]]
}

safe_unit_target() {
  case "$1" in
    host) printf 'host' ;;
    local-host) printf 'local-host' ;;
    *) printf '%s' "$1" | tr -cd '[:alnum:]_' ;;
  esac
}

now() {
  date -u '+%Y-%m-%dT%H:%M:%SZ'
}

configured_debug_enabled() {
  local value="${DEBUG:-}"
  if [[ -z "$value" && -f "$UPDATE_CONFIG_FILE" ]]; then
    value=$(awk -F= '$1 == "DEBUG" { sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); gsub(/^"|"$/, "", $2); gsub(/^\x27|\x27$/, "", $2); print $2; exit }' \
      "$UPDATE_CONFIG_FILE" 2>/dev/null || true)
  fi
  [[ "${value,,}" == true || "${value,,}" == 1 || "${value,,}" == yes ]]
}

configured_headless_enabled() {
  local value="${IN_HEADLESS_MODE:-}"
  if [[ -z "$value" && -f "$UPDATE_CONFIG_FILE" ]]; then
    value=$(awk -F= '$1 == "IN_HEADLESS_MODE" { sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); gsub(/^"|"$/, "", $2); gsub(/^\x27|\x27$/, "", $2); print $2; exit }' \
      "$UPDATE_CONFIG_FILE" 2>/dev/null || true)
  fi
  [[ "${value,,}" == true || "${value,,}" == 1 || "${value,,}" == yes ]]
}

systemd_major_version() {
  local version="" bin=""
  # On Debian/Proxmox hosts, the systemd binary lives under /usr/lib/systemd/systemd
  # or /lib/systemd/systemd rather than $PATH. Probe `systemd` first (preserving
  # overrides/test mocks), then standard PATH tools (`systemctl`, `systemd-run`),
  # then the canonical system binary locations.
  for bin in systemd systemctl systemd-run /usr/lib/systemd/systemd /lib/systemd/systemd; do
    if [[ "$bin" == /* ]]; then
      [[ -x "$bin" ]] || continue
    else
      command -v "$bin" >/dev/null 2>&1 || continue
    fi
    version=$("$bin" --version 2>/dev/null | awk 'NR == 1 && $1 == "systemd" { print $2; exit }')
    if [[ "$version" =~ ^[0-9]+$ ]]; then
      printf '%s\n' "$version"
      return 0
    fi
  done
  return 1
}

systemd_supports_log_rate_limit() {
  local version
  version=$(systemd_major_version) || return 1
  (( version >= 240 ))
}

systemd_supports_log_filter_patterns() {
  local version
  version=$(systemd_major_version) || return 1
  (( version >= 253 ))
}

prepare_systemd_log_filters() {
  SYSTEMD_LOG_FILTER_ARGS=()
  # Prevent journald from dropping bursts of job output (especially when
  # DEBUG=true or during large cluster runs) via its default per-unit rate limit.
  if systemd_supports_log_rate_limit; then
    SYSTEMD_LOG_FILTER_ARGS+=(
      '--property=LogRateLimitIntervalSec=0'
      '--property=LogRateLimitBurst=0'
    )
  fi
  configured_debug_enabled && return 0
  # LogFilterPatterns= was added in systemd 253.  Debian 12 ships systemd
  # 252, and passing this property to systemd-run makes the whole job fail
  # before the runner can execute the updater.
  systemd_supports_log_filter_patterns || return 0

  # Proxmox task clients write these messages directly to journald. They do
  # not travel through pct/qm stdout/stderr, so shell redirection cannot hide
  # them. Keep the filter narrow and unit-local; DEBUG=true leaves the full
  # journal untouched.
  SYSTEMD_LOG_FILTER_ARGS+=(
    '--property=LogFilterPatterns=~^<root@pam> (starting task UPID:|end task UPID:|.*UPID:).*'
    '--property=LogFilterPatterns=~^<root@pam> (snapshot|delete snapshot) (container|VM) [^:]+:.*'
    '--property=LogFilterPatterns=~^(starting|shutdown) (CT|VM) [^:]+: UPID:.*'
    '--property=LogFilterPatterns=~^(start|stop|resume|suspend) VM [^:]+: UPID:.*'
    '--property=LogFilterPatterns=~^VM [0-9]+ started with PID [0-9]+ using .*'
    '--property=LogFilterPatterns=~^push_file([[:space:]]|$).*'
  )
}

state_file() {
  printf '%s/%s.state' "$JOB_STATE_DIR" "$1"
}

progress_file() {
  printf '%s/%s.progress' "$JOB_STATE_DIR" "$1"
}

remote_log_file() {
  printf '%s/%s.log' "$JOB_STATE_DIR" "$1"
}

trace_log_file() {
  printf '%s/%s.trace.log' "$JOB_STATE_DIR" "$1"
}

write_job_progress() {
  local unit="$1" completed="${2:-0}" total="${3:-0}" label="${4:-}" file tmp percent=0
  [[ -n "$unit" ]] || return 0
  file=$(progress_file "$unit")
  [[ "$completed" =~ ^[0-9]+$ ]] || completed=0
  [[ "$total" =~ ^[0-9]+$ ]] || total=0
  if [[ "$total" -gt 0 ]]; then
    percent=$(( completed * 100 / total ))
    (( percent > 100 )) && percent=100
  fi
  label=${label//$'\n'/ }
  label=${label//$'\r'/ }
  mkdir -p "$JOB_STATE_DIR" 2>/dev/null || return 0
  tmp=$(mktemp "$JOB_STATE_DIR/.progress.XXXXXX" 2>/dev/null) || return 0
  if printf 'completed=%s\ntotal=%s\npercent=%s\nlabel=%s\n' \
    "$completed" "$total" "$percent" "$label" >"$tmp" 2>/dev/null; then
    chmod 0644 "$tmp" 2>/dev/null || true
    mv -f -- "$tmp" "$file" 2>/dev/null || rm -f -- "$tmp" 2>/dev/null || true
  else
    rm -f -- "$tmp" 2>/dev/null || true
  fi
}

complete_job_progress() {
  local unit="$1" label="${2:-Completed}" file total=1
  [[ -n "$unit" ]] || return 0
  file=$(progress_file "$unit")
  if [[ -f "$file" ]]; then
    total=$(state_value "$file" total 2>/dev/null || printf '1')
    [[ "$total" =~ ^[1-9][0-9]*$ ]] || total=1
  fi
  write_job_progress "$unit" "$total" "$total" "$label"
}

interactive_job_dir() {
  local key
  key=$(printf '%s' "$1" | sha256sum | cut -c1-16)
  printf '%s/%s' "$INTERACTIVE_RUNTIME_DIR" "$key"
}

interactive_socket() {
  printf '%s/control.sock' "$(interactive_job_dir "$1")"
}

cancel_marker() {
  printf '%s/%s.cancel' "$JOB_STATE_DIR" "$1"
}

prepare_interactive_runtime() {
  local unit="$1" directory
  [[ "$unit" =~ ^ultimate-updater-(update|check|reboot|repair|arcane-update)-[A-Za-z0-9_.-]+$ ]] || return 2
  mkdir -p "$INTERACTIVE_RUNTIME_DIR" || return 1
  chmod 0700 "$INTERACTIVE_RUNTIME_DIR" || return 1
  directory=$(interactive_job_dir "$unit")
  mkdir -p "$directory" || return 1
  chmod 0700 "$directory" || return 1
  printf '%s\n' "$unit" > "$directory/unit" || return 1
  chmod 0600 "$directory/unit" || return 1
}

cleanup_interactive_runtime() {
  local unit="$1" directory
  [[ "$unit" =~ ^ultimate-updater-(update|check|reboot|repair|arcane-update)-[A-Za-z0-9_.-]+$ ]] || return 2
  directory=$(interactive_job_dir "$unit")
  [[ -d "$directory" ]] || return 0
  rm -f -- "$directory/control.sock" 2>/dev/null || true
  rm -f -- "$directory/unit" 2>/dev/null || true
  rmdir -- "$directory" 2>/dev/null || true
}

remote_ref_file() {
  printf '%s/%s.ref' "$REMOTE_REF_DIR" "$1"
}

remote_cache_file() {
  printf '%s/%s.cache' "$REMOTE_REF_DIR" "$1"
}

state_value() {
  local file="$1" key="$2" fd value
  # Retention may unlink a file after a caller has enumerated it.  Open the
  # file once and let awk read the descriptor, so the contents remain
  # available even if the directory entry disappears meanwhile.
  [[ -f "$file" && -r "$file" ]] || return 1
  exec {fd}<"$file" 2>/dev/null || return 1
  if ! value=$(awk -F= -v wanted="$key" \
    '$1 == wanted {sub(/^[^=]*=/, ""); print; exit}' <&"$fd"); then
    exec {fd}<&-
    return 1
  fi
  exec {fd}<&-
  printf '%s\n' "$value"
}

write_state() {
  local unit="$1" target="$2" state="$3" started="$4" finished="$5"
  local exit_code="$6" message="${7:-}" type="${8:-${UU_JOB_TYPE:-update}}"
  local source="${9:-${UU_JOB_SOURCE:-}}" file temp
  file=$(state_file "$unit")
  temp="$file.tmp.$$"
  {
    printf 'schema_version=1\n'
    printf 'unit=%s\n' "$unit"
    printf 'target=%s\n' "$target"
    printf 'state=%s\n' "$state"
    printf 'started_at=%s\n' "$started"
    printf 'finished_at=%s\n' "$finished"
    printf 'exit_code=%s\n' "$exit_code"
    printf 'type=%s\n' "$type"
    printf 'message=%s\n' "$message"
    printf 'source=%s\n' "$source"
    printf 'guest_job_id=%s\n' "${UU_GUEST_JOB_ID:-}"
    printf 'interactive=%s\n' "${UU_JOB_INTERACTIVE:-false}"
    if [[ "${UU_JOB_INTERACTIVE:-false}" == true ]]; then
      printf 'socket_path=%s\n' "$(interactive_socket "$unit")"
    fi
  } > "$temp" || return 1
  chmod 0644 "$temp" || return 1
  mv -f -- "$temp" "$file"
  case "$state" in
    completed|completed_with_warnings|skipped|failed|interrupted|cancelled)
      if [[ "$state" == cancelled ]]; then
        rm -f -- "$(cancel_marker "$unit")" 2>/dev/null || true
      fi
      cleanup_completed_jobs || true ;;
  esac
}

cancel_requested() {
  [[ -f "$(cancel_marker "$1")" ]]
}

request_cancel() {
  local unit="$1" file state marker job_type job_source stop_rc=0
  valid_unit "$unit" || { printf 'Invalid job ID: %s\n' "$unit" >&2; return 2; }
  file=$(state_file "$unit")
  [[ -f "$file" ]] || { printf 'Job not found: %s\n' "$unit" >&2; return 4; }
  state=$(state_value "$file" state)
  case "$state" in
    running|pending|starting|unresolved) ;;
    *) printf 'Job is no longer running: %s (%s)\n' "$unit" "$state" >&2; return 3 ;;
  esac
  marker=$(cancel_marker "$unit")
  if [[ -e "$marker" ]]; then
    printf 'Cancellation already requested: %s\n' "$unit" >&2
    return 6
  fi
  : > "$marker" || { printf 'Could not record cancellation request: %s\n' "$unit" >&2; return 1; }
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$unit" || stop_rc=$?
    if (( stop_rc != 0 )) && job_unit_active "$unit"; then
      rm -f -- "$marker" 2>/dev/null || true
      printf 'Could not stop job unit: %s\n' "$unit" >&2
      return 1
    fi
  fi
  cleanup_interactive_runtime "$unit" || true
  # A systemd stop may terminate the runner before its post-command cancel
  # handling gets a chance to publish the state.  Once the exact unit has
  # stopped, make the cancellation result authoritative for every job type.
  state=$(state_value "$file" state 2>/dev/null || printf '')
  if [[ "$state" == running || "$state" == pending || "$state" == starting || "$state" == unresolved ]]; then
    job_type=$(state_value "$file" type 2>/dev/null || printf '')
    [[ -n "$job_type" ]] || job_type="update"
    job_source=$(state_value "$file" source 2>/dev/null || printf '')
    UU_JOB_INTERACTIVE="$(state_value "$file" interactive 2>/dev/null || printf 'false')" \
      write_state "$unit" "$(state_value "$file" target)" cancelled \
      "$(state_value "$file" started_at)" "$(now)" 130 "Job cancelled by user." \
      "$job_type" "$job_source" || return 1
  fi
  printf 'Cancellation requested: %s\n' "$unit"
  return 0
}

clear_job_queue() {
  local include_running=false file unit state cleared=0 stopped=0 remaining=0
  if [[ "${1:-}" == "--include-running" ]]; then
    include_running=true
  elif [[ -n "${1:-}" ]]; then
    usage >&2
    return 2
  fi
  if [[ ! -d "$JOB_STATE_DIR" ]]; then
    printf 'cleared=0\nstopped=0\nremaining=0\n'
    return 0
  fi
  acquire_start_lock || { printf 'Could not acquire the job queue lock.\n' >&2; return 1; }
  shopt -s nullglob
  for file in "$JOB_STATE_DIR"/*.state; do
    unit=$(state_value "$file" unit 2>/dev/null || printf '')
    state=$(state_value "$file" state 2>/dev/null || printf '')
    if [[ -z "$unit" ]]; then
      unit=${file##*/}; unit=${unit%.state}
    fi
    case "$state" in
      running|pending|starting|unresolved)
        if [[ "$include_running" == true ]]; then
          if valid_unit "$unit"; then
            request_cancel "$unit" >/dev/null 2>&1 || true
            stopped=$((stopped + 1))
          fi
          cleanup_interactive_runtime "$unit" || true
          rm -f -- "$file" "$(progress_file "$unit")" "$(cancel_marker "$unit")" "$(remote_ref_file "$unit")" "$(remote_cache_file "$unit")" "$(remote_log_file "$unit")" 2>/dev/null || true
          cleared=$((cleared + 1))
        else
          remaining=$((remaining + 1))
        fi
        ;;
      *)
        if valid_unit "$unit"; then
          cleanup_interactive_runtime "$unit" || true
        fi
        rm -f -- "$file" "$(progress_file "$unit")" "$(cancel_marker "$unit")" "$(remote_ref_file "$unit")" "$(remote_cache_file "$unit")" "$(remote_log_file "$unit")" 2>/dev/null || true
        cleared=$((cleared + 1))
        ;;
    esac
  done
  if [[ -d "$REMOTE_REF_DIR" ]]; then
    for file in "$REMOTE_REF_DIR"/*.ref; do
      unit=$(state_value "$file" unit 2>/dev/null || printf '')
      [[ -n "$unit" ]] || { unit=${file##*/}; unit=${unit%.ref}; }
      if [[ "$include_running" == true || "$(state_value "$file" status_refresh 2>/dev/null || printf '')" == "done" ]]; then
        rm -f -- "$file" "$(remote_cache_file "$unit")" "$(remote_log_file "$unit")" 2>/dev/null || true
        cleared=$((cleared + 1))
      fi
    done
  fi
  # Remove any orphaned cancel markers, progress files, or local job logs.
  for file in "$JOB_STATE_DIR"/*.cancel "$JOB_STATE_DIR"/*.progress; do
    unit=${file##*/}; unit=${unit%.cancel}; unit=${unit%.progress}
    [[ -f "$JOB_STATE_DIR/$unit.state" ]] || rm -f -- "$file" 2>/dev/null || true
  done
  for file in "$JOB_STATE_DIR"/*.log; do
    unit=${file##*/}; unit=${unit%.log}
    [[ -f "$JOB_STATE_DIR/$unit.state" || -f "$REMOTE_REF_DIR/$unit.ref" ]] || rm -f -- "$file" 2>/dev/null || true
  done
  printf 'cleared=%d\nstopped=%d\nremaining=%d\n' "$cleared" "$stopped" "$remaining"
  return 0
}

ensure_state_dir() {
  mkdir -p "$JOB_STATE_DIR" || return 1
  chmod 0755 "$JOB_STATE_DIR" || return 1
  cleanup_completed_jobs || true
}

valid_unit() {
  [[ "$1" =~ ^ultimate-updater-(update|check|reboot|repair|arcane-update)-[A-Za-z0-9_.-]+$ ]]
}

valid_remote_value() {
  [[ -n "$1" && "$1" != *[!A-Za-z0-9_.:-]* ]]
}

REMOTE_CONTEXT_WORKSPACE=""
REMOTE_CONTEXT_OWNER_NODE=""
REMOTE_CONTEXT_OWNER_HOST=""
REMOTE_CONTEXT_PORT=""

remote_reconciliation_context_valid() {
  local ref_file="$1" unit workspace owner_node owner_host port
  REMOTE_CONTEXT_WORKSPACE=""
  REMOTE_CONTEXT_OWNER_NODE=""
  REMOTE_CONTEXT_OWNER_HOST=""
  REMOTE_CONTEXT_PORT=""
  [[ -f "$ref_file" && -r "$ref_file" ]] || return 1
  unit=$(state_value "$ref_file" unit 2>/dev/null || printf '')
  valid_unit "$unit" || return 1
  workspace=$(state_value "$ref_file" workspace 2>/dev/null || printf '')
  [[ -z "$workspace" ||
    "$workspace" =~ ^/tmp/ultimate-updater-update-node-[0-9]+-[0-9]+-[0-9]+$ ]] || return 1
  owner_node=$(state_value "$ref_file" owner_node 2>/dev/null || printf '')
  owner_host=$(state_value "$ref_file" owner_host 2>/dev/null || printf '')
  port=$(state_value "$ref_file" port 2>/dev/null || printf '')
  remote_owner_identity_valid "$owner_node" "$owner_host" "$port" || return 1
  REMOTE_CONTEXT_WORKSPACE="$workspace"
  REMOTE_CONTEXT_OWNER_NODE="$owner_node"
  REMOTE_CONTEXT_OWNER_HOST="$owner_host"
  REMOTE_CONTEXT_PORT="$port"
}

write_remote_ref() {
  local unit="$1" target="$2" owner_node="$3" owner_host="$4" port="$5" workspace="${6:-}" parent_unit="${7:-${UU_JOB_UNIT:-}}" file temp
  valid_unit "$unit" || return 2
  valid_target "$target" || return 2
  valid_remote_value "$owner_node" || return 2
  valid_remote_value "$owner_host" || return 2
  [[ "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ]] || return 2
  [[ -z "$workspace" || "$workspace" =~ ^/tmp/ultimate-updater-update-node-[0-9]+-[0-9]+-[0-9]+$ ]] || return 2
  if [[ -n "$parent_unit" ]] && ! valid_unit "$parent_unit"; then
    parent_unit=""
  fi
  mkdir -p "$REMOTE_REF_DIR" || return 1
  chmod 0755 "$REMOTE_REF_DIR" || return 1
  file=$(remote_ref_file "$unit")
  temp="$file.tmp.$$"
  {
    printf 'schema_version=1\n'
    printf 'unit=%s\n' "$unit"
    printf 'target=%s\n' "$target"
    printf 'owner_node=%s\n' "$owner_node"
    printf 'owner_host=%s\n' "$owner_host"
    printf 'port=%s\n' "$port"
    printf 'registered_at=%s\n' "$(now)"
    printf 'status_refresh=pending\n'
    printf 'workspace=%s\n' "$workspace"
    [[ -z "$parent_unit" ]] || printf 'parent_unit=%s\n' "$parent_unit"
  } > "$temp" || return 1
  chmod 0644 "$temp" || return 1
  mv -f -- "$temp" "$file"
}

mark_remote_status_refresh() {
  local unit="$1" result="$2" file temp
  file=$(remote_ref_file "$unit")
  [[ -f "$file" ]] || return 1
  temp="$file.tmp.$$"
  awk -F= -v result="$result" '$1 != "status_refresh" { print } END { print "status_refresh=" result }' \
    "$file" > "$temp" || return 1
  chmod 0644 "$temp" || return 1
  mv -f -- "$temp" "$file"
}

refresh_remote_target_status() {
  local unit="$1" owner_node="$2" target="$3" refresh_state refresh_rc=0 lock
  local ref_file workspace local_status_file remote_status_file filtered_status_file prune_lock owner_host port
  local expected_status_target expected_node
  ref_file=$(remote_ref_file "$unit")
  refresh_state=$(state_value "$ref_file" status_refresh)
  # A failed refresh is retryable.  It may only mean that the remote host or
  # its workspace was temporarily unavailable; it must not become a stale
  # terminal state that hides a later completed remote job.
  [[ "$refresh_state" == "done" ]] && return 0
  # Coordinate with cleanup_remote_refs: either reconciliation or pruning owns
  # this lock while it decides what to do with the reference and workspace.
  prune_lock="$ref_file.prune.lock"
  mkdir "$prune_lock" 2>/dev/null || return 0
  lock="$ref_file.refresh.lock"
  if ! mkdir "$lock" 2>/dev/null; then
    rmdir "$prune_lock" 2>/dev/null || true
    return 0
  fi
  if ! remote_reconciliation_context_valid "$ref_file"; then
    printf 'Remote reconciliation context is invalid for %s; keeping the reference pending.\n' \
      "$target" >&2
    mark_remote_status_refresh "$unit" pending || true
    rmdir "$lock" 2>/dev/null || true
    rmdir "$prune_lock" 2>/dev/null || true
    return 0
  fi
  workspace="$REMOTE_CONTEXT_WORKSPACE"
  owner_node="$REMOTE_CONTEXT_OWNER_NODE"
  owner_host="$REMOTE_CONTEXT_OWNER_HOST"
  port="$REMOTE_CONTEXT_PORT"
  if [[ ( "$target" =~ ^[0-9]+$ || "$target" == node-* ) && -n "$workspace" && -x "$CHECK_CLI" ]]; then
    local_status_file=$(mktemp)
    remote_status_file="$workspace/status.json"
    expected_status_target="$target"
    if [[ "$target" =~ ^[0-9]+$ || "$target" == node-* ]]; then
      # A guest handback is scoped to exactly one target. Do not import a
      # worker artifact containing an unrelated target: a stale or contaminated
      # record could otherwise reach STATUS_MODEL_FINISH and collide with a
      # different controller identity (for example 922 during an update of
      # 928). Node handbacks remain multi-target because they intentionally
      # represent the owning node's inventory.
      filtered_status_file="${local_status_file}.filtered"
    fi
    if [[ "$target" == node-* ]]; then
      expected_node="${target#node-}"
      expected_status_target="host:$expected_node"
    fi
    if remote_node_ssh "$owner_node" \
      "$owner_host" "$port" \
      "cat $(printf '%q' "$remote_status_file")" > "$local_status_file" 2>/dev/null &&
      [[ -s "$local_status_file" ]]; then
      if [[ "$target" =~ ^[0-9]+$ ]]; then
        if python3 - "$local_status_file" "$filtered_status_file" "$target" <<'PY'
import json
import sys

source, destination, wanted = sys.argv[1:]
with open(source, encoding="utf-8") as handle:
    payload = json.load(handle)
targets = payload.get("targets")
if not isinstance(targets, list) or len(targets) != 1:
    raise SystemExit(1)
target = targets[0]
if not isinstance(target, dict) or str(target.get("id")) != wanted:
    raise SystemExit(1)
with open(destination, "w", encoding="utf-8") as handle:
    json.dump({"schema_version": payload.get("schema_version", 1), "targets": [target]}, handle)
PY
        then
          mv -- "$filtered_status_file" "$local_status_file"
        else
          refresh_rc=1
        fi
      elif [[ "$target" == node-* ]]; then
        if python3 - "$local_status_file" "$filtered_status_file" "$expected_node" <<'PY'
import json
import sys

source, destination, node = sys.argv[1:]
with open(source, encoding="utf-8") as handle:
    payload = json.load(handle)
targets = [item for item in payload.get("targets", [])
           if isinstance(item, dict) and
           (str(item.get("id")) == f"host:{node}" or item.get("node") == node)]
if not any(str(item.get("id")) == f"host:{node}" for item in targets):
    raise SystemExit(1)
with open(destination, "w", encoding="utf-8") as handle:
    json.dump({"schema_version": payload.get("schema_version", 1), "targets": targets}, handle)
PY
        then
          mv -- "$filtered_status_file" "$local_status_file"
        else
          refresh_rc=1
        fi
      fi
      if [[ "$refresh_rc" -eq 0 ]] && validate_status_target "$local_status_file" "$expected_status_target" &&
        "$CHECK_CLI" status-import "$local_status_file" </dev/null &&
        validate_status_target "$STATUS_MODEL_FILE" "$expected_status_target"; then
        # The status artifact is the authoritative reconciliation result.  In
        # particular, a remote update may legitimately have a non-zero
        # update exit code while its terminal status was imported correctly.
        # Do not use post-update-status.rc to decide whether reconciliation
        # succeeded; sync_remote_last_update() preserves that result below.
        refresh_rc=0
        # Read the capture marker for compatibility/diagnostics, but do not
        # let a non-zero update result turn a successful status import into a
        # failed reconciliation.
        remote_node_ssh "$owner_node" \
          "$owner_host" "$port" \
          "cat $(printf '%q' "$workspace/post-update-status.rc")" >/dev/null 2>&1 || true
        remote_node_ssh "$owner_node" \
          "$owner_host" "$port" \
          "rm -rf -- $(printf '%q' "$workspace")" >/dev/null 2>&1 || true
      else
        refresh_rc=1
      fi
    else
      refresh_rc=1
    fi
    rm -f -- "$local_status_file"
    [[ -z "$filtered_status_file" ]] || rm -f -- "$filtered_status_file"
  elif [[ -x "$CHECK_CLI" ]]; then
    if [[ "$target" == node-* ]]; then
      UU_CHECK_JOB_EXECUTION=true UU_DEFER_NOTIFICATION=true "$CHECK_CLI" check-node "$owner_node" </dev/null || refresh_rc=$?
    else
      UU_CHECK_JOB_EXECUTION=true UU_DEFER_NOTIFICATION=true "$CHECK_CLI" check "$target" </dev/null || refresh_rc=$?
    fi
  else
    refresh_rc=127
  fi
  if [[ "$refresh_rc" -eq 0 ]]; then
    mark_remote_status_refresh "$unit" "done" || true
  else
    # Keep the reference eligible for a later status refresh.  The remote job
    # itself is not retried and no new worker is started here.
    mark_remote_status_refresh "$unit" "pending" || true
    printf 'Remote post-update status refresh failed for %s (exit code %s).\n' \
      "$target" "$refresh_rc" >&2
  fi
  rmdir "$lock" 2>/dev/null || true
  rmdir "$prune_lock" 2>/dev/null || true
  return 0
}

remote_ref_line() {
  local unit="$1" file ref_unit owner_node owner_host port
  valid_unit "$unit" || return 2
  file=$(remote_ref_file "$unit")
  [[ -f "$file" ]] || return 1
  ref_unit=$(state_value "$file" unit)
  owner_node=$(state_value "$file" owner_node)
  owner_host=$(state_value "$file" owner_host)
  port=$(state_value "$file" port)
  [[ "$ref_unit" == "$unit" ]] || return 1
  valid_remote_value "$owner_node" && valid_remote_value "$owner_host" || return 1
  [[ "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ]] || return 1
  remote_reconciliation_context_valid "$file" || return 1
  owner_node="$REMOTE_CONTEXT_OWNER_NODE"
  owner_host="$REMOTE_CONTEXT_OWNER_HOST"
  port="$REMOTE_CONTEXT_PORT"
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$ref_unit" "$(state_value "$file" target)" "$owner_node" "$owner_host" "$port"
}

show_job() {
  local unit="$1" file ref_line target owner_node owner_host port remote_state socket_available
  valid_unit "$unit" || { printf 'Invalid job ID: %s\n' "$unit" >&2; return 2; }
  file=$(state_file "$unit")
  if [[ -f "$file" && "$(state_value "$file" unit)" == "$unit" ]]; then
    socket_available=false
    if [[ "$(state_value "$file" state)" == running && "$(state_value "$file" interactive)" == true ]]; then
      socket_available=true
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t\t%s\t%s\t%s\n' \
      "$unit" "$(state_value "$file" target)" "$(state_value "$file" state)" \
      "$(state_value "$file" started_at)" "$(state_value "$file" finished_at)" \
      "$(state_value "$file" exit_code)" "$(state_value "$file" type)" \
      "$(state_value "$file" source)" "$(state_value "$file" interactive)" \
      "$socket_available"
    return 0
  fi
  ref_line=$(remote_ref_line "$unit") || return 1
  IFS=$'\t' read -r unit target owner_node owner_host port <<< "$ref_line"
  remote_state=$(remote_state_line "$unit" "$target" "$owner_node" "$owner_host" "$port") || return 1
  printf '%s\n' "$remote_state"
}

remote_state_line() {
  local unit="$1" target="$2" owner_node="$3" owner_host="$4" port="$5" output remote_line
  local remote_state_file="$REMOTE_JOB_STATE_DIR/$unit.state"
  local ref_file registered_at
  ref_file=$(remote_ref_file "$unit")
  registered_at=$(state_value "$ref_file" registered_at)
  if ! remote_reconciliation_context_valid "$ref_file"; then
    printf '%s\t%s\tremote_unavailable\t%s\t\t\t%s\n' \
      "$unit" "$target" "${registered_at:-$(now)}" "$(state_value "$ref_file" owner_node 2>/dev/null || printf '')"
    return 0
  fi
  owner_node="$REMOTE_CONTEXT_OWNER_NODE"
  owner_host="$REMOTE_CONTEXT_OWNER_HOST"
  port="$REMOTE_CONTEXT_PORT"
  printf -v remote_command 'if [[ -f %q ]]; then cat %q; else exit 1; fi' \
    "$remote_state_file" "$remote_state_file"
  if output=$(remote_node_ssh "$owner_node" "$owner_host" "$port" \
      "$remote_command" 2>/dev/null); then
    remote_line=$(awk -F= -v owner="$owner_node" '
      { values[$1]=$0; sub(/^[^=]*=/, "", values[$1]) }
      END {
        if (values["unit"] == "") exit 1
        printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", values["unit"], values["target"],
          values["state"], values["started_at"], values["finished_at"], values["exit_code"],
          values["type"], owner, values["source"], values["interactive"],
          (values["state"] == "running" && values["interactive"] == "true" ? "true" : "false")
      }' <<< "$output") || remote_line=""
    if [[ -n "$remote_line" ]]; then
      cache_remote_state_line "$unit" "$remote_line" || true
      printf '%s\n' "$remote_line"
      return 0
    fi
  fi
  printf '%s\t%s\tremote_unavailable\t%s\t\t\t%s\n' \
    "$unit" "$target" "${registered_at:-$(now)}" "$owner_node"
}

cache_remote_state_line() {
  local unit="$1" remote_line="$2" file temp
  valid_unit "$unit" || return 2
  [[ -n "$remote_line" && "$remote_line" != *$'\n'* ]] || return 1
  mkdir -p "$REMOTE_REF_DIR" || return 1
  file=$(remote_cache_file "$unit")
  temp="$file.tmp.$$"
  printf '%s\n' "$remote_line" > "$temp" || return 1
  chmod 0644 "$temp" || return 1
  mv -f -- "$temp" "$file"
}

remote_cached_state_line() {
  local unit="$1" file="$2" line
  [[ -f "$file" && -r "$file" ]] || return 1
  line=$(head -n 1 -- "$file") || return 1
  [[ "$line" == "$unit"$'\t'* ]] || return 1
  printf '%s\n' "$line"
}

cached_local_state_line() {
  local file="$1"
  [[ -f "$file" && -r "$file" ]] || return 1
  awk -F= '
    { values[$1]=$0; sub(/^[^=]*=/, "", values[$1]) }
    END {
      if (values["unit"] == "" || values["target"] == "" || values["state"] == "") exit 1
      printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t\t%s\t%s\tfalse\n",
        values["unit"], values["target"], values["state"], values["started_at"],
        values["finished_at"], values["exit_code"], values["type"], values["source"],
        values["interactive"]
    }' "$file"
}

sync_remote_last_update() {
  local target="$1" state="$2" finished="$3" exit_code="$4"
  local status_file="${UU_STATUS_MODEL_FILE:-/etc/ultimate-updater/status.json}"
  local status_lock_file="${status_file}.lock" status_lock_fd status_target="$target"
  [[ "$state" == completed || "$state" == completed_with_warnings || "$state" == skipped || "$state" == failed || "$state" == interrupted ]] || return 0
  [[ "$target" =~ ^[0-9]+$ || "$target" == node-* ]] || return 0
  if [[ "$target" == node-* ]]; then
    status_target="host:${target#node-}"
  fi
  [[ "$exit_code" =~ ^[0-9]+$ ]] || exit_code=1
  exec {status_lock_fd}>"$status_lock_file" || return 1
  if ! flock -x "$status_lock_fd"; then
    exec {status_lock_fd}>&-
    return 1
  fi
  python3 - "$status_file" \
    "$status_target" "$state" "$finished" "$exit_code" <<'PY'
import json
import os
import sys
import tempfile

status_file, target_id, job_state, finished, exit_code = sys.argv[1:]
try:
    with open(status_file, encoding="utf-8") as source:
        payload = json.load(source)
except (FileNotFoundError, OSError, ValueError):
    return_code = 0
    raise SystemExit(return_code)

targets = payload.get("targets") if isinstance(payload, dict) else None
if not isinstance(targets, list):
    raise SystemExit(0)
record = next((item for item in targets
               if isinstance(item, dict) and str(item.get("id")) == target_id), None)
if record is None:
    raise SystemExit(0)

last_update = record.get("last_update")
if not isinstance(last_update, dict):
    last_update = {}
else:
    last_update = dict(last_update)
effective_exit_code = int(exit_code)
message = None
pending_before = last_update.get("pending_before")
valid_pending = type(pending_before) is int and pending_before >= 0
current_status = str(last_update.get("status") or "").lower()
positive_result = valid_pending and pending_before > 0 and current_status in {
    "success", "completed", "completed_with_warnings"
}
existing_exit_code = last_update.get("exit_code")
if type(existing_exit_code) is not int or isinstance(existing_exit_code, bool):
    existing_exit_code = 1

def fail_closed_baseline():
    global status, effective_exit_code, message
    status = "failed"
    effective_exit_code = 97 if "pending_before" in last_update else 96
    code = "PENDING_BEFORE_INVALID" if "pending_before" in last_update else "PENDING_BEFORE_UNAVAILABLE"
    message = f"{code}: pending_before baseline is not valid; update success cannot be proven"

if job_state == "completed" and exit_code == "0":
    if not valid_pending:
        fail_closed_baseline()
    elif pending_before == 0:
        status = "skipped"
        effective_exit_code = 10
    else:
        status = "success"
elif job_state in {"completed_with_warnings", "skipped"}:
    # A positive worker result must remain visible when the process-level
    # state only records a warning or an old neutral exit.  Do not let the
    # controller turn a real mutation into a no-op during handback.
    if positive_result:
        status = "completed_with_warnings"
        effective_exit_code = 0
    elif current_status == "unsupported":
        # Unsupported is a target result, not a technical update failure.
        # Preserve its reason/status while the enclosing job remains neutral.
        status = "unsupported"
        effective_exit_code = existing_exit_code
    elif valid_pending and pending_before == 0:
        status = "skipped"
        effective_exit_code = 10
    elif current_status in {"failed", "interrupted"}:
        status = current_status
        effective_exit_code = existing_exit_code
    else:
        fail_closed_baseline()
else:
    status = "failed"
candidate_timestamp = finished or None
current_timestamp = last_update.get("timestamp")
if candidate_timestamp and current_timestamp:
    from datetime import datetime
    try:
        candidate_time = datetime.fromisoformat(candidate_timestamp.replace("Z", "+00:00"))
        current_time = datetime.fromisoformat(str(current_timestamp).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        candidate_time = current_time = None
    # A late status refresh must never project an older remote snapshot over
    # a result already recorded by a newer job. Equal timestamps are also
    # left untouched so two terminal references cannot overwrite each other
    # merely because directory enumeration order differs.
    if candidate_time is not None and current_time is not None and candidate_time <= current_time:
        raise SystemExit(0)
last_update.update({
    "status": status,
    "timestamp": candidate_timestamp,
    "exit_code": effective_exit_code,
})
if message is not None:
    last_update["message"] = message
record["last_update"] = last_update
directory = os.path.dirname(os.path.abspath(status_file)) or "."
fd, temporary = tempfile.mkstemp(prefix=".status.", dir=directory, text=True)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(payload, output, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    os.chmod(temporary, 0o644)
    os.replace(temporary, status_file)
except Exception:
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
    raise
if message is not None:
    raise SystemExit(effective_exit_code)
PY
  local result=$?
  exec {status_lock_fd}>&-
  return "$result"
}

target_running() {
  local file target state
  shopt -s nullglob
  for file in "$JOB_STATE_DIR"/*.state; do
    target=$(state_value "$file" target)
    state=$(state_value "$file" state)
    if [[ "$target" == "$1" && "$state" == running ]]; then
      return 0
    fi
  done
  return 1
}

running_job_conflict() {
  local requested="$1" file target state
  shopt -s nullglob
  for file in "$JOB_STATE_DIR"/*.state; do
    target=$(state_value "$file" target)
    state=$(state_value "$file" state)
    [[ "$state" == running || "$state" == unresolved ]] || continue
    if [[ "$requested" == all-systems || "$target" == all-systems || "$target" == "$requested" ]]; then
      printf '%s\t%s\n' "$target" "$(state_value "$file" unit)"
      return 0
    fi
  done
  return 1
}

windows_unresolved_file() {
  printf '%s/windows-update-unresolved' "${UU_REMOTE_WORK_DIR:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/temp}"
}

acquire_start_lock() {
  local lock_file="$JOB_STATE_DIR/.start.lock"
  exec 8>"$lock_file" || return 1
  flock -x 8 || { exec 8>&-; return 1; }
}

job_unit_active() {
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl is-active --quiet "$1" 2>/dev/null
}

send_update_notification() {
  local status_file="${1:-$STATUS_MODEL_FILE}"
  local run_started_at="${2:-}"
  [[ -f "$STATUS_MODEL_SCRIPT" && -f "$status_file" ]] || return 0
  LOCAL_FILES=$(dirname -- "$status_file") \
    STATUS_MODEL_FILE="$status_file" \
    bash -c 'source "$1" && STATUS_MODEL_SEND_UPDATE_NOTIFICATION "$2" "$3" "$4"' \
      _ "$STATUS_MODEL_SCRIPT" "$status_file" "$UPDATE_CONFIG_FILE" "$run_started_at" || true
}

apply_pre_update_counts() {
  local status_file="${1:-$STATUS_MODEL_FILE}" baseline_file="$2" started_at="$3"
  [[ -f "$STATUS_MODEL_SCRIPT" && -f "$status_file" && -f "$baseline_file" ]] || return 0
  LOCAL_FILES=$(dirname -- "$status_file") \
    STATUS_MODEL_FILE="$status_file" \
    bash -c 'source "$1" && STATUS_MODEL_APPLY_PRE_UPDATE_COUNTS "$2" "$3"' \
      _ "$STATUS_MODEL_SCRIPT" "$baseline_file" "$started_at"
}

preserve_update_results() {
  local status_file="${1:-$STATUS_MODEL_FILE}" snapshot_file="$2" started_at="$3"
  [[ -f "$STATUS_MODEL_SCRIPT" && -f "$status_file" && -f "$snapshot_file" ]] || return 1
  LOCAL_FILES=$(dirname -- "$status_file") \
    STATUS_MODEL_FILE="$status_file" \
    bash -c 'source "$1" && STATUS_MODEL_PRESERVE_UPDATE_RESULTS "$2" "$3"' \
      _ "$STATUS_MODEL_SCRIPT" "$snapshot_file" "$started_at"
}

trace_external_event() {
  [[ "${UU_EXTERNAL_LIFECYCLE_TRACE:-false}" == true ]] || return 0
  local checkpoint="$1" helper_rc="${2:-}" target_id="${3:-}"
  [[ -f "$STATUS_MODEL_SCRIPT" ]] || return 0
  LOCAL_FILES=$(dirname -- "$STATUS_MODEL_FILE") \
    STATUS_MODEL_FILE="$STATUS_MODEL_FILE" \
    UU_EXTERNAL_LIFECYCLE_TRACE=true \
    UU_EXTERNAL_LIFECYCLE_TRACE_FILE="${UU_EXTERNAL_LIFECYCLE_TRACE_FILE:-}" \
    bash -c 'source "$1" && STATUS_MODEL_TRACE_EVENT "$2" "$3" "$4"' \
      _ "$STATUS_MODEL_SCRIPT" "$checkpoint" "$target_id" "$helper_rc" || true
}

send_check_notification() {
  local status_file="${1:-$STATUS_MODEL_FILE}"
  [[ -f "$STATUS_MODEL_SCRIPT" && -f "$status_file" ]] || return 0
  LOCAL_FILES=$(dirname -- "$status_file") \
    STATUS_MODEL_FILE="$status_file" \
    bash -c 'source "$1" && STATUS_MODEL_SEND_NOTIFICATION "$2" "$3"' \
      _ "$STATUS_MODEL_SCRIPT" "$status_file" "$UPDATE_CONFIG_FILE" || true
}

notification_scope_kind() {
  if [[ "${UU_UPDATE_SCOPE:-}" == host || "$1" == host || "$1" == node-* ]]; then
    printf 'node'
  else
    printf 'target'
  fi
}

validate_status_target() {
  local status_file="$1" target="$2"
  [[ -f "$STATUS_MODEL_SCRIPT" ]] || return 87
  STATUS_MODEL_FILE="$status_file" STATUS_MODEL_RECORD_FILE="${status_file}.records.$$" \
    bash -c 'source "$1" && STATUS_MODEL_VALIDATE_TARGET_FILE "$2" "$3"' \
      _ "$STATUS_MODEL_SCRIPT" "$status_file" "$target"
}

# Keep only terminal job history.  This function is deliberately best-effort:
# retention must never change the result of the job that just completed.
cleanup_completed_jobs() {
  local retention="${MAX_COMPLETED_JOBS:-50}" file unit state started epoch index_file total remove_count
  [[ "$retention" =~ ^[0-9]+$ ]] || retention=50
  index_file=$(mktemp "$JOB_STATE_DIR/.retention.XXXXXX" 2>/dev/null) || return 0
  shopt -s nullglob
  for file in "$JOB_STATE_DIR"/*.state; do
    state=$(state_value "$file" state)
    case "$state" in
      completed|completed_with_warnings|failed|interrupted|cancelled)
        cleanup_interactive_runtime "$(state_value "$file" unit)" || true
        ;;
      *) continue ;;
    esac
    unit=$(state_value "$file" unit)
    job_unit_active "$unit" && continue
    started=$(state_value "$file" started_at)
    epoch=$(date -u -d "$started" +%s 2>/dev/null || true)
    [[ "$epoch" =~ ^[0-9]+$ ]] || epoch=$(stat -c '%Y' "$file" 2>/dev/null || printf '0')
    printf '%020s\t%s\n' "$epoch" "$file" >> "$index_file" || true
  done
  total=$(wc -l < "$index_file" 2>/dev/null || printf '0')
  remove_count=$((total - retention))
  if (( remove_count > 0 )); then
    sort -n -k1,1 "$index_file" | head -n "$remove_count" |
      while IFS=$'\t' read -r _ file; do
        [[ -n "$file" && -f "$file" ]] || continue
        unit=${file##*/}; unit=${unit%.state}
        rm -f -- "$file" "$(progress_file "$unit")" "$(remote_ref_file "$unit")" "$(remote_log_file "$unit")" 2>/dev/null || true
      done
  fi
  rm -f -- "$index_file" 2>/dev/null || true
  cleanup_remote_refs || true
  return 0
}

# A node run registered by a cluster update (record-remote) has a reference and
# a cached state line here but no local job state, so the retention above never
# reaches it, and its worker workspace stays in /tmp on the node whenever the
# result is not imported. Retire such references by age: an imported one after
# UU_REMOTE_REF_DONE_DAYS (7), a pending one after UU_REMOTE_REF_PENDING_DAYS
# (14). A pending one is no longer worth importing, so its workspace is removed
# first, only with the exact path shape write_remote_ref accepts, and the
# reference stays when the node cannot be reached so the next run retries.
# References that still have a local job state, or are being refreshed, are left
# alone. Best effort, like the retention above.
cleanup_remote_ref() {
  local file="$1"
  local prune_lock="${file}.prune.lock"
  # mkdir is the per-reference atomic acquisition.  The EXIT trap covers every
  # normal error path inside the isolated cleanup attempt.
  mkdir "$prune_lock" 2>/dev/null || return 0
  (
    trap 'rmdir -- "$prune_lock" 2>/dev/null || true' EXIT
    local done_days="${UU_REMOTE_REF_DONE_DAYS:-7}" pending_days="${UU_REMOTE_REF_PENDING_DAYS:-14}"
    local unit refresh registered epoch now_epoch owner_node owner_host port workspace
    [[ "$done_days" =~ ^[0-9]+$ ]] || done_days=7
    [[ "$pending_days" =~ ^[0-9]+$ ]] || pending_days=14
    [[ -f "$file" ]] || exit 0
    unit=$(state_value "$file" unit 2>/dev/null || printf '')
    valid_unit "$unit" || exit 0
    [[ -f "$JOB_STATE_DIR/$unit.state" ]] && exit 0
    # Reconciliation takes the same prune lock before it creates this lock.
    [[ -d "$file.refresh.lock" ]] && exit 0
    registered=$(state_value "$file" registered_at 2>/dev/null || printf '')
    epoch=$(date -u -d "$registered" +%s 2>/dev/null || true)
    [[ "$epoch" =~ ^[0-9]+$ ]] || exit 0
    now_epoch=$(date -u +%s)
    refresh=$(state_value "$file" status_refresh 2>/dev/null || printf '')
    case "$refresh" in
      done)
        (( now_epoch - epoch > done_days * 86400 )) || exit 0
        ;;
      pending)
        (( now_epoch - epoch > pending_days * 86400 )) || exit 0
        remote_reconciliation_context_valid "$file" || exit 0
        workspace="$REMOTE_CONTEXT_WORKSPACE"
        [[ -n "$workspace" ]] || exit 0
        owner_node="$REMOTE_CONTEXT_OWNER_NODE"
        owner_host="$REMOTE_CONTEXT_OWNER_HOST"
        port="$REMOTE_CONTEXT_PORT"
        remote_node_ssh "$owner_node" "$owner_host" "$port" \
          "rm -rf -- $(printf '%q' "$workspace")" >/dev/null 2>&1 || exit 0
        ;;
      *) exit 0 ;;
    esac
    rm -f -- "$file" "$(remote_cache_file "$unit")" "$(remote_log_file "$unit")" 2>/dev/null || true
  )
}

cleanup_remote_refs() {
  local done_days="${UU_REMOTE_REF_DONE_DAYS:-7}" pending_days="${UU_REMOTE_REF_PENDING_DAYS:-14}"
  local file prune_fd
  [[ "$done_days" =~ ^[0-9]+$ ]] || done_days=7
  [[ "$pending_days" =~ ^[0-9]+$ ]] || pending_days=14
  [[ -d "$REMOTE_REF_DIR" ]] || return 0
  # The stderr redirect is scoped to the group: on a bare exec it would stay in
  # force for the rest of the process.
  { exec {prune_fd}>"$JOB_STATE_DIR/remote-prune.lock"; } 2>/dev/null || return 0
  flock -n "$prune_fd" || { exec {prune_fd}>&-; return 0; }
  shopt -s nullglob
  for file in "$REMOTE_REF_DIR"/*.ref; do
    cleanup_remote_ref "$file"
  done
  exec {prune_fd}>&-
  return 0
}

start_job() {
  local update_script="$1" target="$2" unit timestamp
  local conflict conflict_target conflict_unit interactive=false socket_path
  local identity_key identity_var identity_value
  local -a systemd_env=("--setenv=UU_JOB_STATE_DIR=$JOB_STATE_DIR")
  append_apprise_runtime_env systemd_env || return 78
  [[ -x "$update_script" ]] || { printf 'Update script is not executable: %s\n' "$update_script" >&2; return 1; }
  valid_target "$target" || { printf 'Unsupported target: %s\n' "$target" >&2; return 2; }
  command -v systemd-run >/dev/null 2>&1 || { printf 'systemd-run is required to start update jobs.\n' >&2; return 5; }
  [[ "$EUID" -eq 0 ]] || { printf 'Starting update jobs requires root.\n' >&2; return 2; }
  ensure_state_dir || { printf 'Cannot prepare job state directory: %s\n' "$JOB_STATE_DIR" >&2; return 1; }
  acquire_start_lock || { printf 'Could not acquire the job start lock.\n' >&2; return 1; }
  if conflict=$(running_job_conflict "$target"); then
    IFS=$'\t' read -r conflict_target conflict_unit <<< "$conflict"
    printf 'A job is already running for target %s (job: %s).\n' "$conflict_target" "$conflict_unit" >&2
    return 3
  fi
  systemd_env+=("--setenv=UU_DEFER_UPDATE_MAIL=true")
  [[ "${UU_NONINTERACTIVE:-false}" == true ]] && systemd_env+=("--setenv=UU_NONINTERACTIVE=true")
  [[ "${UU_API_ACTION:-}" == update ]] && systemd_env+=(
    "--setenv=UU_API_ACTION=update"
    "--setenv=UU_API_REBOOT_ALLOWED=false"
  )
  if [[ -n "${UU_API_EXPECTED_TARGET_ID:-}" ]]; then
    for identity_key in ID KIND NODE LOCAL; do
      identity_var="UU_API_EXPECTED_TARGET_${identity_key}"
      identity_value="${!identity_var-}"
      [[ -n "$identity_value" ]] || continue
      systemd_env+=("--setenv=UU_API_EXPECTED_TARGET_${identity_key}=$identity_value")
    done
    for identity_key in HOST PORT USER IDENTITY_FILE; do
      identity_var="UU_API_EXPECTED_EXTERNAL_${identity_key}"
      identity_value="${!identity_var-}"
      [[ -n "$identity_value" ]] || continue
      systemd_env+=("--setenv=UU_API_EXPECTED_EXTERNAL_${identity_key}=$identity_value")
    done
  fi
  systemd_env+=("--setenv=UU_SINGLE_TARGET=true" \
    "--setenv=UU_SINGLE_TARGET_ID=$target" \
    "--setenv=UU_SINGLE_TARGET_KIND=$(notification_scope_kind "$target")")
  if [[ "${UU_DEFER_NOTIFICATION:-false}" == true ]]; then
    systemd_env+=("--setenv=UU_DEFER_NOTIFICATION=true")
  fi
  if [[ "${UU_EXTERNAL_BACKUP_OVERRIDE:-false}" == true ]]; then
    systemd_env+=("--setenv=UU_EXTERNAL_BACKUP_OVERRIDE=true")
  fi
  if [[ "${UU_UPDATE_SCOPE:-}" == host ]]; then
    systemd_env+=("--setenv=UU_UPDATE_SCOPE=host")
  fi
  # update.sh derives its own paths from UU_LOCAL_FILES, but its child
  # helpers still consume the legacy LOCAL_FILES variable.  Propagate both
  # values so an isolated update unit cannot fall back to /etc/ultimate-updater.
  [[ -n "${UU_LOCAL_FILES:-}" ]] && systemd_env+=(
    "--setenv=UU_LOCAL_FILES=$UU_LOCAL_FILES"
    "--setenv=LOCAL_FILES=$UU_LOCAL_FILES"
  )
  [[ -n "${UU_REMOTE_WORK_DIR:-}" ]] && systemd_env+=("--setenv=UU_REMOTE_WORK_DIR=$UU_REMOTE_WORK_DIR")
  [[ -n "${UU_PACKAGE_MUTATION_OPERATION_ID:-}" ]] && systemd_env+=("--setenv=UU_PACKAGE_MUTATION_OPERATION_ID=$UU_PACKAGE_MUTATION_OPERATION_ID")
  if [[ "${UU_UPDATE_PENDING_BEFORE_TARGET+x}" == x ]]; then
    systemd_env+=("--setenv=UU_UPDATE_PENDING_BEFORE_TARGET=$UU_UPDATE_PENDING_BEFORE_TARGET")
  fi
  if [[ "${UU_UPDATE_PENDING_BEFORE+x}" == x ]]; then
    systemd_env+=("--setenv=UU_UPDATE_PENDING_BEFORE=${UU_UPDATE_PENDING_BEFORE-}")
  fi
  [[ -n "${UU_TARGET_SELECTION_FILE:-}" ]] && systemd_env+=("--setenv=UU_TARGET_SELECTION_FILE=$UU_TARGET_SELECTION_FILE")
  [[ "$target" =~ ^[0-9]+$ ]] && systemd_env+=("--setenv=UU_POST_UPDATE_STATUS_CAPTURE=true")
  prepare_systemd_log_filters

  timestamp=$(date -u '+%Y%m%d-%H%M%S-%N')
  unit="${JOB_PREFIX}$(safe_unit_target "$target")-$timestamp-$BASHPID"
  if configured_debug_enabled || [[ "${UU_DEBUG_TRACE:-false}" == true ]]; then
    systemd_env+=("--setenv=UU_JOB_TRACE_FILE=$(trace_log_file "$unit")")
    [[ "${UU_DEBUG_TRACE:-false}" == true ]] && systemd_env+=("--setenv=UU_DEBUG_TRACE=true")
  fi
  if [[ "${UU_NONINTERACTIVE:-false}" != true && "${UU_JOB_INTERACTIVE:-false}" == true ]] && ! configured_headless_enabled; then
    [[ -x "$PTY_BRIDGE" ]] || { printf 'Interactive job bridge is not available: %s\n' "$PTY_BRIDGE" >&2; return 1; }
    interactive=true
    socket_path=$(interactive_socket "$unit")
    prepare_interactive_runtime "$unit" || return 1
  fi
  UU_JOB_INTERACTIVE="$interactive" write_state "$unit" "$target" running "$(now)" '' '' || return 1
  [[ "$interactive" == true ]] && systemd_env+=("--setenv=UU_JOB_INTERACTIVE=true")
  local -a job_command=("$RUNNER_PATH" run "$unit" "$target" "$update_script")
  if [[ "$interactive" == true ]]; then
    job_command=("$PTY_BRIDGE" --socket "$socket_path" -- "${job_command[@]}")
  fi
  if ! systemd-run --no-block --unit="$unit" --description="Ultimate Updater update for $target" \
    "${systemd_env[@]}" \
    "${SYSTEMD_LOG_FILTER_ARGS[@]}" \
    --property=Type=oneshot --property=SuccessExitStatus=10 --property=StandardOutput=journal \
    --property=StandardError=journal "${job_command[@]}"; then
    write_state "$unit" "$target" failed "$(state_value "$(state_file "$unit")" started_at)" "$(now)" 1 "systemd-run failed" || true
    cleanup_interactive_runtime "$unit" || true
    return 1
  fi
  printf 'Update job started\nTarget: %s\nJob: %s\nStatus: ultimate-updater status\nLogs: journalctl -u %s\n' \
    "$target" "$unit" "$unit"
}

# Classify the result written by the current update process instead of
# treating exit 10 as proof of a no-op.  Exit 10 is only safe to project as
# skipped when the same run left an explicit current target result.  A positive
# baseline with a terminal package state is a real mutation result; an
# incomplete package state is deliberately kept separate so a failed handoff
# cannot become either success or no-op.
classify_current_update_result() {
  local target="$1" started="$2"
  local status_node="${STATUS_MODEL_NODE:-}"
  local short_host full_host
  short_host=$(hostname -s 2>/dev/null || printf '')
  full_host=$(hostname 2>/dev/null || printf '')
  python3 - "$STATUS_MODEL_FILE" "$target" "$started" "$status_node" "$short_host" "$full_host" <<'PY'
import json
import sys
from datetime import datetime

status_file, target_id, started_value, status_node, short_host, full_host = sys.argv[1:]

def stamp(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None

try:
    with open(status_file, encoding="utf-8") as source:
        payload = json.load(source)
except (OSError, ValueError, TypeError):
    print("incomplete")
    raise SystemExit(0)

candidate_ids = {target_id}
if target_id in {"host", "local-host"}:
    for node_name in (status_node, short_host, full_host):
        if node_name:
            candidate_ids.add(f"host:{node_name}")
elif target_id.startswith("node-") and len(target_id) > 5:
    candidate_ids.add(f"host:{target_id[5:]}")

started_at = stamp(started_value)
targets = payload.get("targets") if isinstance(payload, dict) else None
record = next((item for item in targets or []
               if isinstance(item, dict) and str(item.get("id")) in candidate_ids), None)
result = record.get("last_update") if isinstance(record, dict) else None
result_stamp = stamp(result.get("timestamp")) if isinstance(result, dict) else None
if started_at is None or result_stamp is None or result_stamp < started_at:
    print("incomplete")
    raise SystemExit(0)

status = str(result.get("status") or "").lower()
pending = result.get("pending_before")
valid_pending = isinstance(pending, int) and not isinstance(pending, bool)
if status == "unsupported":
    print("unsupported")
elif status == "skipped" and isinstance(result.get("skip_reason"), dict) and \
        isinstance(result["skip_reason"].get("code"), str) and \
        result["skip_reason"].get("code"):
    # An explicit current policy/transport skip is neutral even when it has
    # no package baseline.  Without this provenance check, a deliberate
    # single-target skip would fall through to the incomplete/failure path.
    print("noop")
elif status == "skipped" and valid_pending and pending == 0:
    print("noop")
elif status in {"success", "completed", "completed_with_warnings"} and valid_pending and pending > 0:
    if status == "completed_with_warnings":
        print("positive_unconfirmed")
    elif record.get("package_data_invalidated") is False and \
         record.get("package_mutation_in_progress") is False:
        print("positive_confirmed")
    else:
        print("positive_unconfirmed")
else:
    print("incomplete")
PY
}

# The global runner has no single target id.  Only current result records are
# considered, and any current technical failure keeps the aggregate
# fail-closed.  A positive mutation must therefore outrank a neutral no-op,
# while an incomplete aggregate can never be rendered as skipped.
classify_current_global_update_result() {
  local started="$1"
  python3 - "$STATUS_MODEL_FILE" "$started" <<'PY'
import json
import sys
from datetime import datetime

status_file, started_value = sys.argv[1:]

def stamp(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None

try:
    with open(status_file, encoding="utf-8") as source:
        payload = json.load(source)
except (OSError, ValueError, TypeError):
    print("incomplete")
    raise SystemExit(0)

started_at = stamp(started_value)
if started_at is None or not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
    print("incomplete")
    raise SystemExit(0)

results = []
for record in payload["targets"]:
    if not isinstance(record, dict):
        continue
    result = record.get("last_update")
    result_stamp = stamp(result.get("timestamp")) if isinstance(result, dict) else None
    if result_stamp is None or result_stamp < started_at:
        continue
    status = str(result.get("status") or "").lower()
    pending = result.get("pending_before")
    valid_pending = isinstance(pending, int) and not isinstance(pending, bool)
    if status == "unsupported":
        results.append("unsupported")
    elif status == "skipped" and isinstance(result.get("skip_reason"), dict) and \
            isinstance(result["skip_reason"].get("code"), str) and \
            result["skip_reason"].get("code"):
        results.append("noop")
    elif status == "skipped" and valid_pending and pending == 0:
        results.append("noop")
    elif status in {"success", "completed", "completed_with_warnings"} and valid_pending and pending > 0:
        if status == "completed_with_warnings":
            results.append("positive_unconfirmed")
        elif record.get("package_data_invalidated") is False and \
             record.get("package_mutation_in_progress") is False:
            results.append("positive_confirmed")
        else:
            results.append("positive_unconfirmed")
    else:
        results.append("incomplete")

if not results or "incomplete" in results:
    print("incomplete")
elif "positive_confirmed" in results:
    print("positive_confirmed")
elif "positive_unconfirmed" in results:
    print("positive_unconfirmed")
else:
    print("noop")
PY
}

start_global_job() {
  local update_script="$1" unit timestamp target=all-systems
  local socket_path interactive=false
  local -a systemd_env=("--setenv=UU_JOB_STATE_DIR=$JOB_STATE_DIR")
  append_apprise_runtime_env systemd_env || return 78
  [[ -x "$update_script" ]] || { printf 'Update script is not executable: %s\n' "$update_script" >&2; return 1; }
  valid_global_target "$target" || return 2
  command -v systemd-run >/dev/null 2>&1 || { printf 'systemd-run is required to start update jobs.\n' >&2; return 5; }
  [[ "$EUID" -eq 0 ]] || { printf 'Starting update jobs requires root.\n' >&2; return 2; }
  ensure_state_dir || { printf 'Cannot prepare job state directory: %s\n' "$JOB_STATE_DIR" >&2; return 1; }
  acquire_start_lock || { printf 'Could not acquire the job start lock.\n' >&2; return 1; }
  if running_job_conflict "$target" >/dev/null; then
    printf 'A job is already running; the full update was not started.\n' >&2
    return 3
  fi
  systemd_env+=("--setenv=UU_DEFER_UPDATE_MAIL=true")
  [[ "${UU_NONINTERACTIVE:-false}" == true ]] && systemd_env+=("--setenv=UU_NONINTERACTIVE=true")
  [[ "${UU_API_ACTION:-}" == update ]] && systemd_env+=(
    "--setenv=UU_API_ACTION=update"
    "--setenv=UU_API_REBOOT_ALLOWED=false"
  )
  [[ -n "${UU_TARGET_SELECTION_FILE:-}" ]] && systemd_env+=("--setenv=UU_TARGET_SELECTION_FILE=$UU_TARGET_SELECTION_FILE")
  [[ "${UU_FORCE_ALL:-false}" == true ]] && systemd_env+=("--setenv=UU_FORCE_ALL=true")
  [[ "${UU_FORCE_INCLUDE_STOPPED:-false}" == true ]] && systemd_env+=("--setenv=UU_FORCE_INCLUDE_STOPPED=true")
  if [[ "${UU_DEFER_NOTIFICATION:-false}" == true ]]; then
    systemd_env+=("--setenv=UU_DEFER_NOTIFICATION=true")
  fi
  timestamp=$(date -u '+%Y%m%d-%H%M%S-%N')
  unit="${JOB_PREFIX}all-systems-$timestamp-$BASHPID"
  if configured_debug_enabled || [[ "${UU_DEBUG_TRACE:-false}" == true ]]; then
    systemd_env+=("--setenv=UU_JOB_TRACE_FILE=$(trace_log_file "$unit")")
    [[ "${UU_DEBUG_TRACE:-false}" == true ]] && systemd_env+=("--setenv=UU_DEBUG_TRACE=true")
  fi
  if [[ "${UU_EXTERNAL_LIFECYCLE_TRACE:-false}" == true ]]; then
    systemd_env+=("--setenv=UU_EXTERNAL_LIFECYCLE_TRACE=true" \
      "--setenv=UU_EXTERNAL_LIFECYCLE_TRACE_FILE=$JOB_STATE_DIR/$unit.external-lifecycle-trace.jsonl")
  fi
  prepare_systemd_log_filters
  if [[ "${UU_NONINTERACTIVE:-false}" != true && "${UU_JOB_INTERACTIVE:-false}" == true ]] && ! configured_headless_enabled; then
    [[ -x "$PTY_BRIDGE" ]] || { printf 'Interactive job bridge is not available: %s\n' "$PTY_BRIDGE" >&2; return 1; }
    interactive=true
    socket_path=$(interactive_socket "$unit")
    prepare_interactive_runtime "$unit" || return 1
  fi
  UU_JOB_INTERACTIVE="$interactive" write_state "$unit" "$target" running "$(now)" '' '' || return 1
  [[ "$interactive" == true ]] && systemd_env+=("--setenv=UU_JOB_INTERACTIVE=true")
  local -a job_command=("$RUNNER_PATH" run-global "$unit" "$update_script")
  if [[ "$interactive" == true ]]; then
    job_command=("$PTY_BRIDGE" --socket "$socket_path" -- "${job_command[@]}")
  fi
  if ! systemd-run --no-block --unit="$unit" --description="Ultimate Updater update for all systems" \
    "${systemd_env[@]}" \
    "${SYSTEMD_LOG_FILTER_ARGS[@]}" \
    --property=Type=oneshot --property=SuccessExitStatus=10 --property=StandardOutput=journal \
    --property=StandardError=journal "${job_command[@]}"; then
    write_state "$unit" "$target" failed "$(state_value "$(state_file "$unit")" started_at)" "$(now)" 1 "systemd-run failed" || true
    cleanup_interactive_runtime "$unit" || true
    return 1
  fi
  printf 'Update job started\nTarget: %s\nJob: %s\nStatus: ultimate-updater status\nLogs: journalctl -u %s\n' \
    "$target" "$unit" "$unit"
}

explicitly_unsupported_target_result() {
  local target="$1" started_at="$2"
  local status_node="${STATUS_MODEL_NODE:-}"
  local short_host full_host
  short_host=$(hostname -s 2>/dev/null || printf '')
  full_host=$(hostname 2>/dev/null || printf '')
  python3 - "${STATUS_MODEL_FILE:-}" "$target" "$started_at" "$status_node" "$short_host" "$full_host" <<'PY'
import json
import sys
from datetime import datetime

status_file, target, started_at, status_node, short_host, full_host = sys.argv[1:]
if not status_file:
    raise SystemExit(1)
try:
    with open(status_file, encoding="utf-8") as source:
        payload = json.load(source)
except (OSError, ValueError, TypeError):
    raise SystemExit(1)

try:
    started = datetime.fromisoformat(started_at.replace("Z", "+00:00")) if started_at else None
except (TypeError, ValueError):
    started = None
identities = {str(target), f"guest:{target}", f"lxc:{target}", f"vm:{target}"}
if target in {"host", "local-host"}:
    for node_name in (status_node, short_host, full_host):
        if node_name:
            identities.add(f"host:{node_name}")
elif target.startswith("node-") and len(target) > 5:
    identities.add(f"host:{target[5:]}")
for item in payload.get("targets", []) if isinstance(payload, dict) else []:
    if not isinstance(item, dict) or str(item.get("id")) not in identities:
        continue
    result = item.get("last_update")
    if not isinstance(result, dict) or result.get("status") != "unsupported":
        continue
    if started is not None:
        try:
            timestamp = datetime.fromisoformat(str(result.get("timestamp")).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            continue
        if timestamp < started:
            continue
    raise SystemExit(0)
raise SystemExit(1)
PY
}

explicitly_unsupported_global_result() {
  local started_at="$1"
  python3 - "${STATUS_MODEL_FILE:-}" "$started_at" <<'PY'
import json
import sys
from datetime import datetime

status_file, started_at = sys.argv[1:]
if not status_file:
    raise SystemExit(1)
try:
    with open(status_file, encoding="utf-8") as source:
        payload = json.load(source)
    started = datetime.fromisoformat(started_at.replace("Z", "+00:00")) if started_at else None
except (OSError, ValueError, TypeError):
    raise SystemExit(1)

results = []
for item in payload.get("targets", []) if isinstance(payload, dict) else []:
    if not isinstance(item, dict):
        continue
    result = item.get("last_update")
    if not isinstance(result, dict) or not result.get("timestamp"):
        continue
    try:
        timestamp = datetime.fromisoformat(str(result["timestamp"]).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        continue
    if started is not None and timestamp < started:
        continue
    results.append(result.get("status"))
raise SystemExit(0 if results and all(status == "unsupported" for status in results) else 1)
PY
}

run_job() {
  local unit="$1" target="$2" update_script="$3" file started exit_code lock_file
  local post_check_rc=0 post_check_message="" captured_status_file captured_status_rc unresolved_file unresolved_job terminal_state job_exit_code local_result_class
  valid_target "$target" || return 2
  file=$(state_file "$unit")
  started=$(state_value "$file" started_at)
  command -v flock >/dev/null 2>&1 || {
    write_state "$unit" "$target" failed "$started" "$(now)" 5 "flock is unavailable"
    return 5
  }
  lock_file="$JOB_STATE_DIR/$target.lock"
  exec 9>"$lock_file" || {
    write_state "$unit" "$target" failed "$started" "$(now)" 1 "could not open target lock"
    return 1
  }
  if ! flock -n 9; then
    write_state "$unit" "$target" failed "$started" "$(now)" 75 "target update already locked"
    return 75
  fi
  UU_JOB_PROGRESS_FILE=$(progress_file "$unit")
  export UU_JOB_PROGRESS_FILE
  if [[ -z "${UU_JOB_TRACE_FILE:-}" ]] && { configured_debug_enabled || [[ "${UU_DEBUG_TRACE:-false}" == true ]]; }; then
    UU_JOB_TRACE_FILE=$(trace_log_file "$unit")
    export UU_JOB_TRACE_FILE
  fi
  write_job_progress "$unit" 5 100 "Updating $target…"
  if [[ "${UU_JOB_INTERACTIVE:-false}" == true ]]; then
    UU_DEFER_UPDATE_MAIL=true "$update_script" "$target"
  else
    UU_DEFER_UPDATE_MAIL=true "$update_script" "$target" </dev/null
  fi
  exit_code=$?
  [[ "$exit_code" -eq 0 ]] && write_job_progress "$unit" 80 100 "Refreshing status for $target…"
  job_exit_code="$exit_code"
  unresolved_file=$(windows_unresolved_file)
  if [[ -f "$unresolved_file" && "$exit_code" -ne 0 ]]; then
    unresolved_job=$(state_value "$unresolved_file" job_id 2>/dev/null || printf '')
    if [[ "$unresolved_job" =~ ^[A-Za-z0-9._-]+$ ]]; then
      rm -f -- "$unresolved_file"
      UU_GUEST_JOB_ID="$unresolved_job" write_state "$unit" "$target" unresolved "$started" '' '' \
        "Windows guest job $unresolved_job remains active or unknown; recovery required" || return 1
      printf 'Windows guest job unresolved: %s\n' "$unresolved_job" >&2
      return 0
    fi
  fi
  if cancel_requested "$unit"; then
    write_state "$unit" "$target" cancelled "$started" "$(now)" 130 "Job cancelled by user." || return 1
    cleanup_interactive_runtime "$unit" || true
    return 130
  fi
  terminal_state="failed"
  if [[ "$exit_code" -eq 0 ]]; then
    captured_status_file="${UU_REMOTE_WORK_DIR:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/temp}/post-update-status.rc"
    if [[ "$target" =~ ^[0-9]+$ && -f "$captured_status_file" ]]; then
      captured_status_rc=$(cat "$captured_status_file" 2>/dev/null || printf '1')
      [[ "$captured_status_rc" =~ ^[0-9]+$ ]] || captured_status_rc=1
      post_check_rc="$captured_status_rc"
      post_check_message="post-update target status captured before lifecycle restore rc=$post_check_rc"
      if [[ "$post_check_rc" -eq 0 ]]; then
        printf 'Post-update status captured before lifecycle restore for %s.\n' "$target"
      else
        if [[ "$post_check_rc" -eq 89 ]]; then
          post_check_message="post-update status capture failed for $target: POST_UPDATE_CAPTURE_NOT_CHECKED (exit code $post_check_rc)"
          printf 'Post-update status capture failed for %s: POST_UPDATE_CAPTURE_NOT_CHECKED (exit code %s).\n' \
            "$target" "$post_check_rc" >&2
        else
          post_check_message="post-update status capture failed for $target (exit code $post_check_rc)"
          printf 'Post-update status capture failed for %s (exit code %s).\n' \
            "$target" "$post_check_rc" >&2
        fi
      fi
    elif [[ "$target" =~ ^[0-9]+$ ]]; then
      # Guest updates capture status while a temporarily started guest is
      # still reachable. Never fall back to a normal check here: that check
      # would apply CHECK_STOPPED_* after restore and start the guest again.
      post_check_rc=127
      post_check_message="post-update target status capture missing; no second guest lifecycle started"
      printf 'Post-update status capture missing for %s; no second guest lifecycle started.\n' "$target" >&2
    elif [[ "${UU_UPDATE_SCOPE:-}" == host || "$target" == host ]]; then
      if [[ -x "$CHECK_SCRIPT" ]]; then
        # Use the explicit node entry point.  The generic `host` command is
        # gated by CHECK_WITH_HOST and may therefore finish without a host
        # record on a remote owner node, even though a node refresh is
        # explicitly requested here.
        UU_DEFER_NOTIFICATION=true UU_CHECK_SCOPE=host STATUS_MODEL_PARTIAL=true \
          "$CHECK_SCRIPT" node-host </dev/null || post_check_rc=$?
      else
        post_check_rc=127
      fi
      post_check_message="post-update host status refresh rc=$post_check_rc"
    elif [[ -f "${UU_REMOTE_WORK_DIR:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/temp}/reboot-initiated.${target}" ]]; then
      rm -f -- "${UU_REMOTE_WORK_DIR:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/temp}/reboot-initiated.${target}" 2>/dev/null || true
      post_check_rc=0
      post_check_message="automatic reboot initiated; skipped immediate post-update check"
      printf 'Automatic reboot initiated for %s; skipping immediate post-update check while system reboots.\n' "$target"
    elif [[ -x "$CHECK_CLI" ]]; then
      UU_CHECK_JOB_EXECUTION=true UU_DEFER_NOTIFICATION=true "$CHECK_CLI" check "$target" </dev/null || post_check_rc=$?
      post_check_message="post-update target status refresh rc=$post_check_rc"
    else
      post_check_rc=127
      post_check_message="post-update target status refresh rc=127 (CLI unavailable)"
    fi
    if [[ "$post_check_rc" -ne 0 ]]; then
      terminal_state="completed_with_warnings"
      printf 'Post-update status refresh failed (exit code %s); update job completed with warnings.\n' "$post_check_rc" >&2
    else
      terminal_state="completed"
      printf 'Post-update status refresh completed successfully.\n'
    fi
    send_update_notification "$STATUS_MODEL_FILE" "$started"
  elif [[ "$exit_code" -eq "$UPDATE_WARNING_RC" ]]; then
    captured_status_file="${UU_REMOTE_WORK_DIR:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/temp}/post-update-status.rc"
    captured_status_rc=""
    if [[ -f "$captured_status_file" ]]; then
      captured_status_rc=$(cat "$captured_status_file" 2>/dev/null || printf '')
      [[ "$captured_status_rc" =~ ^[0-9]+$ ]] || captured_status_rc=""
    fi
    local_result_class=$(classify_current_update_result "$target" "$started" 2>/dev/null || printf 'incomplete')
    case "$local_result_class" in
      positive_confirmed)
        job_exit_code=0
        if [[ "$captured_status_rc" == 0 ]]; then
          terminal_state="completed"
          post_check_message="post-update target status captured before lifecycle restore rc=0"
          printf 'Post-update status captured before lifecycle restore for %s.\n' "$target"
        else
          terminal_state="completed_with_warnings"
          post_check_message="positive package mutation recorded but post-update status capture was not confirmed"
          printf 'Update completed with warnings; positive package mutation was recorded but post-update status capture was not confirmed.\n' >&2
        fi
        send_update_notification "$STATUS_MODEL_FILE" "$started"
        ;;
      positive_unconfirmed)
        job_exit_code=0
        terminal_state="completed_with_warnings"
        post_check_message="positive package mutation recorded but terminal package handback is incomplete"
        printf 'Update completed with warnings; terminal package handback is incomplete.\n' >&2
        send_update_notification "$STATUS_MODEL_FILE" "$started"
        ;;
      noop)
        terminal_state="skipped"
        post_check_message="update skipped; no package mutation was required"
        printf 'Update job skipped; no package mutation was required.\n' >&2
        send_update_notification "$STATUS_MODEL_FILE" "$started"
        ;;
      unsupported)
        terminal_state="skipped"
        post_check_message="update skipped; target is unsupported"
        printf 'Update job skipped; target is unsupported.\n' >&2
        send_update_notification "$STATUS_MODEL_FILE" "$started"
        ;;
      *)
        # An exit-10 process without an explicit current result is not a
        # neutral outcome.  Do not turn a missing worker handback into either
        # success or no-op.
        job_exit_code=1
        terminal_state="failed"
        post_check_message="update result unavailable; refusing to classify the run as skipped"
        printf 'Update job failed; terminal package result was unavailable.\n' >&2
        send_update_notification "$STATUS_MODEL_FILE" "$started"
        ;;
    esac
  elif [[ "$exit_code" -eq "$UPDATE_UNSUPPORTED_RC" ]] &&
    explicitly_unsupported_target_result "$target" "$started"; then
    # A target-level unsupported result is a neutral policy outcome.  Only
    # classify it here when the status model proves that exact result for this
    # current job; transport, auth, baseline, and package failures stay failed.
    terminal_state="skipped"
    job_exit_code="$UPDATE_WARNING_RC"
    post_check_message="update skipped; target is unsupported"
    printf 'Update job skipped; target is unsupported.\n' >&2
    send_update_notification "$STATUS_MODEL_FILE" "$started"
  else
    send_update_notification "$STATUS_MODEL_FILE" "$started"
  fi
  if [[ "$job_exit_code" -eq 0 || "$job_exit_code" -eq "$UPDATE_WARNING_RC" ]]; then
    complete_job_progress "$unit" "Completed"
    write_state "$unit" "$target" "$terminal_state" "$started" "$(now)" "$job_exit_code" "$post_check_message" || return 1
  else
    write_state "$unit" "$target" failed "$started" "$(now)" "$job_exit_code" "$post_check_message" || return 1
  fi
  if [[ -n "${UU_REMOTE_WORK_DIR:-}" ]]; then
    local keep_remote_work_dir=false
    if [[ "$target" =~ ^[0-9]+$ || "$target" == host || "$target" == local-host || "$target" == node-* ]] &&
      [[ -f "$UU_REMOTE_WORK_DIR/post-update-status.rc" || -s "$UU_REMOTE_WORK_DIR/status.json" ]]; then
      keep_remote_work_dir=true
    fi
    if [[ "$keep_remote_work_dir" != true ]]; then
      rm -rf -- "$UU_REMOTE_WORK_DIR"
    fi
  fi
  cleanup_interactive_runtime "$unit" || true
  return "$job_exit_code"
}

run_global_job() {
  local unit="$1" update_script="$2" target=all-systems file started exit_code lock_file
  local post_check_rc=0 preserve_rc=0 post_check_message="" update_result_snapshot="" pre_update_snapshot="" terminal_state job_exit_code local_result_class
  valid_unit "$unit" || return 2
  valid_global_target "$target" || return 2
  file=$(state_file "$unit")
  started=$(state_value "$file" started_at)
  command -v flock >/dev/null 2>&1 || {
    write_state "$unit" "$target" failed "$started" "$(now)" 5 "flock is unavailable"
    return 5
  }
  lock_file="$JOB_STATE_DIR/$target.lock"
  exec 9>"$lock_file" || {
    write_state "$unit" "$target" failed "$started" "$(now)" 1 "could not open global target lock"
    return 1
  }
  if ! flock -n 9; then
    write_state "$unit" "$target" failed "$started" "$(now)" 75 "another global update is running"
    return 75
  fi
  if [[ -f "$STATUS_MODEL_FILE" ]]; then
    pre_update_snapshot=$(mktemp "${STATUS_MODEL_FILE}.pre-update.XXXXXX") || pre_update_snapshot=""
    if [[ -n "$pre_update_snapshot" ]]; then
      cp -- "$STATUS_MODEL_FILE" "$pre_update_snapshot" || {
        rm -f -- "$pre_update_snapshot"
        pre_update_snapshot=""
      }
    fi
  fi
  export UU_JOB_UNIT="$unit"
  UU_JOB_PROGRESS_FILE=$(progress_file "$unit")
  export UU_JOB_PROGRESS_FILE
  if [[ -z "${UU_JOB_TRACE_FILE:-}" ]] && { configured_debug_enabled || [[ "${UU_DEBUG_TRACE:-false}" == true ]]; }; then
    UU_JOB_TRACE_FILE=$(trace_log_file "$unit")
    export UU_JOB_TRACE_FILE
  fi
  write_job_progress "$unit" 2 100 "Starting cluster update…"
  UU_DEFER_UPDATE_MAIL=true "$update_script"
  exit_code=$?
  job_exit_code="$exit_code"
  trace_external_event after_global_dispatch "$exit_code"
  if cancel_requested "$unit"; then
    [[ -z "$pre_update_snapshot" ]] || rm -f -- "$pre_update_snapshot"
    write_state "$unit" "$target" cancelled "$started" "$(now)" 130 "Job cancelled by user." || return 1
    cleanup_interactive_runtime "$unit" || true
    return 130
  fi
  # Collect every completed remote result before deciding whether the global
  # update follows the success refresh path or the failure notification path.
  # This must not alter the authoritative global exit code.
  list_jobs >/dev/null 2>&1 || true
  trace_external_event after_remote_sync
  [[ -z "$pre_update_snapshot" ]] || apply_pre_update_counts "$STATUS_MODEL_FILE" "$pre_update_snapshot" "$started" || true
  terminal_state="failed"
  if [[ "$exit_code" -eq 0 ]]; then
    # The following full check is the inventory authority and must be allowed
    # to prune stale targets without a later import resurrecting them.
    if [[ -f "$STATUS_MODEL_FILE" ]]; then
      trace_external_event before_result_snapshot
      update_result_snapshot=$(mktemp "${STATUS_MODEL_FILE}.update-results.XXXXXX")
      cp -- "$STATUS_MODEL_FILE" "$update_result_snapshot"
      trace_external_event after_result_snapshot
    fi
    printf 'Post-update status refresh started for all systems.\n'
    write_job_progress "$unit" 85 100 "Refreshing status across all systems…"
    trace_external_event before_post_check
    if [[ -x "$CHECK_CLI" ]]; then
      UU_JOB_PROGRESS_FILE="" UU_CHECK_JOB_EXECUTION=true UU_DEFER_NOTIFICATION=true "$CHECK_CLI" check </dev/null || post_check_rc=$?
      post_check_message="post-update full status refresh rc=$post_check_rc"
    else
      post_check_rc=127
      post_check_message="post-update full status refresh rc=127 (CLI unavailable)"
    fi
    if [[ "$post_check_rc" -ne 0 ]]; then
      terminal_state="completed_with_warnings"
      printf 'Post-update status refresh failed (exit code %s); update job completed with warnings.\n' "$post_check_rc" >&2
    else
      terminal_state="completed"
      printf 'Post-update status refresh completed successfully.\n'
    fi
    trace_external_event after_post_check "$post_check_rc"
    preserve_rc=0
    trace_external_event before_preserve
    if [[ -n "$update_result_snapshot" ]]; then
      preserve_update_results "$STATUS_MODEL_FILE" "$update_result_snapshot" "$started" || preserve_rc=$?
    else
      preserve_rc=1
    fi
    if [[ "$preserve_rc" -ne 0 ]]; then
      terminal_state="completed_with_warnings"
      printf 'Post-update result preservation failed (exit code %s).\n' "$preserve_rc" >&2
    fi
    [[ -z "$pre_update_snapshot" ]] || apply_pre_update_counts "$STATUS_MODEL_FILE" "$pre_update_snapshot" "$started" || true
    trace_external_event after_preserve "$preserve_rc"
    [[ -z "$update_result_snapshot" ]] || rm -f -- "$update_result_snapshot"
    trace_external_event before_update_notification
    send_update_notification "$STATUS_MODEL_FILE" "$started"
  elif [[ "$exit_code" -eq "$UPDATE_WARNING_RC" ]]; then
    local_result_class=$(classify_current_global_update_result "$started" 2>/dev/null || printf 'incomplete')
    case "$local_result_class" in
      positive_confirmed|positive_unconfirmed)
        # The aggregate returned the neutral code even though at least one
        # current target proves a positive mutation.  Keep the aggregate out
        # of skipped; a full post-update refresh will be performed by the
        # normal successful path only when the updater itself returns zero.
        job_exit_code=0
        terminal_state="completed_with_warnings"
        post_check_message="positive package mutation recorded; aggregate result requires post-update verification"
        printf 'Update completed with warnings; positive package mutation was recorded.\n' >&2
        trace_external_event before_update_notification
        send_update_notification "$STATUS_MODEL_FILE" "$started"
        ;;
      noop|unsupported)
        terminal_state="skipped"
        post_check_message="update skipped; no package mutation was required"
        printf 'Update job skipped; no package mutation was required.\n' >&2
        trace_external_event before_update_notification
        send_update_notification "$STATUS_MODEL_FILE" "$started"
        ;;
      *)
        job_exit_code=1
        terminal_state="failed"
        post_check_message="update result unavailable; refusing to classify the aggregate as skipped"
        printf 'Update job failed; terminal package result was unavailable.\n' >&2
        trace_external_event before_update_notification
        send_update_notification "$STATUS_MODEL_FILE" "$started"
        ;;
    esac
  elif [[ "$exit_code" -eq "$UPDATE_UNSUPPORTED_RC" ]] &&
    explicitly_unsupported_global_result "$started"; then
    terminal_state="skipped"
    job_exit_code="$UPDATE_WARNING_RC"
    post_check_message="update skipped; all current target results are unsupported"
    printf 'Update job skipped; all current target results are unsupported.\n' >&2
    trace_external_event before_update_notification
    send_update_notification "$STATUS_MODEL_FILE" "$started"
  else
    trace_external_event before_update_notification
    send_update_notification "$STATUS_MODEL_FILE" "$started"
  fi
  [[ -z "$pre_update_snapshot" ]] || rm -f -- "$pre_update_snapshot"
  cleanup_interactive_runtime "$unit" || true
  if [[ "$job_exit_code" -eq 0 || "$job_exit_code" -eq "$UPDATE_WARNING_RC" ]]; then
    complete_job_progress "$unit" "Completed"
    write_state "$unit" "$target" "$terminal_state" "$started" "$(now)" "$job_exit_code" "$post_check_message" || return 1
  else
    write_state "$unit" "$target" failed "$started" "$(now)" "$job_exit_code" "$post_check_message" || return 1
  fi
  return "$job_exit_code"
}

start_check_job() {
  local target="$1" cli="$2" mode="$3" unit timestamp
  local identity_key identity_var identity_value
  local -a systemd_env=("--setenv=UU_JOB_STATE_DIR=$JOB_STATE_DIR" "--setenv=UU_JOB_TYPE=check")
  append_apprise_runtime_env systemd_env || return 78
  [[ -x "$cli" ]] || { printf 'CLI is not executable: %s\n' "$cli" >&2; return 1; }
  valid_target "$target" || { printf 'Unsupported check target: %s\n' "$target" >&2; return 2; }
  [[ "$mode" == target || "$mode" == node || "$mode" == all || "$mode" == stale ]] || return 2
  command -v systemd-run >/dev/null 2>&1 || { printf 'systemd-run is required to start check jobs.\n' >&2; return 5; }
  [[ "$EUID" -eq 0 ]] || { printf 'Starting check jobs requires root.\n' >&2; return 2; }
  ensure_state_dir || return 1
  acquire_start_lock || { printf 'Could not acquire the job start lock.\n' >&2; return 1; }
  if running_job_conflict "$target" >/dev/null; then
    printf 'A job is already running for target %s.\n' "$target" >&2
    return 3
  fi
  timestamp=$(date -u '+%Y%m%d-%H%M%S-%N')
  unit="${CHECK_PREFIX}$(safe_unit_target "$target")-$timestamp-$BASHPID"
  # Check helpers use LOCAL_FILES as their legacy-compatible runtime root,
  # while the controller and update jobs use UU_LOCAL_FILES.  Propagate both
  # names so an isolated/remote check cannot silently fall back to the
  # controller's installed configuration and transport overrides.
  [[ -n "${UU_LOCAL_FILES:-}" ]] && systemd_env+=("--setenv=UU_LOCAL_FILES=$UU_LOCAL_FILES" "--setenv=LOCAL_FILES=$UU_LOCAL_FILES")
  [[ -n "${UU_REMOTE_WORK_DIR:-}" ]] && systemd_env+=("--setenv=UU_REMOTE_WORK_DIR=$UU_REMOTE_WORK_DIR")
  [[ -n "${UU_JOB_SOURCE:-}" ]] && systemd_env+=("--setenv=UU_JOB_SOURCE=$UU_JOB_SOURCE")
  [[ "${UU_SCHEDULED_CHECK:-false}" == true ]] && systemd_env+=("--setenv=UU_SCHEDULED_CHECK=true")
  [[ "${UU_NONINTERACTIVE:-false}" == true ]] && systemd_env+=("--setenv=UU_NONINTERACTIVE=true")
  case "${UU_API_ACTION:-}" in
    check|check-all)
      systemd_env+=("--setenv=UU_API_ACTION=${UU_API_ACTION}")
      ;;
  esac
  if [[ -n "${UU_API_EXPECTED_TARGET_ID:-}" ]]; then
    for identity_key in ID KIND NODE LOCAL; do
      identity_var="UU_API_EXPECTED_TARGET_${identity_key}"
      identity_value="${!identity_var-}"
      [[ -n "$identity_value" ]] || continue
      systemd_env+=("--setenv=UU_API_EXPECTED_TARGET_${identity_key}=$identity_value")
    done
    for identity_key in HOST PORT USER IDENTITY_FILE; do
      identity_var="UU_API_EXPECTED_EXTERNAL_${identity_key}"
      identity_value="${!identity_var-}"
      [[ -n "$identity_value" ]] || continue
      systemd_env+=("--setenv=UU_API_EXPECTED_EXTERNAL_${identity_key}=$identity_value")
    done
  fi
  [[ "${UU_WINDOWS_HISTORY_ONLY:-false}" == true ]] && systemd_env+=("--setenv=UU_WINDOWS_HISTORY_ONLY=true")
  [[ -n "${UU_TARGET_SELECTION_FILE:-}" ]] && systemd_env+=("--setenv=UU_TARGET_SELECTION_FILE=$UU_TARGET_SELECTION_FILE")
  [[ "${UU_FORCE_ALL:-false}" == true ]] && systemd_env+=("--setenv=UU_FORCE_ALL=true")
  [[ "${UU_FORCE_INCLUDE_STOPPED:-false}" == true ]] && systemd_env+=("--setenv=UU_FORCE_INCLUDE_STOPPED=true")
  [[ -n "${UU_STALE_MAX_AGE_HOURS:-}" ]] && systemd_env+=("--setenv=UU_STALE_MAX_AGE_HOURS=$UU_STALE_MAX_AGE_HOURS")
  [[ "${UU_REMOTE_TRACE:-false}" == true ]] && systemd_env+=("--setenv=UU_REMOTE_TRACE=true")
  if configured_debug_enabled || [[ "${UU_DEBUG_TRACE:-false}" == true ]]; then
    systemd_env+=("--setenv=UU_JOB_TRACE_FILE=$(trace_log_file "$unit")")
    [[ "${UU_DEBUG_TRACE:-false}" == true ]] && systemd_env+=("--setenv=UU_DEBUG_TRACE=true")
  fi
  if [[ "$mode" == target || "$mode" == node ]]; then
    systemd_env+=("--setenv=UU_SINGLE_TARGET=true" \
      "--setenv=UU_SINGLE_TARGET_ID=$target" \
      "--setenv=UU_SINGLE_TARGET_KIND=$mode")
  fi
  prepare_systemd_log_filters
  local interactive=false socket_path
  if [[ "${UU_NONINTERACTIVE:-false}" != true && "${UU_JOB_INTERACTIVE:-false}" == true ]] && ! configured_headless_enabled; then
    [[ -x "$PTY_BRIDGE" ]] || { printf 'Interactive job bridge is not available: %s\n' "$PTY_BRIDGE" >&2; return 1; }
    interactive=true
    socket_path=$(interactive_socket "$unit")
    prepare_interactive_runtime "$unit" || return 1
  fi
  UU_JOB_TYPE=check UU_JOB_INTERACTIVE="$interactive" write_state "$unit" "$target" running "$(now)" '' '' || return 1
  [[ "$interactive" == true ]] && systemd_env+=("--setenv=UU_JOB_INTERACTIVE=true")
  local -a job_command=("$RUNNER_PATH" run-check "$unit" "$target" "$cli" "$mode")
  if [[ "$interactive" == true ]]; then
    job_command=("$PTY_BRIDGE" --socket "$socket_path" -- "${job_command[@]}")
  fi
  if ! systemd-run --no-block --unit="$unit" --description="Ultimate Updater check for $target" \
    "${systemd_env[@]}" "${SYSTEMD_LOG_FILTER_ARGS[@]}" --property=Type=oneshot --property=StandardOutput=journal \
    --property=StandardError=journal "${job_command[@]}"; then
    UU_JOB_TYPE=check write_state "$unit" "$target" failed "$(state_value "$(state_file "$unit")" started_at)" "$(now)" 1 "systemd-run failed" || true
    cleanup_interactive_runtime "$unit" || true
    return 1
  fi
  printf 'Check job started\nTarget: %s\nJob: %s\nStatus: ultimate-updater status\nLogs: journalctl -u %s\n' \
    "$target" "$unit" "$unit"
}

start_selfupdate_job() {
  local update_script="$1" branch="$2" unit timestamp target=selfupdate
  local -a systemd_env=("--setenv=UU_JOB_STATE_DIR=$JOB_STATE_DIR" "--setenv=UU_JOB_TYPE=selfupdate" "--setenv=UU_JOB_SOURCE=web-selfupdate")
  [[ -x "$update_script" ]] || { printf 'Update script is not executable: %s\n' "$update_script" >&2; return 1; }
  [[ "$branch" == master || "$branch" == beta || "$branch" == develop ]] || { printf 'Unsupported update branch: %s\n' "$branch" >&2; return 2; }
  command -v systemd-run >/dev/null 2>&1 || { printf 'systemd-run is required to start self-update jobs.\n' >&2; return 5; }
  [[ "$EUID" -eq 0 ]] || { printf 'Starting self-update jobs requires root.\n' >&2; return 2; }
  ensure_state_dir || return 1
  acquire_start_lock || { printf 'Could not acquire the job start lock.\n' >&2; return 1; }
  if running_job_conflict "$target" >/dev/null; then
    printf 'A self-update job is already running.\n' >&2
    return 3
  fi
  timestamp=$(date -u '+%Y%m%d-%H%M%S-%N')
  unit="${JOB_PREFIX}selfupdate-$timestamp-$BASHPID"
  prepare_systemd_log_filters
  UU_JOB_TYPE=selfupdate UU_JOB_SOURCE=web-selfupdate write_state "$unit" "$target" running "$(now)" '' '' || return 1
  if ! systemd-run --no-block --unit="$unit" --description="Ultimate Updater self-update ($branch)" \
    "${systemd_env[@]}" "${SYSTEMD_LOG_FILTER_ARGS[@]}" --property=Type=oneshot --property=StandardOutput=journal \
    --property=StandardError=journal "$RUNNER_PATH" run-selfupdate "$unit" "$branch" "$update_script"; then
    UU_JOB_TYPE=selfupdate UU_JOB_SOURCE=web-selfupdate write_state "$unit" "$target" failed "$(state_value "$(state_file "$unit")" started_at)" "$(now)" 1 "systemd-run failed" || true
    return 1
  fi
  printf 'Self-update job started\nBranch: %s\nJob: %s\nLogs: journalctl -u %s\n' "$branch" "$unit" "$unit"
}

run_selfupdate_job() {
  local unit="$1" branch="$2" update_script="$3" target=selfupdate file started exit_code lock_file
  valid_unit "$unit" || return 2
  [[ "$branch" == master || "$branch" == beta || "$branch" == develop ]] || return 2
  [[ -x "$update_script" ]] || return 1
  file=$(state_file "$unit")
  started=$(state_value "$file" started_at)
  lock_file="$JOB_STATE_DIR/selfupdate.lock"
  exec 9>"$lock_file" || { UU_JOB_TYPE=selfupdate write_state "$unit" "$target" failed "$started" "$(now)" 1 "could not open self-update lock"; return 1; }
  if ! flock -n 9; then
    UU_JOB_TYPE=selfupdate write_state "$unit" "$target" failed "$started" "$(now)" 75 "another self-update is running"
    return 75
  fi
  "$update_script" "$branch" -up </dev/null
  exit_code=$?
  if [[ "$exit_code" -eq 0 ]]; then
    UU_JOB_TYPE=selfupdate UU_JOB_SOURCE=web-selfupdate write_state "$unit" "$target" completed "$started" "$(now)" "$exit_code" || return 1
  else
    UU_JOB_TYPE=selfupdate UU_JOB_SOURCE=web-selfupdate write_state "$unit" "$target" failed "$started" "$(now)" "$exit_code" || return 1
  fi
  return "$exit_code"
}

start_reboot_job() {
  local target="$1" kind="$2" host="$3" user="$4" port="$5" identity="$6" local_target="$7"
  local unit timestamp conflict identity_key identity_var identity_value
  local -a systemd_env=("--setenv=UU_JOB_STATE_DIR=$JOB_STATE_DIR" "--setenv=UU_JOB_TYPE=reboot")
  valid_target "$target" || { printf 'Unsupported reboot target: %s\n' "$target" >&2; return 2; }
  [[ "$kind" == host || "$kind" == lxc || "$kind" == vm || "$kind" == external ]] || { printf 'Unsupported reboot target type.\n' >&2; return 2; }
  if [[ "$kind" != host && "$kind" != external && ! "$target" =~ ^[0-9]+$ ]]; then
    printf 'Guest reboot targets must be numeric.\n' >&2
    return 2
  fi
  [[ "$local_target" == true || "$local_target" == false ]] || return 2
  [[ "$local_target" == true || ( -n "$host" && "$host" != *[!A-Za-z0-9_.:-]* && "$user" =~ ^[A-Za-z0-9._-]+$ && "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ) ]] || return 2
  command -v systemd-run >/dev/null 2>&1 || { printf 'systemd-run is required to start reboot jobs.\n' >&2; return 5; }
  [[ "$EUID" -eq 0 ]] || { printf 'Starting reboot jobs requires root.\n' >&2; return 2; }
  ensure_state_dir || return 1
  acquire_start_lock || { printf 'Could not acquire the job start lock.\n' >&2; return 1; }
  if conflict=$(running_job_conflict "$target"); then
    printf 'A job is already running for target %s.\n' "$target" >&2
    return 3
  fi
  [[ "${UU_API_ACTION:-}" == reboot ]] && systemd_env+=("--setenv=UU_API_ACTION=reboot")
  if [[ -n "${UU_API_EXPECTED_TARGET_ID:-}" ]]; then
    for identity_key in ID KIND NODE LOCAL; do
      identity_var="UU_API_EXPECTED_TARGET_${identity_key}"
      identity_value="${!identity_var-}"
      [[ -n "$identity_value" ]] || continue
      systemd_env+=("--setenv=UU_API_EXPECTED_TARGET_${identity_key}=$identity_value")
    done
  fi
  timestamp=$(date -u '+%Y%m%d-%H%M%S-%N')
  unit="${REBOOT_PREFIX}$(safe_unit_target "$target")-$timestamp-$BASHPID"
  prepare_systemd_log_filters
  UU_JOB_TYPE=reboot write_state "$unit" "$target" running "$(now)" '' '' || return 1
  if ! systemd-run --no-block --unit="$unit" --description="Ultimate Updater reboot for $target" \
      "${systemd_env[@]}" "${SYSTEMD_LOG_FILTER_ARGS[@]}" --property=Type=oneshot --property=StandardOutput=journal \
      --property=StandardError=journal "$RUNNER_PATH" run-reboot "$unit" "$target" "$kind" "$host" "$user" "$port" "$identity" "$local_target"; then
    UU_JOB_TYPE=reboot write_state "$unit" "$target" failed "$(state_value "$(state_file "$unit")" started_at)" "$(now)" 1 "systemd-run failed" || true
    return 1
  fi
  printf 'Reboot job started\nTarget: %s\nJob: %s\nStatus: ultimate-updater status\nLogs: journalctl -u %s\n' \
    "$target" "$unit" "$unit"
}

clear_reboot_required_status() {
  local target="$1" kind="$2" local_target="${3:-false}"
  local status_target="$target"
  if [[ "$kind" == host ]]; then
    if [[ "$local_target" == true || "$target" == local-host ]]; then
      status_target="host:$(hostname -s 2>/dev/null || hostname 2>/dev/null || printf '%s' "$target")"
    else
      status_target="host:${target#host:}"
    fi
  fi
  if ! declare -f STATUS_MODEL_CLEAR_REBOOT_REQUIRED >/dev/null 2>&1; then
    if [[ -f "$STATUS_MODEL_SCRIPT" ]]; then
      # shellcheck disable=SC2034
      LOCAL_FILES="${UU_LOCAL_FILES:-$(dirname -- "$STATUS_MODEL_FILE")}"
      # shellcheck disable=SC1090
      source "$STATUS_MODEL_SCRIPT" >/dev/null 2>&1 || return 0
    fi
  fi
  if declare -f STATUS_MODEL_CLEAR_REBOOT_REQUIRED >/dev/null 2>&1; then
    STATUS_MODEL_FILE="$STATUS_MODEL_FILE" STATUS_MODEL_CLEAR_REBOOT_REQUIRED "$status_target" "$kind" || true
  fi
}

run_reboot_job() {
  local unit="$1" target="$2" kind="$3" host="$4" user="$5" port="$6" identity="$7" local_target="$8"
  local file started exit_code remote_command
  local -a command
  valid_unit "$unit" || return 2
  valid_target "$target" || return 2
  [[ "$kind" == host || "$kind" == lxc || "$kind" == vm || "$kind" == external ]] || return 2
  [[ "$local_target" == true || "$local_target" == false ]] || return 2
  [[ "$kind" == host || "$kind" == external || "$target" =~ ^[0-9]+$ ]] || return 2
  file=$(state_file "$unit")
  started=$(state_value "$file" started_at)
  exec 9>"$JOB_STATE_DIR/$target.lock" || { UU_JOB_TYPE=reboot write_state "$unit" "$target" failed "$started" "$(now)" 1 "could not open target lock"; return 1; }
  if ! flock -n 9; then
    UU_JOB_TYPE=reboot write_state "$unit" "$target" failed "$started" "$(now)" 75 "target already locked"
    return 75
  fi
  if [[ "${UU_API_ACTION:-}" == reboot ]]; then
    if [[ "$kind" == host && "${UU_API_EXPECTED_TARGET_KIND:-}" != host ]]; then
      UU_JOB_TYPE=reboot write_state "$unit" "$target" failed "$started" "$(now)" 46 "API target identity mismatch" || true
      return 46
    fi
    if [[ "$kind" == host ]]; then
      [[ "${UU_API_EXPECTED_TARGET_ID:-}" == "host:${UU_API_EXPECTED_TARGET_NODE:-}" ]] || {
        UU_JOB_TYPE=reboot write_state "$unit" "$target" failed "$started" "$(now)" 46 "API target identity mismatch" || true
        return 46
      }
      if [[ "$local_target" == true ]]; then
        [[ "${UU_API_EXPECTED_TARGET_NODE:-}" == "$(hostname -s 2>/dev/null || hostname)" ]] || {
          UU_JOB_TYPE=reboot write_state "$unit" "$target" failed "$started" "$(now)" 46 "API target identity mismatch" || true
          return 46
        }
      else
        [[ "${UU_API_EXPECTED_TARGET_NODE:-}" == "$target" ]] || {
          UU_JOB_TYPE=reboot write_state "$unit" "$target" failed "$started" "$(now)" 46 "API target identity mismatch" || true
          return 46
        }
      fi
    elif [[ "$kind" != external ]]; then
      if ! declare -f cluster_target_api_identity_matches >/dev/null 2>&1 ||
        ! cluster_target_api_identity_matches "$target" "${UU_API_EXPECTED_TARGET_KIND:-}" \
          "${UU_API_EXPECTED_TARGET_NODE:-}" "${UU_API_EXPECTED_TARGET_LOCAL:-remote}"; then
        UU_JOB_TYPE=reboot write_state "$unit" "$target" failed "$started" "$(now)" 46 "API target identity mismatch" || true
        return 46
      fi
    fi
  fi
  if [[ "$kind" == host ]]; then
    remote_command='systemctl reboot'
  elif [[ "$kind" == external ]]; then
    remote_command='if [ "$(id -u)" -eq 0 ]; then nohup sh -c "sleep 1; (systemctl reboot || /sbin/reboot || reboot)" >/dev/null 2>&1 </dev/null & printf "External reboot initiated\n"; elif command -v sudo >/dev/null 2>&1 && [ -x /usr/local/sbin/ultimate-updater-external ] && sudo -n /usr/local/sbin/ultimate-updater-external reboot; then true; elif command -v sudo >/dev/null 2>&1 && sudo -n -l systemctl reboot >/dev/null 2>&1; then nohup sh -c "sleep 1; sudo -n systemctl reboot" >/dev/null 2>&1 </dev/null & printf "External reboot initiated\n"; elif command -v sudo >/dev/null 2>&1 && sudo -n -l /sbin/reboot >/dev/null 2>&1; then nohup sh -c "sleep 1; sudo -n /sbin/reboot" >/dev/null 2>&1 </dev/null & printf "External reboot initiated\n"; else printf "External reboot requires root SSH or passwordless sudo for reboot. Re-run external-bootstrap.sh on this target.\n" >&2; exit 70; fi'
  elif [[ "$kind" == lxc ]]; then
    remote_command="pct reboot $target"
  else
    remote_command="qm reboot $target"
  fi
  if [[ "$local_target" == true ]]; then
    command=(bash -c "$remote_command")
  else
    command=(ssh -q -o BatchMode=yes -o ConnectTimeout=5)
    [[ -n "$identity" ]] && command+=( -o IdentitiesOnly=yes -i "$identity" )
    command+=( -p "$port" "$user@$host" "$remote_command" )
  fi
  # A node disappears as soon as the accepted reboot starts.  Persist the
  # accepted state (and clear reboot_required on disk for the local host)
  # before issuing that one-way command; remote/guest reboots clear after
  # the reboot command returns successfully.
  if [[ "$kind" == host ]]; then
    UU_JOB_TYPE=reboot write_state "$unit" "$target" completed "$started" "$(now)" 0 "Reboot initiated" || return 1
    if [[ "$local_target" == true ]]; then
      clear_reboot_required_status "$target" "$kind" "$local_target"
    fi
  fi
  "${command[@]}"
  exit_code=$?
  if [[ "$exit_code" -eq 0 || ( "$kind" == host && "$local_target" == false && "$exit_code" -eq 255 ) ]]; then
    [[ "$kind" == host ]] || UU_JOB_TYPE=reboot write_state "$unit" "$target" completed "$started" "$(now)" 0 "Reboot initiated"
    if [[ "$kind" != host || "$local_target" == false ]]; then
      clear_reboot_required_status "$target" "$kind" "$local_target"
    fi
    return 0
  else
    UU_JOB_TYPE=reboot write_state "$unit" "$target" failed "$started" "$(now)" "$exit_code" "Reboot command failed"
  fi
  return "$exit_code"
}

valid_repair_action() {
  case "$1" in
    full-repair|dpkg-configure|apt-fix-broken|clear-apt-locks|apt-refresh-clock|apt-clean) return 0 ;;
    *) return 1 ;;
  esac
}

repair_action_label() {
  case "$1" in
    full-repair) printf 'Full APT/dpkg repair' ;;
    dpkg-configure) printf 'Finish interrupted dpkg' ;;
    apt-fix-broken) printf 'Fix broken dependencies' ;;
    clear-apt-locks) printf 'Clear stale APT/dpkg locks' ;;
    apt-refresh-clock) printf 'Refresh APT lists (clock-skew safe)' ;;
    apt-clean) printf 'Clean APT cache & autoremove' ;;
    *) printf '%s' "$1" ;;
  esac
}

repair_script_for_action() {
  local action="$1"
  case "$action" in
    dpkg-configure)
      cat <<'REPAIR_EOF'
set -e
export DEBIAN_FRONTEND=noninteractive
echo "=== Repair: dpkg --configure -a ==="
dpkg --configure -a --force-confdef --force-confold
echo "=== Verifying dpkg audit ==="
audit=$(dpkg --audit 2>&1 || true)
if [ -n "$audit" ]; then
  printf '%s\n' "$audit"
else
  echo "dpkg audit is clean."
fi
REPAIR_EOF
      ;;
    apt-fix-broken)
      cat <<'REPAIR_EOF'
set -e
export DEBIAN_FRONTEND=noninteractive
echo "=== Repair: apt-get -f install ==="
apt-get -o DPkg::Lock::Timeout=60 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -f install -y
echo "=== Verifying dpkg audit ==="
audit=$(dpkg --audit 2>&1 || true)
if [ -n "$audit" ]; then
  printf '%s\n' "$audit"
else
  echo "dpkg audit is clean."
fi
REPAIR_EOF
      ;;
    clear-apt-locks)
      cat <<'REPAIR_EOF'
set -e
export DEBIAN_FRONTEND=noninteractive
echo "=== Repair: Safe stale APT/dpkg lock check ==="
locks="/var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock"
active_found=0
for lf in $locks; do
  [ -e "$lf" ] || continue
  if command -v fuser >/dev/null 2>&1 && fuser "$lf" >/dev/null 2>&1; then
    echo "ACTIVE LOCK: $lf is held by a running process ($(fuser "$lf" 2>/dev/null)). Refusing to remove." >&2
    active_found=1
  elif command -v lsof >/dev/null 2>&1 && lsof "$lf" >/dev/null 2>&1; then
    echo "ACTIVE LOCK: $lf is held by a running process. Refusing to remove." >&2
    active_found=1
  elif command -v flock >/dev/null 2>&1 && ! flock -n "$lf" true 2>/dev/null; then
    echo "ACTIVE LOCK: $lf is currently locked by another process. Refusing to remove." >&2
    active_found=1
  fi
done
if [ "$active_found" -ne 0 ]; then
  echo "Aborted: one or more APT/dpkg locks are held by an active package manager process. Wait for it to finish before retrying." >&2
  exit 75
fi
removed=0
for lf in $locks; do
  if [ -e "$lf" ]; then
    echo "Removing stale unheld lock: $lf"
    rm -f -- "$lf"
    removed=$((removed + 1))
  fi
done
if [ "$removed" -eq 0 ]; then
  echo "No stale lock files found."
fi
echo "=== Running dpkg --configure -a ==="
dpkg --configure -a --force-confdef --force-confold
REPAIR_EOF
      ;;
    apt-refresh-clock)
      cat <<'REPAIR_EOF'
set -e
export DEBIAN_FRONTEND=noninteractive
echo "=== Repair: Refresh APT package lists (clock-skew & lock tolerant) ==="
apt-get update -y -o DPkg::Lock::Timeout=60 -o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false -o Acquire::Max-FutureTime=604800
REPAIR_EOF
      ;;
    apt-clean)
      cat <<'REPAIR_EOF'
set -e
export DEBIAN_FRONTEND=noninteractive
echo "=== Repair: Clean APT cache & remove orphaned packages ==="
apt-get clean
apt-get -o DPkg::Lock::Timeout=60 --purge autoremove -y
apt-get autoclean -y
REPAIR_EOF
      ;;
    full-repair)
      cat <<'REPAIR_EOF'
set -e
export DEBIAN_FRONTEND=noninteractive
echo "=== Step 1/4: Safe stale APT/dpkg lock check ==="
locks="/var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock"
active_found=0
for lf in $locks; do
  [ -e "$lf" ] || continue
  if command -v fuser >/dev/null 2>&1 && fuser "$lf" >/dev/null 2>&1; then
    echo "ACTIVE LOCK: $lf is held by a running process ($(fuser "$lf" 2>/dev/null)). Refusing to remove." >&2
    active_found=1
  elif command -v lsof >/dev/null 2>&1 && lsof "$lf" >/dev/null 2>&1; then
    echo "ACTIVE LOCK: $lf is held by a running process. Refusing to remove." >&2
    active_found=1
  elif command -v flock >/dev/null 2>&1 && ! flock -n "$lf" true 2>/dev/null; then
    echo "ACTIVE LOCK: $lf is currently locked by another process. Refusing to remove." >&2
    active_found=1
  fi
done
if [ "$active_found" -ne 0 ]; then
  echo "Aborted: an active APT/dpkg process holds a lock. Wait for it to finish before running repair." >&2
  exit 75
fi
for lf in $locks; do
  if [ -e "$lf" ]; then
    echo "Removing stale unheld lock: $lf"
    rm -f -- "$lf"
  fi
done
echo "=== Step 2/4: dpkg --configure -a ==="
dpkg --configure -a --force-confdef --force-confold
echo "=== Step 3/4: apt-get -f install ==="
apt-get -o DPkg::Lock::Timeout=60 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -f install -y
echo "=== Step 4/4: apt-get update (clock-skew tolerant) ==="
apt-get update -y -o DPkg::Lock::Timeout=60 -o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false -o Acquire::Max-FutureTime=604800
echo "=== Repair complete ==="
REPAIR_EOF
      ;;
    *) return 2 ;;
  esac
}

start_repair_job() {
  local target="$1" kind="$2" action="$3" host="$4" user="$5" port="$6" identity="$7" local_target="$8"
  local unit timestamp conflict
  local -a systemd_env=("--setenv=UU_JOB_STATE_DIR=$JOB_STATE_DIR" "--setenv=UU_JOB_TYPE=repair")
  valid_target "$target" || { printf 'Unsupported repair target: %s\n' "$target" >&2; return 2; }
  [[ "$kind" == host || "$kind" == lxc || "$kind" == vm || "$kind" == vm-ssh || "$kind" == external ]] || { printf 'Unsupported repair target type.\n' >&2; return 2; }
  valid_repair_action "$action" || { printf 'Unsupported repair action: %s\n' "$action" >&2; return 2; }
  if [[ ( "$kind" == lxc || "$kind" == vm || "$kind" == vm-ssh ) && ! "$target" =~ ^[0-9]+$ ]]; then
    printf 'Guest repair targets must be numeric.\n' >&2
    return 2
  fi
  [[ "$local_target" == true || "$local_target" == false ]] || return 2
  [[ "$local_target" == true || ( -n "$host" && "$host" != *[!A-Za-z0-9_.:-]* && "$user" =~ ^[A-Za-z0-9._-]+$ && "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ) ]] || return 2
  command -v systemd-run >/dev/null 2>&1 || { printf 'systemd-run is required to start repair jobs.\n' >&2; return 5; }
  [[ "$EUID" -eq 0 ]] || { printf 'Starting repair jobs requires root.\n' >&2; return 2; }
  ensure_state_dir || return 1
  acquire_start_lock || { printf 'Could not acquire the job start lock.\n' >&2; return 1; }
  if conflict=$(running_job_conflict "$target"); then
    printf 'A job is already running for target %s.\n' "$target" >&2
    return 3
  fi
  timestamp=$(date -u '+%Y%m%d-%H%M%S-%N')
  unit="${REPAIR_PREFIX}$(safe_unit_target "$target")-$timestamp-$BASHPID"
  prepare_systemd_log_filters
  UU_JOB_TYPE=repair UU_JOB_SOURCE="repair:$action" write_state "$unit" "$target" running "$(now)" '' '' || return 1
  if ! systemd-run --no-block --unit="$unit" --description="Ultimate Updater repair ($action) for $target" \
      "${systemd_env[@]}" "${SYSTEMD_LOG_FILTER_ARGS[@]}" --property=Type=oneshot --property=StandardOutput=journal \
      --property=StandardError=journal "$RUNNER_PATH" run-repair "$unit" "$target" "$kind" "$action" "$host" "$user" "$port" "$identity" "$local_target"; then
    UU_JOB_TYPE=repair UU_JOB_SOURCE="repair:$action" write_state "$unit" "$target" failed "$(state_value "$(state_file "$unit")" started_at)" "$(now)" 1 "systemd-run failed" || true
    return 1
  fi
  printf 'Repair job started\nTarget: %s\nAction: %s\nJob: %s\nStatus: ultimate-updater status\nLogs: journalctl -u %s\n' \
    "$target" "$action" "$unit" "$unit"
}

run_repair_job() {
  local unit="$1" target="$2" kind="$3" action="$4" host="$5" user="$6" port="$7" identity="$8" local_target="$9"
  local file started exit_code repair_script label remote_shell script_b64 qga_cmd
  local -a command
  valid_unit "$unit" || return 2
  valid_target "$target" || return 2
  [[ "$kind" == host || "$kind" == lxc || "$kind" == vm || "$kind" == vm-ssh || "$kind" == external ]] || return 2
  valid_repair_action "$action" || return 2
  [[ "$local_target" == true || "$local_target" == false ]] || return 2
  if [[ ( "$kind" == lxc || "$kind" == vm || "$kind" == vm-ssh ) && ! "$target" =~ ^[0-9]+$ ]]; then
    return 2
  fi
  file=$(state_file "$unit")
  started=$(state_value "$file" started_at)
  label=$(repair_action_label "$action")
  exec 9>"$JOB_STATE_DIR/$target.lock" || { UU_JOB_TYPE=repair UU_JOB_SOURCE="repair:$action" write_state "$unit" "$target" failed "$started" "$(now)" 1 "could not open target lock"; return 1; }
  if ! flock -n 9; then
    UU_JOB_TYPE=repair UU_JOB_SOURCE="repair:$action" write_state "$unit" "$target" failed "$started" "$(now)" 75 "target already locked"
    return 75
  fi
  repair_script=$(repair_script_for_action "$action") || return 2
  write_job_progress "$unit" 20 100 "Running $label on $target…"
  printf 'Target: %s (%s)\nAction: %s (%s)\n\n' "$target" "$kind" "$label" "$action"
  if [[ "$kind" == host ]]; then
    if [[ "$local_target" == true ]]; then
      bash -s <<< "$repair_script"
      exit_code=$?
    else
      command=(ssh -q -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ServerAliveCountMax=6)
      [[ -n "$identity" ]] && command+=( -o IdentitiesOnly=yes -i "$identity" )
      command+=( -p "$port" "$user@$host" "bash -s" )
      "${command[@]}" <<< "$repair_script"
      exit_code=$?
    fi
  elif [[ "$kind" == lxc ]]; then
    local lxc_wait="${UU_REPAIR_START_WAIT:-60}"
    [[ "$lxc_wait" =~ ^[1-9][0-9]*$ ]] || lxc_wait=60
    remote_shell="set -u; status=\$(pct status $target </dev/null 2>&1 || true); started=false; cleanup() { if [[ \"\$started\" == true ]]; then echo 'Shutting down LXC container $target (started by repair job)...'; pct shutdown $target --timeout 60 </dev/null || pct stop $target </dev/null || echo 'Warning: could not restore LXC container $target to stopped state.' >&2; fi; }; if printf '%s\n' \"\$status\" | grep -q 'status: running'; then :; elif printf '%s\n' \"\$status\" | grep -q 'status: stopped'; then echo 'LXC container $target is stopped; starting it temporarily for package repair...'; if ! pct start $target </dev/null; then echo 'Failed to start LXC container $target for repair.' >&2; exit 1; fi; started=true; ready=false; waited=0; step=2; (( $lxc_wait <= 10 )) && step=1; while (( waited < $lxc_wait )); do if pct exec $target -- true </dev/null >/dev/null 2>&1; then ready=true; break; fi; sleep \"\$step\"; waited=\$((waited + step)); done; if [[ \"\$ready\" != true ]]; then echo 'LXC container $target started, but did not become ready within ${lxc_wait}s.' >&2; cleanup; exit 1; fi; else echo \"LXC container $target is not running (\$status); cannot run package repair.\" >&2; exit 1; fi; rc=0; pct exec $target -- bash -s || rc=\$?; cleanup; exit \$rc"
    if [[ "$local_target" == true ]]; then
      bash -c "$remote_shell" <<< "$repair_script"
      exit_code=$?
    else
      command=(ssh -q -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ServerAliveCountMax=6)
      [[ -n "$identity" ]] && command+=( -o IdentitiesOnly=yes -i "$identity" )
      command+=( -p "$port" "$user@$host" "$remote_shell" )
      "${command[@]}" <<< "$repair_script"
      exit_code=$?
    fi
  elif [[ "$kind" == vm ]]; then
    local vm_wait="${UU_REPAIR_START_WAIT:-180}"
    [[ "$vm_wait" =~ ^[1-9][0-9]*$ ]] || vm_wait=180
    script_b64=$(printf '%s' "$repair_script" | base64 -w0 2>/dev/null || printf '%s' "$repair_script" | base64 | tr -d '\n')
    qga_cmd="set -u; status=\$(qm status $target </dev/null 2>&1 || true); started=false; cleanup() { if [[ \"\$started\" == true ]]; then echo 'Shutting down VM $target (started by repair job)...'; qm shutdown $target --timeout 90 </dev/null || qm stop $target </dev/null || echo 'Warning: could not restore VM $target to stopped state.' >&2; fi; }; if printf '%s\n' \"\$status\" | grep -q 'status: running'; then :; elif printf '%s\n' \"\$status\" | grep -q 'status: stopped'; then echo 'VM $target is stopped; starting it temporarily for package repair...'; if ! qm start $target </dev/null; then echo 'Failed to start VM $target for repair.' >&2; exit 1; fi; started=true; echo 'Waiting for QEMU Guest Agent on VM $target...'; ready=false; waited=0; step=3; (( $vm_wait <= 10 )) && step=1; while (( waited < $vm_wait )); do if qm agent $target ping </dev/null >/dev/null 2>&1; then ready=true; break; fi; sleep \"\$step\"; waited=\$((waited + step)); done; if [[ \"\$ready\" != true ]]; then echo 'VM $target started, but QEMU Guest Agent did not become ready within ${vm_wait}s. Ensure qemu-guest-agent is installed and enabled in Proxmox VM Options.' >&2; cleanup; exit 1; fi; else echo \"VM $target is not running (\$status); cannot run package repair.\" >&2; exit 1; fi; rc=0; out=\$(qm guest exec $target --timeout 300 -- bash -c 'printf %s $script_b64 | base64 -d | bash' </dev/null 2>&1) || rc=\$?; if [[ \$rc -ne 0 ]]; then printf '%s\n' \"\$out\" >&2; cleanup; exit \$rc; fi; python3 -c 'import json,sys; d=json.loads(sys.argv[1]); out=d.get(\"out-data\",\"\"); err=d.get(\"err-data\",\"\"); out and sys.stdout.write(out); err and sys.stderr.write(err); sys.exit(int(d.get(\"exitcode\", 1)))' \"\$out\" || rc=\$?; cleanup; exit \$rc"
    if [[ "$local_target" == true ]]; then
      bash -c "$qga_cmd"
      exit_code=$?
    else
      command=(ssh -q -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ServerAliveCountMax=6)
      [[ -n "$identity" ]] && command+=( -o IdentitiesOnly=yes -i "$identity" )
      command+=( -p "$port" "$user@$host" "$qga_cmd" )
      "${command[@]}"
      exit_code=$?
    fi
  else
    # vm-ssh or external over SSH
    if [[ "$user" == root ]]; then
      remote_shell="bash -s"
    else
      remote_shell="sudo -n bash -s"
    fi
    command=(ssh -q -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ServerAliveCountMax=6)
    [[ -n "$identity" ]] && command+=( -o IdentitiesOnly=yes -i "$identity" )
    command+=( -p "$port" "$user@$host" "$remote_shell" )
    "${command[@]}" <<< "$repair_script"
    exit_code=$?
  fi
  if cancel_requested "$unit"; then
    UU_JOB_TYPE=repair UU_JOB_SOURCE="repair:$action" write_state "$unit" "$target" cancelled "$started" "$(now)" 130 "Job cancelled by user." || return 1
    return 130
  fi
  if [[ "$exit_code" -eq 0 ]]; then
    complete_job_progress "$unit" "$label completed"
    UU_JOB_TYPE=repair UU_JOB_SOURCE="repair:$action" write_state "$unit" "$target" completed "$started" "$(now)" 0 "$label completed" || return 1
  else
    UU_JOB_TYPE=repair UU_JOB_SOURCE="repair:$action" write_state "$unit" "$target" failed "$started" "$(now)" "$exit_code" "$label failed" || return 1
  fi
  return "$exit_code"
}

configured_snapshot_enabled() {
  local value=""
  [[ -r "$UPDATE_CONFIG_FILE" ]] || return 1
  value=$(awk -F'=' '/^[[:space:]]*SNAPSHOT=/{v=$2; gsub(/[[:space:]"\x27]/,"",v); print tolower(v)}' "$UPDATE_CONFIG_FILE" 2>/dev/null | tail -n 1)
  [[ "$value" == true ]]
}

arcane_take_proxmox_snapshot() {
  local target="$1" kind="$2" host="$3" user="$4" port="$5" identity="$6" local_target="$7"
  local snap_name snap_cmd
  local -a command
  [[ "$kind" == lxc || "$kind" == vm ]] || return 0
  [[ "$target" =~ ^[0-9]+$ ]] || return 0
  configured_snapshot_enabled || return 0
  snap_name="porkmox-arcane-$(date -u '+%Y%m%d%H%M%S')"
  printf '[Arcane] Creating Proxmox snapshot %s for %s %s...\n' "$snap_name" "$kind" "$target"
  if [[ "$local_target" == true ]]; then
    if [[ "$kind" == lxc ]]; then
      command=(pct snapshot "$target" "$snap_name" --description "PorkMox Arcane pre-update snapshot")
    else
      command=(qm snapshot "$target" "$snap_name" --description "PorkMox Arcane pre-update snapshot")
    fi
    if ! "${command[@]}"; then
      printf '[Arcane] Warning: Proxmox snapshot failed or unsupported by storage; continuing without snapshot.\n' >&2
    fi
  else
    if [[ "$kind" == lxc ]]; then
      snap_cmd="pct snapshot $target $snap_name --description 'PorkMox Arcane pre-update snapshot'"
    else
      snap_cmd="qm snapshot $target $snap_name --description 'PorkMox Arcane pre-update snapshot'"
    fi
    command=(ssh -q -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ServerAliveCountMax=6)
    [[ -n "$identity" ]] && command+=( -o IdentitiesOnly=yes -i "$identity" )
    command+=( -p "$port" "$user@$host" "$snap_cmd" )
    if ! "${command[@]}"; then
      printf '[Arcane] Warning: Remote Proxmox snapshot failed or unsupported by storage; continuing without snapshot.\n' >&2
    fi
  fi
}

start_arcane_update_job() {
  local target="$1" kind="$2" host="$3" user="$4" port="$5" identity="$6" local_target="$7"
  local initiator="${8:-webui}" with_guest_os="${9:-false}" project_backup="${10:-auto}" update_script="${11:-}"
  local unit timestamp conflict
  local -a systemd_env=(
    "--setenv=UU_JOB_STATE_DIR=$JOB_STATE_DIR"
    "--setenv=UU_JOB_TYPE=arcane"
    "--setenv=UU_ARCANE_CONFIG_FILE=$ARCANE_CONFIG_FILE"
    "--setenv=UU_ARCANE_CLIENT=$ARCANE_CLIENT"
    "--setenv=UU_STATUS_MODEL_FILE=$STATUS_MODEL_FILE"
    "--setenv=UU_UPDATE_CONFIG_FILE=$UPDATE_CONFIG_FILE"
  )
  valid_target "$target" || { printf 'Unsupported Arcane target: %s\n' "$target" >&2; return 2; }
  [[ "$kind" == host || "$kind" == lxc || "$kind" == vm || "$kind" == external ]] || { printf 'Unsupported Arcane target type.\n' >&2; return 2; }
  [[ "$local_target" == true || "$local_target" == false ]] || return 2
  [[ "$with_guest_os" == true || "$with_guest_os" == false ]] || return 2
  [[ "$project_backup" == auto || "$project_backup" == true || "$project_backup" == false ]] || return 2
  [[ "$initiator" =~ ^[A-Za-z0-9_.@-]{1,64}$ ]] || initiator="webui"
  [[ -z "$identity" || ( "$identity" == /* && "$identity" != *$'\n'* && "$identity" != *$'\r'* ) ]] || return 2
  [[ "$local_target" == true || -z "$host" || ( "$host" != *[!A-Za-z0-9_.:-]* && "$user" =~ ^[A-Za-z0-9._-]+$ && "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ) ]] || return 2
  command -v systemd-run >/dev/null 2>&1 || { printf 'systemd-run is required to start Arcane jobs.\n' >&2; return 5; }
  [[ "$EUID" -eq 0 ]] || { printf 'Starting Arcane jobs requires root.\n' >&2; return 2; }
  ensure_state_dir || return 1
  acquire_start_lock || { printf 'Could not acquire the job start lock.\n' >&2; return 1; }
  if conflict=$(running_job_conflict "$target"); then
    printf 'A job is already running for target %s.\n' "$target" >&2
    return 3
  fi
  append_apprise_runtime_env systemd_env || return $?
  timestamp=$(date -u '+%Y%m%d-%H%M%S-%N')
  unit="${ARCANE_PREFIX}$(safe_unit_target "$target")-$timestamp-$BASHPID"
  prepare_systemd_log_filters
  UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" running "$(now)" '' '' || return 1
  if ! systemd-run --no-block --unit="$unit" --description="Ultimate Updater Arcane Docker update for $target" \
      "${systemd_env[@]}" "${SYSTEMD_LOG_FILTER_ARGS[@]}" --property=Type=oneshot --property=StandardOutput=journal \
      --property=StandardError=journal "$RUNNER_PATH" run-arcane-update "$unit" "$target" "$kind" "$host" "$user" "$port" "$identity" "$local_target" "$initiator" "$with_guest_os" "$project_backup" "$update_script"; then
    UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" failed "$(state_value "$(state_file "$unit")" started_at)" "$(now)" 1 "systemd-run failed" || true
    return 1
  fi
  printf 'Arcane update job started\nTarget: %s\nJob: %s\nStatus: ultimate-updater status\nLogs: journalctl -u %s\n' \
    "$target" "$unit" "$unit"
}

run_arcane_update_job() {
  local unit="$1" target="$2" kind="$3" host="$4" user="$5" port="$6" identity="$7" local_target="$8"
  local initiator="${9:-webui}" with_guest_os="${10:-false}" project_backup="${11:-auto}" update_script="${12:-}"
  local file started exit_code=0 guest_rc=0 client_script
  valid_unit "$unit" || return 2
  valid_target "$target" || return 2
  [[ "$kind" == host || "$kind" == lxc || "$kind" == vm || "$kind" == external ]] || return 2
  [[ "$local_target" == true || "$local_target" == false ]] || return 2
  [[ "$with_guest_os" == true || "$with_guest_os" == false ]] || return 2
  [[ "$project_backup" == auto || "$project_backup" == true || "$project_backup" == false ]] || return 2
  [[ "$initiator" =~ ^[A-Za-z0-9_.@-]{1,64}$ ]] || initiator="webui"
  [[ -z "$identity" || ( "$identity" == /* && "$identity" != *$'\n'* && "$identity" != *$'\r'* ) ]] || return 2
  [[ "$local_target" == true || -z "$host" || ( "$host" != *[!A-Za-z0-9_.:-]* && "$user" =~ ^[A-Za-z0-9._-]+$ && "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ) ]] || return 2
  file=$(state_file "$unit")
  started=$(state_value "$file" started_at)
  client_script="$ARCANE_CLIENT"
  if [[ ! -r "$client_script" ]]; then
    client_script="${UU_LOCAL_FILES:-/etc/ultimate-updater}/web-ui/arcane_client.py"
  fi
  if [[ ! -r "$client_script" ]]; then
    UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" failed "$started" "$(now)" 1 "Arcane client helper not found" || true
    return 1
  fi
  exec 9>"$JOB_STATE_DIR/$target.lock" || { UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" failed "$started" "$(now)" 1 "could not open target lock"; return 1; }
  if ! flock -n 9; then
    UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" failed "$started" "$(now)" 75 "target already locked"
    return 75
  fi
  write_job_progress "$unit" 10 100 "Preparing Arcane Docker update for $target…"
  printf 'Target: %s (%s)\nAction: Arcane Docker update\nInitiator: %s\n\n' "$target" "$kind" "$initiator"

  # 1. Optional Proxmox snapshot before mutating guest or Docker stacks
  if [[ "$kind" == lxc || "$kind" == vm ]]; then
    write_job_progress "$unit" 20 100 "Creating Proxmox snapshot for $target…"
    arcane_take_proxmox_snapshot "$target" "$kind" "$host" "$user" "$port" "$identity" "$local_target"
  fi

  # 2. Optional coordinated guest OS update first
  if [[ "$with_guest_os" == true && -n "$update_script" && -x "$update_script" ]]; then
    write_job_progress "$unit" 35 100 "Running guest OS update on $target…"
    printf '[Arcane] Running guest OS update on %s prior to Docker update...\n' "$target"
    UU_ARCANE_IN_PROGRESS=true UU_JOB_UNIT="$unit" bash "$update_script" -s -c "$UPDATE_CONFIG_FILE" --target "$target" </dev/null
    guest_rc=$?
    if [[ "$guest_rc" -ne 0 && "$guest_rc" -ne "$UPDATE_WARNING_RC" ]]; then
      printf '[Arcane] Guest OS update failed (exit %s); aborting Docker update.\n' "$guest_rc" >&2
      UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" failed "$started" "$(now)" "$guest_rc" "Guest OS update failed before Docker update" || true
      return "$guest_rc"
    fi
  fi

  if cancel_requested "$unit"; then
    UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" cancelled "$started" "$(now)" 130 "Job cancelled by user." || return 1
    return 130
  fi

  # 3. Execute Arcane check -> optional project backup -> update -> CVE security gate -> status.json write
  write_job_progress "$unit" 60 100 "Updating Docker containers via Arcane on $target…"
  python3 "$client_script" --config "$ARCANE_CONFIG_FILE" run-update "$target" \
    --status-file "$STATUS_MODEL_FILE" \
    --initiator "$initiator" \
    --job-unit "$unit" \
    --project-backup "$project_backup"
  exit_code=$?

  if cancel_requested "$unit"; then
    UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" cancelled "$started" "$(now)" 130 "Job cancelled by user." || return 1
    return 130
  fi
  if [[ "$exit_code" -eq 0 ]]; then
    complete_job_progress "$unit" "Arcane Docker update completed"
    UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" completed "$started" "$(now)" 0 "Arcane Docker update completed" || return 1
  elif [[ "$exit_code" -eq "$UPDATE_WARNING_RC" ]]; then
    complete_job_progress "$unit" "Arcane update completed with warnings"
    UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" completed_with_warnings "$started" "$(now)" "$exit_code" "Arcane security gate warning" || return 1
    send_update_notification "$STATUS_MODEL_FILE" "$started" "$target" "target" || true
    return 0
  else
    UU_JOB_TYPE=arcane UU_JOB_SOURCE="arcane:$initiator" write_state "$unit" "$target" failed "$started" "$(now)" "$exit_code" "Arcane Docker update failed" || return 1
  fi
  return "$exit_code"
}

run_check_job() {
  local unit="$1" target="$2" cli="$3" mode="$4" file started exit_code lock_file interactive
  valid_unit "$unit" || return 2
  valid_target "$target" || return 2
  [[ -x "$cli" ]] || return 1
  file=$(state_file "$unit")
  started=$(state_value "$file" started_at)
  interactive=$(state_value "$file" interactive 2>/dev/null || printf 'false')
  lock_file="$JOB_STATE_DIR/$target.lock"
  exec 9>"$lock_file" || { UU_JOB_TYPE=check write_state "$unit" "$target" failed "$started" "$(now)" 1 "could not open target lock"; return 1; }
  if ! flock -n 9; then
    UU_JOB_TYPE=check write_state "$unit" "$target" failed "$started" "$(now)" 75 "target already locked"
    return 75
  fi
  UU_JOB_PROGRESS_FILE=$(progress_file "$unit")
  export UU_JOB_PROGRESS_FILE
  if [[ -z "${UU_JOB_TRACE_FILE:-}" ]] && { configured_debug_enabled || [[ "${UU_DEBUG_TRACE:-false}" == true ]]; }; then
    UU_JOB_TRACE_FILE=$(trace_log_file "$unit")
    export UU_JOB_TRACE_FILE
  fi
  case "$mode" in
    target)
      write_job_progress "$unit" 15 100 "Checking $target…"
      if [[ "$interactive" == true ]]; then UU_CHECK_JOB_EXECUTION=true "$cli" check "$target"; else UU_CHECK_JOB_EXECUTION=true "$cli" check "$target" </dev/null; fi ;;
    node)
      write_job_progress "$unit" 10 100 "Checking node $target…"
      if [[ "$interactive" == true ]]; then UU_CHECK_JOB_EXECUTION=true "$cli" check-node "$target"; else UU_CHECK_JOB_EXECUTION=true "$cli" check-node "$target" </dev/null; fi ;;
    all)
      write_job_progress "$unit" 0 0 "Discovering targets…"
      if [[ "$interactive" == true ]]; then UU_CHECK_JOB_EXECUTION=true "$cli" check; else UU_CHECK_JOB_EXECUTION=true "$cli" check </dev/null; fi ;;
    stale)
      write_job_progress "$unit" 0 0 "Scanning stale and excluded targets…"
      if [[ "$interactive" == true ]]; then
        UU_CHECK_JOB_EXECUTION=true "$cli" check-stale --max-age-hours "${UU_STALE_MAX_AGE_HOURS:-24}"
      else
        UU_CHECK_JOB_EXECUTION=true "$cli" check-stale --max-age-hours "${UU_STALE_MAX_AGE_HOURS:-24}" </dev/null
      fi ;;
  esac
  exit_code=$?
  if cancel_requested "$unit"; then
    write_state "$unit" "$target" cancelled "$started" "$(now)" 130 "Job cancelled by user." || return 1
    cleanup_interactive_runtime "$unit" || true
    return 130
  fi
  if [[ "$mode" == target || "$mode" == node ]]; then
    send_check_notification "$STATUS_MODEL_FILE"
  fi
  if [[ "$mode" != target && "$exit_code" -eq "$CHECK_WARNING_RC" ]]; then
    complete_job_progress "$unit" "Completed with warnings"
    # Keep the normalized non-zero check result visible to API/UI consumers
    # while returning success to systemd for a completed job with warnings.
    UU_JOB_TYPE=check write_state "$unit" "$target" completed_with_warnings "$started" "$(now)" "$exit_code" "Check completed with warnings" || return 1
    return 0
  elif [[ "$exit_code" -eq 0 ]]; then
    complete_job_progress "$unit" "Completed"
    UU_JOB_TYPE=check write_state "$unit" "$target" completed "$started" "$(now)" "$exit_code" || return 1
  else
    UU_JOB_TYPE=check write_state "$unit" "$target" failed "$started" "$(now)" "$exit_code" || return 1
  fi
  return "$exit_code"
}

recover_local_job() {
  local unit="$1" target="$2" update_script="$3" file state started exit_code guest_job_id
  valid_unit "$unit" || return 2
  valid_target "$target" || return 2
  [[ -x "$update_script" ]] || { printf 'Update script is not executable: %s\n' "$update_script" >&2; return 1; }
  file=$(state_file "$unit")
  [[ -f "$file" ]] || { printf 'Job not found: %s\n' "$unit" >&2; return 1; }
  state=$(state_value "$file" state)
  [[ "$state" == unresolved ]] || {
    printf 'Job is not unresolved: %s (%s)\n' "$unit" "$state" >&2
    return 3
  }
  started=$(state_value "$file" started_at)
  guest_job_id=$(state_value "$file" guest_job_id 2>/dev/null || printf '')
  [[ "$guest_job_id" =~ ^[A-Za-z0-9._-]+$ ]] || {
    printf 'Unresolved job has no valid guest job ID: %s\n' "$unit" >&2
    return 1
  }
  UU_WINDOWS_STATUS_ONLY_JOB_ID="$guest_job_id" \
    UU_WINDOWS_STATUS_ONLY_VM="$target" \
    "$update_script" >/dev/null
  exit_code=$?
  if [[ "$exit_code" -eq 0 ]]; then
    UU_GUEST_JOB_ID="$guest_job_id" write_state "$unit" "$target" completed "$started" "$(now)" 0 \
      "Windows guest job recovered from controller timeout" || return 1
  elif [[ "$exit_code" -eq 75 ]]; then
    UU_GUEST_JOB_ID="$guest_job_id" write_state "$unit" "$target" unresolved "$started" '' '' \
      "Windows guest job remains unresolved after recovery attempt" || return 1
  else
    UU_GUEST_JOB_ID="$guest_job_id" write_state "$unit" "$target" failed "$started" "$(now)" "$exit_code" \
      "Windows guest job recovery failed" || return 1
  fi
  return "$exit_code"
}

recover_remote_job() {
  local unit="$1" ref_line target owner_node owner_host port workspace runner remote_command
  ref_line=$(remote_ref_line "$unit") || { printf 'Remote job reference not found: %s\n' "$unit" >&2; return 1; }
  IFS=$'\t' read -r unit target owner_node owner_host port <<< "$ref_line"
  workspace=$(state_value "$(remote_ref_file "$unit")" workspace 2>/dev/null || true)
  if [[ -n "$workspace" ]]; then
    [[ "$workspace" =~ ^/tmp/ultimate-updater-update-node-[0-9]+-[0-9]+-[0-9]+$ ]] || return 1
    runner="$workspace/job-runner.sh"
    remote_command="exec env UU_LOCAL_FILES=$(printf '%q' "$workspace") UU_REMOTE_WORK_DIR=$(printf '%q' "$workspace") $(printf '%q' "$runner") recover-local $(printf '%q' "$unit") $(printf '%q' "$target") $(printf '%q' "$workspace/update.sh")"
  else
    runner="/etc/ultimate-updater/job-runner.sh"
    remote_command="exec $(printf '%q' "$runner") recover-local $(printf '%q' "$unit") $(printf '%q' "$target") /etc/ultimate-updater/update.sh"
  fi
  remote_node_ssh "$owner_node" "$owner_host" "$port" "$remote_command"
}

recover_job() {
  local unit="$1" file
  valid_unit "$unit" || { printf 'Invalid job ID: %s\n' "$unit" >&2; return 2; }
  file=$(state_file "$unit")
  if [[ -f "$file" ]]; then
    recover_local_job "$unit" "$(state_value "$file" target)" "${UU_RECOVERY_UPDATE_SCRIPT:-${UU_LOCAL_FILES:-/etc/ultimate-updater}/update.sh}"
  else
    recover_remote_job "$unit"
  fi
}

refresh_running_jobs() {
  local file unit target state active_state load_state result_state exec_status started age_seconds type show_rc systemd_details
  command -v systemctl >/dev/null 2>&1 || return 0
  # Only running jobs need a systemd lookup.  Pre-select them via find+grep
  # instead of forking per-file awk readers or hitting ARG_MAX on large
  # retained state directories during 2-second dashboard polls.
  [[ -d "$JOB_STATE_DIR" ]] || return 0
  local -a running_files=()
  mapfile -t running_files < <(find "$JOB_STATE_DIR" -maxdepth 1 -type f -name '*.state' -exec grep -lFx 'state=running' {} + 2>/dev/null)
  for file in "${running_files[@]}"; do
    unit=$(state_value "$file" unit)
    target=$(state_value "$file" target)
    state=$(state_value "$file" state)
    if [[ "$state" == running ]]; then
      # A transient unit can be briefly invisible between the state file
      # write and systemd registering the unit.  Do not turn that startup
      # window into a false terminal state.
      active_state=""
      load_state=""
      result_state=""
      exec_status=""
      show_rc=0
      systemd_details=$(systemctl show "$unit" -p ActiveState -p LoadState -p Result -p ExecMainStatus 2>/dev/null) || show_rc=$?
      while IFS= read -r line; do
        case "$line" in
          ActiveState=*) active_state=${line#ActiveState=} ;;
          LoadState=*) load_state=${line#LoadState=} ;;
          Result=*) result_state=${line#Result=} ;;
          ExecMainStatus=*) exec_status=${line#ExecMainStatus=} ;;
        esac
      done <<< "$systemd_details"
      case "$active_state" in
        active|activating|deactivating) ;;
        failed|inactive|dead)
          if (( show_rc == 0 )) && [[ -n "$load_state" ]]; then
            started=$(state_value "$file" started_at)
            age_seconds=$(( $(date -u +%s) - $(date -u -d "$started" +%s 2>/dev/null || date -u +%s) ))
            if (( age_seconds >= 10 )); then
              type=$(state_value "$file" type)
              if cancel_requested "$unit"; then
                write_state "$unit" "$target" cancelled "$started" "$(now)" 130 "Job cancelled by user." "${type:-update}" || true
              elif [[ "$active_state" == failed || "$result_state" == exit-code || "$result_state" == signal || "$result_state" == timeout ]]; then
                [[ "$exec_status" =~ ^[0-9]+$ && "$exec_status" -ne 0 ]] || exec_status=1
                write_state "$unit" "$target" failed "$started" "$(now)" "$exec_status" "unit is $active_state" "${type:-update}" || true
              else
                write_state "$unit" "$target" interrupted "$started" "$(now)" '' "unit is $active_state" "${type:-update}" || true
              fi
              cleanup_interactive_runtime "$unit" || true
            fi
          fi
          ;;
        *)
          if (( show_rc == 0 )) && [[ -n "$load_state" && "$load_state" != loaded ]]; then
            started=$(state_value "$file" started_at)
            age_seconds=$(( $(date -u +%s) - $(date -u -d "$started" +%s 2>/dev/null || date -u +%s) ))
            if (( age_seconds >= 10 )); then
              type=$(state_value "$file" type)
              if cancel_requested "$unit"; then
                write_state "$unit" "$target" cancelled "$started" "$(now)" 130 "Job cancelled by user." "${type:-update}" || true
              else
                write_state "$unit" "$target" interrupted "$started" "$(now)" '' "unit no longer active" "${type:-update}" || true
              fi
              cleanup_interactive_runtime "$unit" || true
            fi
          fi
          ;;
      esac
    fi
  done
}

list_jobs() {
  local target_filter="${1:-}" newest_pending_file="" newest_pending_registered=""
  [[ -d "$JOB_STATE_DIR" ]] || return 0
  if [[ -z "$target_filter" ]]; then
    refresh_running_jobs
    cleanup_completed_jobs || true
  fi
  local file unit target state started finished exit_code owner_node owner_host port interactive socket_available socket_path refresh_ref refresh_state cached_file remote_state registered_at
  shopt -s nullglob
  for file in "$JOB_STATE_DIR"/*.state; do
    unit=$(state_value "$file" unit)
    target=$(state_value "$file" target)
    [[ -z "$target_filter" || "$target" == "$target_filter" ]] || continue
    state=$(state_value "$file" state)
    started=$(state_value "$file" started_at)
    finished=$(state_value "$file" finished_at)
    exit_code=$(state_value "$file" exit_code)
    interactive=$(state_value "$file" interactive 2>/dev/null || printf 'false')
    socket_available=false
    if [[ "$interactive" == true ]]; then
      socket_path=$(state_value "$file" socket_path 2>/dev/null || interactive_socket "$unit")
      [[ -S "$socket_path" ]] && socket_available=true
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t\t%s\t%s\t%s\n' \
      "$unit" "$target" "$state" "$started" "$finished" "$exit_code" \
      "$(state_value "$file" type)" "$(state_value "$file" source)" "$interactive" "$socket_available"
  done
  if [[ -n "$target_filter" ]]; then
    for file in "$REMOTE_REF_DIR"/*.ref; do
      target=$(state_value "$file" target 2>/dev/null || printf '')
      [[ "$target" == "$target_filter" ]] || continue
      refresh_state=$(state_value "$file" status_refresh 2>/dev/null || printf '')
      [[ "$refresh_state" == pending ]] || continue
      registered_at=$(state_value "$file" registered_at 2>/dev/null || printf '')
      if [[ -z "$newest_pending_registered" || "$registered_at" > "$newest_pending_registered" ]]; then
        newest_pending_file="$file"
        newest_pending_registered="$registered_at"
      fi
    done
  fi
  shopt -s nullglob
  for file in "$REMOTE_REF_DIR"/*.ref; do
    unit=$(state_value "$file" unit)
    target=$(state_value "$file" target)
    [[ -z "$target_filter" || "$target" == "$target_filter" ]] || continue
    owner_node=$(state_value "$file" owner_node)
    owner_host=$(state_value "$file" owner_host)
    port=$(state_value "$file" port)
    [[ -n "$unit" && -n "$target" && -n "$owner_node" && -n "$owner_host" && -n "$port" ]] || continue
    refresh_state=$(state_value "$file" status_refresh 2>/dev/null || printf '')
    if [[ -n "$target_filter" && "$refresh_state" == pending && "$file" != "$newest_pending_file" ]]; then
      # A scoped status read may see stale pending references for the same
      # target. Only the newest reference can represent the current
      # single-flight operation; leave older references untouched.
      continue
    fi
    if [[ "$refresh_state" == "done" ]]; then
      # A completed handback is already authoritative. Do not reconnect to
      # the worker merely to rediscover a terminal state; the cached line is
      # sufficient for normal status/job polling and avoids stale historical
      # references turning into new SSH work.
      cached_file=$(remote_cache_file "$unit")
      if remote_state=$(remote_cached_state_line "$unit" "$cached_file"); then
        printf '%s\n' "$remote_state"
      else
        printf '%s\t%s\tremote_unavailable\t%s\t\t\t%s\n' \
          "$unit" "$target" "$(state_value "$file" registered_at)" "$owner_node"
      fi
      continue
    fi
    remote_state=$(remote_state_line "$unit" "$target" "$owner_node" "$owner_host" "$port")
    printf '%s\n' "$remote_state"
    IFS=$'\t' read -r _ remote_target remote_status _ remote_finished remote_exit _ <<< "$remote_state"
    [[ -n "$target" ]] && remote_target="$target"
    if [[ "$remote_status" == completed || "$remote_status" == completed_with_warnings || "$remote_status" == skipped || "$remote_status" == failed || "$remote_status" == interrupted ]]; then
      refresh_remote_target_status "$unit" "$owner_node" "$remote_target"
    fi
    # Never project the controller's old last_update merely because the
    # remote job reached a terminal process state.  The current worker status
    # artifact must have been imported successfully first; otherwise the
    # controller remains fail-closed and the reference stays retryable.
    refresh_ref=$(remote_ref_file "$unit")
    if [[ "$(state_value "$refresh_ref" status_refresh)" == "done" ]]; then
      sync_remote_last_update "$remote_target" "$remote_status" "$remote_finished" "$remote_exit" || true
    fi
  done
}

list_jobs_cached() {
  [[ -d "$JOB_STATE_DIR" ]] || return 0
  local file unit target state started finished exit_code interactive socket_available socket_path
  local owner_node owner_host port remote_state cached_file
  shopt -s nullglob
  local -a state_files=("$JOB_STATE_DIR"/*.state)
  if (( ${#state_files[@]} > 0 )) && grep -Fqx 'state=running' "${state_files[@]}" 2>/dev/null; then
    refresh_running_jobs
  fi
  for file in "$JOB_STATE_DIR"/*.state; do
    if ! grep -Fqx 'interactive=true' "$file" 2>/dev/null; then
      cached_local_state_line "$file" || true
      continue
    fi
    unit=$(state_value "$file" unit)
    target=$(state_value "$file" target)
    state=$(state_value "$file" state)
    started=$(state_value "$file" started_at)
    finished=$(state_value "$file" finished_at)
    exit_code=$(state_value "$file" exit_code)
    interactive=$(state_value "$file" interactive 2>/dev/null || printf 'false')
    socket_available=false
    if [[ "$interactive" == true ]]; then
      socket_path=$(state_value "$file" socket_path 2>/dev/null || interactive_socket "$unit")
      [[ -S "$socket_path" ]] && socket_available=true
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t\t%s\t%s\t%s\n' \
      "$unit" "$target" "$state" "$started" "$finished" "$exit_code" \
      "$(state_value "$file" type)" "$(state_value "$file" source)" "$interactive" "$socket_available"
  done
  for file in "$REMOTE_REF_DIR"/*.ref; do
    unit=$(state_value "$file" unit)
    target=$(state_value "$file" target)
    owner_node=$(state_value "$file" owner_node)
    owner_host=$(state_value "$file" owner_host)
    port=$(state_value "$file" port)
    [[ -n "$unit" && -n "$target" && -n "$owner_node" && -n "$owner_host" && -n "$port" ]] || continue
    cached_file=$(remote_cache_file "$unit")
    if remote_state=$(remote_cached_state_line "$unit" "$cached_file"); then
      printf '%s\n' "$remote_state"
    else
      printf '%s\t%s\tremote_unavailable\t%s\t\t\t%s\n' \
        "$unit" "$target" "$(state_value "$file" registered_at)" "$owner_node"
    fi
  done
}

reconcile_remote_all() {
  local lock_file="$JOB_STATE_DIR/remote-reconcile.lock" file unit
  mkdir -p "$JOB_STATE_DIR" || return 1
  exec 9>"$lock_file" || return 1
  flock -n 9 || return 0
  shopt -s nullglob
  for file in "$REMOTE_REF_DIR"/*.ref; do
    [[ "$(state_value "$file" status_refresh 2>/dev/null || printf '')" == pending ]] || continue
    unit=$(state_value "$file" unit)
    [[ -n "$unit" ]] || continue
    reconcile_remote_job "$unit" >/dev/null 2>&1 || true
  done
}

reconcile_remote_job() {
  local unit="$1" ref_line target owner_node owner_host port remote_state refresh_ref refresh_state
  ref_line=$(remote_ref_line "$unit") || return 1
  IFS=$'\t' read -r unit target owner_node owner_host port <<< "$ref_line"
  refresh_state=$(state_value "$(remote_ref_file "$unit")" status_refresh 2>/dev/null || printf '')
  [[ "$refresh_state" == "done" ]] && return 0
  remote_state=$(remote_state_line "$unit" "$target" "$owner_node" "$owner_host" "$port") || return 1
  printf '%s\n' "$remote_state"
  local remote_target remote_status remote_finished remote_exit
  IFS=$'\t' read -r _ remote_target remote_status _ remote_finished remote_exit _ <<< "$remote_state"
  [[ -n "$target" ]] && remote_target="$target"
  if [[ "$remote_status" == completed || "$remote_status" == completed_with_warnings || "$remote_status" == skipped ||
    "$remote_status" == failed || "$remote_status" == interrupted ]]; then
    refresh_remote_target_status "$unit" "$owner_node" "$remote_target"
    refresh_ref=$(remote_ref_file "$unit")
    if [[ "$(state_value "$refresh_ref" status_refresh)" == "done" ]]; then
      sync_remote_last_update "$remote_target" "$remote_status" "$remote_finished" "$remote_exit" || true
    fi
  fi
}

remote_log() {
  local unit="$1" ref_file ref_line target owner_node owner_host port remote_command local_log parent_unit output rc=0
  valid_unit "$unit" || { printf 'Invalid job ID: %s\n' "$unit" >&2; return 2; }
  ref_file=$(remote_ref_file "$unit")
  [[ -f "$ref_file" ]] || { printf 'Remote job reference not found: %s\n' "$unit" >&2; return 1; }
  local_log=$(remote_log_file "$unit")
  if [[ -s "$local_log" ]]; then
    tail -n 200 -- "$local_log"
    return 0
  fi
  if ref_line=$(remote_ref_line "$unit"); then
    IFS=$'\t' read -r unit target owner_node owner_host port <<< "$ref_line"
    printf -v remote_command 'journalctl -u %q -n 200 --no-pager -o cat' "$unit"
    output=$(remote_node_ssh "$owner_node" "$owner_host" "$port" "$remote_command") || rc=$?
    if [[ -n "$output" ]]; then
      printf '%s\n' "$output"
      return 0
    fi
  else
    rc=1
  fi
  parent_unit=$(state_value "$ref_file" parent_unit 2>/dev/null || printf '')
  if valid_unit "$parent_unit" && command -v journalctl >/dev/null 2>&1; then
    output=$(journalctl -u "$parent_unit" -n 200 --no-pager -o cat 2>/dev/null || printf '')
    if [[ -n "$output" ]]; then
      printf '[Showing parent cluster job log: %s]\n\n%s\n' "$parent_unit" "$output"
      return 0
    fi
  fi
  return "$rc"
}

remote_log_full() {
  local unit="$1" ref_file ref_line target owner_node owner_host port remote_command local_log parent_unit output rc=0
  valid_unit "$unit" || { printf 'Invalid job ID: %s\n' "$unit" >&2; return 2; }
  ref_file=$(remote_ref_file "$unit")
  [[ -f "$ref_file" ]] || { printf 'Remote job reference not found: %s\n' "$unit" >&2; return 1; }
  local_log=$(remote_log_file "$unit")
  if [[ -s "$local_log" ]]; then
    cat -- "$local_log"
    return 0
  fi
  if ref_line=$(remote_ref_line "$unit"); then
    IFS=$'\t' read -r unit target owner_node owner_host port <<< "$ref_line"
    printf -v remote_command 'journalctl -u %q --no-pager -o cat' "$unit"
    output=$(remote_node_ssh "$owner_node" "$owner_host" "$port" "$remote_command") || rc=$?
    if [[ -n "$output" ]]; then
      printf '%s\n' "$output"
      return 0
    fi
  else
    rc=1
  fi
  parent_unit=$(state_value "$ref_file" parent_unit 2>/dev/null || printf '')
  if valid_unit "$parent_unit" && command -v journalctl >/dev/null 2>&1; then
    output=$(journalctl -u "$parent_unit" --no-pager -o cat 2>/dev/null || printf '')
    if [[ -n "$output" ]]; then
      printf '[Showing parent cluster job log: %s]\n\n%s\n' "$parent_unit" "$output"
      return 0
    fi
  fi
  return "$rc"
}

remote_log_follow() {
  local unit="$1" cursor="${2:-}" ref_line target owner_node owner_host port remote_command
  ref_line=$(remote_ref_line "$unit") || { printf 'Remote job reference not found: %s\n' "$unit" >&2; return 1; }
  IFS=$'\t' read -r unit target owner_node owner_host port <<< "$ref_line"
  printf -v remote_command 'journalctl -u %q --output=json --no-pager --follow --lines 200' "$unit"
  if [[ -n "$cursor" ]]; then
    printf -v remote_command '%s --after-cursor %q' "$remote_command" "$cursor"
  fi
  remote_node_ssh "$owner_node" "$owner_host" "$port" "$remote_command"
}

remote_attach() {
  local unit="$1" ref_line target owner_node owner_host port workspace runner remote_command
  ref_line=$(remote_ref_line "$unit") || { printf 'Remote job reference not found: %s\n' "$unit" >&2; return 1; }
  IFS=$'\t' read -r unit target owner_node owner_host port <<< "$ref_line"
  workspace=$(state_value "$(remote_ref_file "$unit")" workspace 2>/dev/null || true)
  if [[ -n "$workspace" ]]; then
    [[ "$workspace" =~ ^/tmp/ultimate-updater-update-node-[0-9]+-[0-9]+-[0-9]+$ ]] || {
      printf 'Remote job workspace is invalid: %s\n' "$unit" >&2
      return 1
    }
    runner="$workspace/job-runner.sh"
  else
    runner="/etc/ultimate-updater/job-runner.sh"
  fi
  if [[ -n "$workspace" ]]; then
    printf -v remote_command 'exec /usr/bin/env UU_LOCAL_FILES=%q UU_REMOTE_WORK_DIR=%q UU_PTY_BRIDGE=%q %q attach %q' \
      "$workspace" "$workspace" "$workspace/job-pty-bridge.py" "$runner" "$unit"
  else
    printf -v remote_command 'exec %q attach %q' "$runner" "$unit"
  fi
  remote_node_ssh "$owner_node" "$owner_host" "$port" "$remote_command"
}

attach_job() {
  local unit="$1" file state interactive socket_path
  valid_unit "$unit" || { printf 'Invalid job ID: %s\n' "$unit" >&2; return 2; }
  file=$(state_file "$unit")
  [[ -f "$file" ]] || { printf 'Job not found: %s\n' "$unit" >&2; return 1; }
  state=$(state_value "$file" state)
  [[ "$state" == running ]] || { printf 'Job is not running: %s (%s)\n' "$unit" "$state" >&2; return 1; }
  interactive=$(state_value "$file" interactive 2>/dev/null || printf 'false')
  [[ "$interactive" == true ]] || { printf 'Job is not interactive: %s\n' "$unit" >&2; return 1; }
  socket_path=$(state_value "$file" socket_path 2>/dev/null || interactive_socket "$unit")
  [[ -S "$socket_path" ]] || { printf 'Interactive job socket not found: %s\n' "$socket_path" >&2; return 1; }
  [[ -x "$PTY_BRIDGE" ]] || { printf 'Interactive attach helper is not available: %s\n' "$PTY_BRIDGE" >&2; return 1; }
  exec python3 "$PTY_BRIDGE" --socket "$socket_path" attach "$socket_path"
}

case "${1:-}" in
  start)
    [[ $# -eq 3 ]] || { usage >&2; exit 2; }
    start_job "$2" "$3"
    ;;
  start-global)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    start_global_job "$2"
    ;;
  start-check)
    [[ $# -eq 4 ]] || { usage >&2; exit 2; }
    start_check_job "$2" "$3" "$4"
    ;;
  start-selfupdate)
    [[ $# -eq 3 ]] || { usage >&2; exit 2; }
    start_selfupdate_job "$2" "$3"
    ;;
  run)
    [[ $# -eq 4 ]] || { usage >&2; exit 2; }
    run_job "$2" "$3" "$4"
    ;;
  recover)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    recover_job "$2"
    ;;
  recover-local)
    [[ $# -eq 4 ]] || { usage >&2; exit 2; }
    recover_local_job "$2" "$3" "$4"
    ;;
  run-global)
    [[ $# -eq 3 ]] || { usage >&2; exit 2; }
    run_global_job "$2" "$3"
    ;;
  run-check)
    [[ $# -eq 5 ]] || { usage >&2; exit 2; }
    run_check_job "$2" "$3" "$4" "$5"
    ;;
  run-selfupdate)
    [[ $# -eq 4 ]] || { usage >&2; exit 2; }
    run_selfupdate_job "$2" "$3" "$4"
    ;;
  start-reboot)
    [[ $# -eq 8 ]] || { usage >&2; exit 2; }
    start_reboot_job "$2" "$3" "$4" "$5" "$6" "$7" "$8"
    ;;
  run-reboot)
    [[ $# -eq 9 ]] || { usage >&2; exit 2; }
    run_reboot_job "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9"
    ;;
  start-repair)
    [[ $# -eq 9 ]] || { usage >&2; exit 2; }
    start_repair_job "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9"
    ;;
  run-repair)
    [[ $# -eq 10 ]] || { usage >&2; exit 2; }
    run_repair_job "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" "${10}"
    ;;
  start-arcane-update)
    [[ $# -ge 8 && $# -le 12 ]] || { usage >&2; exit 2; }
    start_arcane_update_job "$2" "$3" "$4" "$5" "$6" "$7" "$8" "${9:-webui}" "${10:-false}" "${11:-auto}" "${12:-}"
    ;;
  run-arcane-update)
    [[ $# -ge 9 && $# -le 13 ]] || { usage >&2; exit 2; }
    run_arcane_update_job "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" "${10:-webui}" "${11:-false}" "${12:-auto}" "${13:-}"
    ;;
  attach)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    attach_job "$2"
    ;;
  cancel)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    request_cancel "$2"
    ;;
  clear)
    if [[ $# -eq 1 ]]; then
      clear_job_queue
    elif [[ $# -eq 2 && "$2" == "--include-running" ]]; then
      clear_job_queue --include-running
    else
      usage >&2
      exit 2
    fi
    ;;
  list)
    if [[ $# -eq 1 ]]; then
      list_jobs
    elif [[ $# -eq 2 && "$2" == --cached ]]; then
      list_jobs_cached
    elif [[ $# -eq 3 && "$2" == --target && "$3" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
      list_jobs "$3"
    else
      usage >&2
      exit 2
    fi
    ;;
  show)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    show_job "$2"
    ;;
  reconcile-remote)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    reconcile_remote_job "$2"
    ;;
  reconcile-remote-all)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    reconcile_remote_all
    ;;
  record-remote)
    [[ $# -eq 6 || $# -eq 7 || $# -eq 8 ]] || { usage >&2; exit 2; }
    write_remote_ref "$2" "$3" "$4" "$5" "$6" "${7:-}" "${8:-}"
    record_rc=$?
    [[ "$record_rc" -ne 0 ]] || cleanup_remote_refs || true
    exit "$record_rc"
    ;;
  remote-log)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    remote_log "$2"
    ;;
  remote-log-full)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    remote_log_full "$2"
    ;;
  remote-log-follow)
    [[ $# -eq 2 || $# -eq 3 ]] || { usage >&2; exit 2; }
    remote_log_follow "$2" "${3:-}"
    ;;
  remote-attach)
    [[ $# -eq 2 ]] || { usage >&2; exit 2; }
    remote_attach "$2"
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
