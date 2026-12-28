#!/bin/bash

# Cluster-wide update dispatcher.  The existing update.sh owns Proxmox
# Nodes/LXC/VMs; this wrapper adds managed External SSH targets at the same
# global job boundary without changing the legacy updater's target logic.

set -o pipefail

LOCAL_FILES="${UU_LOCAL_FILES:-/etc/ultimate-updater}"
UPDATE_SCRIPT="${UU_UPDATE_SCRIPT:-$LOCAL_FILES/update.sh}"
EXTERNAL_SCRIPT="${UU_EXTERNAL_SCRIPT:-$LOCAL_FILES/external-apt.sh}"
INVENTORY_SCRIPT="${UU_INVENTORY_SCRIPT:-$LOCAL_FILES/target-inventory.sh}"
CONFIG_FILE="${UU_CONFIG_FILE:-$LOCAL_FILES/update.conf}"
SELECTION_SCRIPT="${UU_SELECTION_SCRIPT:-$LOCAL_FILES/external-selection.sh}"
[[ -f "$SELECTION_SCRIPT" ]] || SELECTION_SCRIPT="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/external-selection.sh"
RUN_SUMMARY_SCRIPT="${UU_RUN_SUMMARY_SCRIPT:-$LOCAL_FILES/run-summary.sh}"
[[ -f "$RUN_SUMMARY_SCRIPT" ]] || RUN_SUMMARY_SCRIPT="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/run-summary.sh"
export EXTERNAL_SELECTION_CONFIG_FILE="$CONFIG_FILE"
# shellcheck disable=SC1090
source "$SELECTION_SCRIPT"
if [[ -f "$RUN_SUMMARY_SCRIPT" ]]; then
  # shellcheck disable=SC1090
  source "$RUN_SUMMARY_SCRIPT"
fi

EXTERNAL_TARGETS_UPDATED=false
EXTERNAL_TARGETS_NOOP=false

record_summary() {
  if declare -F UU_RUN_SUMMARY_RECORD >/dev/null 2>&1; then
    UU_RUN_SUMMARY_RECORD "$@"
  fi
}

run_external_updates() {
  local target rc result=0 has_external=false warning_rc="${UU_UPDATE_WARNING_RC:-10}"
  EXTERNAL_TARGETS_UPDATED=false
  EXTERNAL_TARGETS_NOOP=false
  [[ -f "$INVENTORY_SCRIPT" ]] || return 0
  # shellcheck disable=SC1090
  source "$INVENTORY_SCRIPT"
  TARGET_INVENTORY_VALIDATE "$LOCAL_FILES/targets.conf" || {
    printf 'UPDATE external-linux: inventory invalid; External updates blocked\n' >&2
    record_summary external targets.conf "External inventory" failed INVENTORY_INVALID \
      "Validate $LOCAL_FILES/targets.conf syntax and required fields before retrying"
    return 1
  }
  for target in "${TARGET_NAMES[@]}"; do
    [[ "${TARGET_TRANSPORT[$target]:-}" == ssh ]] && { has_external=true; break; }
  done
  if [[ "$has_external" == true && ! -f "$EXTERNAL_SCRIPT" ]]; then
    printf 'UPDATE external-linux: external update helper is unavailable\n' >&2
    record_summary external external-apt.sh "External helper" failed HELPER_MISSING \
      "Verify $EXTERNAL_SCRIPT is installed and executable"
    return 1
  fi
  for target in "${TARGET_NAMES[@]}"; do
    [[ "${TARGET_TRANSPORT[$target]:-}" == ssh ]] || continue
    if ! external_selection_allows update "$target"; then
      printf 'UPDATE external-linux: %s skipped by central update filter\n' "$target"
      record_summary external "$target" "$target" skipped_filter FILTERED \
        "Skipped by central update filter (ONLY/EXCLUDE)"
      continue
    fi
    printf 'UPDATE external-linux: %s selected\n' "$target"
    "$EXTERNAL_SCRIPT" "$target"
    rc=$?
    if [[ "$rc" -eq 0 ]]; then
      EXTERNAL_TARGETS_UPDATED=true
      record_summary external "$target" "$target" updated "" ""
    elif [[ "$rc" -eq "$warning_rc" ]]; then
      EXTERNAL_TARGETS_NOOP=true
      printf 'UPDATE external-linux: %s skipped (no updates required)\n' "$target"
      record_summary external "$target" "$target" skipped_noop NO_UPDATES_AVAILABLE \
        "No package updates were pending"
    else
      if [[ "$rc" -eq 42 ]]; then
        printf 'UPDATE external-linux: %s blocked by backup safety\n' "$target" >&2
        record_summary external "$target" "$target" failed BACKUP_SAFETY_BLOCKED \
          "Blocked by backup safety check (exit 42); verify backup freshness or override policy"
      else
        printf 'UPDATE external-linux: %s failed (exit code %s)\n' "$target" "$rc" >&2
        record_summary external "$target" "$target" failed EXTERNAL_UPDATE_FAILED \
          "External SSH update exited $rc; check SSH reachability and package manager logs on $target"
      fi
      [[ "$result" -ne 0 ]] || result="$rc"
      [[ "${EXIT_ON_ERROR:-false}" == true ]] && break
    fi
  done
  if [[ "$result" -ne 0 ]]; then
    return "$result"
  fi
  if [[ "$EXTERNAL_TARGETS_UPDATED" == true ]]; then
    return 0
  fi
  if [[ "$EXTERNAL_TARGETS_NOOP" == true ]]; then
    return "$warning_rc"
  fi
  return 0
}

main() {
  local core_result external_result exit_on_error warning_rc="${UU_UPDATE_WARNING_RC:-10}"
  local summary_file="" own_summary_file=false final_rc=0
  [[ -x "$UPDATE_SCRIPT" ]] || { printf 'Global update script is unavailable: %s\n' "$UPDATE_SCRIPT" >&2; return 1; }
  exit_on_error=$(external_selection_config_value EXIT_ON_ERROR)
  export EXIT_ON_ERROR="$exit_on_error"

  if [[ -n "${UU_RUN_SUMMARY_FILE:-}" ]]; then
    summary_file="$UU_RUN_SUMMARY_FILE"
  else
    summary_file=$(mktemp "${TMPDIR:-/tmp}/uu-run-summary.XXXXXX" 2>/dev/null || printf '')
    [[ -n "$summary_file" ]] && own_summary_file=true
  fi
  export UU_RUN_SUMMARY_FILE="$summary_file"

  UU_DEFER_RUN_SUMMARY=true UU_RUN_SUMMARY_FILE="$summary_file" "$UPDATE_SCRIPT"
  core_result=$?
  if [[ "$core_result" -ne 0 && "$core_result" -ne "$warning_rc" && "$exit_on_error" == true ]]; then
    if declare -F UU_RUN_SUMMARY_RENDER >/dev/null 2>&1; then
      UU_RUN_SUMMARY_RENDER "$summary_file"
    fi
    [[ "$own_summary_file" == true && -n "$summary_file" ]] && rm -f -- "$summary_file"
    return "$core_result"
  fi
  run_external_updates
  external_result=$?

  if declare -F UU_RUN_SUMMARY_RENDER >/dev/null 2>&1; then
    UU_RUN_SUMMARY_RENDER "$summary_file"
  fi

  if [[ "$core_result" -ne 0 && "$core_result" -ne "$warning_rc" ]]; then
    final_rc="$core_result"
  elif [[ "$external_result" -ne 0 && "$external_result" -ne "$warning_rc" ]]; then
    final_rc="$external_result"
  elif declare -F UU_RUN_SUMMARY_HAS_STATUS >/dev/null 2>&1 && UU_RUN_SUMMARY_HAS_STATUS warning "$summary_file"; then
    final_rc="$warning_rc"
  elif [[ "$core_result" -eq 0 || "$EXTERNAL_TARGETS_UPDATED" == true ]]; then
    final_rc=0
  elif [[ "$core_result" -eq "$warning_rc" || "$external_result" -eq "$warning_rc" ]]; then
    final_rc="$warning_rc"
  else
    final_rc=0
  fi

  [[ "$own_summary_file" == true && -n "$summary_file" ]] && rm -f -- "$summary_file"
  return "$final_rc"
}

main "$@"
