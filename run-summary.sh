#!/usr/bin/env bash

# Shared end-of-run summary recorder and renderer for update.sh and
# global-update.sh.  Tracks per-target outcomes across Proxmox nodes/LXCs/VMs
# and external SSH targets so operators get one consolidated, actionable summary
# after the entire run completes.

declare -a UU_RUN_SUMMARY_MEM_RECORDS=()

UU_RUN_SUMMARY_SANITIZE() {
  local value="${1:-}"
  value=${value//$'\r'/ }
  value=${value//$'\n'/ }
  value=${value//$'\t'/ }
  # Collapse leading/trailing whitespace
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s' "$value"
}

UU_RUN_SUMMARY_DEFAULT_HINT() {
  local status="${1:-}" code="${2:-}"
  case "$code" in
    POST_CHECK_UNVERIFIED)
      printf 'Update completed; package counts will refresh on next check (verify guest services if repeated)' ;;
    CLOCK_SKEW_RECOVERED)
      printf 'Guest clock behind repository metadata; verify NTP / systemd-timesyncd' ;;
    DNS_FAILED)
      printf 'Check guest /etc/resolv.conf, DNS server reachability, or bridge network' ;;
    CONNECTIVITY_FAILED|NETWORK_UNAVAILABLE|TIMEOUT)
      printf 'Verify guest network route, gateway, firewall, or DNS reachability' ;;
    REMOTE_SYNC_FAILED)
      printf 'Verify SSH connectivity, disk space under /etc/ultimate-updater, and tar on remote node' ;;
    BACKUP_SAFETY_BLOCKED)
      printf 'Resolve backup/snapshot prerequisite or storage capacity before retrying' ;;
    NO_UPDATES_AVAILABLE)
      printf 'No package updates were pending' ;;
    UNSUPPORTED_GUEST_OS)
      printf 'Guest OS is not supported for automated updates' ;;
    FILTERED)
      printf 'Skipped by configured include/exclude filter' ;;
    *)
      case "$status" in
        failed) printf 'Inspect the error output above or the update log for details' ;;
        warning) printf 'Review the warning details above and verify target state' ;;
        *) printf '' ;;
      esac
      ;;
  esac
}

UU_RUN_SUMMARY_RECORD() {
  local node target_id name status reason_code fix_hint line
  node=$(UU_RUN_SUMMARY_SANITIZE "${1:-$(hostname -s 2>/dev/null || hostname)}")
  target_id=$(UU_RUN_SUMMARY_SANITIZE "${2:-unknown}")
  name=$(UU_RUN_SUMMARY_SANITIZE "${3:-$target_id}")
  status=$(UU_RUN_SUMMARY_SANITIZE "${4:-unknown}")
  reason_code=$(UU_RUN_SUMMARY_SANITIZE "${5:-}")
  fix_hint=$(UU_RUN_SUMMARY_SANITIZE "${6:-}")
  if [[ -z "$fix_hint" ]]; then
    fix_hint=$(UU_RUN_SUMMARY_DEFAULT_HINT "$status" "$reason_code")
  fi
  line=$(printf '%s\t%s\t%s\t%s\t%s\t%s' "$node" "$target_id" "$name" "$status" "$reason_code" "$fix_hint")
  if [[ -n "${UU_RUN_SUMMARY_FILE:-}" ]]; then
    printf '%s\n' "$line" >> "$UU_RUN_SUMMARY_FILE" 2>/dev/null || true
  else
    UU_RUN_SUMMARY_MEM_RECORDS+=("$line")
  fi
}

UU_RUN_SUMMARY_HAS_STATUS() {
  local wanted="${1:-}" summary_file="${2:-${UU_RUN_SUMMARY_FILE:-}}"
  [[ -n "$wanted" ]] || return 1
  if [[ -n "$summary_file" && -s "$summary_file" ]]; then
    awk -F'\t' -v wanted="$wanted" '
      NF >= 4 { key = $1 SUBSEP $2; latest[key] = $4 }
      END {
        for (k in latest) {
          if (latest[k] == wanted) exit 0
        }
        exit 1
      }
    ' "$summary_file"
    return $?
  fi
  if [[ ${#UU_RUN_SUMMARY_MEM_RECORDS[@]} -gt 0 ]]; then
    printf '%s\n' "${UU_RUN_SUMMARY_MEM_RECORDS[@]}" | awk -F'\t' -v wanted="$wanted" '
      NF >= 4 { key = $1 SUBSEP $2; latest[key] = $4 }
      END {
        for (k in latest) {
          if (latest[k] == wanted) exit 0
        }
        exit 1
      }
    '
    return $?
  fi
  return 1
}

UU_RUN_SUMMARY_RENDER() {
  local summary_file="${1:-${UU_RUN_SUMMARY_FILE:-}}"
  local raw_input=""
  if [[ -n "$summary_file" && -s "$summary_file" ]]; then
    raw_input=$(cat -- "$summary_file" 2>/dev/null || true)
  elif [[ ${#UU_RUN_SUMMARY_MEM_RECORDS[@]} -gt 0 ]]; then
    raw_input=$(printf '%s\n' "${UU_RUN_SUMMARY_MEM_RECORDS[@]}")
  fi
  [[ -n "$raw_input" ]] || return 0

  if command -v python3 >/dev/null 2>&1; then
    printf '%s\n' "$raw_input" | python3 -c '
import sys

rows = {}
order = []
for raw in sys.stdin:
    line = raw.rstrip("\n")
    if not line:
        continue
    parts = line.split("\t")
    while len(parts) < 6:
        parts.append("")
    node, target_id, name, status, reason_code, fix_hint = parts[:6]
    key = (node, target_id)
    if key not in rows:
        order.append(key)
    rows[key] = (node, target_id, name, status, reason_code, fix_hint)

if not order:
    raise SystemExit(0)

counts = {"updated": 0, "warning": 0, "skipped": 0, "failed": 0}
for key in order:
    st = rows[key][3]
    if st == "updated":
        counts["updated"] += 1
    elif st == "warning":
        counts["warning"] += 1
    elif st in ("skipped_filter", "skipped_noop", "skipped"):
        counts["skipped"] += 1
    else:
        counts["failed"] += 1

print("\n=== Update Run Summary ===")
print(
    "Updated: {} | Warnings: {} | Skipped: {} | Failed: {}".format(
        counts["updated"], counts["warning"], counts["skipped"], counts["failed"]
    )
)

icon_map = {
    "updated": "✅",
    "warning": "⚠️",
    "skipped_filter": "⏭️",
    "skipped_noop": "⏭️",
    "skipped": "⏭️",
    "failed": "❌",
}
priority = {"failed": 0, "warning": 1, "skipped_filter": 2, "skipped_noop": 2, "skipped": 2, "updated": 3}

sorted_keys = sorted(order, key=lambda k: (priority.get(rows[k][3], 1), order.index(k)))
for key in sorted_keys:
    node, target_id, name, status, reason_code, fix_hint = rows[key]
    icon = icon_map.get(status, "•")
    label = target_id if not name or name == target_id else f"{target_id} ({name})"
    prefix = f"[{node}] " if node else ""
    code_str = f" [{reason_code}]" if reason_code else ""
    hint_str = f": {fix_hint}" if fix_hint else ""
    print(f"  {icon} {prefix}{label} — {status}{code_str}{hint_str}")
print("")
' || true
  else
    printf '\n=== Update Run Summary ===\n'
    printf '%s\n' "$raw_input" | awk -F'\t' 'NF >= 4 { printf "  [%s] %s (%s) — %s%s%s\n", $1, $2, $3, $4, ($5 != "" ? " [" $5 "]" : ""), ($6 != "" ? ": " $6 : "") }'
    printf '\n'
  fi
  return 0
}
