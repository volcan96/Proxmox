#!/bin/bash

# Shared multi-tier guest connectivity probe for update.sh and check-updates.sh.
# Keeps connectivity checks portable across minimal sh-only containers (no bash,
# no iputils-ping, restricted cap_net_raw/ICMP) while classifying genuine DNS,
# timeout, and routing failures into structured diagnostics.

UU_GUEST_CONNECTIVITY_STATUS=""
UU_GUEST_CONNECTIVITY_METHOD=""
UU_GUEST_CONNECTIVITY_CODE=""
UU_GUEST_CONNECTIVITY_REASON=""
UU_GUEST_CONNECTIVITY_NOTE=""

# Emit a single POSIX sh-compatible probe command string executed inside a
# guest under LC_ALL=C.  Protocol lines emitted on stdout:
#   OK|<method>|<ping_note>
#   FAIL|<CODE>|<human_reason>
UU_GUEST_CONNECTIVITY_BUILD_PROBE() {
  local ping_exe="${1:-ping}" url="${2:-}"
  local ping_q url_q
  [[ -n "$url" ]] || return 1
  printf -v ping_q '%q' "$ping_exe"
  printf -v url_q '%q' "$url"
  # shellcheck disable=SC2016 # variables intentionally expand inside the guest sh
  printf '%s' \
    "trap \"\" HUP; LC_ALL=C LANG=C; export LC_ALL LANG; " \
    "_p=$ping_q; _u=$url_q; " \
    '_t="${_u#http://}"; _t="${_t#https://}"; _h="${_t%%/*}"; _h="${_h%%:*}"; ' \
    '_pn=""; _pr=127; ' \
    'if command -v "$_p" >/dev/null 2>&1 || [ -x "$_p" ]; then ' \
      '_po=$("$_p" -q -c1 -W3 "$_u" 2>&1); _pr=$?; ' \
      'if [ "$_pr" -eq 0 ]; then printf "OK|ping|\n"; exit 0; fi; ' \
      '_pn=$(printf "%s\n" "$_po" | awk "NF{gsub(/[\r\n|]+/, \" \"); print; exit}"); ' \
      'case "$_po" in ' \
        '*"Operation not permitted"*|*"Permission denied"*|*"socket:"*|*"cap_net_raw"*) _pn="ICMP blocked (${_pn:-permission denied})" ;; ' \
      'esac; ' \
    'else ' \
      '_pn="ping binary not found"; ' \
    'fi; ' \
    '_https="https://${_t}"; ' \
    'if command -v curl >/dev/null 2>&1; then ' \
      'if curl -fsS --connect-timeout 4 --max-time 6 -o /dev/null "$_https" >/dev/null 2>&1; then ' \
        'printf "OK|curl|%s\n" "$_pn"; exit 0; ' \
      'fi; ' \
    'fi; ' \
    'if command -v wget >/dev/null 2>&1; then ' \
      'if wget -q --timeout=5 --spider "$_https" >/dev/null 2>&1; then ' \
        'printf "OK|wget|%s\n" "$_pn"; exit 0; ' \
      'fi; ' \
    'fi; ' \
    'if command -v bash >/dev/null 2>&1; then ' \
      'if command -v timeout >/dev/null 2>&1; then ' \
        'if timeout 4 bash -c "exec 3<>/dev/tcp/$1/443" _ "$_h" >/dev/null 2>&1; then ' \
          'printf "OK|tcp|%s\n" "$_pn"; exit 0; ' \
        'fi; ' \
      'elif bash -c "exec 3<>/dev/tcp/$1/443" _ "$_h" >/dev/null 2>&1; then ' \
        'printf "OK|tcp|%s\n" "$_pn"; exit 0; ' \
      'fi; ' \
    'fi; ' \
    '_dns_ok=1; ' \
    'if command -v getent >/dev/null 2>&1; then ' \
      'getent ahosts "$_h" >/dev/null 2>&1 || _dns_ok=0; ' \
    'elif command -v nslookup >/dev/null 2>&1; then ' \
      'nslookup "$_h" >/dev/null 2>&1 || _dns_ok=0; ' \
    'else ' \
      'case "$_pn" in *"Temporary failure in name resolution"*|*"Name or service not known"*|*"bad address"*|*"could not resolve"*) _dns_ok=0 ;; esac; ' \
    'fi; ' \
    'if [ "$_dns_ok" -eq 0 ]; then ' \
      'printf "FAIL|DNS_FAILED|DNS lookup failed for %s (check /etc/resolv.conf or bridge network)\n" "$_h"; exit 1; ' \
    'fi; ' \
    'if [ "$_pr" -eq 124 ]; then ' \
      'printf "FAIL|TIMEOUT|Connectivity probe to %s timed out (check firewall, gateway, or routing)\n" "$_h"; exit 1; ' \
    'fi; ' \
    'if [ -n "$_pn" ]; then ' \
      'printf "FAIL|NO_CONNECTIVITY|No outbound connectivity to %s (%s; HTTPS/TCP fallbacks also failed)\n" "$_h" "$_pn"; ' \
    'else ' \
      'printf "FAIL|NO_CONNECTIVITY|No outbound connectivity to %s (ICMP, HTTPS, and TCP/443 probes failed)\n" "$_h"; ' \
    'fi; exit 1'
}

UU_GUEST_CONNECTIVITY_RESET_RESULT() {
  UU_GUEST_CONNECTIVITY_STATUS=""
  UU_GUEST_CONNECTIVITY_METHOD=""
  UU_GUEST_CONNECTIVITY_CODE=""
  UU_GUEST_CONNECTIVITY_REASON=""
  UU_GUEST_CONNECTIVITY_NOTE=""
}

UU_GUEST_CONNECTIVITY_PARSE_RESULT() {
  local raw="${1:-}" rc="${2:-0}" url="${3:-${CHECK_URL:-}}"
  local line _ field1 field2 first_line
  UU_GUEST_CONNECTIVITY_RESET_RESULT

  while IFS= read -r line; do
    line=${line%$'\r'}
    case "$line" in
      OK\|*)
        IFS='|' read -r _ field1 field2 <<<"$line"
        # shellcheck disable=SC2034 # public result variable read by callers
        UU_GUEST_CONNECTIVITY_STATUS="ok"
        # shellcheck disable=SC2034 # public result variable read by callers
        UU_GUEST_CONNECTIVITY_METHOD="${field1:-ping}"
        UU_GUEST_CONNECTIVITY_CODE="OK"
        # shellcheck disable=SC2034 # public result variable read by callers
        UU_GUEST_CONNECTIVITY_NOTE="$field2"
        UU_GUEST_CONNECTIVITY_REASON=""
        return 0
        ;;
      FAIL\|*)
        IFS='|' read -r _ field1 field2 <<<"$line"
        # shellcheck disable=SC2034 # public result variable read by callers
        UU_GUEST_CONNECTIVITY_STATUS="fail"
        # shellcheck disable=SC2034 # public result variable read by callers
        UU_GUEST_CONNECTIVITY_METHOD=""
        UU_GUEST_CONNECTIVITY_CODE="${field1:-NO_CONNECTIVITY}"
        UU_GUEST_CONNECTIVITY_REASON="${field2:-Connectivity probe failed for ${url:-target}}"
        return 1
        ;;
    esac
  done <<<"$raw"

  if [[ "$rc" -eq 0 ]]; then
    # shellcheck disable=SC2034 # public result variable read by callers
    UU_GUEST_CONNECTIVITY_STATUS="ok"
    # shellcheck disable=SC2034 # public result variable read by callers
    UU_GUEST_CONNECTIVITY_METHOD="ping"
    UU_GUEST_CONNECTIVITY_CODE="OK"
    return 0
  fi

  # shellcheck disable=SC2034 # public result variable read by callers
  UU_GUEST_CONNECTIVITY_STATUS="fail"
  if [[ "$rc" -eq 124 ]]; then
    UU_GUEST_CONNECTIVITY_CODE="TIMEOUT"
    UU_GUEST_CONNECTIVITY_REASON="Connectivity probe timed out after transport timeout for ${url:-target} (check guest load, DNS, or gateway)"
  else
    UU_GUEST_CONNECTIVITY_CODE="NO_CONNECTIVITY"
    first_line=$(printf '%s\n' "$raw" | awk 'NF { gsub(/[\r\n]+/, " "); print; exit }' | cut -c1-200)
    if [[ -n "$first_line" ]]; then
      UU_GUEST_CONNECTIVITY_REASON="Connectivity probe failed for ${url:-target} (rc=$rc: $first_line)"
    else
      UU_GUEST_CONNECTIVITY_REASON="Connectivity probe failed for ${url:-target} (rc=$rc; check guest network, DNS, and gateway)"
    fi
  fi
  return 1
}

# Map detailed probe code to the structured status.json reason code.
UU_GUEST_CONNECTIVITY_REASON_CODE() {
  case "${UU_GUEST_CONNECTIVITY_CODE:-}" in
    DNS_FAILED) printf 'DNS_FAILED' ;;
    *) printf 'CONNECTIVITY_FAILED' ;;
  esac
}

# Format an operator-facing single-line diagnostic for a skipped guest.
UU_GUEST_CONNECTIVITY_FORMAT_MESSAGE() {
  local kind="$1" id="$2" name="${3:-}" url="${4:-${CHECK_URL:-}}"
  local label="$kind $id" reason="${UU_GUEST_CONNECTIVITY_REASON:-}"
  if [[ -n "$name" && "$name" != "$id" ]]; then
    label="$kind $id ($name)"
  fi
  if [[ -z "$reason" ]]; then
    reason="internet connectivity check failed for ${url:-configured URL} (check guest DNS, gateway, or firewall)"
  fi
  printf '%s: skipped — %s' "$label" "$reason"
}
