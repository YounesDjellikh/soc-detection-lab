#!/usr/bin/env bash
# Quick health check for splunk01. Usage: sudo ./verify_splunk.sh
set -u
ok()  { printf '  \033[32mOK\033[0m   %s\n' "$*"; }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; }
check() { local msg="$1"; shift; if "$@"; then ok "$msg"; else bad "$msg"; fi; }

listening="$(ss -ltn)"
addrs="$(ip -4 addr)"

echo "splunk01 checks"
check "Splunkd service running"          systemctl is-active --quiet Splunkd
check "listening on 9997 (forwarders)"   grep -q ':9997 ' <<<"$listening"
check "listening on 8000 (Splunk Web)"   grep -q ':8000 ' <<<"$listening"
check "IP 10.10.10.10 configured"        grep -q '10.10.10.10/' <<<"$addrs"
for idx in wineventlog sysmon linux; do
  check "index $idx exists" test -d "/opt/splunk/var/lib/splunk/$idx"
done
echo
echo "Forwarder connections on 9997:"
ss -tn state established '( sport = :9997 )' | tail -n +2
echo
echo "In Splunk Web run:  | tstats count where index IN (wineventlog, sysmon) by index, host, source"
