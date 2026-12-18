#!/usr/bin/env bash
# Put Kali on the soclab network as 10.10.10.30 and install the attack tools (lab only).
# Run inside Kali with sudo, after attaching the VM's adapter 1 to the "soclab" NAT network.
#
# Usage: sudo ./kali_prep.sh
set -euo pipefail
IP="${KALI_IP:-10.10.10.30}"
GW="10.10.10.1"

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }

IFACE="$(ip -o link show | awk -F': ' '$2 != "lo" && $2 !~ /^(docker|br-|veth|tailscale)/ {print $2; exit}')"
CON="$(nmcli -t -f NAME,DEVICE con show | awk -F: -v d="$IFACE" '$2 == d {print $1; exit}')"
[ -n "$CON" ] || CON="$(nmcli -t -f NAME,TYPE con show | awk -F: '$2 ~ /ethernet/ {print $1; exit}')"
echo "[*] interface $IFACE, connection '$CON' -> $IP/24"

nmcli con mod "$CON" ipv4.method manual ipv4.addresses "$IP/24" ipv4.gateway "$GW" ipv4.dns "$GW"
nmcli con up "$CON" >/dev/null
sleep 2
ip -4 addr show "$IFACE" | grep inet

for h in 10.10.10.10 10.10.10.20; do
  if ping -c1 -W2 "$h" >/dev/null; then echo "[+] $h reachable"; else echo "[!] $h not answering ping (win11 may block ICMP)"; fi
done

if ! command -v nxc >/dev/null; then
  echo "[*] installing netexec"
  apt-get update -qq && apt-get install -y -qq netexec
fi
nxc --version || true

# An nxc database left by an older netexec version makes every command fail with
# "Schema mismatch detected". Move it aside so nxc builds a new one.
USER_HOME="$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)"
DB="$USER_HOME/.nxc/workspaces/default/smb.db"
if [ -f "$DB" ]; then
  mv "$DB" "$DB.bak.$(date +%s)" && echo "[*] moved old nxc database aside ($DB.bak.*)"
fi
echo "[+] Kali ready on $IP"
