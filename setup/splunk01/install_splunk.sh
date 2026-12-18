#!/usr/bin/env bash
# Install Splunk Enterprise on splunk01 (Ubuntu Server 24.04) for the SOC detection lab.
#
# Usage:
#   sudo ./install_splunk.sh /path/to/splunk-<version>-linux-amd64.deb [/path/to/addons-dir]
#
# What it does:
#   1. Optionally applies the static IP 10.10.10.10 (50-soclab-static.yaml)
#   2. Installs the Splunk .deb, creates the admin user (password asked interactively,
#      never stored in this repo), enables boot start under the 'splunk' user
#   3. Installs the lab apps: indexes (wineventlog, sysmon, linux), receiving on 9997,
#      splunk01's own Linux logs
#   4. Optionally installs Splunkbase add-ons (.tgz) found in [addons-dir], e.g.
#      Splunk Add-on for Microsoft Windows and Splunk Add-on for Sysmon
#   5. Opens the firewall for SSH, Splunk Web (8000) and forwarders (9997) from the lab subnet only
set -euo pipefail

DEB="${1:-}"
ADDONS_DIR="${2:-}"
SPLUNK_HOME=/opt/splunk
LAB_SUBNET="10.10.10.0/24"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() { printf '\n\033[1;34m[+] %s\033[0m\n' "$*"; }
die() { printf '\033[1;31m[!] %s\033[0m\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root (sudo)."
[[ -n "$DEB" && -f "$DEB" ]] || die "Usage: sudo $0 /path/to/splunk.deb [addons-dir]"

# ---------------------------------------------------------------- network
if [[ "${SKIP_NETPLAN:-0}" != "1" ]]; then
  read -r -p "Apply static IP 10.10.10.10 via netplan? [y/N] " ans
  if [[ "${ans,,}" == "y" ]]; then
    iface="$(ip -o -4 route show to default | awk '{print $5}' | head -n1)"
    iface="${iface:-enp0s3}"
    log "Writing /etc/netplan/50-soclab-static.yaml for interface $iface"
    sed "s/enp0s3/${iface}/" "$SCRIPT_DIR/50-soclab-static.yaml" > /etc/netplan/50-soclab-static.yaml
    chmod 600 /etc/netplan/50-soclab-static.yaml
    # disable the cloud-init generated DHCP config if present
    [[ -f /etc/netplan/50-cloud-init.yaml ]] && mv /etc/netplan/50-cloud-init.yaml /etc/netplan/50-cloud-init.yaml.bak
    netplan apply
  fi
fi
hostnamectl set-hostname splunk01

# ---------------------------------------------------------------- install
log "Installing $(basename "$DEB")"
apt-get update -qq
apt-get install -y -qq ufw curl >/dev/null
dpkg -i "$DEB"
id splunk &>/dev/null || useradd --system --home-dir "$SPLUNK_HOME" --shell /bin/bash splunk

if [[ ! -f "$SPLUNK_HOME/etc/passwd" ]]; then
  log "Create the Splunk admin account (stored only on this server)"
  read -r -p "Admin username [admin]: " SPL_USER
  SPL_USER="${SPL_USER:-admin}"
  while true; do
    read -r -s -p "Admin password (min 8 chars): " SPL_PASS; echo
    read -r -s -p "Repeat password: " SPL_PASS2; echo
    [[ "$SPL_PASS" == "$SPL_PASS2" && ${#SPL_PASS} -ge 8 ]] && break
    echo "Passwords differ or are too short, try again."
  done
  umask 077
  cat > "$SPLUNK_HOME/etc/system/local/user-seed.conf" <<SEED
[user_info]
USERNAME = ${SPL_USER}
PASSWORD = ${SPL_PASS}
SEED
  unset SPL_PASS SPL_PASS2
fi

# ---------------------------------------------------------------- lab apps
log "Installing lab apps (indexes, receiver on 9997, linux inputs, Windows XML fields)"
for app in soclab_indexes soclab_receiver soclab_linux_inputs soclab_windows_fields; do
  rm -rf "$SPLUNK_HOME/etc/apps/$app"
  cp -R "$SCRIPT_DIR/apps/$app" "$SPLUNK_HOME/etc/apps/$app"
done
# Splunk must be able to read the Linux logs it monitors
usermod -aG adm splunk

if [[ -n "$ADDONS_DIR" && -d "$ADDONS_DIR" ]]; then
  shopt -s nullglob
  for tgz in "$ADDONS_DIR"/*.tgz "$ADDONS_DIR"/*.tar.gz "$ADDONS_DIR"/*.spl; do
    log "Installing add-on $(basename "$tgz")"
    tar -xzf "$tgz" -C "$SPLUNK_HOME/etc/apps"
  done
fi

chown -R splunk:splunk "$SPLUNK_HOME"

# ---------------------------------------------------------------- first start + boot start
log "First start (accepting licence)"
sudo -u splunk "$SPLUNK_HOME/bin/splunk" start --accept-license --answer-yes --no-prompt
sudo -u splunk "$SPLUNK_HOME/bin/splunk" stop
"$SPLUNK_HOME/bin/splunk" enable boot-start -systemd-managed 1 -user splunk -group splunk --accept-license --answer-yes --no-prompt
systemctl daemon-reload
systemctl enable --now Splunkd

# ---------------------------------------------------------------- firewall
log "Firewall: allow 22, 8000, 9997 from $LAB_SUBNET only"
ufw allow from "$LAB_SUBNET" to any port 22 proto tcp
ufw allow from "$LAB_SUBNET" to any port 8000 proto tcp
ufw allow from "$LAB_SUBNET" to any port 9997 proto tcp
ufw --force enable

# ---------------------------------------------------------------- checks
log "Waiting for Splunk to listen on 8000 and 9997"
for _ in $(seq 1 60); do
  listening="$(ss -ltn)"
  grep -q ":9997 " <<<"$listening" && grep -q ":8000 " <<<"$listening" && break
  sleep 2
done
ss -ltnp | grep -E ':(8000|8089|9997) ' || die "Splunk ports not listening, check /opt/splunk/var/log/splunk/splunkd.log"

log "Done. Open http://10.10.10.10:8000 from a lab VM (or via a VirtualBox port forward)."
echo "Next: run setup/splunk01/verify_splunk.sh, then set up the Windows victim."
