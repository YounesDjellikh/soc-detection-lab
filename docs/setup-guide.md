# Setup guide

Paths below follow the lab plan. Repo on the laptop: `C:\Users\ynsdj\Documents\soc-detection-lab\`,
installers in `C:\Users\ynsdj\Downloads\soclab\`.

## 1. Foundations
1. Create the VirtualBox NAT Network **soclab** `10.10.10.0/24` ([architecture](architecture.md#virtualbox-network)).
2. Clone this repo (private until finished).

## 2. splunk01 (Ubuntu Server 24.04)
1. Install Ubuntu Server (OpenSSH on, no extra snaps). 4 vCPU, 6 GB RAM, 60 GB disk, adapter on `soclab`.
2. Copy the repo and the Splunk `.deb` to the VM (shared folder, `scp` or `git clone`).
3. Optional: download **Splunk Add-on for Microsoft Windows** and **Splunk Add-on for Sysmon** from
   Splunkbase into one folder (for field extractions and CIM mapping).
4. Run:
   ```bash
   sudo ./setup/splunk01/install_splunk.sh ~/splunk-*-linux-amd64.deb ~/addons
   sudo ./setup/splunk01/verify_splunk.sh
   ```
   The script asks for the admin password; it is written only to the server, never the repo.
   It also installs the `soclab_windows_fields` app, which extracts fields from the XML events when the
   Windows add-on is not installed (see [build notes](build-notes.md#log-pipeline)).
5. Splunk Web: `http://10.10.10.10:8000` (or `http://127.0.0.1:8000` through the port forward).
   After the 60-day trial, switch to the Free licence (Settings > Licensing). Free = 500 MB/day, no alerting,
   so saved searches are run on demand or as scheduled reports.

## 3. win11-victim (Windows 11 Enterprise evaluation)
1. Install Windows 11 (English UK, local account). Set static IP 10.10.10.20/24, gateway and DNS 10.10.10.1:
   ```powershell
   New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 10.10.10.20 -PrefixLength 24 -DefaultGateway 10.10.10.1
   Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 10.10.10.1
   Rename-Computer win11-victim -Restart
   ```
2. Copy `setup\win11-victim\` and the Universal Forwarder `.msi` into the VM, then in an **elevated** PowerShell:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\00_Run-All.ps1 -ForwarderMsi C:\Users\<you>\Downloads\splunkforwarder-<version>-x64-release.msi
   ```
   This runs, in order: audit policy (01), PowerShell logging (02), Sysmon + config (03),
   Universal Forwarder + inputs (04), and the checks (05).
3. In Splunk confirm data arrives:
   ```spl
   | tstats count where index IN (wineventlog, sysmon) host=win11-victim by index, source
   ```
4. Prepare the attack lab (test user, SMB/RDP from the lab subnet, Atomic Red Team):
   ```powershell
   .\06_Prepare-AttackLab.ps1 -DisableDefenderRealtime   # Defender changes only in this VM
   ```
5. Shut down and take the snapshot **clean-baseline**.

## 4. kali
1. Attach adapter 1 to `soclab` (and remove any bridged adapter so attacks cannot leave the lab).
2. Copy `setup/kali/` into Kali and run `sudo ./kali_prep.sh`: it sets 10.10.10.30 with NetworkManager,
   checks splunk01 and win11-victim answer, and installs netexec. Add `hydra` if you want the RDP variant.
3. Put the lab password you chose for `labuser` as the last line of `setup/kali/wordlist.txt`
   (lab-only, never a real password).

## 5. Detections
1. For each technique: run it ([attacks/README.md](../attacks/README.md)), then paste the `.spl` from
   `detections/splunk/` into Search, confirm it fires, screenshot, restore `clean-baseline`.
2. Save each search as a report or alert: Settings > Searches, reports, and alerts > New, schedule
   `*/5 * * * *` over the last 15 minutes (alerts need the trial or a dev licence).
3. Import the dashboard: Dashboards > Create New Dashboard > Classic > Source, paste
   `dashboards/soc_lab_overview.xml`.

## 6. Full incident (incident-001)
See [`setup/kali/attack_chain.sh`](../setup/kali/attack_chain.sh) and fill in
[`reports/incident-001.md`](../reports/incident-001.md).

## 7. Extension: Active Directory (dc01)
1. Windows Server 2022 evaluation, 10.10.10.5, promote to a new forest `soclab.local`.
2. Point win11-victim DNS to 10.10.10.5 and join the domain.
3. On dc01 enable, in addition to the victim policy: *Kerberos Authentication Service*,
   *Kerberos Service Ticket Operations* (`{0CCE9242-...}`, `{0CCE9240-...}`) and *Directory Service Access*
   (`{0CCE923B-...}`), plus a SACL on the domain root for "Replicating Directory Changes" (DCSync, 4662).
4. Install the UF on dc01 with the same inputs app (change `host` in `inputs.conf`).
5. Create a service account with an SPN for Kerberoasting:
   `setspn -A HTTP/web01.soclab.local soclab\svc_web`
6. Run the attacks listed in `detections/splunk/extension-ad/*.spl`.
