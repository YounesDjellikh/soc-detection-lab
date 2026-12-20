# Build notes: what happened on the real build

The lab was built on 18 December 2026 on a Windows 11 Home laptop (VirtualBox 7.2, Hyper-V/VBS left on),
with Splunk Enterprise 10.6.2.5, Universal Forwarder 10.6.2.5, Windows 11 Enterprise 25H2 evaluation
(build 26200) and Ubuntu Server 24.04.5. Every detection was tested against logs from real runs, not
sample data. These are the problems met on the way and how each was fixed; most are the kind of thing a
SOC engineer runs into when onboarding a new log source.

## Log pipeline

| Problem | Cause | Fix |
|---------|-------|-----|
| Events arrived but every search on `EventCode`, `CommandLine`, `TargetUserName` returned nothing | With `renderXml = true` and no Windows add-on, the UF 10.x tags events `source=WinEventLog:<channel>` and `sourcetype=XmlWinEventLog:<channel>`, and Splunk does no field extraction on the XML | New app [`setup/splunk01/apps/soclab_windows_fields`](../setup/splunk01/apps/soclab_windows_fields): index-time transforms rename source to `XmlWinEventLog:<channel>` and sourcetype to `XmlWinEventLog`; search-time regexes pull `System` fields and every `<Data Name=...>` pair; `EventCode` is an `EVAL` of `EventID`; `&quot;`, `&gt;` etc. are unescaped in command lines. Installed by `install_splunk.sh` |
| Mapping `EventCode::$1 EventID::$1` in one transform gave no `EventCode` | A REPORT transform with two `FORMAT` pairs on one capture group only kept the first | `EVAL-EventCode = EventID` |
| `03_Install-Sysmon.ps1` stopped with an error although Sysmon installed fine | Sysmon prints its banner on stderr; with `$ErrorActionPreference = 'Stop'` PowerShell 5.1 turns that into a terminating error | Run Sysmon with `'Continue'`, merge stderr, then check `$LASTEXITCODE` |
| Atomic Red Team installed without the `atomics` folder and `Invoke-AtomicTest` failed on YAML | `Install-AtomicRedTeam` alone does not fetch the tests, and `powershell-yaml` needs the NuGet provider | `06_Prepare-AttackLab.ps1` now installs NuGet + `powershell-yaml` and the atomics folder when missing |
| Shell scripts failed in Ubuntu with `$'\r': command not found` | Repo cloned on Windows with CRLF line endings | [`.gitattributes`](../.gitattributes) forces LF for `.sh`, `.conf`, `.spl`, YAML and `setup/kali/*` |
| Security events from the first attack run never reached Splunk | splunk01 was frozen by a live VM snapshot; the forwarder queue blocked, then the attack cleared the Security log, so the events no longer existed on the host | Re-ran the affected techniques. Lesson: a paused indexer plus a log-clearing attacker equals lost evidence, which is why real SOCs watch forwarder health (dashboard panel *Events received per source*) |

## Windows 11 25H2 defaults that change the results

| Default | Effect | What was done (inside win11-victim only) |
|---------|--------|------------------------------------------|
| **LSA protection on** (`RunAsPPL = 2`, new in 24H2/25H2 clean installs) | `comsvcs.dll MiniDump` of LSASS fails with access denied. Sysmon 10 still logs the attempt, so detection 07 fires either way | Set `RunAsPPL` and `RunAsPPLBoot` to 0 and rebooted, so the dump completes and the evidence includes the dump file. Worth keeping as a finding: on a default 25H2 host this attack is already blocked |
| **Tamper protection on** | `Set-MpPreference -DisableRealtimeMonitoring` is silently ignored | Tamper protection turned off in Windows Security, then real-time protection off by policy |
| **UAC** | Commands sent through VirtualBox Guest Control ran with a filtered token | `EnableLUA = 0` in the VM so setup commands run elevated. Not something to do outside a lab |
| **Remote UAC for local accounts** | `nxc -x` as a local admin gets access denied | `LocalAccountTokenFilterPolicy = 1` for the Kali attack chain |

These changes are made after `clean-baseline`, so after a restore run `06_Prepare-AttackLab.ps1` again
and re-apply the LSA change if you want full dump evidence.

## Detection tuning from real data

| Detection | What the real logs showed | Change |
|-----------|---------------------------|--------|
| 03 Encoded PowerShell | Every lab management command sent through VirtualBox Guest Control (`VBoxService.exe` parent) ran `powershell -EncodedCommand`, flooding the results | Excluded `ParentImage` ending `\VBoxService.exe` in both the SPL and the Sigma rule. In a company the same idea applies to RMM or config-management agents, but each exclusion must be reviewed because attackers abuse those agents too |
| 05 Run key | The atomic writes `C:\Path\AtomicRedTeam.exe`, which is not in a user-writable folder, so `suspicious=no` | Left as is: the alert still fires, the score just stays lower, which is the intended behaviour |
| 09 certutil download | Sysmon 1 caught the command line, but no Sysmon 3 network event was logged for certutil even though it is in the config's include list (cause not confirmed; Sysmon 3 is known to miss some short-lived connections) | The search reports `confirmed_network=no` instead of failing; the command line alone is enough evidence for this technique |

## Attack side (Kali, netexec 1.5.1)

| Problem | Cause | Fix |
|---------|-------|-----|
| Every `nxc` command printed "Schema mismatch detected" and did nothing | A workspace database left by an older netexec version | `kali_prep.sh` moves `~/.nxc/workspaces/default/smb.db` aside; `attack_chain.sh` has a preflight check |
| `nxc ldap --kerberoasting` printed "Schema mismatch detected" for the LDAP table | A stale `ldap.db` from an older netexec; the first fix only handled `smb.db` | `kali_prep.sh` and the AD preflight now move both `smb.db` and `ldap.db` aside |
| `nxc ldap --kerberoasting` authenticated but could not request a ticket | Kali had no DNS record for `SOCLAB.LOCAL` | `kali_prep.sh` and the AD preflight add `10.10.10.5 soclab.local dc01.soclab.local DC01` to Kali's `/etc/hosts` (lab only) |
| `nxc -x` fell back from WMI to atexec | The victim firewall blocks the dynamic RPC ports WMI needs | Fine for the scenario: atexec leaves 4698/4699 pairs with random task names, a useful detection idea (see INC-001 lessons) |
| Chained commands failed with `SCHED_E_MALFORMEDXML` | atexec puts the command in task XML without escaping `&` | One command per `nxc -x` call |
| `net user backup_adm <password> /add` hung and no account was created | For passwords longer than 14 characters `net user` asks a Y/N question; a remote command cannot answer | Throwaway password kept at 14 characters or fewer. Left as it happened in the INC-001 report |
| Detection 01 would mark any netexec scan as a successful brute force | netexec's SMB null sessions are 4624 `ANONYMOUS LOGON` events from the same IP | Detection 01 excludes `ANONYMOUS LOGON` |

## Running VirtualBox on top of Hyper-V

Windows 11 Home with VBS / Memory Integrity on forces VirtualBox into its slower Hyper-V (NEM) mode.
The laptop's security settings were left as they are; instead:

- give the Windows VM 4 vCPUs and the default paravirtualisation (2 vCPUs + `hyperv` hung at boot),
- turn on host I/O caching for the disk controller,
- never take *live* snapshots: they hung both VMs. Shut down, then snapshot,
- if a Windows restart hangs at the spinner, `VBoxManage controlvm <vm> reset`.

## Privacy

Sysmon network events resolve the laptop's public IP to the home ISP's hostname. Screenshots in
[`docs/screenshots`](screenshots) were checked so that no such hostname, real username or password is shown.
