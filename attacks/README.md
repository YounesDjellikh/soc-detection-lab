# Attacks

Everything here runs **only inside the lab** (soclab NAT network, 10.10.10.0/24).
Take a snapshot before each session and restore `clean-baseline` afterwards.

| # | Technique | ATT&CK | How it is run | Command | Evidence to look for |
|---|-----------|--------|---------------|---------|----------------------|
| 1 | Brute force against logins | T1110.001 | Kali | `setup/kali/bruteforce.sh 10.10.10.20 labuser` | Security 4625 burst (LogonType 3), then 4624 |
| 2 | New local account added to admins | T1136.001 | Atomic | `Invoke-AtomicTest T1136.001 -TestNames "Create a new Windows admin user"` | 4720, 4732 (S-1-5-32-544) |
| 3 | Encoded PowerShell | T1059.001 | Atomic | `Invoke-AtomicTest T1059.001 -TestNames "PowerShell Command Execution"` | Sysmon 1 with `-e`, 4104 decoded script |
| 4 | Scheduled task persistence | T1053.005 | Atomic | `Invoke-AtomicTest T1053.005 -TestNames "Scheduled task Local"` | 4698, Sysmon 1 `schtasks /create` |
| 5 | Registry Run key persistence | T1547.001 | Atomic | `Invoke-AtomicTest T1547.001 -TestNames "Reg Key Run"` | Sysmon 13 on `...\CurrentVersion\Run\Atomic Red Team` |
| 6 | New service installed | T1543.003 | Atomic | `Invoke-AtomicTest T1543.003 -TestNames "Service Installation CMD"` | System 7045 `AtomicTestService_CMD` |
| 7 | LSASS memory dump | T1003.001 | Atomic | `Invoke-AtomicTest T1003.001 -TestNames "Dump LSASS.exe Memory using comsvcs.dll"` | Sysmon 10 (TargetImage lsass.exe), Sysmon 1 comsvcs MiniDump, Sysmon 11 `.dmp` |
| 8 | Event log cleared | T1685.005 (was T1070.001) | Atomic | `Invoke-AtomicTest T1685.005 -TestNames "Clear Logs" -InputArgs @{log_name="Security"}` (default clears System) | Security 1102, System 104 |
| 9 | Tool download with certutil | T1105 | Atomic | `Invoke-AtomicTest T1105 -TestNames "certutil download (urlcache)"` | Sysmon 1 `-urlcache`, Sysmon 3 |
| 10 | Discovery commands burst | T1087.001 / T1082 | Atomic | `Invoke-AtomicTest T1087.001 -TestNames "Enumerate all accounts on Windows (Local)"` then `Invoke-AtomicTest T1082 -TestNames "System Information Discovery"` | Sysmon 1 for net, systeminfo, cmdkey, reg ... |

> **ATT&CK v20 note:** "Clear Windows Event Logs" moved from T1070.001 to **T1685.005**
> (new Defense Impairment tactic). Atomic Red Team follows the new ID, so the folder is
> `atomics/T1685.005`. This repo uses the new ID everywhere and mentions the old one for readers.

## One-time setup in win11-victim

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\setup\win11-victim\06_Prepare-AttackLab.ps1 -DisableDefenderRealtime   # VM only
```

## Running the tests

```powershell
# all of 2-10, with a CSV of start/end times for each (C:\AtomicRedTeam\soclab-runs.csv)
.\attacks\Invoke-LabAtomics.ps1

# or one at a time
.\attacks\Invoke-LabAtomics.ps1 -Only T1547.001

# undo what the tests created
.\attacks\Invoke-LabAtomics.ps1 -Cleanup
```

For each technique: **run it → find it in Splunk → confirm the detection fires → screenshot →
restore the snapshot.** Save screenshots as `docs/screenshots/NN_<technique>_<what>.png`,
for example `docs/screenshots/07_t1003.001_lsass_detection.png`.

## From Kali

| Script | What it does |
|--------|--------------|
| [`setup/kali/bruteforce.sh`](../setup/kali/bruteforce.sh) | Password guessing over SMB (netexec) or RDP (hydra) with the lab wordlist |
| [`setup/kali/attack_chain.sh`](../setup/kali/attack_chain.sh) | Full intrusion for incident-001: brute force → login → discovery → persistence → certutil download → LSASS dump → log cleared |

## Notes from running the tests

- Windows 11 22H2+ locks an account after **10** bad passwords in 10 minutes by default,
  so the wordlist has fewer than 10 wrong guesses before the right one. The brute force
  detection threshold is 5 failures in 5 minutes for the same reason.
- Defender blocks the comsvcs LSASS dump and flags certutil downloads. With real-time
  protection on you still get Sysmon 10 / Sysmon 1 and a Defender event 1116, which is a
  good detection story too: screenshot both runs.
- netexec `-x` uses a temporary service to run commands, so the attack chain also
  produces System 7045 events that detection 06 catches.
