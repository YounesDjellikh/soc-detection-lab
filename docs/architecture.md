# Architecture

```mermaid
flowchart LR
    subgraph host["Laptop (VirtualBox host) - never attacked"]
        subgraph soclab["NAT Network 'soclab' 10.10.10.0/24 (isolated from home LAN)"]
            kali["kali<br/>10.10.10.30<br/>netexec, hydra"]
            victim["win11-victim<br/>10.10.10.20<br/>Sysmon + audit policy<br/>PowerShell logging<br/>Atomic Red Team<br/>Splunk UF"]
            splunk["splunk01<br/>10.10.10.10<br/>Splunk Enterprise<br/>indexes: wineventlog, sysmon, linux"]
            dc["dc01 (extension)<br/>10.10.10.5<br/>AD DS + Splunk UF"]
        end
    end
    kali -- "SMB 445 / RDP 3389<br/>brute force, remote exec" --> victim
    kali -. "Kerberoast, spray, DCSync" .-> dc
    victim -- "UF -> TCP 9997<br/>Security, System, PowerShell, Sysmon" --> splunk
    dc -. "UF -> TCP 9997" .-> splunk
    analyst(("Analyst browser")) -- "Splunk Web 8000" --> splunk
```

| Machine | OS | vCPU / RAM / Disk | IP | Role |
|---------|----|-------------------|----|------|
| splunk01 | Ubuntu Server 24.04 LTS | 4 / 6 GB / 60 GB | 10.10.10.10 (static) | SIEM: Splunk Enterprise, receives on 9997 |
| win11-victim | Windows 11 Enterprise (evaluation) | 4 / 6 GB / 64 GB | 10.10.10.20 (static) | Target: Sysmon, UF, audit policy, Atomic Red Team |
| kali | Kali Linux | 2 / 4 GB | 10.10.10.30 (DHCP reservation or static) | Attacker |
| dc01 (extension) | Windows Server 2022 (evaluation) | 2 / 4 GB / 60 GB | 10.10.10.5 | Domain controller `soclab.local` |

## Data flow

| Log source | Channel | Forwarded to | Used by detections |
|------------|---------|--------------|--------------------|
| Windows Security | `Security` | `index=wineventlog` | 01, 02, 04, 08, 11-13 |
| Windows System | `System` | `index=wineventlog` | 06, 08 |
| PowerShell | `Microsoft-Windows-PowerShell/Operational` (4103/4104) | `index=wineventlog` | 03 |
| Sysmon | `Microsoft-Windows-Sysmon/Operational` | `index=sysmon` | 03, 04, 05, 07, 08, 09, 10 |
| splunk01 Linux | `/var/log/auth.log`, `/var/log/syslog` | `index=linux` | SIEM host monitoring |

All Windows inputs use `renderXml = true`, so events arrive as `source=XmlWinEventLog:<channel>`
with the original XML field names (`TargetUserName`, `IpAddress`, `LogonType`, `CommandLine` ...).
The same names are used in the Sigma rules, which keeps the Sigma-to-Splunk conversion simple
(see [`pipelines/soclab_splunk.yml`](../pipelines/soclab_splunk.yml)).

## VirtualBox network

```text
VirtualBox > File > Tools > Network Manager > NAT Networks > Create
  Name: soclab    IPv4 prefix: 10.10.10.0/24    DHCP: on (static IPs are outside the pool or reserved)
Each VM > Settings > Network > Adapter 1 > Attached to: NAT Network > Name: soclab
```

To open Splunk Web from the laptop, add a port-forwarding rule on the soclab NAT network:
host `127.0.0.1:8000` -> guest `10.10.10.10:8000`. Nothing else is exposed.
