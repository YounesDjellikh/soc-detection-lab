# SOC Detection Lab

![SOC Detection Lab: 13 MITRE ATT&CK detections in Splunk, tested on real attacks](docs/banner.png)

[![Detections CI](https://github.com/YounesDjellikh/soc-detection-lab/actions/workflows/detections.yml/badge.svg)](https://github.com/YounesDjellikh/soc-detection-lab/actions/workflows/detections.yml)
![Splunk](https://img.shields.io/badge/SIEM-Splunk-000000)
![Sysmon](https://img.shields.io/badge/telemetry-Sysmon-0078D4)
![Sigma](https://img.shields.io/badge/rules-Sigma-6f42c1)
![MITRE ATT&CK v20](https://img.shields.io/badge/MITRE%20ATT%26CK-v20-red)

A home attack-and-defend lab. Real attack techniques are run against a Windows 11 host, the logs
are collected in **Splunk**, and every technique gets a working detection mapped to
**MITRE ATT&CK**, written both as a Splunk search and as a portable **Sigma** rule that is
validated and converted automatically in **GitHub Actions**.

## At a glance

| | |
|---|---|
| **Detections** | 13 mapped to MITRE ATT&CK (10 endpoint + 3 Active Directory), each as Splunk SPL and Sigma |
| **Tested** | all 13 fired on real attack runs from Kali, with a screenshot of each in [docs/screenshots](docs/screenshots) |
| **Investigations** | 2 full incident reports with timelines, IOCs and lessons learned ([INC-001](reports/incident-001.md), [INC-002](reports/incident-002.md)) |
| **Detection-as-code** | every push lints, validates and converts the Sigma rules in GitHub Actions |
| **Attack chains** | brute force → admin account → encoded PowerShell → persistence → LSASS dump → log cleared; password spray → Kerberoasting → DCSync |

> All attacks run only inside an isolated VirtualBox NAT network (10.10.10.0/24).
> No real passwords, keys or personal data are used anywhere in the lab or this repository.

## Architecture

```mermaid
flowchart LR
    kali["kali 10.10.10.30<br/>attacker"] -- "SMB / RDP<br/>brute force, remote exec" --> victim
    victim["win11-victim 10.10.10.20<br/>Sysmon · audit policy · PowerShell logging<br/>Atomic Red Team · Splunk UF"] -- "TCP 9997" --> splunk
    splunk["splunk01 10.10.10.10<br/>Splunk Enterprise<br/>wineventlog · sysmon · linux"]
    dc["dc01 10.10.10.5<br/>AD extension"] -. "TCP 9997" .-> splunk
    kali -. "spray, Kerberoast, DCSync" .-> dc
```

More detail: [docs/architecture.md](docs/architecture.md) · build steps: [docs/setup-guide.md](docs/setup-guide.md) ·
why it is built this way: [docs/design-decisions.md](docs/design-decisions.md)

## Detections

| # | Technique | ATT&CK | Log evidence | Splunk | Sigma |
|---|-----------|--------|--------------|--------|-------|
| 1 | Brute force against logins | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | 4625 burst then 4624 | [spl](detections/splunk/01_t1110.001_password_guessing.spl) | [yml](detections/sigma/01_t1110.001_password_guessing.yml) |
| 2 | New local account added to admins | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | 4720, 4732 | [spl](detections/splunk/02_t1136.001_local_account_created.spl) | [yml](detections/sigma/02_t1136.001_local_account_created.yml) |
| 3 | Encoded PowerShell | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Sysmon 1 `-enc`, 4104 | [spl](detections/splunk/03_t1059.001_encoded_powershell.spl) | [yml](detections/sigma/03_t1059.001_encoded_powershell.yml), [yml](detections/sigma/03b_t1059.001_scriptblock_suspicious.yml) |
| 4 | Scheduled task persistence | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | 4698, Sysmon 1 | [spl](detections/splunk/04_t1053.005_scheduled_task_created.spl) | [yml](detections/sigma/04_t1053.005_scheduled_task_created.yml), [yml](detections/sigma/04b_t1053.005_scheduled_task_registered.yml) |
| 5 | Registry Run key persistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Sysmon 13 | [spl](detections/splunk/05_t1547.001_run_key_persistence.spl) | [yml](detections/sigma/05_t1547.001_run_key_persistence.yml) |
| 6 | New service installed | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | 7045 | [spl](detections/splunk/06_t1543.003_new_service_installed.spl) | [yml](detections/sigma/06_t1543.003_new_service_installed.yml) |
| 7 | LSASS memory dump | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Sysmon 10, 1, 11 | [spl](detections/splunk/07_t1003.001_lsass_access.spl) | [yml](detections/sigma/07_t1003.001_lsass_access.yml), [yml](detections/sigma/07b_t1003.001_comsvcs_minidump.yml) |
| 8 | Event log cleared | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) (was T1070.001) | 1102, 104 | [spl](detections/splunk/08_t1685.005_event_log_cleared.spl) | [yml](detections/sigma/08_t1685.005_security_log_cleared.yml), [yml](detections/sigma/08b_t1685.005_system_log_cleared.yml) |
| 9 | Tool download with certutil | [T1105](https://attack.mitre.org/techniques/T1105/) | Sysmon 1, 3 | [spl](detections/splunk/09_t1105_certutil_download.spl) | [yml](detections/sigma/09_t1105_certutil_download.yml), [yml](detections/sigma/09b_t1105_certutil_network.yml) |
| 10 | Discovery commands burst | [T1087.001](https://attack.mitre.org/techniques/T1087/001/) / [T1082](https://attack.mitre.org/techniques/T1082/) | Sysmon 1 | [spl](detections/splunk/10_t1087_t1082_discovery_burst.spl) | [yml](detections/sigma/10_t1087_t1082_discovery_burst.yml) |

**Active Directory extension** (dc01): password spraying [T1110.003](detections/splunk/extension-ad/11_t1110.003_password_spraying.spl),
Kerberoasting [T1558.003](detections/splunk/extension-ad/12_t1558.003_kerberoasting.spl),
DCSync [T1003.006](detections/splunk/extension-ad/13_t1003.006_dcsync.spl). The Kali commands and the
expected Splunk hit for each are in [attacks/ad-extension.md](attacks/ad-extension.md).

Every detection documents its ATT&CK ID, data source, logic, false positives and the exact test that triggers it.
All 13 were tested against logs from real attack runs (the 10 endpoint detections on 18 December 2026, the 3 AD detections on 20 December 2026); screenshots of each one firing are in
[docs/screenshots](docs/screenshots), and the problems met and tuning done are in [docs/build-notes.md](docs/build-notes.md).
How each attack is run: [attacks/README.md](attacks/README.md).

## Detection-as-code pipeline

On every push, [`.github/workflows/detections.yml`](.github/workflows/detections.yml):

1. lints the rule YAML,
2. runs `sigma check` (syntax, ATT&CK tags, best practices),
3. checks every rule has metadata, a unique id and a matching `.spl` ([`scripts/check_detections.py`](scripts/check_detections.py)),
4. checks the ATT&CK Navigator layer is up to date ([`scripts/build_navigator_layer.py`](scripts/build_navigator_layer.py)),
5. converts all Sigma rules to Splunk SPL with a lab-specific pySigma pipeline
   ([`pipelines/soclab_splunk.yml`](pipelines/soclab_splunk.yml)) and publishes them as a build artifact,
6. lints the Bash and PowerShell setup scripts.

Run the same locally:

```bash
pip install -r requirements-ci.txt
sigma check detections/sigma
python scripts/check_detections.py
scripts/convert_sigma.sh            # -> build/splunk/*.spl
```

## ATT&CK coverage

[`coverage/soc-detection-lab-layer.json`](coverage/soc-detection-lab-layer.json) is generated from the Sigma tags.
Open it in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (Open Existing Layer > Upload from local).

<!-- screenshot: docs/screenshots/attack_navigator_layer.png -->

## Dashboard

[`dashboards/soc_lab_overview.xml`](dashboards/soc_lab_overview.xml): failed logons and brute force sources, new accounts,
suspicious PowerShell, persistence (tasks, Run keys, services), LSASS access, discovery bursts, log clearing and pipeline health.

![SOC Lab dashboard after the INC-001 attack chain](docs/screenshots/11_dashboard_soc_lab_overview.png)

## Incident investigation

[`reports/incident-001.md`](reports/incident-001.md): a full attack chain from Kali
(brute force → login → discovery → persistence → credential dump → log cleared), investigated end to end
in Splunk with timeline, IOCs, ATT&CK mapping, containment and lessons learned.

[`reports/incident-002.md`](reports/incident-002.md): the Active Directory extension against dc01
(password spraying → Kerberoasting → DCSync), with all three AD detections firing and the resulting
domain-compromise findings.

## Repository layout

```text
soc-detection-lab/
├── README.md
├── docs/                 architecture, setup guide, design decisions, screenshots/
├── setup/
│   ├── splunk01/         Splunk install script, indexes, receiver, netplan
│   ├── win11-victim/     audit policy, PowerShell logging, Sysmon, forwarder, checks, attack prep
│   └── kali/             brute force and full attack chain scripts
├── attacks/              Atomic Red Team runbook, AD extension commands
├── detections/
│   ├── splunk/           one .spl search per technique (+ extension-ad/)
│   └── sigma/            Sigma rules per technique (+ extension-ad/)
├── pipelines/            pySigma pipeline for this lab's indexes and sources
├── dashboards/           Splunk dashboard XML
├── coverage/             ATT&CK Navigator layer
├── reports/              incident-001.md, incident-002.md
├── scripts/              CI helpers (checks, Navigator layer, Sigma conversion)
└── .github/workflows/    Sigma validation and conversion
```

## Lab rules

- Attacks run only inside the lab VMs, on the isolated `soclab` network. Scripts refuse other targets.
- Windows Defender changes are made only inside win11-victim, never on the host laptop.
- Snapshot before every attack session; restore `clean-baseline` afterwards.
- No real passwords, keys or personal data inside the lab or the repository.

## Skills shown

SIEM engineering (Splunk indexes, forwarders, SPL) · Windows event logging and Sysmon · adversary emulation
(Atomic Red Team, Kali) · detection engineering and detection-as-code (Sigma, pySigma, GitHub Actions) ·
MITRE ATT&CK mapping · incident investigation and reporting.

## License

[MIT](LICENSE)
