# Detection tests: what each test validates and what to look for

This page lists which detection each lab test is meant to prove, and what Splunk should show
when it works. The commands live in [attacks/README.md](../attacks/README.md) (endpoint tests,
Atomic Red Team) and [attacks/ad-extension.md](../attacks/ad-extension.md) (AD tests from Kali);
the evidence is then checked here.

Before any test, confirm the source is reporting:

```
(index=wineventlog OR index=sysmon) host=dc01 earliest=-15m | stats count by source
```

If dc01 is missing, check the `SplunkForwarder` service on dc01 and that splunk01 is running
(never take a live snapshot of splunk01, see [build-notes.md](build-notes.md)).

## Windows endpoint detections (win11-victim)

| Test | Validates | What to look for in Splunk |
|------|-----------|----------------------------|
| SMB password guessing against one account | 01 Password guessing (T1110.001) | Many 4625 from one `IpAddress` for one `TargetUserName`, then a 4624 for the same pair. `ANONYMOUS LOGON` is excluded |
| New local account | 02 Local account created (T1136.001) | 4720 with the new `TargetUserName`, often followed by 4732 (added to Administrators) |
| Encoded PowerShell | 03 / 03b (T1059.001) | Sysmon 1 or 4688 with `-enc`/`-EncodedCommand`; 4104 script block with the decoded text. Lab Guest Control (`VBoxService.exe` parent) is excluded |
| Scheduled task | 04 / 04b (T1053.005) | 4698 with the task XML; TaskScheduler/Operational 106 |
| Run key | 05 (T1547.001) | Sysmon 13 on `...\CurrentVersion\Run\...`; `suspicious=yes` when the target is in a user-writable folder |
| New service | 06 (T1543.003) | 4697 (Security) or 7045 (System) with the service binary path |
| LSASS access / comsvcs MiniDump | 07 / 07b (T1003.001) | Sysmon 10 with `TargetImage` ending `\lsass.exe`; Sysmon 1 with `comsvcs.dll` and `MiniDump` |
| Log clearing | 08 / 08b | 1102 (Security) or 104 (System) |
| certutil download | 09 / 09b (T1105) | Sysmon 1 `certutil` with `-urlcache`/`-f` and a URL; `confirmed_network` may say `no` (Sysmon 3 can miss it) |
| Discovery burst | 10 (T1087, T1082) | Several of `whoami`, `net`, `systeminfo`, `ipconfig`... from one parent within minutes |

## Active Directory detections (dc01)

All three AD tests were run against dc01 on 20 December 2026; the results are in
[`reports/incident-002.md`](../reports/incident-002.md).

### AD-1 Password spraying -> detection 11 (T1110.003)

Commands: [attacks/ad-extension.md](../attacks/ad-extension.md#ad-1-password-spraying---detection-11-t1110003).

- **Expected alert:** one `src_ip` (10.10.10.30) with `distinct_accounts` of 10 or more in one 15-minute bucket.
- **Raw events:** 4625 (NTLM logons, `IpAddress` = Kali) and/or 4771 (Kerberos pre-authentication
  failed, `Status` 0x18, `IpAddress` like `::ffff:10.10.10.30`), one per account in the `Lab` OU.
- **One valid account:** `j.walker` has the sprayed password, so expect a 4624 (or 4768) for
  `j.walker` from the same IP right after the failures. That success is the part to escalate.
- **Check:** `index=wineventlog host=dc01 EventCode IN (4625,4771,4624,4768) IpAddress="*10.10.10.30"
  | stats count by EventCode TargetUserName`
- **If nothing fires:** fewer than 10 accounts were tried, or Credential Validation / Kerberos
  Authentication Service auditing is off (`auditpol /get /category:"Account Logon"` on dc01).

### AD-2 Kerberoasting -> detection 12 (T1558.003)

Commands: [attacks/ad-extension.md](../attacks/ad-extension.md#ad-2-kerberoasting---detection-12-t1558003).

- **Expected alert:** a row for the requesting user with `services` containing `svc_web`,
  `TicketEncryptionType` 0x17 (RC4).
- **Raw events:** 4769 on dc01 with `ServiceName=svc_web`, `TicketEncryptionType=0x17`,
  `Status=0x0`, `IpAddress` = Kali. Normal traffic in the lab uses 0x12 (AES256).
- **Check:** `index=wineventlog host=dc01 EventCode=4769 | stats count by ServiceName TicketEncryptionType TargetUserName`
- **If nothing fires:** look at the 4769 encryption type. If the ticket came back as 0x12 (AES),
  the request was AES and this RC4-based rule will not see it. Newer Windows updates move domain
  controllers away from RC4, so on a fully patched DC a follow-up rule on unusual 4769 volume per
  user is worth adding.

### AD-3 DCSync -> detection 13 (T1003.006)

Commands: [attacks/ad-extension.md](../attacks/ad-extension.md#ad-3-dcsync---detection-13-t1003006).

- **Expected alert:** `SubjectUserName=it_admin` (not a computer account ending in `$`), with a count of
  4662 events.
- **Raw events:** 4662 on dc01, `ObjectType` domainDNS, `Properties` containing
  `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` (Get-Changes) and `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`
  (Get-Changes-All). A 4624 logon type 3 for `it_admin` from Kali comes just before.
- **Check:** `index=wineventlog host=dc01 EventCode=4662 Properties="*1131f6a*" | stats count by SubjectUserName`
- **If nothing fires:** the SACL on the domain root is missing (rerun `setup/dc01/02_Configure-DC.ps1`,
  it is idempotent for users) or Directory Service Access auditing is off.
- **Note:** dc01 is the only DC, so there is no legitimate DC-to-DC replication to exclude. With a
  second DC, its `DC02$` account appears and is filtered by the `$` rule.

## After testing

Write down what fired, the time and the evidence in a `reports/incident-00N.md`, with screenshots
checked for real usernames, hostnames and passwords before they go in `docs/screenshots`.
