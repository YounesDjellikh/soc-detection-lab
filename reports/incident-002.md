# Incident report: INC-002 - Password spraying, Kerberoasting and DCSync against soclab.local

> Lab incident. Every time, event and value below comes from a real run of
> [`attacks/ad-extension.md`](../attacks/ad-extension.md) on 20 December 2026 against dc01 and was found
> in Splunk with the searches in [`detections/splunk/extension-ad/`](../detections/splunk/extension-ad).
> All times are UTC. Passwords, service-ticket hashes and `krbtgt` keys are deliberately not reproduced.

| Field | Value |
|-------|-------|
| Incident ID | INC-002 |
| Severity | **Critical** (`krbtgt` password hash and Kerberos keys extracted: full domain compromise) |
| Status | Closed (lab) |
| Detected | 2026-12-20 18:35:03 UTC: first of 16 failed logons for 16 accounts from 10.10.10.30 (`11_t1110.003_password_spraying`). Kerberoasting matched at 18:39:08 and DCSync at 18:40:04. With the documented 5-minute schedule, the spray alert fires at 18:40 and the other two follow on the same schedule |
| Affected hosts | dc01 (10.10.10.5), domain `soclab.local` |
| Attacker source | 10.10.10.30 (kali) |
| Accounts involved | `j.walker` (valid domain user whose password was found by spraying), `svc_web` (SPN service account; TGS hash extracted), `it_admin` (Domain Admin; used for DCSync), `krbtgt` (hash and Kerberos keys extracted) |
| Analyst | Younes Djellikh |

## 1. Executive summary

A host on the lab network (10.10.10.30) tried one password against 17 domain accounts over SMB.
Sixteen accounts rejected it and `j.walker` accepted it. Using that valid domain account, the attacker
enumerated accounts with a service principal name and requested an RC4 service ticket for `svc_web`,
receiving a ticket hash that can be cracked offline. Finally, using a simulated stolen Domain Admin
account (`it_admin`), it asked dc01 to replicate directory changes and received the `krbtgt` password
hash and Kerberos keys without touching LSASS on the domain controller (DCSync).

All three Active Directory detections (`11`, `12` and `13`) fired on the real traffic. The extracted
credential material is a full domain compromise in production, but none of it is stored in this
repository.

## 2. Detection

| Time (UTC) | Detection | Rule | Severity |
|------------|-----------|------|----------|
| 18:35:03.260 - 18:35:04.232 | 16 failed SMB logons (4625, LogonType 3) for 16 accounts from 10.10.10.30; a successful 4624 for `j.walker` at 18:35:04.025 | [`11_t1110.003_password_spraying`](../detections/splunk/extension-ad/11_t1110.003_password_spraying.spl) | High (Sigma level; SPL has no severity field) |
| 18:39:08.906 | 4769 for `svc_web` with `TicketEncryptionType=0x17`, `Status=0x0`, requested by `j.walker@SOCLAB.LOCAL` from 10.10.10.30 | [`12_t1558.003_kerberoasting`](../detections/splunk/extension-ad/12_t1558.003_kerberoasting.spl) | High (`critical` when 2+ SPNs are requested) |
| 18:40:04.190 - 18:40:04.199 | 3x 4662 by `it_admin` using domain replication rights; two 4624 network logons for `it_admin` from 10.10.10.30 at 18:40:04.032 and 18:40:04.117 | [`13_t1003.006_dcsync`](../detections/splunk/extension-ad/13_t1003.006_dcsync.spl) | Critical (Sigma level; SPL has no severity field) |

Screenshots: [password spraying](../docs/screenshots/11_t1110.003_password_spraying.png),
[Kerberoasting](../docs/screenshots/12_t1558.003_kerberoasting.png),
[DCSync](../docs/screenshots/13_t1003.006_dcsync.png).

The same three searches over the preceding 24 hours returned no rows before the run, so every hit
below belongs to this exercise.

### 2.1 Triggering searches

| Rule | File | Match condition and result on this run |
|------|------|----------------------------------------|
| 11 Password spraying | [`11_t1110.003_password_spraying.spl`](../detections/splunk/extension-ad/11_t1110.003_password_spraying.spl) | `distinct_accounts >= 10` in one 15-minute bucket. One row: bucket `_time=18:30`, `src_ip=10.10.10.30`, `distinct_accounts=16`, `failures=16` (all sprayed accounts except `j.walker`) |
| 12 Kerberoasting | [`12_t1558.003_kerberoasting.spl`](../detections/splunk/extension-ad/12_t1558.003_kerberoasting.spl) | 4769 with `TicketEncryptionType=0x17`, `Status=0x0`, not a machine account and not `krbtgt`. One row: `j.walker@SOCLAB.LOCAL`, `src_ip=10.10.10.30`, `spns_requested=1`, `services=svc_web`, `severity=high` |
| 13 DCSync | [`13_t1003.006_dcsync.spl`](../detections/splunk/extension-ad/13_t1003.006_dcsync.spl) | 4662 with a replication GUID in `Properties` and `SubjectUserName` not ending in `$`. One row: `SubjectUserName=it_admin`, `SubjectDomainName=SOCLAB`, `count=3`, `dc=dc01.soclab.local`, `first_seen=18:40:04.190` |

Detection 11 does **not** include the successful logon: `j.walker`'s 4624 at 18:35:04.025 is the
proof that one sprayed password was real and has to be escalated separately (section 9).

## 3. Timeline

Command windows recorded by the Kali wrappers were AD-1 18:34:35 - 18:35:04, AD-2 18:39:06 - 18:39:08
and AD-3 18:40:02 - 18:40:03 UTC. Splunk event times are used in the table below.

| Time (UTC) | Phase | ATT&CK | Event(s) | What happened |
|------------|-------|--------|----------|---------------|
| 18:35:03.260 - 18:35:04.232 | Credential Access | T1110.003 | 4625 x16, LogonType 3, `IpAddress=10.10.10.30` | netexec SMB sprayed one password over 17 accounts: 16 failed, `j.walker` succeeded |
| 18:35:04.025 | Initial Access | T1078.002 | 4624, LogonType 3, NTLM, `j.walker`, `IpAddress=10.10.10.30` | The sprayed password is valid for `j.walker`; the success is not part of detection 11's output |
| 18:39:08.895 | Credential Access | T1558.003 | 4768, `j.walker`, `TicketEncryptionType=0x17`, `Status=0x0`, `IpAddress=::ffff:10.10.10.30` | Kerberos TGT issued with RC4-HMAC (normal lab traffic uses `0x12` AES256) |
| 18:39:08.906 | Credential Access | T1558.003 | 4769, `j.walker@SOCLAB.LOCAL`, `ServiceName=svc_web`, `TicketEncryptionType=0x17`, `Status=0x0` | RC4 service ticket for SPN `HTTP/web01.soclab.local` requested and saved to `/tmp/kerberoast.txt`; detection 12 fires |
| 18:40:04.032 - 18:40:04.117 | Initial Access | T1078.002 | 4624 x2, LogonType 3, `it_admin`, `IpAddress=10.10.10.30` | Impacket `secretsdump` authenticates as the simulated stolen Domain Admin |
| 18:40:04.190 - 18:40:04.199 | Credential Access | T1003.006 | 4662 x3, `it_admin`, `ObjectType=domainDNS` | Two 4662 events carry `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` (Get-Changes) and one carries `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` (Get-Changes-All). dc01 returns the `krbtgt` hash and AES256, AES128 and DES keys; detection 13 fires |

**Preflight notes (lab plumbing, not attacker activity):** before Kerberoasting could complete, the
stale netexec LDAP workspace database had to be moved aside and `soclab.local` had to resolve to
10.10.10.5 on Kali (`/etc/hosts`). An earlier attempt stopped at that name lookup after
authenticating as `j.walker` (4624 at 18:38:17.059); it did not request a service ticket and is not
part of the detections. Both fixes are recorded in the [AD attack guide](../attacks/ad-extension.md) preflight and the
[build notes](../docs/build-notes.md).

## 4. Indicators of compromise

| Type | Value | Context |
|------|-------|---------|
| IP address | 10.10.10.30 | Source of the spray, Kerberoasting request and DCSync |
| Account | `j.walker` | Valid domain user; password found by spraying and then used for Kerberos requests |
| Account | `svc_web` | Service account with SPN `HTTP/web01.soclab.local`; RC4 TGS requested. TGS hash not committed |
| Account | `it_admin` | Domain Admin used for DCSync; not in the spray list (treated as previously stolen) |
| Account | `krbtgt` | Password hash and Kerberos keys extracted (not reproduced) |
| Kerberos event | 4769 `ServiceName=svc_web`, `TicketEncryptionType=0x17`, requested by `j.walker@SOCLAB.LOCAL` | A user account asking for an RC4 service ticket; unusual compared with normal `0x12` lab traffic |
| Directory access | 4662 `Properties` with `1131f6aa-...` / `1131f6ad-...` by `it_admin` | Non-machine account exercising domain replication rights |
| Tooling | netexec 1.5.1 (`nxc smb`, `nxc ldap`), Impacket 0.13.1 (`secretsdump`) | Run from Kali 10.10.10.30 |

No password values, service-ticket hashes or `krbtgt` keys are recorded in this repository.

## 5. ATT&CK mapping

| Tactic | Technique | Evidence |
|--------|-----------|----------|
| Credential Access | T1110.003 Brute Force: Password Spraying | 4625 x16 for 16 accounts from 10.10.10.30; detection 11 |
| Initial Access / Persistence / Privilege Escalation | T1078.002 Valid Accounts: Domain Accounts | 4624 for `j.walker` (18:35:04.025) and `it_admin` (18:40:04.032, 18:40:04.117) |
| Credential Access | T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting | 4769 for `svc_web` with `0x17`, requested by `j.walker`; detection 12 |
| Credential Access | T1003.006 OS Credential Dumping: DCSync | 4662 for `it_admin` with replication rights; detection 13 |

Navigator layer: open `coverage/soc-detection-lab-layer.json` in
<https://mitre-attack.github.io/attack-navigator/> to see the mapped detections.

No dedicated rule covers T1078.002 (the successful use of the sprayed account or the Domain Admin
account). Those logons are 4624 context around the three AD rules; section 9 proposes correlating the
spray with a successful logon.

## 6. Scope and impact

- **Full domain compromise.** DCSync returned the `krbtgt` NT hash and Kerberos keys. With them an
  attacker can forge Kerberos tickets (Golden Ticket) and keep access until `krbtgt` is reset twice.
- **Service account exposed.** The RC4 TGS for `svc_web` can be cracked offline. No crack was run in
  this exercise, but `svc_web` has a deliberately weak lab password, so in production its password
  would have to be treated as known.
- **Valid domain user obtained.** `j.walker`'s password was found by spraying. All 16 other sprayed
  accounts failed; `it_admin` was deliberately excluded from the spray and treated as already stolen
  for the DCSync step.
- **No directory or file changes.** The attacks read directory data and requested tickets; the lasting
  effects in the lab are the forwarded events and issued tickets. Only dc01 was targeted. win11-victim
  and splunk01 were not attacked.

## 7. Response actions: containment, eradication, recovery

| Step | Action | Done |
|------|--------|------|
| Contain | Block 10.10.10.30 | Lab: exercise ended. Production: block at firewall and EDR |
| Contain | Disable/reset `j.walker` and `it_admin`; remove `it_admin` from Domain Admins | Not done: lab-only passwords. Production: mandatory |
| Contain | Reset `svc_web` password and treat its TGS as cracked | Not done: lab-only. Production: mandatory |
| Eradicate | Reset `krbtgt` twice (wait a replication interval between resets), reset all tier-0 credentials and invalidate issued tickets | Not done: lab-only. Production: mandatory |
| Eradicate | Move `svc_web` to a gMSA or long random password and disable RC4 for service accounts | Not done: lab. Production: recommended |
| Recover | Rebuild tier-0 if compromise is confirmed; verify replication-rights events stop | Lab: exercise finished with no directory changes to revert |

## 8. Root cause

- `j.walker` used a weak seasonal password that was in the spray list. One attempt per account kept
  the spray under the per-account lockout threshold, and no MFA protects SMB logons.
- `svc_web` is a user service account with an SPN, a weak password and RC4 permitted, which makes
  Kerberoasting useful.
- `it_admin` has standing Domain Admin rights; that membership grants the replication permissions
  needed for DCSync. One set of privileged credentials therefore exposed the whole domain's
  credential material, including `krbtgt`.

## 9. Lessons learned and improvements

| Finding | Improvement | Owner |
|---------|-------------|-------|
| One password across 16 accounts bypassed per-account lockout and found a valid account | Ban common/seasonal passwords, require MFA for all interactive and network logons, prefer passwordless authentication, and alert on failures spread across many accounts | IT |
| Detection 11 flags the spray pattern but does not include `j.walker`'s successful 4624 | Add a correlation rule: spray pattern (`>=10` distinct accounts failing) plus a 4624/4768 success for one of those accounts from the same IP. Treat the success as high-priority escalation | SOC |
| Service account `svc_web` allows RC4 (`0x17`) and a single SPN request only reaches `high` severity | Use gMSA or 25+ character managed passwords, disable RC4 for service accounts, and add a follow-up rule on unusual 4769 volume per user. Consider raising severity when a user requests a ticket for a user service account | IT / SOC |
| Detection 12 only matches RC4 (`0x17`); if the KDC issues AES (`0x12`) it would not fire | Keep this rule for RC4 but add AES coverage using first-seen SPN requests or unusual 4769 volume per account. This run did return `0x17`, so the gap was not hit here | SOC |
| DCSync left no malicious process on dc01 for endpoint telemetry; the only signal was directory access auditing | Keep Directory Service Access auditing and the domain-root SACL on every DC, and forward Security logs off the DC immediately | SOC |
| Standing Domain Admin rights gave one account full replication access | Tier-0 separation, no day-to-day Domain Admin accounts, privileged access workstations, alert on 4662 replication rights from non-DC accounts, and double `krbtgt` reset during incidents | IT / SOC |
| Kali needed a `soclab.local` hosts entry and a clean netexec LDAP database before Kerberoasting worked | Updated `kali_prep.sh`, the AD attack guide preflight and the build notes | Lab |

## 10. Evidence

| Evidence | Location | Status |
|----------|----------|--------|
| Detection output 11 | [`docs/screenshots/11_t1110.003_password_spraying.png`](../docs/screenshots/11_t1110.003_password_spraying.png) | captured |
| Detection output 12 | [`docs/screenshots/12_t1558.003_kerberoasting.png`](../docs/screenshots/12_t1558.003_kerberoasting.png) | captured |
| Detection output 13 | [`docs/screenshots/13_t1003.006_dcsync.png`](../docs/screenshots/13_t1003.006_dcsync.png) | captured |
| Raw Security events | dc01 4625/4624/4768/4769/4662 in Splunk (queries in section 2) | in Splunk |
| Kerberoast TGS hash | `/tmp/kerberoast.txt` on Kali | not committed: crackable credential material |
| DCSync output | `/tmp/ad_dcsync.log` on Kali | not committed: contains `krbtgt` hash and keys |
| Kali command logs | `/tmp/ad_spray.log`, `/tmp/ad_kerb.log`, `/tmp/ad_dcsync.log` | not committed: contain lab password and credential material |
| Splunk searches | [`detections/splunk/extension-ad/`](../detections/splunk/extension-ad) | committed |
| Sigma rules | [`detections/sigma/extension-ad/`](../detections/sigma/extension-ad) | committed |

Screenshots are checked for passwords and credential material before they go in `docs/screenshots`
(see [build-notes.md](../docs/build-notes.md#privacy)).
