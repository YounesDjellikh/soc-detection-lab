# AD extension attacks (dc01)

The three Active Directory detections (`11`-`13`) are run from Kali against **dc01 (10.10.10.5)**,
domain `soclab.local`. Everything here is lab-only: the scripts and commands refuse or assume the
`10.10.10.0/24` network, and no real password is ever written in this repository.

What each test should produce in Splunk is in [docs/detection-tests.md](../docs/detection-tests.md#active-directory-detections-dc01);
this page is the command side.

## 0. Before you start

| Check | Command / action |
|-------|------------------|
| dc01 answers SMB | `nxc smb 10.10.10.5` |
| Kali resolves the domain | `getent hosts soclab.local` returns `10.10.10.5`. If not, add `10.10.10.5 soclab.local dc01.soclab.local DC01` to `/etc/hosts` (lab-only; Kerberoasting needs `SOCLAB.LOCAL:88`) |
| netexec database is fresh | If `nxc` prints `Schema mismatch detected`, move `~/.nxc/workspaces/default/smb.db` and `ldap.db` aside (or rerun `kali_prep.sh`) |
| dc01 is forwarding | `(index=wineventlog OR index=sysmon) host=dc01 earliest=-15m \| stats count by source` in Splunk |
| Domain is configured | `02_Configure-DC.ps1` has run: OU `Lab`, `j.walker`, `svc_web` (SPN `HTTP/web01.soclab.local`), `it_admin` in Domain Admins, DC audit policy and the domain-root SACL |
| Snapshot | Shut down, snapshot `clean-baseline`, start again (never take a live snapshot of splunk01) |

The three passwords are the SecureStrings you gave `02_Configure-DC.ps1` as `-SprayPassword`,
`-ServicePassword` and `-AdminPassword`. They are lab-only and are **not** in the repo. The commands
below use `<SprayPassword>`, `<ServicePassword>` and `<AdminPassword>` as placeholders.

Build the spray list. It is the same 17 sAMAccountNames that `02_Configure-DC.ps1` writes to
`C:\Windows\Temp\soclab_users.txt` on dc01 (`it_admin` is deliberately not in it):

```bash
cat > ~/ad_users.txt <<'EOF'
a.morgan
b.patel
c.nguyen
d.okafor
e.hughes
f.rossi
g.kowalski
h.ahmed
i.murphy
k.larsen
l.silva
m.cohen
n.osei
o.brennan
p.tanaka
j.walker
svc_web
EOF
wc -l ~/ad_users.txt     # 17
```

Run the tests in this order: spray, then Kerberoast, then DCSync. The spray proves `j.walker`'s
password, which the other two use.

---

## AD-1 Password spraying -> detection 11 (T1110.003)

One password against every account. This is the opposite pattern to brute force: many accounts, one
password each, so it stays under the per-account lockout threshold.

```bash
nxc smb 10.10.10.5 -u ~/ad_users.txt -p '<SprayPassword>' -d soclab.local --continue-on-success
```

`--continue-on-success` matters: `j.walker` has the sprayed password and is 16th in the list. Without
the flag netexec stops at the first success and the last accounts are never tried.

**Raw events expected on dc01**

- Security **4625**, `LogonType 3`, `IpAddress 10.10.10.30`, one per wrong account (16 of them,
  every account except `j.walker`).
- Security **4624** for `j.walker` from the same IP: the one valid account. A **4768** appears only if
  that logon used Kerberos (the optional kerbrute variant below).

**Expected detection hit** - [`11_t1110.003_password_spraying.spl`](../detections/splunk/extension-ad/11_t1110.003_password_spraying.spl)

One row: `src_ip = 10.10.10.30`, `distinct_accounts >= 10` (16 here: every account except `j.walker`),
`failures = 16`, inside one 15-minute `_time` bucket. The success is **not** part of detection 11:
escalate it separately, it means the password is real.

Check the raw events:

```spl
index=wineventlog host=dc01 EventCode IN (4625,4771,4624,4768) IpAddress="*10.10.10.30"
| stats count by EventCode TargetUserName
| sort - count
```

**If nothing fires**

- Fewer than 10 accounts were tried, or the whole run spans more than one 15-minute bucket.
- Credential Validation auditing is off on dc01: `auditpol /get /category:"Account Logon"`.
- The source IP is not what you think: the rule strips `::ffff:` from IPv6-mapped addresses, but a
  different Kali adapter would show a different address.

Optional Kerberos variant (exercises the **4771** half of the rule). `kerbrute` is not installed by
`kali_prep.sh`; install it first if you want this path:

```bash
# optional
kerbrute passwordspray -d soclab.local --dc 10.10.10.5 ~/ad_users.txt '<SprayPassword>'
```

Expected: **4771** with `Status 0x18` (pre-authentication failed) per account, and a **4768** for
`j.walker`. Detection 11 treats 4625 and 4771 the same way.

---

## AD-2 Kerberoasting -> detection 12 (T1558.003)

Ask the KDC for service tickets for the SPN-bearing account `svc_web` and request RC4, because RC4
tickets are much faster to crack offline.

```bash
nxc ldap 10.10.10.5 -u j.walker -p '<SprayPassword>' -d soclab.local --kerberoasting ~/kerberoast.txt
```

Equivalent with Impacket (already on Kali):

```bash
impacket-GetUserSPNs soclab.local/j.walker:'<SprayPassword>' \
  -dc-ip 10.10.10.5 -request -outputfile ~/kerberoast.txt
```

**Raw events expected on dc01**

- Security **4768** for `j.walker` (TGT) just before.
- Security **4769**, `ServiceName = svc_web`, `TicketEncryptionType = 0x17` (RC4-HMAC),
  `Status = 0x0`, `IpAddress` like `::ffff:10.10.10.30`. Normal lab traffic uses `0x12` (AES256).

**Expected detection hit** - [`12_t1558.003_kerberoasting.spl`](../detections/splunk/extension-ad/12_t1558.003_kerberoasting.spl)

One row for `TargetUserName = j.walker` with `services` containing `svc_web`, `src_ip = 10.10.10.30`,
`spns_requested = 1` (severity `high`; two or more SPNs from one account is `critical`).

Check the raw events:

```spl
index=wineventlog host=dc01 EventCode=4769
| stats count by ServiceName TicketEncryptionType TargetUserName
| sort - count
```

**If nothing fires**

- Look at `TicketEncryptionType` on the 4769. If it is `0x12`, the KDC issued AES despite the RC4
  request (newer Windows builds move away from RC4) and this rule cannot match. That is a real
  coverage gap, not a broken test: the follow-up is a rule on unusual 4769 volume per user, which is
  already noted in [detection-tests.md](../docs/detection-tests.md#ad-2-kerberoasting---detection-12-t1558003).
- `svc_web` has no SPN: `setspn -L svc_web` on dc01 (the setup script adds
  `HTTP/web01.soclab.local`).
- Kerberos Service Ticket Operations auditing is off on dc01.
- `getent hosts soclab.local` does not return `10.10.10.5`: the KDC name cannot be resolved, so no
  4769 is generated. Add the hosts entry from the preflight table.

Optional offline crack (proves the ticket is crackable; not needed for the detection):

```bash
hashcat -m 13100 ~/kerberoast.txt /usr/share/wordlists/rockyou.txt
```

---

## AD-3 DCSync -> detection 13 (T1003.006)

Use the stolen Domain Admin account `it_admin` to ask dc01 to replicate directory changes, which
releases password hashes without touching LSASS on the DC.

```bash
impacket-secretsdump soclab.local/it_admin:'<AdminPassword>'@10.10.10.5 -just-dc-user krbtgt
```

Equivalent with netexec:

```bash
nxc smb 10.10.10.5 -u it_admin -p '<AdminPassword>' -d soclab.local --ntds
```

**Raw events expected on dc01**

- Security **4624**, `LogonType 3`, `TargetUserName = it_admin`, `IpAddress 10.10.10.30`, just before.
- Security **4662** for `it_admin` with `ObjectType = domainDNS` and `Properties` containing
  `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` (DS-Replication-Get-Changes) and
  `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` (DS-Replication-Get-Changes-All). One or more events per
  replicated object; `-just-dc-user krbtgt` still uses the replication interface.

**Expected detection hit** - [`13_t1003.006_dcsync.spl`](../detections/splunk/extension-ad/13_t1003.006_dcsync.spl)

One row: `SubjectUserName = it_admin`, `SubjectDomainName = SOCLAB`, `count` of 4662 events. Computer
accounts ending in `$` are filtered, so DC-to-DC replication does not appear. dc01 is the only DC in
this lab, so there is no legitimate replication to exclude at all.

Check the raw events:

```spl
index=wineventlog host=dc01 EventCode=4662 Properties="*1131f6a*"
| stats count by SubjectUserName SubjectDomainName
```

**If nothing fires**

- The domain-root SACL is missing. Re-run `setup/dc01/02_Configure-DC.ps1`; it re-applies the audit
  rules for the three replication GUIDs (users are skipped when they already exist).
- Directory Service Access auditing is off: `auditpol /get /subcategory:"Directory Service Access"`.
- You used a local account instead of `it_admin`, or `it_admin` is not in Domain Admins.

**Triage if this fires for real:** treat it as full domain compromise. Every domain password,
including `krbtgt`, must be considered stolen; reset `krbtgt` twice and rebuild the tier-0 boundary.

---

## Detection map

| Test | ATT&CK | Kali command | Detection | Key evidence |
|------|--------|--------------|-----------|--------------|
| AD-1 spray | T1110.003 | `nxc smb 10.10.10.5 -u ~/ad_users.txt -p '<SprayPassword>' -d soclab.local --continue-on-success` | [11](../detections/splunk/extension-ad/11_t1110.003_password_spraying.spl) | 4625 x16 + 4624 for `j.walker` from 10.10.10.30 |
| AD-2 Kerberoast | T1558.003 | `nxc ldap 10.10.10.5 -u j.walker -p '<SprayPassword>' -d soclab.local --kerberoasting ~/kerberoast.txt` | [12](../detections/splunk/extension-ad/12_t1558.003_kerberoasting.spl) | 4769 `svc_web` `0x17` |
| AD-3 DCSync | T1003.006 | `impacket-secretsdump soclab.local/it_admin:'<AdminPassword>'@10.10.10.5 -just-dc-user krbtgt` | [13](../detections/splunk/extension-ad/13_t1003.006_dcsync.spl) | 4662 `it_admin` + replication GUIDs |

## After testing

1. Screenshot the detection output for each test and save it as
   `docs/screenshots/NN_<technique>_<what>.png` (for example `11_t1110.003_password_spraying.png`).
2. Record the UTC start/end of each command, the Splunk time of the first hit and the account used.
3. Write the findings in a `reports/incident-00N.md`, checking screenshots for real hostnames and
   passwords first.
4. Restore `clean-baseline` when done. Spraying does not change dc01, but DCSync and Kerberoasting
   leave tickets and 4662/4769 volume that make the next test harder to read.
