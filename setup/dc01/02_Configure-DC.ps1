<#
.SYNOPSIS
  Prepares dc01 for the AD detections: audit policy, DCSync SACL, lab users and a Kerberoastable SPN.
.DESCRIPTION
  Run elevated on dc01 after 01_Promote-DC.ps1 and the restart. Inside the lab VM only.
  Creates in OU=Lab:
    - 15 ordinary users with random passwords, plus one (j.walker) whose password is the spray
      password, so password spraying finds one valid account
    - svc_web, a service account with SPN HTTP/web01.soclab.local and a weak password (Kerberoasting)
    - it_admin, a Domain Admin used to simulate a stolen admin account running DCSync
  Passwords are SecureString parameters (prompted for when not given): lab-only values, never real
  ones, never committed. From a script: -SprayPassword (Read-Host -AsSecureString).
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [SecureString] $SprayPassword,
    [Parameter(Mandatory)] [SecureString] $ServicePassword,
    [Parameter(Mandatory)] [SecureString] $AdminPassword
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

# --- Audit policy on top of the win11-victim one (run setup\win11-victim\01_Set-AuditPolicy.ps1 first)
$dcSubcategories = @(
    @('Kerberos Authentication Service',     '{0CCE9242-69AE-11D9-BED3-505054503030}'),  # 4768, 4771
    @('Kerberos Service Ticket Operations',  '{0CCE9240-69AE-11D9-BED3-505054503030}'),  # 4769
    @('Directory Service Access',            '{0CCE923B-69AE-11D9-BED3-505054503030}'),  # 4662
    @('Directory Service Changes',           '{0CCE923C-69AE-11D9-BED3-505054503030}')   # 5136
)
foreach ($s in $dcSubcategories) {
    & auditpol.exe /set /subcategory:"$($s[1])" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $($s[0])" }
    Write-Host "  audit $($s[0])"
}

# --- SACL on the domain root: audit use of the replication extended rights (DCSync -> 4662)
$domainDn = (Get-ADDomain).DistinguishedName
$everyone = New-Object System.Security.Principal.SecurityIdentifier 'S-1-1-0'
$replicationRights = @{
    'DS-Replication-Get-Changes'                     = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
    'DS-Replication-Get-Changes-All'                 = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    'DS-Replication-Get-Changes-In-Filtered-Set'     = '89e95b76-444d-4c62-991a-0facbeda640c'
}
$acl = Get-Acl -Path "AD:$domainDn" -Audit
foreach ($r in $replicationRights.GetEnumerator()) {
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
        $everyone, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AuditFlags]::Success, [guid]$r.Value)
    $acl.AddAuditRule($rule)
    Write-Host "  SACL: audit $($r.Key)"
}
Set-Acl -Path "AD:$domainDn" -AclObject $acl

# --- Lab users
$ou = "OU=Lab,$domainDn"
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'Lab'")) {
    New-ADOrganizationalUnit -Name Lab -Path $domainDn -ProtectedFromAccidentalDeletion $false
}
function New-LabUser([string]$Sam, [string]$Name, [SecureString]$Password, [string]$Description) {
    if (Get-ADUser -Filter "SamAccountName -eq '$Sam'") { Write-Host "  exists: $Sam"; return }
    New-ADUser -SamAccountName $Sam -Name $Name -UserPrincipalName "$Sam@$((Get-ADDomain).DNSRoot)" `
        -Path $ou -Description $Description -Enabled $true -PasswordNeverExpires $true `
        -AccountPassword $Password
    Write-Host "  user: $Sam"
}
function New-RandomPassword {
    # Built straight into a SecureString; nobody needs these passwords
    $s = New-Object System.Security.SecureString
    foreach ($ch in ('Rnd-' + -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 16 | ForEach-Object { [char]$_ }) + '!').ToCharArray()) { $s.AppendChar($ch) }
    $s.MakeReadOnly()
    $s
}

$names = 'a.morgan','b.patel','c.nguyen','d.okafor','e.hughes','f.rossi','g.kowalski','h.ahmed',
         'i.murphy','k.larsen','l.silva','m.cohen','n.osei','o.brennan','p.tanaka'
foreach ($n in $names) { New-LabUser $n $n (New-RandomPassword) 'Lab user' }
New-LabUser 'j.walker' 'j.walker' $SprayPassword 'Lab user with the seasonal password (spray target)'
New-LabUser 'svc_web' 'svc_web' $ServicePassword 'Web app service account (Kerberoasting target)'
Set-ADUser svc_web -ServicePrincipalNames @{ Add = 'HTTP/web01.soclab.local' }
New-LabUser 'it_admin' 'it_admin' $AdminPassword 'IT admin (simulated stolen account for DCSync)'
Add-ADGroupMember 'Domain Admins' -Members it_admin

# Users list for spraying from Kali (sAMAccountNames only)
$names + 'j.walker','svc_web' | Set-Content -Path C:\Windows\Temp\soclab_users.txt -Encoding ascii

Write-Host '[+] dc01 configured. Current DC audit settings:' -ForegroundColor Green
& auditpol.exe /get /subcategory:"{0CCE9242-69AE-11D9-BED3-505054503030},{0CCE9240-69AE-11D9-BED3-505054503030},{0CCE923B-69AE-11D9-BED3-505054503030}"
