<#
.SYNOPSIS
  Advanced audit policy for win11-victim (run elevated, inside the lab VM only).
.DESCRIPTION
  Enables the audit subcategories the detections rely on:
    4624/4625 logons, 4720/4732 account and group changes, 4688 process creation
    (with command line), 4698 scheduled tasks, 4697 service installs, 1102 log clears.
  Subcategory GUIDs are used so the script works on any display language.
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

# Make subcategory settings win over legacy category settings
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' `
    -PropertyType DWord -Value 1 -Force | Out-Null

# Name (for readability)            GUID                                     Success Failure
$subcategories = @(
    @('Credential Validation',        '{0CCE923F-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('Logon',                        '{0CCE9215-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('Logoff',                       '{0CCE9216-69AE-11D9-BED3-505054503030}', $true,  $false),
    @('Account Lockout',              '{0CCE9217-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('Special Logon',                '{0CCE921B-69AE-11D9-BED3-505054503030}', $true,  $false),
    @('Other Logon/Logoff Events',    '{0CCE921C-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('User Account Management',      '{0CCE9235-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('Security Group Management',    '{0CCE9237-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('Process Creation',             '{0CCE922B-69AE-11D9-BED3-505054503030}', $true,  $false),
    @('Other Object Access Events',   '{0CCE9227-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('Security System Extension',    '{0CCE9211-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('Audit Policy Change',          '{0CCE922F-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('Sensitive Privilege Use',      '{0CCE9228-69AE-11D9-BED3-505054503030}', $true,  $true),
    @('Security State Change',        '{0CCE9210-69AE-11D9-BED3-505054503030}', $true,  $true)
)

foreach ($s in $subcategories) {
    $succ = if ($s[2]) { 'enable' } else { 'disable' }
    $fail = if ($s[3]) { 'enable' } else { 'disable' }
    & auditpol.exe /set /subcategory:"$($s[1])" /success:$succ /failure:$fail | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $($s[0])" }
    Write-Host ("  audit {0,-30} success={1,-7} failure={2}" -f $s[0], $succ, $fail)
}

# Include the command line in 4688 process creation events
$audit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $audit -Force | Out-Null
New-ItemProperty -Path $audit -Name 'ProcessCreationIncludeCmdLine_Enabled' -PropertyType DWord -Value 1 -Force | Out-Null

# Bigger logs so nothing rolls over between forwarder reads
& wevtutil.exe sl Security /ms:524288000          # 500 MB
& wevtutil.exe sl System /ms:104857600            # 100 MB

Write-Host "[+] Advanced audit policy applied. Current state:" -ForegroundColor Green
& auditpol.exe /get /category:* | Select-String -Pattern 'Success|Failure'
