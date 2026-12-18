<#
.SYNOPSIS
  Installs (or updates) Sysmon with the SwiftOnSecurity community config plus an LSASS
  ProcessAccess rule. Run elevated inside win11-victim.
.DESCRIPTION
  The SwiftOnSecurity config leaves ProcessAccess (event 10) empty because it can be noisy.
  Detection 07 needs to see handles opened to lsass.exe, so this script inserts one
  include rule: TargetImage ends with \lsass.exe.
  Downloads come from Microsoft (Sysmon) and GitHub (config); the Sysmon binary's
  Authenticode signature is checked before it runs.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string] $WorkDir   = 'C:\Tools\Sysmon',
    [string] $SysmonUrl = 'https://download.sysinternals.com/files/Sysmon.zip',
    [string] $ConfigUrl = 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml'
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

Write-Host '[*] Downloading Sysmon and the community config'
Invoke-WebRequest -Uri $SysmonUrl -OutFile "$WorkDir\Sysmon.zip" -UseBasicParsing
Expand-Archive -Path "$WorkDir\Sysmon.zip" -DestinationPath $WorkDir -Force
Invoke-WebRequest -Uri $ConfigUrl -OutFile "$WorkDir\sysmonconfig-export.xml" -UseBasicParsing

$exe = Join-Path $WorkDir 'Sysmon64.exe'
$sig = Get-AuthenticodeSignature $exe
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw "Sysmon64.exe signature check failed: $($sig.Status) $($sig.SignerCertificate.Subject)"
}
Write-Host "[+] Sysmon64.exe signed by Microsoft. SHA256 $((Get-FileHash $exe).Hash)"

# --- add the LSASS ProcessAccess rule -------------------------------------------------
[xml]$cfg = Get-Content "$WorkDir\sysmonconfig-export.xml" -Raw
$pa = $cfg.SelectSingleNode('//EventFiltering/RuleGroup/ProcessAccess[@onmatch="include"]')
if (-not $pa) { throw 'ProcessAccess include section not found in config' }
if (-not ($pa.SelectSingleNode('TargetImage[. = "lsass.exe" or contains(., "lsass.exe")]'))) {
    $rule = $cfg.CreateElement('TargetImage')
    $rule.SetAttribute('name', 'technique_id=T1003.001,technique_name=LSASS Memory')
    $rule.SetAttribute('condition', 'end with')
    $rule.InnerText = '\lsass.exe'
    [void]$pa.AppendChild($rule)
}
$final = Join-Path $WorkDir 'sysmonconfig-soclab.xml'
$cfg.Save($final)
Write-Host "[+] Config written to $final (SwiftOnSecurity + LSASS access rule)"

# --- install or update -----------------------------------------------------------------
# Sysmon prints its banner on stderr. Under $ErrorActionPreference = 'Stop' Windows PowerShell 5.1
# turns that into a terminating error when output is redirected, so judge it by exit code only.
$ErrorActionPreference = 'Continue'
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
    Write-Host '[*] Sysmon already installed, updating config'
    & $exe -c $final 2>&1 | ForEach-Object { "$_" }
} else {
    Write-Host '[*] Installing Sysmon'
    & $exe -accepteula -i $final 2>&1 | ForEach-Object { "$_" }
}
$sysmonExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($sysmonExit -ne 0) { throw "Sysmon returned exit code $sysmonExit" }

& wevtutil.exe sl 'Microsoft-Windows-Sysmon/Operational' /ms:1073741824   # 1 GB
Get-Service Sysmon64 | Format-Table Name, Status, StartType
Write-Host '[+] Sysmon running. Check: Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5' -ForegroundColor Green
