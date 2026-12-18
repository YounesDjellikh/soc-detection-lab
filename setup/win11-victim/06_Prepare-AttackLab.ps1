<#
.SYNOPSIS
  Prepares win11-victim for the attack exercises. Run elevated INSIDE win11-victim only.
.DESCRIPTION
  1. Creates the low-privilege test account 'labuser' (password typed by you, not stored)
     that Kali brute-forces in technique 1.
  2. Opens SMB (445) and RDP (3389) only to the soclab subnet.
  3. Installs Invoke-AtomicRedTeam and the atomics folder in C:\AtomicRedTeam.
  4. Optional -DisableDefenderRealtime: turns off Defender real-time protection IN THIS VM
     so LSASS dumping and certutil downloads are not blocked. Never run this on the laptop.
  Take the 'clean-baseline' snapshot after this script.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string] $LabUser = 'labuser',
    [string] $LabSubnet = '10.10.10.0/24',
    [switch] $DisableDefenderRealtime
)
$ErrorActionPreference = 'Stop'

# Safety: refuse to run outside the lab network
$labIp = Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like '10.10.10.*'
if (-not $labIp) { throw 'No 10.10.10.x address found. This script only runs on the soclab network.' }

# 1. test account ---------------------------------------------------------------------
if (-not (Get-LocalUser -Name $LabUser -ErrorAction SilentlyContinue)) {
    $pw = Read-Host "Password for '$LabUser' (lab-only, must be in setup/kali/wordlist.txt)" -AsSecureString
    New-LocalUser -Name $LabUser -Password $pw -PasswordNeverExpires -Description 'SOC lab brute force target' | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $LabUser
    Add-LocalGroupMember -Group 'Remote Desktop Users' -Member $LabUser
    Write-Host "[+] Created $LabUser"
}

# 2. SMB + RDP from the lab subnet only -----------------------------------------------
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
foreach ($r in @(@{n='soclab-SMB-in';p=445}, @{n='soclab-RDP-in';p=3389})) {
    if (-not (Get-NetFirewallRule -DisplayName $r.n -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $r.n -Direction Inbound -Protocol TCP -LocalPort $r.p `
            -RemoteAddress $LabSubnet -Action Allow -Profile Any | Out-Null
    }
}
Write-Host "[+] SMB and RDP allowed from $LabSubnet"

# 3. Atomic Red Team ------------------------------------------------------------------
Add-MpPreference -ExclusionPath 'C:\AtomicRedTeam'
if (-not (Test-Path 'C:\AtomicRedTeam\invoke-atomicredteam')) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-Expression (Invoke-WebRequest 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing).Content
    Install-AtomicRedTeam -getAtomics -Force
}
# Found on the first real run: the atomics download and the powershell-yaml dependency
# can fail silently, so check both and fix them.
$ProgressPreference = 'SilentlyContinue'
if (-not (Get-Module -ListAvailable powershell-yaml)) {
    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope AllUsers | Out-Null
    Set-PSRepository PSGallery -InstallationPolicy Trusted
    Install-Module powershell-yaml -Force -Scope AllUsers
}
if (-not (Test-Path 'C:\AtomicRedTeam\atomics\T1003.001')) {
    . ([scriptblock]::Create((Invoke-WebRequest 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicsfolder.ps1' -UseBasicParsing).Content))
    Install-AtomicsFolder -Force
}
Write-Host '[+] Atomic Red Team installed in C:\AtomicRedTeam'
Write-Host '    Load it in each new session with:'
Write-Host '    Import-Module C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1 -Force' -ForegroundColor Cyan

# 4. Defender (VM only) ---------------------------------------------------------------
if ($DisableDefenderRealtime) {
    Write-Warning 'Turn OFF Tamper Protection first: Windows Security > Virus & threat protection settings.'
    Set-MpPreference -DisableRealtimeMonitoring $true
    Write-Host '[+] Defender real-time protection disabled in win11-victim'
}
Write-Host "`nNext: shut down and take the VirtualBox snapshot 'clean-baseline'." -ForegroundColor Green
