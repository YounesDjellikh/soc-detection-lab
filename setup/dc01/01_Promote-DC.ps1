<#
.SYNOPSIS
  Turns a fresh Windows Server 2022 evaluation VM into dc01, the domain controller of soclab.local.
.DESCRIPTION
  Run elevated, inside the dc01 VM only. Sets the static IP 10.10.10.5, installs AD DS and DNS,
  and creates the new forest soclab.local. The server restarts at the end.
  The DSRM (directory restore) password is asked for, or passed as a SecureString; it is never stored.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [SecureString] $SafeModePassword = (Read-Host -AsSecureString 'DSRM password (lab only)'),
    [string] $DomainName = 'soclab.local',
    [string] $NetbiosName = 'SOCLAB',
    [string] $IpAddress = '10.10.10.5',
    [string] $Gateway = '10.10.10.1'
)
$ErrorActionPreference = 'Stop'

$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
# The NAT network's DHCP can hand out the same address, so check that it is static, not just present
if (-not (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Where-Object { $_.IPAddress -eq $IpAddress -and $_.PrefixOrigin -eq 'Manual' })) {
    Write-Host "[*] Static IP $IpAddress on $($nic.Name)"
    Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
    Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    Remove-NetRoute -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IpAddress -PrefixLength 24 -DefaultGateway $Gateway | Out-Null
}
# The DC is its own DNS server; the NAT network's DNS is the forwarder for internet names
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 127.0.0.1, $Gateway

Write-Host '[*] Installing AD DS and DNS'
Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null

Write-Host "[*] Creating forest $DomainName (the server restarts when done)"
Import-Module ADDSDeployment
Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $NetbiosName `
    -SafeModeAdministratorPassword $SafeModePassword -InstallDns -Force -NoRebootOnCompletion:$false
