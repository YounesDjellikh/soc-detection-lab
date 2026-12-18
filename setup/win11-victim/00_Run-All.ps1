<#
.SYNOPSIS
  Runs every win11-victim setup step in order.
.DESCRIPTION
  Run in an elevated PowerShell on win11-victim ONLY (never on the host laptop):
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\00_Run-All.ps1 -ForwarderMsi C:\Users\<you>\Downloads\splunkforwarder-x64.msi
.PARAMETER ForwarderMsi
  Path to the Splunk Universal Forwarder .msi (Windows 64-bit).
.PARAMETER IndexerAddress
  Splunk receiver, default 10.10.10.10:9997.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ForwarderMsi,
    [string] $IndexerAddress = '10.10.10.10:9997'
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

& "$here\01_Set-AuditPolicy.ps1"
& "$here\02_Enable-PowerShellLogging.ps1"
& "$here\03_Install-Sysmon.ps1"
& "$here\04_Install-UniversalForwarder.ps1" -MsiPath $ForwarderMsi -IndexerAddress $IndexerAddress
& "$here\05_Test-LabLogging.ps1" -IndexerAddress $IndexerAddress

Write-Host "`nAll steps done. Check Splunk, then take the VirtualBox snapshot 'clean-baseline'." -ForegroundColor Green
