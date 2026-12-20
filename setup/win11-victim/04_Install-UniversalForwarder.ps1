<#
.SYNOPSIS
  Installs the Splunk Universal Forwarder and the soclab_inputs app on win11-victim.
.DESCRIPTION
  - Sends to splunk01 (10.10.10.10:9997)
  - Runs as Local System so it can read the Security and Sysmon logs (lab trade-off,
    see docs/design-decisions.md)
  - Generates a random local admin password for the forwarder's own management port;
    nothing secret is written to this repo.
.EXAMPLE
  .\04_Install-UniversalForwarder.ps1 -MsiPath C:\Users\<you>\Downloads\splunkforwarder-x64-release.msi
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $MsiPath,
    [string] $IndexerAddress = '10.10.10.10:9997',
    # Inputs app to deploy; dc01 passes setup\dc01\soclab_inputs (same inputs, host = dc01)
    [string] $InputsApp
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $MsiPath)) { throw "MSI not found: $MsiPath" }
$ufHome = 'C:\Program Files\SplunkUniversalForwarder'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $InputsApp) { $InputsApp = Join-Path $here 'soclab_inputs' }
if (-not (Test-Path (Join-Path $InputsApp 'local\inputs.conf'))) { throw "Inputs app not found: $InputsApp" }

if (-not (Get-Service SplunkForwarder -ErrorAction SilentlyContinue)) {
    Write-Host "[*] Installing Universal Forwarder -> $IndexerAddress"
    $msiArgs = @(
        '/i', "`"$MsiPath`"",
        "RECEIVING_INDEXER=`"$IndexerAddress`"",
        'AGREETOLICENSE=Yes',
        'SPLUNKUSERNAME=admin',
        'GENRANDOMPASSWORD=1',
        'USE_LOCAL_SYSTEM=1',
        'LAUNCHSPLUNK=1',
        'SERVICESTARTTYPE=auto',
        '/quiet', '/norestart',
        '/l*v', "`"$env:TEMP\splunkuf_install.log`""
    )
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "msiexec exit code $($p.ExitCode), see $env:TEMP\splunkuf_install.log" }
} else {
    Write-Host '[*] Universal Forwarder already installed, only updating inputs'
}

# Deploy the inputs app
$appDst = Join-Path $ufHome 'etc\apps\soclab_inputs'
if (Test-Path $appDst) { Remove-Item $appDst -Recurse -Force }
Copy-Item -Path $InputsApp -Destination $appDst -Recurse
Write-Host "[+] Inputs app copied to $appDst"

# Make sure outputs point at splunk01 (in case the MSI property was skipped)
$outputs = Join-Path $ufHome 'etc\system\local\outputs.conf'
if (-not (Test-Path $outputs) -or -not (Select-String -Path $outputs -Pattern ([regex]::Escape($IndexerAddress)) -Quiet)) {
@"
[tcpout]
defaultGroup = soclab

[tcpout:soclab]
server = $IndexerAddress
"@ | Set-Content -Path $outputs -Encoding ASCII
    Write-Host "[+] outputs.conf written -> $IndexerAddress"
}

Restart-Service SplunkForwarder
Start-Sleep -Seconds 5
Get-Service SplunkForwarder | Format-Table Name, Status, StartType
Write-Host "[+] Forwarder running. In Splunk: index=wineventlog OR index=sysmon host=$($env:COMPUTERNAME.ToLower()) | stats count by source" -ForegroundColor Green
