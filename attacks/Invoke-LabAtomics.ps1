<#
.SYNOPSIS
  Runs the Atomic Red Team tests used by this lab and logs start/end times to a CSV,
  so each detection can be matched to the exact attack window in Splunk.
.DESCRIPTION
  Run elevated INSIDE win11-victim, from a snapshot. Restore 'clean-baseline' afterwards.
.EXAMPLE
  .\Invoke-LabAtomics.ps1                      # all techniques 2-10
  .\Invoke-LabAtomics.ps1 -Only T1059.001      # one technique
  .\Invoke-LabAtomics.ps1 -Cleanup             # run the cleanup commands only
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string[]] $Only,
    [switch] $Cleanup,
    [string] $LogCsv = "C:\AtomicRedTeam\soclab-runs.csv"
)
$ErrorActionPreference = 'Continue'
Import-Module 'C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1' -Force

# Technique -> Atomic test name (names are stable, test numbers are not)
$plan = [ordered]@{
    'T1136.001' = 'Create a new Windows admin user'
    'T1059.001' = 'PowerShell Command Execution'
    'T1053.005' = 'Scheduled task Local'
    'T1547.001' = 'Reg Key Run'
    'T1543.003' = 'Service Installation CMD'
    'T1003.001' = 'Dump LSASS.exe Memory using comsvcs.dll'
    'T1105'     = 'certutil download (urlcache)'
    'T1087.001' = 'Enumerate all accounts on Windows (Local)'
    'T1082'     = 'System Information Discovery'
    'T1685.005' = 'Clear Logs'        # last: it wipes local logs
}
# Extra input arguments per technique
$inputArgs = @{
    'T1685.005' = @{ log_name = 'Security' }   # default is System (104); Security gives 1102
}

foreach ($t in $plan.Keys) {
    if ($Only -and $t -notin $Only) { continue }
    $name = $plan[$t]
    if ($Cleanup) {
        Invoke-AtomicTest $t -TestNames $name -Cleanup
        continue
    }
    Write-Host "`n=== $t : $name ===" -ForegroundColor Cyan
    Invoke-AtomicTest $t -TestNames $name -GetPrereqs | Out-Null
    $start = (Get-Date).ToUniversalTime()
    if ($inputArgs.Contains($t)) { Invoke-AtomicTest $t -TestNames $name -InputArgs $inputArgs[$t] }
    else { Invoke-AtomicTest $t -TestNames $name }
    $end = (Get-Date).ToUniversalTime()
    [pscustomobject]@{
        technique = $t; test = $name; host = $env:COMPUTERNAME
        start_utc = $start.ToString('s') + 'Z'; end_utc = $end.ToString('s') + 'Z'
    } | Export-Csv -Path $LogCsv -Append -NoTypeInformation
    Start-Sleep -Seconds 20   # space out techniques so they are easy to tell apart in Splunk
}
Write-Host "`nRun log: $LogCsv" -ForegroundColor Green
