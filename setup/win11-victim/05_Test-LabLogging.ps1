<#
.SYNOPSIS
  Checks that every log source the detections need is on and reaching Splunk.
#>
[CmdletBinding()]
param([string] $IndexerAddress = '10.10.10.10:9997')

function Check($name, [scriptblock]$test) {
    try { $ok = & $test } catch { $ok = $false }
    if ($ok) { Write-Host "  OK    $name" -ForegroundColor Green } else { Write-Host "  FAIL  $name" -ForegroundColor Red }
}
$ip, $port = $IndexerAddress.Split(':')

Write-Host 'win11-victim logging checks'
Check 'Sysmon64 service running'        { (Get-Service Sysmon64).Status -eq 'Running' }
Check 'SplunkForwarder service running' { (Get-Service SplunkForwarder).Status -eq 'Running' }
Check "Can reach $IndexerAddress"       { (Test-NetConnection $ip -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded }
Check 'Audit: Logon success+failure'    { (auditpol /get /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}') -match 'Success and Failure' }
Check 'Audit: Other Object Access (4698)' { (auditpol /get /subcategory:'{0CCE9227-69AE-11D9-BED3-505054503030}') -match 'Success' }
Check 'Audit: Process Creation'         { (auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}') -match 'Success' }
Check 'Script block logging on'         { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging').EnableScriptBlockLogging -eq 1 }
Check 'Sysmon logs events'              { [bool](Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1) }
Check 'Sysmon LSASS access rule loaded' { (& "C:\Windows\Sysmon64.exe" -c 2>$null | Out-String) -match 'lsass' }

# Generate a harmless marker event to search for in Splunk
$marker = "soclab-pipeline-test-$(Get-Date -Format yyyyMMddHHmmss)"
& cmd.exe /c "echo $marker > nul"
Write-Host "`nMarker process run. In Splunk, within a minute, search:"
Write-Host "  index=sysmon EventCode=1 CommandLine=`"*$marker*`"" -ForegroundColor Cyan
