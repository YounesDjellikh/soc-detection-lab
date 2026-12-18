<#
.SYNOPSIS
  Enables PowerShell script-block (4104) and module (4103) logging, plus transcription.
.DESCRIPTION
  Script-block logging records the de-obfuscated code PowerShell actually runs, which is
  how the encoded-command detection sees through -EncodedCommand. Run elevated in win11-victim.
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'

# Script block logging -> Microsoft-Windows-PowerShell/Operational 4104
New-Item -Path "$base\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "$base\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -Type DWord

# Module logging (all modules) -> 4103
New-Item -Path "$base\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path "$base\ModuleLogging" -Name EnableModuleLogging -Value 1 -Type DWord
Set-ItemProperty -Path "$base\ModuleLogging\ModuleNames" -Name '*' -Value '*' -Type String

# Transcription to a local folder (handy evidence for the incident report)
$transcripts = 'C:\PSTranscripts'
New-Item -Path $transcripts -ItemType Directory -Force | Out-Null
New-Item -Path "$base\Transcription" -Force | Out-Null
Set-ItemProperty -Path "$base\Transcription" -Name EnableTranscripting -Value 1 -Type DWord
Set-ItemProperty -Path "$base\Transcription" -Name EnableInvocationHeader -Value 1 -Type DWord
Set-ItemProperty -Path "$base\Transcription" -Name OutputDirectory -Value $transcripts -Type String

# Bigger PowerShell log
& wevtutil.exe sl 'Microsoft-Windows-PowerShell/Operational' /ms:209715200   # 200 MB

Write-Host '[+] PowerShell script block, module logging and transcription enabled.' -ForegroundColor Green
Write-Host '    Test: open a NEW PowerShell window, run  Write-Host soclab-test, then check event 4104.'
