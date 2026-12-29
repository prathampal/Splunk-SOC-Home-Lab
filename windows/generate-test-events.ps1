# Creates harmless events that should set off three detections. Run it only in your lab VM, as administrator.
#Requires -RunAsAdministrator

# Repeated failed logons for one Windows account: an account that does not exist
1..18 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:lab-no-such-user "wrong-$_" 2>$null | Out-Null }

# PowerShell started with an encoded command: it only prints the date
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Get-Date'))
powershell.exe -NoProfile -EncodedCommand $encoded

# Scheduled task running from a user folder: created, then removed straight away
schtasks.exe /create /tn "SOC Lab Test" /tr "$env:TEMP\soc-lab-test.exe" /sc once /st 23:59 /f
schtasks.exe /delete /tn "SOC Lab Test" /f

Write-Host 'Done. Alerts should appear in Splunk within about five minutes.'
