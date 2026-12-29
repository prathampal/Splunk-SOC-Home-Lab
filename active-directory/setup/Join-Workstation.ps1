<#
.SYNOPSIS
    Joins a Windows 10 or 11 VM to the lab domain as OPS-WS04, then restarts it.
.EXAMPLE
    .\Join-Workstation.ps1 -InterfaceAlias 'Ethernet'
#>
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)] [string] $InterfaceAlias,
    [string] $DomainController = '192.168.56.10',
    [string] $NewName = 'OPS-WS04'
)
$ErrorActionPreference = 'Stop'
Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ServerAddresses $DomainController
$credential = Get-Credential -UserName 'KESTREL\Administrator' -Message 'Password for the lab domain administrator'
$unit = 'OU=Workstations,OU=Kestrel,DC=ad,DC=kestrel,DC=test'
if ($env:COMPUTERNAME -eq $NewName) { Add-Computer -DomainName 'ad.kestrel.test' -OUPath $unit -Credential $credential -Restart }
else { Add-Computer -DomainName 'ad.kestrel.test' -OUPath $unit -NewName $NewName -Credential $credential -Restart }
