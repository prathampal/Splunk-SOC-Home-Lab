<#
.SYNOPSIS
    Turns a fresh Windows Server VM into DC01, the first domain controller of ad.kestrel.test.
.DESCRIPTION
    Run it twice in the same VM. The first run sets the name and address, then restarts.
    The second run creates the domain, then restarts again.
.EXAMPLE
    .\01-New-Domain.ps1 -InterfaceAlias 'Ethernet'
#>
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)] [string] $InterfaceAlias,
    [string] $IPAddress = '192.168.56.10',
    [int] $PrefixLength = 24
)
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($computer.PartOfDomain) { throw "This computer is already in the domain '$($computer.Domain)'. Use a fresh VM." }

if (-not (Get-NetIPAddress -InterfaceAlias $InterfaceAlias -IPAddress $IPAddress -ErrorAction SilentlyContinue)) {
    Set-NetIPInterface -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -Dhcp Disabled
    Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    New-NetIPAddress -InterfaceAlias $InterfaceAlias -IPAddress $IPAddress -PrefixLength $PrefixLength | Out-Null
    Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ServerAddresses 127.0.0.1
}
if ($env:COMPUTERNAME -ne 'DC01') {
    Rename-Computer -NewName 'DC01' -Force
    Write-Host 'Restarting. Sign in again and run this script once more.'
    Restart-Computer -Force
    return
}

Install-WindowsFeature AD-Domain-Services, GPMC -IncludeManagementTools | Out-Null
$recovery = Read-Host 'Choose a recovery password for this domain controller' -AsSecureString
Install-ADDSForest -DomainName 'ad.kestrel.test' -DomainNetbiosName 'KESTREL' -InstallDns -SafeModeAdministratorPassword $recovery -Force
