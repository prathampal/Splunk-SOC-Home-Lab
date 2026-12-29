<#
.SYNOPSIS
    Fills the domain with the made-up company from the practice site: people, groups, service accounts and servers.
.DESCRIPTION
    Safe to run again. It skips anything that already exists. Nothing is weak yet, apart from svc_mfp,
    the documented exception for old printers.
#>
#Requires -RunAsAdministrator
. "$PSScriptRoot\Lab.ps1"
Assert-LabDomainController
$root = (Get-ADDomain).DistinguishedName
$company = "OU=Kestrel,$root"

function New-Unit([string] $Name, [string] $Path) {
    if (-not (Get-ADOrganizationalUnit -LDAPFilter "(ou=$Name)" -SearchBase $Path -SearchScope OneLevel)) { New-ADOrganizationalUnit -Name $Name -Path $Path }
}
function New-Account([string] $Name, [string] $Unit, [securestring] $Password, [string] $Description) {
    if (-not (Get-ADUser -LDAPFilter "(sAMAccountName=$Name)")) {
        New-ADUser -Name $Name -SamAccountName $Name -UserPrincipalName "$Name@$LabDomain" -Path "OU=$Unit,$company" -Description $Description -AccountPassword $Password -Enabled $true
    }
}

New-Unit 'Kestrel' $root
'Staff', 'Service Accounts', 'Servers', 'Workstations', 'Groups' | ForEach-Object { New-Unit $_ $company }

$password = Read-Host 'Choose one password for all the staff accounts' -AsSecureString
$staff = 'm.osei', 'j.kim', 'l.varga', 't.nowak', 'a.silva', 'r.banerjee', 'h.mori', 'n.patel', 'c.dubois', 'e.lindqvist', 'f.moreau', 'g.okafor',
    'i.petrov', 'k.tanaka', 'o.haddad', 'p.costa', 's.meyer', 'u.demir', 'v.rossi', 'w.zhang', 'y.cohen', 'b.nguyen'
$staff | ForEach-Object { New-Account $_ 'Staff' $password 'Made-up employee' }

# Service accounts start with random passwords that nobody knows
$services = @{
    svc_sql = 'MSSQLSvc/sql01.ad.kestrel.test:1433'; svc_web = 'HTTP/intranet.ad.kestrel.test'; svc_reports = 'HTTP/reports.ad.kestrel.test'
    svc_archive = 'HTTP/archive.ad.kestrel.test'; svc_backup = 'backup/bkp01.ad.kestrel.test'; svc_print = 'HTTP/print.ad.kestrel.test'
}
foreach ($name in $services.Keys) {
    New-Account $name 'Service Accounts' (New-RandomPassword) 'Service account'
    Set-ADUser $name -ServicePrincipalNames @{ Replace = $services[$name] }
}
New-Account 'svc_mfp' 'Service Accounts' (New-RandomPassword) 'Scan to folder. Pre-authentication is off for old printers'
Set-ADAccountControl 'svc_mfp' -DoesNotRequirePreAuth $true

foreach ($name in 'Server Admins', 'Helpdesk') {
    if (-not (Get-ADGroup -LDAPFilter "(sAMAccountName=$name)")) { New-ADGroup -Name $name -SamAccountName $name -GroupScope Global -Path "OU=Groups,$company" }
}
Add-ADGroupMember 'Server Admins' 'r.banerjee'
Add-ADGroupMember 'Helpdesk' 'h.mori', 'svc_archive'

foreach ($name in 'FS01', 'SQL01') {
    if (-not (Get-ADComputer -LDAPFilter "(cn=$name)")) { New-ADComputer -Name $name -Path "OU=Servers,$company" -Description 'Directory entry only. No machine behind it' }
}
Write-Host "Done: $($staff.Count) staff, $($services.Count + 1) service accounts, 2 groups, 2 servers."
