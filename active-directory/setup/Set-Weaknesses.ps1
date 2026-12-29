<#
.SYNOPSIS
    Adds, checks or fixes the eight weaknesses on the practice site's attack map.
.EXAMPLE
    .\Set-Weaknesses.ps1 -Action Add
.EXAMPLE
    .\Set-Weaknesses.ps1 -Action Check
.EXAMPLE
    .\Set-Weaknesses.ps1 -Action Fix -Id no-preauth, machine-quota
#>
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)] [ValidateSet('Add', 'Check', 'Fix')] [string] $Action,
    [string[]] $Id
)
. "$PSScriptRoot\Lab.ps1"
Assert-LabDomainController
Import-Module GroupPolicy

$root = (Get-ADDomain).DistinguishedName
$weakPassword = 'Summer2026!'
$resetPassword = [guid] '00299570-246d-11d0-a768-00aa006e0529'
$quota = 'ms-DS-MachineAccountQuota'

function New-Rule([string] $Account, [string] $Right, [guid] $Type = [guid]::Empty) {
    $sid = (Get-ADObject -LDAPFilter "(sAMAccountName=$Account)" -Properties objectSid).objectSid
    New-Object DirectoryServices.ActiveDirectoryAccessRule($sid, [DirectoryServices.ActiveDirectoryRights] $Right, [Security.AccessControl.AccessControlType]::Allow, $Type)
}
function Add-Permission([string] $Dn, $Rule) { $acl = Get-Acl "AD:\$Dn"; $acl.AddAccessRule($Rule); Set-Acl "AD:\$Dn" $acl }
function Remove-Permission([string] $Dn, $Rule) { $acl = Get-Acl "AD:\$Dn"; $acl.RemoveAccessRule($Rule) | Out-Null; Set-Acl "AD:\$Dn" $acl }
function Test-Permission([string] $Dn, $Rule) {
    $rules = (Get-Acl "AD:\$Dn").GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])
    [bool] ($rules | Where-Object {
        $_.IdentityReference -eq $Rule.IdentityReference -and $_.AccessControlType -eq 'Allow' -and $_.ObjectType -eq $Rule.ObjectType -and
        ($_.ActiveDirectoryRights -band $Rule.ActiveDirectoryRights) -eq $Rule.ActiveDirectoryRights
    })
}
function Test-Password([string] $Account, [string] $Password) {
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $context = New-Object DirectoryServices.AccountManagement.PrincipalContext([DirectoryServices.AccountManagement.ContextType]::Domain, $LabDomain)
    try { $context.ValidateCredentials($Account, $Password) } finally { $context.Dispose() }
}

$fs01 = (Get-ADComputer 'FS01').DistinguishedName
$banerjee = (Get-ADUser 'r.banerjee').DistinguishedName
$serverAdmins = (Get-ADGroup 'Server Admins').DistinguishedName

$weaknesses = [ordered]@{
    # RC4 has to be allowed by name: domain controllers updated since 2026 refuse it otherwise
    'service-password' = @{
        Title = 'svc_sql has a weak password'
        Add   = { Set-ADAccountPassword 'svc_sql' -Reset -NewPassword (ConvertTo-SecureString $weakPassword -AsPlainText -Force); Set-ADUser 'svc_sql' -KerberosEncryptionType RC4, AES128, AES256 }
        Check = { Test-Password 'svc_sql' $weakPassword }
        Fix   = { Set-ADAccountPassword 'svc_sql' -Reset -NewPassword (New-RandomPassword); Set-ADUser 'svc_sql' -KerberosEncryptionType AES128, AES256 }
    }
    'no-preauth' = @{
        Title = 'svc_archive does not need pre-authentication'
        Add   = { Set-ADAccountControl 'svc_archive' -DoesNotRequirePreAuth $true }
        Check = { (Get-ADUser 'svc_archive' -Properties DoesNotRequirePreAuth).DoesNotRequirePreAuth }
        Fix   = { Set-ADAccountControl 'svc_archive' -DoesNotRequirePreAuth $false }
    }
    'machine-quota' = @{
        Title = 'Any user can add ten computers'
        Add   = { Set-ADObject $root -Replace @{ $quota = 10 } }
        Check = { (Get-ADObject $root -Properties $quota).$quota -gt 0 }
        Fix   = { Set-ADObject $root -Replace @{ $quota = 0 } }
    }
    'fs01-write' = @{
        Title = 'Every user can edit the FS01 account'
        Add   = { Add-Permission $fs01 (New-Rule 'Domain Users' 'WriteProperty') }
        Check = { Test-Permission $fs01 (New-Rule 'Domain Users' 'WriteProperty') }
        Fix   = { Remove-Permission $fs01 (New-Rule 'Domain Users' 'WriteProperty') }
    }
    'sql-group-control' = @{
        Title = 'svc_sql controls the Server Admins group'
        Add   = { Add-Permission $serverAdmins (New-Rule 'svc_sql' 'GenericAll') }
        Check = { Test-Permission $serverAdmins (New-Rule 'svc_sql' 'GenericAll') }
        Fix   = { Remove-Permission $serverAdmins (New-Rule 'svc_sql' 'GenericAll') }
    }
    'helpdesk-reset' = @{
        Title = 'Helpdesk can reset the password of r.banerjee'
        Add   = { Add-Permission $banerjee (New-Rule 'Helpdesk' 'ExtendedRight' $resetPassword) }
        Check = { Test-Permission $banerjee (New-Rule 'Helpdesk' 'ExtendedRight' $resetPassword) }
        Fix   = { Remove-Permission $banerjee (New-Rule 'Helpdesk' 'ExtendedRight' $resetPassword) }
    }
    'helpdesk-gpo' = @{
        Title = 'Helpdesk can edit the Default Domain Policy'
        Add   = { Set-GPPermission -Name 'Default Domain Policy' -TargetName 'Helpdesk' -TargetType Group -PermissionLevel GpoEdit | Out-Null }
        Check = { [bool] (Get-GPPermission -Name 'Default Domain Policy' -All | Where-Object { $_.Trustee.Name -eq 'Helpdesk' -and $_.Permission -like 'GpoEdit*' }) }
        Fix   = { Set-GPPermission -Name 'Default Domain Policy' -TargetName 'Helpdesk' -TargetType Group -PermissionLevel None -Replace | Out-Null }
    }
    'domain-permissions' = @{
        Title = 'Server Admins can change the permissions of the domain'
        Add   = { Add-Permission $root (New-Rule 'Server Admins' 'WriteDacl') }
        Check = { Test-Permission $root (New-Rule 'Server Admins' 'WriteDacl') }
        Fix   = { Remove-Permission $root (New-Rule 'Server Admins' 'WriteDacl') }
    }
}

if (-not $Id) { $Id = @($weaknesses.Keys) }
foreach ($name in $Id) {
    $item = $weaknesses[$name]
    if (-not $item) { throw "Unknown weakness '$name'. Choose from: $($weaknesses.Keys -join ', ')" }
    if ($Action -ne 'Check') { & $item[$Action] }
    [pscustomobject]@{ Id = $name; Weakness = $item.Title; State = $(if (& $item['Check']) { 'Open' } else { 'Fixed' }) }
}
