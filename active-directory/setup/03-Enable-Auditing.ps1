<#
.SYNOPSIS
    Makes DC01 record the events the detections need. Windows leaves several of them off.
#>
#Requires -RunAsAdministrator
. "$PSScriptRoot\Lab.ps1"
Assert-LabDomainController

# Let the detailed settings below win over the older, broad audit policy
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord

$settings = [ordered]@{
    'Kerberos Authentication Service'    = '4768 and 4771'
    'Kerberos Service Ticket Operations' = '4769'
    'Logon'                              = '4624'
    'Security Group Management'          = '4728, 4732 and 4756'
    'Computer Account Management'        = '4741'
    'Directory Service Access'           = '4662'
    'Directory Service Changes'          = '5136'
    'Security System Extension'          = '4697'
}
foreach ($name in $settings.Keys) {
    auditpol.exe /set /subcategory:"$name" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not turn on '$name'. Subcategory names are in English, so use an English copy of Windows Server." }
    Write-Host ('{0,-36} event {1}' -f $name, $settings[$name])
}

# 5136 is only written for objects that ask for it
$everyone = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
$rights = [DirectoryServices.ActiveDirectoryRights] 'WriteProperty, WriteDacl, WriteOwner'
$root = (Get-ADDomain).DistinguishedName
foreach ($dn in $root, "CN=AdminSDHolder,CN=System,$root", "CN=Policies,CN=System,$root") {
    $acl = Get-Acl "AD:\$dn" -Audit
    $acl.AddAuditRule((New-Object DirectoryServices.ActiveDirectoryAuditRule($everyone, $rights, [Security.AccessControl.AuditFlags]::Success, [DirectoryServices.ActiveDirectorySecurityInheritance]::All)))
    Set-Acl "AD:\$dn" $acl
}
Write-Host 'Directory changes are now audited.'
