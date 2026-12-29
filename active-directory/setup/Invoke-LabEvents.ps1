<#
.SYNOPSIS
    Sets off nine of the ten detections, using only ordinary Windows commands.
.DESCRIPTION
    It guesses no passwords, copies no credentials, and undoes every change it makes on the domain controller.
    -Part Workstation         run on OPS-WS04, signed in as KESTREL\t.nowak. Sets off three detections.
    -Part DomainController    run on DC01, as administrator. Sets off six.
    Copying the directory (DCSync) is left out on purpose. The sample day shows what it looks like.
#>
param([Parameter(Mandatory)] [ValidateSet('Workstation', 'DomainController')] [string] $Part)

if ($Part -eq 'Workstation') {
    if ($env:USERDNSDOMAIN -ne 'ad.kestrel.test') { throw 'Sign in to a lab workstation with a lab account first.' }

    klist.exe purge | Out-Null
    Write-Host 'One account requesting many service tickets'
    'MSSQLSvc/sql01.ad.kestrel.test:1433', 'HTTP/intranet.ad.kestrel.test', 'HTTP/reports.ad.kestrel.test', 'HTTP/archive.ad.kestrel.test', 'backup/bkp01.ad.kestrel.test', 'HTTP/print.ad.kestrel.test' |
        ForEach-Object { klist.exe get $_ | Out-Null }

    Write-Host 'One source failing Kerberos logons for many accounts (one wrong password each)'
    'm.osei', 'j.kim', 'l.varga', 'a.silva', 'n.patel', 'c.dubois', 'e.lindqvist', 'f.moreau', 'g.okafor', 'i.petrov', 'k.tanaka', 'o.haddad' |
        ForEach-Object { net.exe use \\dc01.ad.kestrel.test\IPC$ /user:"$_@ad.kestrel.test" 'not-the-password' 2>$null | Out-Null }

    Write-Host 'Ticket issued without pre-authentication'
    net.exe use \\dc01.ad.kestrel.test\IPC$ /user:'svc_mfp@ad.kestrel.test' 'not-the-password' 2>$null | Out-Null
}
else {
    . "$PSScriptRoot\Lab.ps1"
    Assert-LabDomainController
    Import-Module GroupPolicy
    $root = (Get-ADDomain).DistinguishedName

    Write-Host 'Account added to a privileged group'
    Add-ADGroupMember 'Server Admins' 'n.patel'
    Remove-ADGroupMember 'Server Admins' 'n.patel' -Confirm:$false

    Write-Host 'Computer account created'
    New-ADComputer 'LAB-TEST01' -Enabled $false
    Remove-ADComputer 'LAB-TEST01' -Confirm:$false

    Write-Host 'Sign-in key or delegation changed on an account'
    Set-ADComputer 'FS01' -PrincipalsAllowedToDelegateToAccount (Get-ADComputer 'SQL01')
    Set-ADComputer 'FS01' -PrincipalsAllowedToDelegateToAccount $null

    Write-Host 'Permissions changed on the domain or AdminSDHolder'
    $path = "AD:\CN=AdminSDHolder,CN=System,$root"
    $rule = New-Object DirectoryServices.ActiveDirectoryAccessRule((Get-ADGroup 'Helpdesk').SID, [DirectoryServices.ActiveDirectoryRights]::ReadProperty, [Security.AccessControl.AccessControlType]::Allow)
    $acl = Get-Acl $path; $acl.AddAccessRule($rule); Set-Acl $path $acl
    $acl = Get-Acl $path; $acl.RemoveAccessRule($rule) | Out-Null; Set-Acl $path $acl

    Write-Host 'Group Policy changed (a new policy that is not linked to anything)'
    New-GPO -Name 'Lab test policy' | Out-Null
    Set-GPRegistryValue -Name 'Lab test policy' -Key 'HKCU\Software\KestrelLab' -ValueName 'Test' -Type DWord -Value 1 | Out-Null
    Remove-GPO -Name 'Lab test policy'

    Write-Host 'New service installed on a server (never started)'
    New-Service -Name 'KestrelLabTest' -BinaryPathName "$env:SystemRoot\System32\cmd.exe /c exit" -StartupType Disabled | Out-Null
    sc.exe delete KestrelLabTest | Out-Null
}
Write-Host 'Done. Alerts should appear in Splunk within about ten minutes.'
