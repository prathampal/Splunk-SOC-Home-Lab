# Shared by the other scripts. Stops them from running anywhere except the lab's own domain.
$ErrorActionPreference = 'Stop'
$LabDomain = 'ad.kestrel.test'

function Assert-LabDomainController {
    $computer = Get-CimInstance Win32_ComputerSystem
    if ($computer.Domain -ne $LabDomain -or $computer.DomainRole -lt 4) {
        throw "This script only runs on a domain controller of $LabDomain. This computer is in '$($computer.Domain)'."
    }
    Import-Module ActiveDirectory
}

function New-RandomPassword {
    $bytes = New-Object byte[] 24
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + 'aA1!') -AsPlainText -Force
}
