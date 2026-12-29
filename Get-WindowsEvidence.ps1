<#
.SYNOPSIS
Records the settings on this Windows device that Cyber Essentials Plus looks at. Read-only.
.DESCRIPTION
Run as an administrator. Anything it cannot read is saved as empty and shows up later as "Check", never as a pass.
Works in Windows PowerShell 5.1, so nothing has to be installed.
.EXAMPLE
.\Get-WindowsEvidence.ps1 -Path \\server\share\evidence
#>
[CmdletBinding()]
param([string] $Path = '.')
$ErrorActionPreference = 'Stop'

function Read-Safely([scriptblock] $Read) { try { & $Read } catch { Write-Verbose "$_"; $null } }
function Get-RegistryValue([string] $Key, [string] $Name) {
    Read-Safely { (Get-ItemProperty -Path "Registry::HKEY_LOCAL_MACHINE\$Key" -Name $Name).$Name }
}

$version = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$system = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# secedit gives the same setting names in every language. "net accounts" does not.
$policy = Read-Safely {
    if (-not $elevated) { throw 'Needs an administrator.' }
    $file = [IO.Path]::GetTempFileName()
    try {
        $null = secedit /export /areas SECURITYPOLICY /cfg $file /quiet
        $found = @{}
        foreach ($line in Get-Content $file) { if ($line -match '^(\w+)\s*=\s*(-?\d+)\s*$') { $found[$Matches[1]] = [int]$Matches[2] } }
        if (-not $found.Count) { throw 'secedit returned nothing.' }
        $found
    }
    finally { Remove-Item $file }
}
$accounts = Read-Safely {
    @(Get-LocalUser | ForEach-Object {
            [ordered]@{ name = $_.Name; enabled = $_.Enabled; passwordRequired = $_.PasswordRequired; guest = $_.SID.Value -like '*-501' }
        })
}
$admins = Read-Safely {
    # Reading the group this way still works when it contains accounts that have since been deleted.
    $group = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $members = ([ADSI]"WinNT://$env:COMPUTERNAME/$group,group").Invoke('Members')
    @($members | ForEach-Object {
            $bytes = ([ADSI]$_).InvokeGet('objectSid')
            (New-Object Security.Principal.SecurityIdentifier $bytes, 0).Value
        })
}
$signedIn = Read-Safely {
    if (-not $system.UserName) { throw 'Nobody is signed in at the screen.' }
    $sid = (New-Object Security.Principal.NTAccount $system.UserName).Translate([Security.Principal.SecurityIdentifier]).Value
    # Someone can also be an administrator through a group, which only an assessor watching the test would see.
    [ordered]@{ name = $system.UserName; administrator = $(if ($null -eq $admins) { $null } else { $sid -in $admins }); adminGroups = @($admins | Where-Object { $_ -match '-512$|-519$|^S-1-12-1-' }).Count }
}
$malware = Read-Safely {
    if ($os.ProductType -eq 1) {
        @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object {
                # The middle byte says whether it is running. The last byte says whether it is up to date.
                [ordered]@{ name = $_.displayName; running = ($_.productState -band 0xF000) -eq 0x1000; upToDate = ($_.productState -band 0xFF) -eq 0 }
            })
    }
    else {
        $defender = Get-MpComputerStatus
        @([ordered]@{ name = 'Microsoft Defender Antivirus'; running = $defender.AntivirusEnabled -and $defender.RealTimeProtectionEnabled; upToDate = $defender.AntivirusSignatureAge -le 7 })
    }
}

$evidence = [ordered]@{
    schema        = 1
    platform      = 'windows'
    name          = $env:COMPUTERNAME
    collected     = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    elevated      = $elevated
    kind          = $(if ($os.ProductType -eq 1) { 'client' } else { 'server' })
    os            = $os.Caption
    edition       = Get-RegistryValue $version 'EditionID'
    build         = [int]$os.BuildNumber
    revision      = Get-RegistryValue $version 'UBR'
    firewall      = Read-Safely { @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { [ordered]@{ name = "$($_.Name)"; enabled = "$($_.Enabled)" -eq 'True'; blocksInbound = "$($_.DefaultInboundAction)" -ne 'Allow' } }) }
    accounts      = $accounts
    signedIn      = $signedIn
    lockoutCount  = $(if ($policy) { $policy.LockoutBadCount })
    passwordMin   = $(if ($policy) { $policy.MinimumPasswordLength })
    pinMin        = Get-RegistryValue 'SOFTWARE\Policies\Microsoft\PassportForWork\PINComplexity' 'MinimumPINLength'
    autoRun       = Get-RegistryValue 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    malware       = $malware
    updatesOff    = (Get-RegistryValue 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate') -eq 1
    remoteDesktop = Read-Safely { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0 }
    software      = Read-Safely {
        @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -and -not $_.SystemComponent } | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)".Trim() } | Sort-Object -Unique)
    }
}
$file = Join-Path $Path "$env:COMPUTERNAME.json"
# Written without a byte order mark, which PowerShell 5.1 would otherwise add.
[IO.File]::WriteAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($file), ($evidence | ConvertTo-Json -Depth 5))
if (-not $elevated) { Write-Warning 'Not run as an administrator, so some checks will need doing by hand.' }
Write-Output "Saved $file"
