BeforeAll {
    $script:root = Split-Path $PSScriptRoot
    Import-Module "$root/Rehearsal.psm1" -Force
    . "$root/Report.ps1"
    . "$root/Update-FixData.ps1"
    function Read-Json([string] $File) { Get-Content "$root/$File" -Raw | ConvertFrom-Json }
    function New-Device([hashtable] $Change = @{}) {
        $device = Read-Json 'samples/devices/LON-LT-01.json'
        foreach ($key in $Change.Keys) { $device | Add-Member $key $Change[$key] -Force }
        $device
    }
    function Get-Rule([string] $Id, $Device) { & (Get-DeviceRule | Where-Object Id -EQ $Id).Run $Device $data $now }
    $script:now = [datetime]'2026-12-29'
    $script:data = [pscustomobject]@{
        checked = '2026-12-29'
        windows = [pscustomobject]@{
            'client-26200' = @(
                [pscustomobject]@{ full = 100; hotpatch = 90; released = '2026-11-10'; holes = 5; score = 9.8; worst = 'CVE-A' }
                [pscustomobject]@{ full = 200; hotpatch = 190; released = '2026-12-15'; holes = 2; score = 8.1; worst = 'CVE-B' }
            )
            'server-26200' = @([pscustomobject]@{ full = 9000; hotpatch = 0; released = '2026-11-10'; holes = 1; score = 7; worst = 'CVE-C' })
        }
        support = (Read-Json 'samples/fixes.json').support
    }
}

Describe 'The 14-day rule' {
    It 'revision <revision> on <date> gives <expected>' -ForEach @(
        @{ revision = 200; date = '2026-12-29'; expected = 'Pass' }
        @{ revision = 89; date = '2026-12-29'; expected = 'Fail' }
        @{ revision = 100; date = '2026-12-29'; expected = 'Pass' } # The missing fix is exactly 14 days old, which is allowed.
        @{ revision = 100; date = '2026-12-30'; expected = 'Fail' } # One day later it is not.
        @{ revision = 190; date = '2026-12-30'; expected = 'Pass' } # Hotpatched, so a lower number is fine.
        @{ revision = 90; date = '2026-12-30'; expected = 'Fail' }
        @{ revision = 195; date = '2026-12-30'; expected = 'Check' } # Between the two, so nobody can tell.
        @{ revision = 200; date = '2027-01-12'; expected = 'Pass' }
        @{ revision = 200; date = '2027-01-13'; expected = 'Check' } # Our data is now too old to prove a pass.
        @{ revision = 99; date = '2027-01-13'; expected = 'Fail' } # Old data can still prove a fail.
        @{ revision = $null; date = '2026-12-29'; expected = 'Check' }
    ) {
        (Get-PatchResult (New-Device @{ revision = $revision }) $data ([datetime]$date)).Status | Should -Be $expected
    }
    It 'does not judge a server by the desktop fixes for the same build' {
        (Get-PatchResult (New-Device @{ revision = 200; kind = 'server' }) $data $now).Status | Should -Be 'Fail'
    }
    It 'says when the next update is due' {
        (Get-PatchResult (New-Device @{ revision = 100 }) $data $now).Reason | Should -Match '29 December'
    }
    It 'macOS <version> on <date> gives <expected>' -ForEach @(
        @{ version = '26.7.5'; date = '2026-12-29'; expected = 'Pass' }
        @{ version = '26.7.4'; date = '2026-12-29'; expected = 'Check' }
        @{ version = '26.7'; date = '2027-01-05'; expected = 'Fail' }
    ) {
        Get-Rule 'patched' ([pscustomobject]@{ platform = 'mac'; version = $version }) | Out-Null
        (& (Get-DeviceRule | Where-Object Id -EQ 'patched').Run ([pscustomobject]@{ platform = 'mac'; version = $version }) $data ([datetime]$date)).Status | Should -Be $expected
    }
}

Describe 'Support dates' {
    It '<kind> <build> <edition> gives <expected>' -ForEach @(
        @{ kind = 'client'; build = 26100; edition = 'Professional'; expected = 'Fail' }
        @{ kind = 'client'; build = 26100; edition = 'Enterprise'; expected = 'Pass' }
        @{ kind = 'client'; build = 26100; edition = 'EnterpriseS'; expected = 'Pass' }
        @{ kind = 'client'; build = 26100; edition = 'Mystery'; expected = 'Check' }
        @{ kind = 'client'; build = 19045; edition = 'Professional'; expected = 'Check' } # Depends on paid extended updates.
        @{ kind = 'server'; build = 17763; edition = 'ServerStandard'; expected = 'Pass' }
        @{ kind = 'server'; build = 17763; edition = 'ServerDatacenterACor'; expected = 'Fail' }
        @{ kind = 'client'; build = 1; edition = 'Professional'; expected = 'Check' }
    ) {
        (Get-SupportResult (New-Device @{ kind = $kind; build = $build; edition = $edition }) $data $now).Status | Should -Be $expected
    }
}

Describe 'Device checks' {
    It '<id> with <change> gives <expected>' -ForEach @(
        @{ id = 'separation'; change = @{ signedIn = [pscustomobject]@{ name = 'a'; administrator = $true } }; expected = 'Fail' }
        @{ id = 'separation'; change = @{ signedIn = $null }; expected = 'Check' }
        @{ id = 'separation'; change = @{ signedIn = [pscustomobject]@{ name = 'a'; administrator = $false; adminGroups = 1 } }; expected = 'Check' }
        @{ id = 'firewall'; change = @{ firewall = @([pscustomobject]@{ name = 'Public'; enabled = $true; blocksInbound = $false }) }; expected = 'Fail' }
        @{ id = 'malware'; change = @{ malware = @([pscustomobject]@{ name = 'x'; running = $true; upToDate = $false }) }; expected = 'Fail' }
        @{ id = 'malware'; change = @{ malware = @([pscustomobject]@{ name = 'old'; running = $false; upToDate = $false }, [pscustomobject]@{ name = 'new'; running = $true; upToDate = $true }) }; expected = 'Pass' }
        @{ id = 'lockout'; change = @{ lockoutCount = 10 }; expected = 'Pass' }
        @{ id = 'lockout'; change = @{ lockoutCount = 11 }; expected = 'Fail' }
        @{ id = 'lockout'; change = @{ lockoutCount = 0 }; expected = 'Fail' }
        @{ id = 'password'; change = @{ passwordMin = 7 }; expected = 'Fail' }
        @{ id = 'password'; change = @{ passwordMin = 8 }; expected = 'Check' }
        @{ id = 'pin'; change = @{ pinMin = 4 }; expected = 'Fail' }
        @{ id = 'autorun'; change = @{ autoRun = 145 }; expected = 'Check' }
        @{ id = 'accounts'; change = @{ accounts = @([pscustomobject]@{ name = 'Guest'; guest = $true; enabled = $true }) }; expected = 'Fail' }
        @{ id = 'auto-update'; change = @{ updatesOff = $true }; expected = 'Check' }
    ) {
        (Get-Rule $id (New-Device $change)).Status | Should -Be $expected
    }
    It 'never passes a device it could not read' {
        $empty = [pscustomobject]@{ platform = 'windows'; kind = 'client'; name = 'x'; build = 26200 }
        $passed = Get-DeviceRule | Where-Object { (& $_.Run $empty $data $now).Status -eq 'Pass' } | ForEach-Object Id
        # These two are Windows defaults that only a policy can change, so a missing value means the default.
        $passed | Should -Be 'auto-update', 'pin'
    }
}

Describe 'The whole rehearsal' {
    BeforeAll {
        $script:questions = Read-Json 'questions.json'
        $script:allYes = [pscustomobject]@{}
        foreach ($question in $questions) { $allYes | Add-Member $question.id ([pscustomobject]@{ result = 'Pass'; evidence = 'seen'; by = 'me'; date = '2026-12-01' }) }
        $script:good = @{ Device = New-Device @{ revision = 200 }; Data = $data; Question = $questions; Answers = $allYes; Now = $now; Cloud = [pscustomobject]@{ name = 'M365'; signIn = 'Entra'; user = $true; admin = $true } }
    }
    It 'passes only when everything passes' {
        (Invoke-Rehearsal @good).Status | Should -Be 'Pass'
    }
    It 'fails overall on a single fail' {
        $bad = $good.Clone(); $bad.Cloud = [pscustomobject]@{ name = 'M365'; signIn = 'Entra'; user = $true; admin = $false }
        $result = Invoke-Rehearsal @bad
        $result.Status | Should -Be 'Fail'
        $result.Tests.Status | Should -Be 'Pass', 'Pass', 'Pass', 'Fail', 'Pass'
    }
    It 'is not a pass when no cloud services are listed' {
        $none = $good.Clone(); $none.Cloud = @()
        (Invoke-Rehearsal @none).Status | Should -Be 'Check'
    }
    It 'refuses an answer that <why>' -ForEach @(
        @{ why = 'has a misspelt id'; id = 'scope-typo'; answer = @{ result = 'Pass'; evidence = 'x'; by = 'x'; date = '2026-12-01' } }
        @{ why = 'has no evidence'; id = 'scope'; answer = @{ result = 'Pass'; by = 'x'; date = '2026-12-01' } }
        @{ why = 'is dated in the future'; id = 'scope'; answer = @{ result = 'Pass'; evidence = 'x'; by = 'x'; date = '2027-02-01' } }
    ) {
        $options = $good.Clone(); $options.Answers = [pscustomobject]@{ $id = [pscustomobject]$answer }
        { Invoke-Rehearsal @options } | Should -Throw
    }
    It 'encodes device names in the report' {
        $options = $good.Clone(); $options.Device = New-Device @{ name = '<script>x</script>' }
        ConvertTo-RehearsalReport (Invoke-Rehearsal @options) | Should -Not -Match '<script>'
    }
    It 'reads the sample files, including the Mac' {
        $devices = Import-DeviceEvidence "$root/samples/devices"
        $devices.Count | Should -Be 8
        ($devices | Where-Object platform -EQ 'mac').signedIn.administrator | Should -BeTrue
    }
}

Describe 'Reading Microsoft''s data' {
    BeforeAll {
        function New-Hole($Cve, $Date, $Score, $Rating, $Builds) {
            [pscustomobject]@{
                CVE = $Cve; RevisionHistory = @([pscustomobject]@{ Date = $Date })
                CVSSScoreSets = @(if ($null -ne $Score) { [pscustomobject]@{ BaseScore = $Score; ProductID = @('1', '2') } })
                Threats = @(if ($Rating) { [pscustomobject]@{ Type = 3; Description = [pscustomobject]@{ Value = $Rating }; ProductID = @('1', '2') } })
                Remediations = @($Builds)
            }
        }
        function New-Fix($Build, $Product, $Kind = 'Security Update') { [pscustomobject]@{ FixedBuild = $Build; ProductID = @($Product); SubType = $Kind } }
        $script:guide = [pscustomobject]@{
            DocumentTracking = [pscustomobject]@{ InitialReleaseDate = '2026-12-08' }
            ProductTree = [pscustomobject]@{ FullProductName = @([pscustomobject]@{ ProductID = '1'; Value = 'Windows 11 Version 24H2 for x64-based Systems' }, [pscustomobject]@{ ProductID = '2'; Value = 'Windows Server 2025' }, [pscustomobject]@{ ProductID = '3'; Value = 'Windows Defender' }) }
            Vulnerability = @(
                New-Hole 'high' '2026-12-08' 7.0 'Important' @((New-Fix '10.0.26100.50' '1'), (New-Fix '10.0.26100.40' '1' 'Security Hotpatch Update'), (New-Fix '10.0.26100.900' '2'))
                New-Hole 'medium' '2026-12-08' 6.9 'Important' (New-Fix '10.0.26100.50' '1')
                New-Hole 'critical' '2026-12-08' 5.0 'Critical' (New-Fix '10.0.26100.50' '1')
                New-Hole 'nothing-said' '2026-12-08' $null $null (New-Fix '10.0.26100.50' '1')
                New-Hole 'other' '2026-12-08' 9.9 'Critical' (New-Fix '10.0.26100.4' '3')
            )
        }
    }
    It 'keeps Windows 11 and Server 2025 apart, and applies all three severity rules' {
        $rows = ConvertFrom-SecurityGuide $guide
        ($rows | Where-Object { $_.Version -eq 'client-26100' -and $_.Serious }).Cve | Should -Be 'high', 'critical', 'nothing-said'
        ($rows | Where-Object Version -EQ 'server-26100').Full | Should -Be 900
        $rows.Cve | Should -Not -Contain 'other'
    }
    It 'pairs each full update with its hotpatch' {
        $fix = (ConvertTo-FixData (ConvertFrom-SecurityGuide $guide)).'client-26100' | Where-Object { $_.hotpatch }
        $fix.full, $fix.hotpatch, $fix.released | Should -Be 50, 40, '2026-12-08'
    }
}
