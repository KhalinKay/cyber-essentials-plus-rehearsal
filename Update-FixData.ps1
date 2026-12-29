<#
.SYNOPSIS
Downloads which Windows builds fix which security holes, and when each came out.
.DESCRIPTION
Uses Microsoft's public Security Update Guide, and endoflife.date for support dates. No sign-in needed, and nothing about your devices is sent.
Run it before each rehearsal. The 14-day rule cannot be checked against old data.
#>
[CmdletBinding()]
param(
    [ValidateRange(2, 24)] [int] $Months = 3,
    [string] $Path = "$PSScriptRoot/data/fixes.json"
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function ConvertFrom-SecurityGuide($Document) {
    # Returns one row per fix, per Windows version.
    $versions = @{}
    foreach ($product in $Document.ProductTree.FullProductName) {
        # Windows 11 24H2 and Server 2025 are both build 26100 but get different updates, so they are kept apart.
        if ($product.Value -match '^Windows (10|11) Version ') { $versions[$product.ProductID] = 'client' }
        elseif ($product.Value -match '^Windows Server (\d{4}|, version)') { $versions[$product.ProductID] = 'server' }
    }
    foreach ($hole in $Document.Vulnerability) {
        $scores = @{}
        foreach ($set in $hole.CVSSScoreSets) { foreach ($id in $set.ProductID) { $scores[$id] = [double]$set.BaseScore } }
        $ratings = @{}
        foreach ($threat in $hole.Threats) { if ($threat.Type -eq 3) { foreach ($id in $threat.ProductID) { $ratings[$id] = $threat.Description.Value } } }
        $published = ($hole.RevisionHistory.Date | ForEach-Object { [datetime]$_ } | Sort-Object | Select-Object -First 1)
        if (-not $published) { $published = [datetime]$Document.DocumentTracking.InitialReleaseDate }

        $found = @{}
        foreach ($fix in $hole.Remediations) {
            if ($fix.FixedBuild -notmatch '^\d+\.\d+\.(\d+)\.(\d+)$') { continue }
            $build, $revision = [int]$Matches[1], [int]$Matches[2]
            foreach ($id in $fix.ProductID) {
                if (-not $versions[$id]) { continue }
                $key = "$($versions[$id])-$build"
                if (-not $found[$key]) { $found[$key] = @{ Full = 0; Hotpatch = 0; Score = $null; Rating = $null } }
                $kind = if ($fix.SubType -match 'Hotpatch') { 'Hotpatch' } else { 'Full' }
                # Several builds can be listed for one hole. The lowest is the first that fixed it.
                if (-not $found[$key][$kind] -or $revision -lt $found[$key][$kind]) { $found[$key][$kind] = $revision }
                if ($null -ne $scores[$id] -and $scores[$id] -gt [double]$found[$key].Score) { $found[$key].Score = $scores[$id] }
                if ($ratings[$id] -and $found[$key].Rating -ne 'Critical') { $found[$key].Rating = $ratings[$id] }
            }
        }
        foreach ($key in $found.Keys) {
            [pscustomobject]@{
                Version = $key; Cve = $hole.CVE; Published = $published.ToString('yyyy-MM-dd')
                Full = $found[$key].Full; Hotpatch = $found[$key].Hotpatch; Score = $found[$key].Score
                # The three tests in the requirements: rated critical, CVSS 7 or above, or no details given.
                Serious = $found[$key].Rating -eq 'Critical' -or $found[$key].Score -ge 7 -or ($null -eq $found[$key].Score -and -not $found[$key].Rating)
            }
        }
    }
}

function ConvertTo-FixData($Rows) {
    # Microsoft does not list release dates, so use the day most of an update's fixes were published.
    $released = @{}
    foreach ($kind in 'Full', 'Hotpatch') {
        foreach ($version in $Rows | Where-Object $kind | Group-Object Version) {
            $limit = '9999-12-31'
            foreach ($build in $version.Group | Group-Object $kind | Sort-Object { [int]$_.Name } -Descending) {
                $common = ($build.Group | Group-Object Published | Sort-Object @{ Expression = 'Count'; Descending = $true }, Name | Select-Object -First 1).Name
                # A hole is sometimes published long after its fix. No build can be newer than a later main update.
                if ($common -gt $limit) { $common = $limit }
                if ($build.Count -ge 10) { $limit = $common }
                $released["$($version.Name)|$kind|$($build.Name)"] = $common
            }
        }
    }
    $data = [ordered]@{}
    foreach ($version in $Rows | Group-Object Version | Sort-Object Name) {
        $data[$version.Name] = @(
            foreach ($group in $version.Group | Where-Object Serious | Group-Object Full, Hotpatch) {
                $first = $group.Group[0]
                $dates = @(@('Full', 'Hotpatch' | ForEach-Object { if ($first.$_) { $released["$($version.Name)|$_|$($first.$_)"] } }) | Sort-Object)
                $worst = @($group.Group | Sort-Object @{ Expression = 'Score'; Descending = $true }, Cve)
                [ordered]@{ full = $first.Full; hotpatch = $first.Hotpatch; released = $dates[0]; holes = @($group.Group.Cve | Sort-Object -Unique).Count; score = $worst[0].Score; worst = $worst[0].Cve }
            }
        ) | Sort-Object { $_.released }, { $_.full }
        $data[$version.Name] = @($data[$version.Name])
    }
    $data
}

# Lets the tests load the two functions without downloading anything.
if ($MyInvocation.InvocationName -eq '.') { return }

$list = (Invoke-RestMethod 'https://api.msrc.microsoft.com/cvrf/v3.0/updates' -Headers @{ Accept = 'application/json' }).value
# Some months have two documents, so choose by date.
$oldest = [datetime]::UtcNow.Date.AddDays(1 - [datetime]::UtcNow.Day).AddMonths(1 - $Months)
$recent = $list | Where-Object { [datetime]$_.InitialReleaseDate -ge $oldest -and [datetime]$_.InitialReleaseDate -le [datetime]::UtcNow }
$rows = foreach ($month in $recent) {
    Write-Host "Reading $($month.ID)"
    ConvertFrom-SecurityGuide (Invoke-RestMethod "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$($month.ID)" -Headers @{ Accept = 'application/json' })
}
if (-not $rows) { throw 'Microsoft returned no Windows fixes, so the old file was kept.' }

function Get-Support([string] $Product) {
    foreach ($release in (Invoke-RestMethod "https://endoflife.date/api/v1/products/$Product").result.releases) {
        [ordered]@{ name = $release.name; ends = $release.eolFrom; extendedEnds = $release.eoesFrom; latest = $release.latest.name; latestReleased = $release.latest.date }
    }
}
[ordered]@{
    checked = [datetime]::UtcNow.ToString('yyyy-MM-dd')
    sources = 'https://api.msrc.microsoft.com/cvrf/v3.0/', 'https://endoflife.date'
    windows = ConvertTo-FixData $rows
    support = [ordered]@{ client = @(Get-Support 'windows'); server = @(Get-Support 'windows-server'); macos = @(Get-Support 'macos') }
} | ConvertTo-Json -Depth 8 | Set-Content $Path
Write-Host "Saved $(@($rows.Cve | Sort-Object -Unique).Count) security holes to $Path"
