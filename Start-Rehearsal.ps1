<#
.SYNOPSIS
Practises a Cyber Essentials Plus assessment before you pay for the real one.
.DESCRIPTION
Works offline on files you have already collected. Exits with 0 if everything passed, 1 if anything failed, and 2 if checks are left to do.
.EXAMPLE
./Start-Rehearsal.ps1 -Sample
Uses a made-up company. Nothing to set up.
.EXAMPLE
./Start-Rehearsal.ps1 -Path evidence
#>
[CmdletBinding(DefaultParameterSetName = 'Real')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Real')] [string] $Path,
    [Parameter(Mandatory, ParameterSetName = 'Sample')] [switch] $Sample,
    [string] $ReportPath = 'rehearsal.html'
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot/Rehearsal.psm1" -Force
. "$PSScriptRoot/Report.ps1"
function Read-Json([string] $File) { Get-Content $File -Raw | ConvertFrom-Json }

$now = [datetime]::UtcNow
$dataFile = "$PSScriptRoot/data/fixes.json"
if ($Sample) {
    $Path = "$PSScriptRoot/samples"
    # A fixed date and its own data, so the sample always gives the same result.
    $now = [datetime]::SpecifyKind('2026-12-29', 'Utc')
    $dataFile = "$Path/fixes.json"
}
$options = @{ Device = @(Import-DeviceEvidence "$Path/devices"); Data = Read-Json $dataFile; Question = @(Read-Json "$PSScriptRoot/questions.json"); Now = $now }
if (Test-Path "$Path/answers.json") { $options.Answers = Read-Json "$Path/answers.json" }
if (Test-Path "$Path/cloud.json") { $options.Cloud = @(Read-Json "$Path/cloud.json") }
$rehearsal = Invoke-Rehearsal @options
ConvertTo-RehearsalReport $rehearsal | Set-Content $ReportPath -Encoding utf8

$colours = @{ Pass = 'Green'; Fail = 'Red'; Check = 'Yellow' }
foreach ($test in $rehearsal.Tests) { Write-Host "$($test.Status.PadRight(6)) $($test.Number). $($test.Name)" -ForegroundColor $colours[$test.Status] }
Write-Host "$($rehearsal.Basics.PadRight(6)) Everything else in the requirements" -ForegroundColor $colours[$rehearsal.Basics]
$fixes = @(Get-FixList $rehearsal)
if ($fixes) { Write-Host "`nFix first" }
foreach ($fix in $fixes | Select-Object -First 5) { Write-Host "  $($fix.Fix) $(if ($fix.Devices) { "[$($fix.Devices -join ', ')]" })" }
Write-Host "`nReport: $ReportPath"
exit @{ Pass = 0; Fail = 1; Check = 2 }[$rehearsal.Status]
