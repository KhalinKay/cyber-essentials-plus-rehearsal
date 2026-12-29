# Page numbers are from "Requirements for IT Infrastructure v3.3" (R) and "Cyber Essentials Plus Test Specification v3.2" (T).
# A result is Pass, Fail or Check. Check means a person has to look: missing evidence is never counted as a pass.

function New-Result([string] $Status, [string] $Reason, [string] $Fix) { [pscustomobject]@{ Status = $Status; Reason = $Reason; Fix = $Fix } }

function Get-DayCount([string] $From, [datetime] $Now) { [int][math]::Floor(($Now.Date - [datetime]::ParseExact($From, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)).TotalDays) }

function Get-PatchResult {
    <#
    .SYNOPSIS
    Applies the 14-day rule to one Windows device.
    #>
    param([Parameter(Mandatory)] $Device, [Parameter(Mandatory)] $Data, [datetime] $Now = [datetime]::UtcNow)
    if ($null -eq $Device.revision) { return New-Result 'Check' 'The update level could not be read.' }
    $fixes = @($Data.windows."$($Device.kind)-$($Device.build)" | Where-Object { $_ })
    if (-not $fixes) { return New-Result 'Check' "Microsoft's data has no recent fixes for build $($Device.build)." }

    $revision = [int]$Device.revision
    # Hotpatched devices have lower build numbers than others with the same fixes.
    $hotpatched = $revision -in $fixes.hotpatch -and $revision -notin $fixes.full
    $missing = @()
    $unsure = @()
    foreach ($fix in $fixes) {
        if ($fix.full -and $revision -ge $fix.full) { continue }
        if ($hotpatched) {
            if ($fix.hotpatch -and $revision -ge $fix.hotpatch) { continue }
            if ($fix.hotpatch) { $missing += $fix } else { $unsure += $fix }
        }
        elseif (-not $fix.full) { if ($revision -lt $fix.hotpatch) { $unsure += $fix } }
        elseif ($fix.hotpatch -and $revision -ge $fix.hotpatch -and $revision -notin $fixes.full) { $unsure += $fix }
        else { $missing += $fix }
    }
    $overdue = @($missing | Where-Object { (Get-DayCount $_.released $Now) -gt 14 } | Sort-Object released)
    if ($overdue) {
        $worst = $overdue | Sort-Object { [double]$_.score } -Descending | Select-Object -First 1
        $holes = ($overdue | Measure-Object holes -Sum).Sum
        return New-Result 'Fail' "$holes serious security holes have had a fix for more than 14 days. The oldest fix came out $(Get-DayCount $overdue[0].released $Now) days ago. Worst: $($worst.worst) (CVSS $($worst.score))." 'Install the latest Windows update and restart.'
    }
    # A fix we have not heard about can only be overdue if our data is more than 14 days old.
    if ((Get-DayCount $Data.checked $Now) -gt 14) { return New-Result 'Check' "The fix data is from $($Data.checked), which is too old to prove the 14-day rule." 'Run Update-FixData.ps1.' }
    if ($unsure) { return New-Result 'Check' "Build $($Device.build).$revision could not be matched to every fix. It may be hotpatched." 'Look at the update history on the device.' }
    if ($missing) {
        $first = ($missing | Sort-Object released)[0].released
        $due = ([datetime]$first).AddDays(14).ToString('d MMMM', [cultureinfo]'en-GB')
        return New-Result 'Pass' "Passes today, but an update from $first must be installed by $due."
    }
    New-Result 'Pass' 'Every serious Windows fix is installed.'
}

function Get-SupportResult {
    <#
    .SYNOPSIS
    Checks that the operating system still gets security updates.
    #>
    param([Parameter(Mandatory)] $Device, [Parameter(Mandatory)] $Data, [datetime] $Now = [datetime]::UtcNow)
    $today = $Now.ToString('yyyy-MM-dd')
    if ($Device.platform -eq 'mac') {
        $release = $Data.support.macos | Where-Object name -EQ ($Device.version -split '\.')[0]
        if (-not $release) { return New-Result 'Check' "macOS $($Device.version) is not in the support data." }
        # Apple does not publish end dates, so these are estimates.
        if (-not $release.ends -or $release.ends -gt $today) { return New-Result 'Pass' "macOS $($release.name) still gets updates." }
        if ($release.latestReleased -gt $release.ends) { return New-Result 'Check' "macOS $($release.name) is thought to have lost support on $($release.ends), but has had an update since." 'Upgrade macOS.' }
        return New-Result 'Fail' "macOS $($release.name) stopped getting updates around $($release.ends)." 'Upgrade macOS, or replace the Mac.'
    }
    $releases = @($Data.support.($Device.kind) | Where-Object latest -EQ "10.0.$($Device.build)")
    if ($Device.kind -eq 'client' -and $releases.Count -gt 1) {
        $type = switch -Regex ($Device.edition) {
            '^IoTEnterpriseS' { '-iot-lts$'; break }
            '^EnterpriseS' { '-e-lts$'; break }
            '^(Enterprise|Education|IoTEnterprise|ServerRdsh)' { '-e$'; break }
            '^(Professional|Core)' { '-w$'; break }
        }
        $releases = @(if ($type) { $releases | Where-Object name -Match $type })
    }
    # Old short-lived Server releases share build numbers with the main ones. Their edition names end in ACor.
    if ($Device.kind -eq 'server') { $releases = @($releases | Where-Object { ($_.name -match '-s?ac$') -eq ($Device.edition -match 'ACor$') }) }
    if ($releases.Count -ne 1) { return New-Result 'Check' "Could not tell when support ends for $($Device.os) ($($Device.edition), build $($Device.build))." }
    $release = $releases[0]
    if ($release.ends -ge $today) { return New-Result 'Pass' "Supported until $($release.ends)." }
    if ($release.extendedEnds -and $release.extendedEnds -ge $today) { return New-Result 'Check' "Normal support ended on $($release.ends). It only passes if you pay for extended security updates." 'Prove the extended updates are active, or upgrade.' }
    New-Result 'Fail' "Support ended on $($release.ends)." 'Upgrade it, or take it out of use.'
}

function Get-MacPatchResult($Device, $Data, [datetime] $Now) {
    $release = $Data.support.macos | Where-Object name -EQ ($Device.version -split '\.')[0]
    if (-not $release -or -not $release.latest) { return New-Result 'Check' "No update data for macOS $($Device.version)." }
    # "26.7" and "26.7.0" are the same release, but [version] does not think so.
    $installed, $latest = $Device.version, $release.latest | ForEach-Object { [version](@($_ -split '\.') + 0, 0 | Select-Object -First 3 | Join-String -Separator '.') }
    if ($installed -ge $latest) {
        if ((Get-DayCount $Data.checked $Now) -gt 14) { return New-Result 'Check' "The fix data is from $($Data.checked), which is too old to prove the 14-day rule." 'Run Update-FixData.ps1.' }
        return New-Result 'Pass' "Up to date with macOS $($release.latest)."
    }
    $age = Get-DayCount $release.latestReleased $Now
    # Apple does not rate its fixes, so the "no details given" rule on R18 applies to all of them.
    if ($age -gt 14) { return New-Result 'Fail' "macOS $($release.latest) came out $age days ago and is not installed. Apple does not rate its fixes, so all of them count." 'Install the latest macOS update.' }
    New-Result 'Check' "macOS $($release.latest) came out $age days ago. An earlier update could already be overdue." 'Install the latest macOS update.'
}

function Get-DeviceRule {
    <#
    .SYNOPSIS
    The checks that can be done from a device's own settings.
    #>
    @(
        [pscustomobject]@{ Id = 'supported'; Control = 'Security updates'; Test = 2; Source = 'R17'; Title = 'Supported operating system'; Run = { param($d, $data, $now) Get-SupportResult $d $data $now } }
        [pscustomobject]@{ Id = 'patched'; Control = 'Security updates'; Test = 2; Source = 'R17, T10'; Title = 'Serious fixes installed within 14 days'; Run = {
                param($d, $data, $now)
                if ($d.platform -eq 'mac') { Get-MacPatchResult $d $data $now } else { Get-PatchResult $d $data $now }
            }
        }
        [pscustomobject]@{ Id = 'auto-update'; Control = 'Security updates'; Test = 0; Source = 'R17'; Title = 'Automatic updates on'; Run = {
                param($d)
                if ($d.platform -eq 'mac') {
                    if ($null -eq $d.autoInstall) { return New-Result 'Check' 'The automatic update setting could not be read.' }
                    if ($d.autoInstall) { return New-Result 'Pass' 'macOS updates install by themselves.' }
                    return New-Result 'Fail' 'macOS updates do not install by themselves.' 'Turn on automatic macOS updates.'
                }
                if ($d.updatesOff) { return New-Result 'Check' 'A policy turns off automatic Windows updates.' 'Turn them on, or show what installs updates instead.' }
                New-Result 'Pass' 'No policy turns off automatic Windows updates.'
            }
        }
        [pscustomobject]@{ Id = 'malware'; Control = 'Malware protection'; Test = 3; Source = 'R24, T14'; Title = 'Malware protection running and up to date'; Run = {
                param($d)
                if ($d.platform -eq 'mac') {
                    if ($null -eq $d.gatekeeper) { return New-Result 'Check' 'Gatekeeper could not be read.' }
                    if (-not $d.gatekeeper) { return New-Result 'Fail' 'Gatekeeper is off, so unsigned apps can run.' 'Turn on Gatekeeper.' }
                    return New-Result 'Check' 'Gatekeeper and XProtect are on. Confirm your assessor accepts them, or show your anti-malware software.'
                }
                if (-not $d.malware) { return New-Result 'Check' 'No anti-malware software could be read.' 'Install some, or show your approved apps list.' }
                $good = @($d.malware | Where-Object { $_.running -and $_.upToDate })
                if ($good) { return New-Result 'Pass' "$($good[0].name) is running and up to date." }
                $running = @($d.malware | Where-Object running)
                if ($running) { return New-Result 'Fail' "$($running[0].name) is running but out of date." 'Update it.' }
                New-Result 'Fail' "$($d.malware[0].name) is not running." 'Turn it on.'
            }
        }
        [pscustomobject]@{ Id = 'separation'; Control = 'User access'; Test = 5; Source = 'R20, T18'; Title = 'Everyday account is not an administrator'; Run = {
                param($d)
                if (-not $d.signedIn) { return New-Result 'Check' 'Nobody was signed in, so the everyday account could not be checked.' 'Collect again while the usual person is signed in.' }
                if ($null -eq $d.signedIn.administrator) { return New-Result 'Check' 'The list of administrators could not be read.' }
                if ($d.signedIn.administrator) { return New-Result 'Fail' "$($d.signedIn.name) uses this device every day as an administrator." 'Give them a standard account, and a separate one for admin work.' }
                if ($d.signedIn.adminGroups) { return New-Result 'Check' "$($d.signedIn.name) is not listed as an administrator, but could be through a group." 'Watch them try to run an admin task.' }
                New-Result 'Pass' "$($d.signedIn.name) is a standard user."
            }
        }
        [pscustomobject]@{ Id = 'firewall'; Control = 'Firewalls'; Test = 0; Source = 'R14'; Title = 'Firewall on and blocking by default'; Run = {
                param($d)
                if (-not $d.firewall) { return New-Result 'Check' 'The firewall could not be read.' }
                $bad = @($d.firewall | Where-Object { -not $_.enabled -or -not $_.blocksInbound })
                if (-not $bad) { return New-Result 'Pass' 'On for every kind of network.' }
                New-Result 'Fail' "Off, or letting everything in, for: $($bad.name -join ', ')." 'Turn on the firewall and block inbound connections by default.'
            }
        }
        [pscustomobject]@{ Id = 'accounts'; Control = 'Secure configuration'; Test = 0; Source = 'R15'; Title = 'No guest or password-free accounts'; Run = {
                param($d)
                if ($null -eq $d.accounts) { return New-Result 'Check' 'Local accounts could not be read.' }
                $guest = @($d.accounts | Where-Object { $_.guest -and $_.enabled })
                if ($guest) { return New-Result 'Fail' 'The guest account is on.' 'Turn off the guest account.' }
                $open = @($d.accounts | Where-Object { $_.enabled -and $_.passwordRequired -eq $false })
                if ($open) { return New-Result 'Check' "These accounts are allowed to have no password: $($open.name -join ', ')." 'Require a password.' }
                New-Result 'Pass' 'None found.'
            }
        }
        [pscustomobject]@{ Id = 'lockout'; Control = 'Secure configuration'; Test = 0; Source = 'R16, R22'; Title = 'Locks after 10 wrong guesses or fewer'; Run = {
                param($d)
                if ($null -eq $d.lockoutCount) { return New-Result 'Check' 'The lockout setting could not be read.' }
                if ($d.lockoutCount -ge 1 -and $d.lockoutCount -le 10) { return New-Result 'Pass' "Locks after $($d.lockoutCount) wrong guesses." }
                $now = if ($d.lockoutCount) { "Allows $($d.lockoutCount) wrong guesses." } else { 'Never locks.' }
                New-Result 'Fail' $now 'Set the account lockout threshold to between 1 and 10.'
            }
        }
        [pscustomobject]@{ Id = 'password'; Control = 'User access'; Test = 0; Source = 'R22'; Title = 'Password length'; Run = {
                param($d)
                if ($null -eq $d.passwordMin) { return New-Result 'Check' 'The password setting could not be read.' }
                if ($d.passwordMin -ge 12) { return New-Result 'Pass' "At least $($d.passwordMin) characters." }
                if ($d.passwordMin -ge 8) { return New-Result 'Check' "At least $($d.passwordMin) characters. That only passes with MFA, or if common passwords are blocked." }
                New-Result 'Fail' "Allows passwords of $($d.passwordMin) characters." 'Require 12 characters, or 8 with common passwords blocked.'
            }
        }
        [pscustomobject]@{ Id = 'pin'; Control = 'Secure configuration'; Test = 0; Source = 'R16'; Title = 'PIN length'; Run = {
                param($d)
                if ($d.platform -eq 'mac') { return New-Result 'Check' 'Password rules on a Mac need checking by hand.' }
                # Windows Hello uses 6 when no policy is set.
                if ($null -eq $d.pinMin -or $d.pinMin -ge 6) { return New-Result 'Pass' 'At least 6 characters.' }
                New-Result 'Fail' "Allows PINs of $($d.pinMin) characters." 'Require at least 6.'
            }
        }
        [pscustomobject]@{ Id = 'autorun'; Control = 'Secure configuration'; Test = 0; Source = 'R16'; Title = 'AutoRun off'; Run = {
                param($d)
                if ($d.platform -eq 'mac') { return New-Result 'Pass' 'macOS has no AutoRun.' }
                if ($d.autoRun -eq 255) { return New-Result 'Pass' 'Off for every kind of drive.' }
                # Modern Windows asks before running anything from most drives, so this is not a certain fail.
                New-Result 'Check' 'No policy turns it off for every kind of drive.' 'Set NoDriveTypeAutoRun to 255 by policy, or show that nothing runs without asking.'
            }
        }
    )
}

function Import-DeviceEvidence {
    <#
    .SYNOPSIS
    Reads the files saved by the two collectors.
    #>
    param([Parameter(Mandatory)] [string] $Path)
    $files = @(Get-ChildItem $Path -File | Where-Object Name -Match '\.(json|mac\.txt)$' | Sort-Object Name)
    if (-not $files) { throw "No device files found in $Path" }
    $devices = foreach ($file in $files) {
        if ($file.Extension -eq '.json') {
            $device = Get-Content $file.FullName -Raw | ConvertFrom-Json
            if ($device.schema -ne 1 -or $device.platform -ne 'windows' -or $device.kind -notin 'client', 'server' -or -not $device.build) { throw "$($file.Name) is not a device file this version understands." }
        }
        else {
            $v = @{}
            foreach ($line in Get-Content $file.FullName) { $key, $value = $line -split '=', 2; if ($value) { $v[$key] = $value } }
            if ($v.version -notmatch '^\d+(\.\d+){0,2}$') { throw "$($file.Name) is not a device file this version understands." }
            $flag = { param($x) if ($x -in 'true', '1') { $true } elseif ($x -in 'false', '0') { $false } }
            $firewall = & $flag $v.firewall
            $guest = & $flag $v.guest
            $device = [pscustomobject]@{
                platform = 'mac'; name = $v.name; collected = $v.collected; kind = 'mac'; os = "macOS $($v.version)"; edition = 'macOS'; build = $v.version; version = $v.version
                firewall = if ($null -ne $firewall) { @([pscustomobject]@{ name = 'macOS firewall'; enabled = $firewall; blocksInbound = $true }) }
                accounts = if ($null -ne $guest) { @([pscustomobject]@{ name = 'Guest'; guest = $true; enabled = $guest }) }
                signedIn = if ($v.person) { [pscustomobject]@{ name = $v.person; administrator = & $flag $v.administrator; adminGroups = 0 } }
                gatekeeper = & $flag $v.gatekeeper; autoInstall = & $flag $v.autoInstall
            }
        }
        if (-not $device.name) { throw "$($file.Name) has no device name." }
        $device | Add-Member File $file.Name
        $device | Add-Member Hash (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLower()
        $device
    }
    $repeat = $devices | Group-Object name | Where-Object Count -GT 1
    if ($repeat) { throw "There are two files for $($repeat[0].Name). Keep the newest." }
    $devices
}

function Get-QuestionResult($Questions, $Answers, [datetime] $Now) {
    foreach ($answer in $Answers.PSObject.Properties) {
        # A misspelt id would otherwise be ignored without anyone knowing.
        if ($answer.Name -notin $Questions.id) { throw "answers.json: '$($answer.Name)' is not a question." }
        if ($answer.Value.result -notin 'Pass', 'Fail') { throw "answers.json: '$($answer.Name)' must be Pass or Fail." }
        if ($answer.Value.result -eq 'Pass' -and -not ($answer.Value.evidence -and $answer.Value.by -and $answer.Value.date)) { throw "answers.json: '$($answer.Name)' needs evidence, by and date to pass." }
        if ($answer.Value.date -and [datetime]$answer.Value.date -gt $Now) { throw "answers.json: '$($answer.Name)' is dated in the future." }
    }
    foreach ($question in $Questions) {
        $answer = $Answers.($question.id)
        [pscustomobject]@{
            Id = $question.id; Control = $question.control; Test = $question.test; Source = $question.source; Title = $question.ask; Device = $null
            Status = if ($answer) { $answer.result } else { 'Check' }
            Reason = if ($answer) { "$($answer.evidence)$(if ($answer.by) { " ($($answer.by), $($answer.date))" })" } else { 'Not answered yet.' }
            Fix    = if (-not $answer -or $answer.result -eq 'Fail') { $question.how }
        }
    }
}

function Get-CloudResult($Services) {
    # Services that share a sign-in only need testing once (T16), so results are grouped by sign-in.
    if (-not $Services) {
        return [pscustomobject]@{ Id = 'cloud'; Control = 'User access'; Test = 4; Source = 'R20, T16'; Title = 'MFA on every cloud service'; Device = $null; Status = 'Check'; Reason = 'No cloud services are listed. They cannot be left out of scope.'; Fix = 'List every cloud service in cloud.json.' }
    }
    foreach ($group in $Services | Group-Object signIn) {
        foreach ($who in 'user', 'admin') {
            $tests = @($group.Group.$who | Where-Object { $null -ne $_ })
            $status = if ($false -in $tests) { 'Fail' } elseif ($tests) { 'Pass' } else { 'Check' }
            $account = @{ user = 'a normal user'; admin = 'an administrator' }[$who]
            [pscustomobject]@{
                Id = "cloud-$who"; Control = 'User access'; Test = 4; Source = 'R20, T16'; Device = $null
                Title  = "$($group.Name): MFA for $account"
                Status = $status
                Reason = "Covers $($group.Group.name -join ', '). $(@{ Pass = 'MFA was asked for.'; Fail = 'Got in without MFA.'; Check = 'Not tested yet.' }[$status])"
                Fix    = switch ($status) { 'Fail' { 'Turn on MFA for every account.' } 'Check' { "Sign in as $account in a private browser window and see if MFA is asked for." } }
            }
        }
    }
}

function Invoke-Rehearsal {
    <#
    .SYNOPSIS
    Runs every check and works out the result of each official test.
    #>
    param(
        [Parameter(Mandatory)] [psobject[]] $Device, [Parameter(Mandatory)] $Data, [Parameter(Mandatory)] [psobject[]] $Question,
        $Answers = [pscustomobject]@{}, [psobject[]] $Cloud = @(), [datetime] $Now = [datetime]::UtcNow
    )
    $rules = Get-DeviceRule
    $results = @(
        foreach ($item in $Device) {
            foreach ($rule in $rules) {
                $result = & $rule.Run $item $Data $Now
                [pscustomobject]@{ Id = $rule.Id; Control = $rule.Control; Test = $rule.Test; Source = $rule.Source; Title = $rule.Title; Device = $item.name; Status = $result.Status; Reason = $result.Reason; Fix = $result.Fix }
            }
        }
        Get-QuestionResult $Question $Answers $Now
        Get-CloudResult $Cloud
    )
    $combine = { param($all) if ('Fail' -in $all.Status) { 'Fail' } elseif (-not $all -or 'Check' -in $all.Status) { 'Check' } else { 'Pass' } }
    $names = 'Outside vulnerability scan', 'Security updates on devices', 'Malware protection', 'MFA on cloud services', 'Separate admin accounts'
    $tests = foreach ($number in 1..5) {
        $mine = @($results | Where-Object Test -EQ $number)
        [pscustomobject]@{ Number = $number; Name = $names[$number - 1]; Status = & $combine $mine; Fails = @($mine | Where-Object Status -EQ 'Fail').Count; Checks = @($mine | Where-Object Status -EQ 'Check').Count }
    }
    $basics = & $combine @($results | Where-Object Test -EQ 0)
    $done = @($results | Where-Object { $_.Test -and $_.Status -ne 'Check' })
    # An assessor is likely to pick one device of each kind, because devices built the same way should give the same result.
    $sample = foreach ($group in $Device | Group-Object kind, build, edition) { [pscustomobject]@{ Kind = "$($group.Group[0].os)"; Count = $group.Count; Pick = $group.Group.name | Sort-Object | Select-Object -First 1 } }
    [pscustomobject]@{
        Status  = & $combine @($tests + [pscustomobject]@{ Status = $basics })
        Tests   = $tests
        Basics  = $basics
        Results = $results
        Devices = $Device
        Sample  = @($sample)
        # The certification body may allow a pass when under 5% of tests fail and the problems are minor (T19).
        FailRate = if ($done) { [math]::Round(100 * @($done | Where-Object Status -EQ 'Fail').Count / $done.Count, 1) } else { 0 }
        Now     = $Now
        Checked = $Data.checked
    }
}

function Get-FixList($Rehearsal) {
    <#
    .SYNOPSIS
    What to do, with the changes that clear the most failures first.
    #>
    $Rehearsal.Results | Where-Object Status -EQ 'Fail' | Group-Object Id, Fix | ForEach-Object {
        [pscustomobject]@{ Fix = $_.Group[0].Fix; Title = $_.Group[0].Title; Source = $_.Group[0].Source; Official = [bool]$_.Group[0].Test; Devices = @($_.Group.Device | Where-Object { $_ }); Count = $_.Count; Reason = $_.Group[0].Reason }
    } | Sort-Object @{ Expression = 'Official'; Descending = $true }, @{ Expression = 'Count'; Descending = $true }, Title
}

Export-ModuleMember -Function Get-PatchResult, Get-SupportResult, Get-DeviceRule, Import-DeviceEvidence, Invoke-Rehearsal, Get-FixList
