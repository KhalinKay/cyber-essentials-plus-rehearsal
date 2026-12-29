function ConvertTo-RehearsalReport {
    <#
    .SYNOPSIS
    Turns a rehearsal into one HTML page with no outside files.
    #>
    param([Parameter(Mandatory)] $Rehearsal)
    # Device, account and software names come from other people's computers, so every value is encoded.
    function e($Text) { [Net.WebUtility]::HtmlEncode([string]$Text) }
    function table($Heads, $Rows) { "<div class=scroll><table><thead><tr>$(($Heads | ForEach-Object { "<th scope=col>$(e $_)</th>" }) -join '')</tr></thead><tbody>$($Rows -join "`n")</tbody></table></div>" }
    $word = @{ Pass = 'Pass'; Fail = 'Fail'; Check = 'To check' }
    $headline = @{ Pass = 'Ready: everything passed'; Fail = 'Not ready: you would fail today'; Check = 'Not ready: some checks are not done' }[$Rehearsal.Status]
    $results = $Rehearsal.Results
    $count = { param($s) @($results | Where-Object Status -EQ $s).Count }

    $tests = foreach ($test in $Rehearsal.Tests) {
        $detail = @(if ($test.Fails) { "$($test.Fails) failed" }; if ($test.Checks) { "$($test.Checks) to check" }) -join ', '
        "<li class=$($test.Status.ToLower())><b>$($word[$test.Status])</b><span>$($test.Number). $(e $test.Name)</span><small>$detail</small></li>"
    }
    $fixes = foreach ($fix in Get-FixList $Rehearsal) {
        $where = if ($fix.Devices) { $fix.Devices -join ', ' } else { $fix.Reason }
        "<tr><td>$(e $fix.Fix)</td><td>$(e $fix.Title)</td><td>$(e $where)</td><td>$(e $fix.Source)</td></tr>"
    }
    $rules = @($results | Where-Object Device | Select-Object Id, Title -Unique)
    $grid = foreach ($device in $Rehearsal.Devices) {
        $cells = foreach ($rule in $rules) {
            $cell = $results | Where-Object { $_.Device -eq $device.name -and $_.Id -eq $rule.Id }
            "<td class=$($cell.Status.ToLower()) title=`"$(e $cell.Reason)`">$($word[$cell.Status])</td>"
        }
        "<tr><th scope=row>$(e $device.name)<small>$(e $device.os)</small></th>$($cells -join '')</tr>"
    }
    $detail = foreach ($device in $Rehearsal.Devices) {
        $rows = $results | Where-Object Device -EQ $device.name | ForEach-Object { "<tr><td class='$($_.Status.ToLower()) tag'>$($word[$_.Status])</td><td>$(e $_.Title)</td><td>$(e $_.Reason)</td><td>$(e $_.Source)</td></tr>" }
        "<details><summary>$(e $device.name)</summary>$(table @('Result', 'Check', 'What was found', 'Source') $rows)<p class=hash>Collected $(e $device.collected). File $(e $device.File), SHA-256 $($device.Hash)</p></details>"
    }
    $manual = $results | Where-Object { -not $_.Device } | Sort-Object { @{ Fail = 0; Check = 1; Pass = 2 }[$_.Status] } | ForEach-Object {
        "<tr><td class='$($_.Status.ToLower()) tag'>$($word[$_.Status])</td><td>$(e $_.Title)</td><td>$(e $_.Reason) $(if ($_.Status -ne 'Pass') { e $_.Fix })</td><td>$(e $_.Source)</td></tr>"
    }
    $sample = $Rehearsal.Sample | ForEach-Object { "<tr><td>$(e $_.Kind)</td><td>$($_.Count)</td><td>$(e $_.Pick)</td></tr>" }
    $margin = if ($Rehearsal.Status -eq 'Fail') { "<p>$($Rehearsal.FailRate)% of the official checks done so far failed. One fail is enough to fail the assessment. The scheme can make an exception for minor problems in under 5% of tests (T19), but do not plan on it.</p>" }
    @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Cyber Essentials Plus rehearsal</title>
<style>
body{font:15px/1.5 "Segoe UI",system-ui,sans-serif;color:#1b2330;background:#fff;max-width:1240px;margin:36px auto;padding:0 22px}
h1{font-size:28px;margin:0}h2{font-size:19px;margin:36px 0 8px}.lead{font-size:18px;margin:6px 0 20px;color:#4a5566}
ol.tests{list-style:none;display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;padding:0;margin:0}
.tests li{border-radius:6px;padding:12px 14px}.tests b,.tests span,.tests small{display:block}.tests b{font-size:18px}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid #dfe4ea}
thead th{background:#f3f5f8}th small{display:block;font-weight:400;color:#4a5566}.tag{white-space:nowrap;font-weight:600}
.pass{background:#d6ecdd;color:#124a2a}.fail{background:#f8d0cc;color:#7a1712}.check{background:#fbe8c4;color:#5e3d00}
details{border:1px solid #d9dfe7;border-radius:5px;margin:8px 0;padding:9px 14px}summary{cursor:pointer;font-weight:600}.hash{font-size:12px;color:#4a5566;overflow-wrap:anywhere}
</style></head><body>
<h1>Cyber Essentials Plus rehearsal</h1>
<p class="lead">$headline. $(& $count 'Pass') passed, $(& $count 'Fail') failed, $(& $count 'Check') still to check.</p>
<h2>The five official tests</h2><ol class="tests">$($tests -join '')</ol>$margin
<h2>What to fix first</h2>$(if ($fixes) { table @('Fix', 'Fails', 'Where', 'Source') $fixes } else { '<p>Nothing has failed.</p>' })
<h2>Devices</h2><p>Hover over a box to see why.</p>$(table (@('Device') + $rules.Title) $grid)
<h2>Things a person has to check</h2>$(table @('Result', 'Question', 'Answer', 'Source') $manual)
<h2>Devices an assessor might pick</h2><p>One of each kind. Your certification body works out the real number.</p>$(table @('Kind', 'Devices', 'Example') $sample)
<h2>Evidence</h2>$($detail -join "`n")
<p>Rehearsed for $($Rehearsal.Now.ToString('yyyy-MM-dd')) with fix data from $($Rehearsal.Checked). R pages are in Requirements for IT Infrastructure v3.3. T pages are in the Plus Test Specification v3.2. This is practice, not a certificate.</p>
</body></html>
"@
}
