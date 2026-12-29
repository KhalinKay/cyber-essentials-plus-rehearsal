# Cyber Essentials Plus rehearsal

Practise a Cyber Essentials Plus assessment before you pay for the real one. It collects the settings from your Windows PCs, servers and Macs, runs the five official tests as far as software can, and tells you what to fix first.

Cyber Essentials Plus is the UK government-backed scheme where an assessor tests your devices. **One failed check can fail the whole assessment.**

It follows the current rules: [Requirements for IT Infrastructure v3.3](https://www.ncsc.gov.uk/cyberessentials/resources) (April 2026) and the Plus Test Specification v3.2. Every result gives the page it comes from.

![Example report](report.png)

## Try it

You need [PowerShell 7](https://learn.microsoft.com/powershell/scripting/install/installing-powershell). A made-up company is included.

```powershell
./Start-Rehearsal.ps1 -Sample
```

## Use it for real

1. **Get the latest fix dates.** Nothing about your devices is sent.
   ```powershell
   ./Update-FixData.ps1
   ```
2. **Collect from each device** into `evidence/devices`. Both collectors only read. Run them as an administrator, while the device's usual person is signed in. The Windows one works in the PowerShell that comes with Windows.
   ```powershell
   .\Get-WindowsEvidence.ps1 -Path evidence\devices
   ```
   ```bash
   sudo ./get-mac-evidence.sh evidence/devices
   ```
3. **Add what software can't see.** Copy `samples/answers.json` and `samples/cloud.json` into `evidence`, and fill them in. The questions are in `questions.json`. A pass needs evidence, a name and a date.
4. **Rehearse.**
   ```powershell
   ./Start-Rehearsal.ps1 -Path evidence
   ```

**Keep the `evidence` folder private.** It lists your devices, accounts and weak spots.

## The 14-day rule

Serious security fixes must be installed within 14 days of release. This is the hardest part to check, because "is it up to date?" isn't the question. A device can be missing an update and still pass, if the update is new enough.

The tool reads Microsoft's own security data and works out which serious holes each Windows build still has, and how long a fix has been available. It handles some awkward cases:

- **Serious** means rated critical, CVSS 7 or above, or no details given. The last one is easy to miss, and it covers every macOS update.
- **Windows 11 24H2 and Windows Server 2025** share build number 26100 but get different fixes.
- **Hotpatched devices** have lower build numbers than other devices with the same fixes, so they look out of date when they aren't.
- **Old data can't prove a pass.** If the fix data is more than 14 days old, an unknown fix could already be overdue, so the result is "To check".

## How it treats doubt

Results are Pass, Fail or To check. Anything it can't read is To check, never Pass. The whole rehearsal passes only when every check does.

## Tests

```powershell
Invoke-Pester tests
```

GitHub also runs both collectors on a real Windows Server and a real Mac on every push. The fix data was compared with Microsoft's raw files by a separate script, and matched on all 680 counts across 15 Windows versions.

## Limits

- It is practice. Only a certification body can award a certificate, and your assessor's judgement decides.
- It checks the operating system's updates, not other software. You still need an approved vulnerability scanner for browsers, Office and the rest.
- Microsoft doesn't publish release dates in this data, so the tool uses the day most of an update's fixes were published.
- Support dates come from [endoflife.date](https://endoflife.date), which is run by volunteers. Apple doesn't publish end dates, so the macOS ones are estimates.
- Lockout and password settings are the device's own. Accounts in Entra ID or Active Directory can have different rules.
- Linux, phones and tablets need checking by hand.
