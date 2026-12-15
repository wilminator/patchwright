<#
.SYNOPSIS
  Writes C:\PatchwrightLab\STATUS.md: lab VMs, the latest test results per
  stage, recent lab actions, notes (defects, queue) and how to resume.
.DESCRIPTION
  Read-only apart from STATUS.md. The test suite calls it after every stage
  and the elevated runner after every action. Free-form notes (open defects,
  what is queued) are kept in C:\PatchwrightLab\status-notes.md and copied in.
#>
[CmdletBinding()]
param([string]$LabRoot = 'C:\PatchwrightLab')
$ErrorActionPreference = 'Continue'
$ConfirmPreference = 'None'
$out = New-Object System.Collections.Generic.List[string]
$out.Add('# Patchwright Hyper-V lab status')
$out.Add('')
$out.Add("Updated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') on $env:COMPUTERNAME. Repo: $(Split-Path (Split-Path (Split-Path $PSScriptRoot)))")
$out.Add('')

$out.Add('## VMs')
$out.Add('')
try {
    $vms = @(Get-VM -ErrorAction Stop | Where-Object { $_.Notes -like 'patchwright-lab:*' } | Sort-Object Name)
    $out.Add('| VM | State | Uptime | Checkpoints |')
    $out.Add('|---|---|---|---|')
    foreach ($v in $vms) { $out.Add("| $($v.Name) | $($v.State) | $([int]$v.Uptime.TotalMinutes) min | $((@(Get-VMSnapshot -VM $v) | ForEach-Object Name) -join ', ') |") }
    if (-not $vms) { $out.Add('| (none) | | | |') }
} catch { $out.Add('(VM list needs elevation; the elevated runner fills it in.)') }
$out.Add('')

$out.Add('## Latest test results')
$out.Add('')
$rd = Join-Path $LabRoot 'test-results'
# Jobs running side by side each write their own results file: take every
# stage from the newest file that has it.
$seen = @{}; $rows = @(); $fails = @()
foreach ($file in (Get-ChildItem $rd -Filter *.json -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 60)) {
    try { $res = @(Get-Content $file.FullName -Raw | ConvertFrom-Json | ForEach-Object { $_ }) } catch { continue }
    foreach ($g in ($res | Group-Object Stage)) {
        if (-not $g.Name -or $seen.ContainsKey($g.Name)) { continue }
        $seen[$g.Name] = $true
        $rows += "| $($g.Name) | $(@($g.Group | Where-Object Status -eq 'PASS').Count) | $(@($g.Group | Where-Object Status -eq 'FAIL').Count) | $(@($g.Group | Where-Object Status -eq 'SKIP').Count) | $($file.LastWriteTime.ToString('MM-dd HH:mm')) |"
        $fails += @($g.Group | Where-Object Status -eq 'FAIL')
    }
}
if ($rows) {
    $out.Add('| Stage | Pass | Fail | Skip | Run |')
    $out.Add('|---|---|---|---|---|')
    foreach ($r in $rows) { $out.Add($r) }
    if ($fails) {
        $out.Add('')
        $out.Add('Failures:')
        foreach ($f in $fails) { $d = [string]$f.Detail; if ($d.Length -gt 300) { $d = $d.Substring(0, 300) + '...' }; $out.Add("- [$($f.Stage)] $($f.Check): $d") }
    }
} else { $out.Add('No test run yet.') }
$out.Add('')

$out.Add('## Recent lab actions (unattended runner)')
$out.Add('')
$st = Join-Path $LabRoot 'unattended\status.txt'
if (Test-Path $st) { $out.Add('```'); foreach ($l in (Get-Content $st -Tail 12)) { $out.Add($l) }; $out.Add('```') } else { $out.Add('None.') }
$out.Add('')

$notes = Join-Path $LabRoot 'status-notes.md'
if (Test-Path $notes) { foreach ($l in (Get-Content $notes)) { $out.Add($l) }; $out.Add('') }

$out.Add('## Handoff: how to resume')
$out.Add('')
$out.Add('After a shutdown: start Docker Desktop, then run from `test\lab\hyperv` in the repo (branch `feat/hyperv-lab`), in Windows PowerShell, not elevated:')
$out.Add('')
$out.Add('```powershell')
$out.Add('git pull --ff-only origin feat/hyperv-lab             # the lab scripts')
$out.Add('Remove-Item C:\PatchwrightLab\pause -ErrorAction SilentlyContinue   # a leftover pause file stops every run')
$out.Add('.\Start-LabStack.ps1                                   # lab Patchwright on https://localhost:18444, built from this checkout')
$out.Add('.\Invoke-LabElevated.ps1 test                          # full suite, every stage (resets the VMs it uses)')
$out.Add('.\Invoke-LabElevated.ps1 test health,setup,import,host-checks   # or chosen stages')
$out.Add('.\Show-LabStatus.ps1 -Verbosity 1                      # live progress window')
$out.Add('.\Invoke-LabElevated.ps1 reset pw-win2025              # one VM back to lab-baseline')
$out.Add('.\Invoke-LabElevated.ps1 inspect pw-win2012r2          # state, IPs, console PNG, all VMs')
$out.Add('.\Invoke-LabElevated.ps1 build win2012r2               # builds missing VMs only')
$out.Add('```')
$out.Add('')
$out.Add('Overnight on a laptop: plug it in and keep it awake with the lid shut (`powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 0`, then `powercfg /setactive SCHEME_CURRENT`). On a new computer: clone the repo, put the ISOs in place, start Docker Desktop, run `.\Register-LabRunner.ps1` once elevated, then queue `build ubuntu,rocky,dc,winserver,win11,hv,win2022,win2019,win2012r2` and `test` (docs/testing/hyperv-lab.md).')
$out.Add('')
$out.Add('Unattended: one step per line in `C:\PatchwrightLab\queue.txt` (for example `test`), then `schtasks /run /tn PatchwrightLab-Queue`. Create `C:\PatchwrightLab\pause` to stop a run after its current stage.')
$out.Add('')
$out.Add('Logs: `C:\PatchwrightLab\unattended\<time>-<action>.log`. Results: `C:\PatchwrightLab\test-results\`. Screenshots: `C:\PatchwrightLab\screenshots\`.')
$out.Add('The elevated task `PatchwrightLab-Elevated` runs jobs side by side where they share no VM (`.\Invoke-LabElevated.ps1 list`). Remove the lab tasks when done: `.\Register-LabRunner.ps1 -Unregister` (elevated).')
[IO.File]::WriteAllLines((Join-Path $LabRoot 'STATUS.md'), $out)
