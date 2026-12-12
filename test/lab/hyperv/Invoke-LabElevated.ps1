<#
.SYNOPSIS
  Runs one lab action elevated through the scheduled task
  PatchwrightLab-Elevated (Register-LabRunner.ps1), without a UAC prompt,
  and shows its log.
.DESCRIPTION
  Writes the request to C:\PatchwrightLab\unattended\request.txt, starts the
  task, waits until status.txt reports it done, prints the run's log and
  returns its exit code. Actions (nothing else is accepted by the runner):

    build  [vm,...]      New-PatchwrightLab.ps1 -VM ...
    test   [stage,...]   Invoke-LabTests.ps1 -Stage ... (add the word
                         windows-updates for -IncludeWindowsUpdates)
    reset  [vm,...]      Reset-PatchwrightLab.ps1 -Name ...
    remove vm,...        Remove-PatchwrightLab.ps1 -Name ...
.EXAMPLE
  .\Invoke-LabElevated.ps1 reset pw-ubuntu,pw-rocky
.EXAMPLE
  .\Invoke-LabElevated.ps1 build ubuntu,rocky,dc,winserver,win11,hv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)][ValidateSet('build', 'test', 'reset', 'remove', 'inspect', 'stop')][string]$Action,
    [Parameter(Position = 1)][string[]]$Items = @(),
    [int]$TimeoutMinutes = 240
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended
$name = 'PatchwrightLab-Elevated'
$dir = 'C:\PatchwrightLab\unattended'
$status = Join-Path $dir 'status.txt'
if (-not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) {
    throw "Scheduled task $name is missing: run New-PatchwrightLab.ps1 (or Register-LabRunner.ps1) once, elevated."
}
$items = @($Items | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
foreach ($i in $items) { if ($i -notmatch '^[a-z0-9-]+$') { throw "not a VM or stage name: '$i'" } }
if ($env:PATCHWRIGHT_LAB_RUNNER) { throw 'Invoke-LabElevated.ps1 was called from inside the elevated task; call the lab script directly instead (it would wait for itself).' }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
# One run at a time: the task ignores a start while it is running, so wait
# for the current run to finish before writing a new request.
$waitUntil = (Get-Date).AddMinutes($TimeoutMinutes)
while ((Get-ScheduledTask -TaskName $name).State -eq 'Running') {
    if ((Get-Date) -gt $waitUntil) { throw "$name is still busy after $TimeoutMinutes minutes" }
    Start-Sleep -Seconds 15
}
$before = if (Test-Path $status) { @(Get-Content $status).Count } else { 0 }
Set-Content -Path (Join-Path $dir 'request.txt') -Value ("$Action " + ($items -join ',')).Trim() -Encoding ascii
& schtasks.exe /run /tn $name | Out-Null
if ($LASTEXITCODE) { throw "schtasks /run failed ($LASTEXITCODE)" }

$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$log = $null; $shown = 0
while ($true) {
    $lines = if (Test-Path $status) { @(Get-Content $status) } else { @() }
    $new = @($lines | Select-Object -Skip $before)
    if (-not $log) { $s = $new | Where-Object { $_ -match ' start .* -> (.+)$' } | Select-Object -First 1; if ($s) { $log = ($s -replace '^.* -> ', '').Trim() } }
    if ($log -and (Test-Path $log)) {
        $fs = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite')
        try { $text = (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Close() }
        if ($text.Length -gt $shown) { Write-Host -NoNewline $text.Substring($shown); $shown = $text.Length }
    }
    $done = $new | Where-Object { $_ -match " done  $Action exit (\d+)" } | Select-Object -First 1
    if ($done) { $code = [int]([regex]::Match($done, 'exit (\d+)').Groups[1].Value); Write-Host ''; exit $code }
    if ($new -match 'ignored|busy:') { throw ($new -join "`n") }
    if ((Get-Date) -gt $deadline) { throw "no result after $TimeoutMinutes minutes; see $status" }
    Start-Sleep -Seconds 5
}
