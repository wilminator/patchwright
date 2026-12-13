<#
.SYNOPSIS
  Builds and tests the Hyper-V lab without anyone at the keyboard: one
  elevated window that runs the lab scripts, and only those, for a few hours.
.DESCRIPTION
  Start it once, elevated (one UAC prompt). It then:

   1. waits until no ISO download is in progress in -IsoDir (a *.part file),
   2. runs New-PatchwrightLab.ps1 for -VM (missing VMs are built, existing
      ones skipped),
   3. runs Invoke-LabTests.ps1 if -RunTests,
   4. then, until -Hours have passed, watches the request file
      C:\PatchwrightLab\unattended\request.txt. Each line written there is
      one of these, and nothing else is ever run:

        build [vm,vm,...]      New-PatchwrightLab.ps1 -VM ...
        test [stage,stage,...] Invoke-LabTests.ps1 -Stage ...; 'parallel' runs
                               it in two lanes, and the word
                               windows-updates adds -IncludeWindowsUpdates
        reset [vm,vm,...]      Reset-PatchwrightLab.ps1 -Name ...
        inspect [vm,vm,...]    Get-LabVMConsole.ps1 -Name ... (read-only: state, console PNG)
        remove vm,vm,...       Remove-PatchwrightLab.ps1 -Name ... (VMs only)
        stop                   ends this window

  Every run is logged to C:\PatchwrightLab\unattended\<time>-<action>.log and
  its exit code to status.txt next to it. Close the window (or write "stop")
  to end it early.

  What this means for security: the scripts run with your administrator
  rights, and anyone who can edit them or write the request file (you, and
  tools running as you, such as Claude Code) can have them run elevated
  while this window is open. It is limited to these scripts and to -Hours.
.EXAMPLE
  .\Start-LabUnattended.ps1 -VM ubuntu,rocky,dc,winserver,win11,hv -RunTests -Hours 10
#>
[CmdletBinding()]
param(
    [string[]]$VM = @('ubuntu', 'rocky', 'dc', 'winserver', 'win11', 'hv'),
    [string]$WslDistro = '',
    [string]$IsoDir = $(if (Test-Path 'C:\PatchwrightLab\isodir.txt') { (Get-Content 'C:\PatchwrightLab\isodir.txt' -Raw).Trim() } else { 'D:\ISOs' }),
    [switch]$RunTests,
    [double]$Hours = 10,
    # Run the lines in request.txt once and exit (how the scheduled task
    # Register-LabRunner.ps1 makes uses it; no waiting, no initial build).
    [switch]$Once
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended
$env:PATCHWRIGHT_LAB_RUNNER = '1'   # Invoke-LabElevated.ps1 refuses to run inside the task
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (Run as administrator).'
}
$dir = 'C:\PatchwrightLab\unattended'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$request = Join-Path $dir 'request.txt'
$status = Join-Path $dir 'status.txt'
$until = (Get-Date).AddHours($Hours)
$here = $PSScriptRoot

function Write-Status([string]$text) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $text
    Add-Content -Path $status -Value $line -Encoding ascii
    Write-Host $line
}

function Invoke-LabAction([string]$action, [string]$list) {
    $items = @($list -split '[,\s]+' | Where-Object { $_ -match '^[a-z0-9-]+$' })
    $log = Join-Path $dir ('{0:yyyyMMdd-HHmmss}-{1}.log' -f (Get-Date), $action)
    Write-Status "start $action $($items -join ',') -> $log"
    $prm = @{}
    switch ($action) {
        'build' {
            $script = Join-Path $here 'New-PatchwrightLab.ps1'
            $prm.VM = if ($items) { $items } else { $VM }
            if ($WslDistro) { $prm.WslDistro = $WslDistro }
        }
        'test' {
            $script = Join-Path $here 'Invoke-LabTests.ps1'
            # 'parallel' runs stages that share no VM side by side.
            if ($items -contains 'parallel') { $script = Join-Path $here 'Invoke-LabTestsParallel.ps1'; $items = @($items | Where-Object { $_ -ne 'parallel' }) }
            if ($items -contains 'windows-updates') { $prm.IncludeWindowsUpdates = $true; $items = @($items | Where-Object { $_ -ne 'windows-updates' }) }
            if ($items) { $prm.Stage = $items }
        }
        'reset' { $script = Join-Path $here 'Reset-PatchwrightLab.ps1'; if ($items) { $prm.Name = $items } }
        'inspect' { $script = Join-Path $here 'Get-LabVMConsole.ps1'; if ($items) { $prm.Name = $items } }
        'remove' {
            if (-not $items) { Write-Status 'remove needs VM names; ignored'; return }
            $script = Join-Path $here 'Remove-PatchwrightLab.ps1'; $prm.Name = $items; $prm.Confirm = $false
        }
        'stop' {
            # Shut down lab VMs (only ones tagged as lab VMs) to free memory.
            if (-not $items) { Write-Status 'stop needs VM names; ignored'; return }
            $script = { param($Name) foreach ($n in $Name) { $v = Get-VM -Name $n -ErrorAction SilentlyContinue; if ($v -and $v.Notes -like 'patchwright-lab:*' -and $v.State -ne 'Off') { Write-Host "stopping $n"; Stop-VM -VM $v -Force } } }
            $prm.Name = $items
        }        default { Write-Status "unknown action '$action'; ignored"; return }
    }
    # One lab action at a time, also against a build started by hand (it
    # holds no lock, but two runs of this runner never overlap).
    $lock = $null
    try { $lock = [IO.File]::Open((Join-Path $dir 'action.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
    catch { Write-Status "busy: another lab action holds action.lock; $action skipped"; return }
    $code = 0
    try {
        Start-Transcript -Path $log | Out-Null
        & $script @prm
        if ($LASTEXITCODE) { $code = $LASTEXITCODE }
    } catch {
        $code = 1
        Write-Host "FAILED: $($_.Exception.Message)"
        Write-Host $_.ScriptStackTrace
    } finally {
        Stop-Transcript | Out-Null
        $lock.Close()
    }
    Write-Status "done  $action exit $code"
    try { & (Join-Path $here 'Write-LabStatus.ps1') } catch { }
}

if ($Once) {
    if (-not (Test-Path $request)) { Write-Status 'once: no request'; return }
    $lines = @(Get-Content $request); Remove-Item $request -Force
    foreach ($l in $lines) {
        $l = $l.Trim(); if (-not $l) { continue }
        $verb, $rest = $l -split '\s+', 2
        Invoke-LabAction $verb.ToLowerInvariant() ([string]$rest)
    }
    return
}
Write-Status "unattended lab runner started; ends $($until.ToString('HH:mm')) or on 'stop'"
# 1. A half-downloaded ISO is invisible to the build (it looks for *.iso),
#    which would start a second download of its own. Wait for ours.
while (Get-ChildItem -Path $IsoDir -Filter '*.part' -ErrorAction SilentlyContinue) {
    if ((Get-Date) -gt $until) { Write-Status 'still downloading at the deadline; stopping'; return }
    Start-Sleep -Seconds 60
}
Write-Status 'no downloads in progress'
Invoke-LabAction 'build' ''
if ($RunTests) { Invoke-LabAction 'test' '' }

# 2. Requests, one line each, until the deadline.
while ((Get-Date) -lt $until) {
    if (Test-Path $request) {
        $lines = @(Get-Content $request)
        Remove-Item $request -Force
        foreach ($l in $lines) {
            $l = $l.Trim()
            if (-not $l) { continue }
            $verb, $rest = $l -split '\s+', 2
            if ($verb -eq 'stop') { Write-Status 'stop requested'; return }
            Invoke-LabAction $verb.ToLowerInvariant() ([string]$rest)
        }
    }
    Start-Sleep -Seconds 20
}
Write-Status 'deadline reached; runner ended'
