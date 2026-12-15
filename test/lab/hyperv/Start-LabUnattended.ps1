<#
.SYNOPSIS
  Builds and tests the Hyper-V lab without anyone at the keyboard: one
  elevated window that runs the lab scripts, and only those, several jobs at
  once where they do not get in each other's way.
.DESCRIPTION
  Start it once, elevated (one UAC prompt). It then:

   1. waits until no ISO download is in progress in -IsoDir (a *.part file),
   2. runs New-PatchwrightLab.ps1 for -VM (missing VMs are built, existing
      ones skipped),
   3. runs Invoke-LabTests.ps1 if -RunTests,
   4. until -Hours have passed, takes jobs: one file per job in
      C:\PatchwrightLab\unattended\jobs\incoming (Invoke-LabElevated.ps1 writes
      them), or lines in unattended\request.txt. A job is one of these, and
      nothing else is ever run:

        build [vm,vm,...]      New-PatchwrightLab.ps1 -VM ...
        test [stage,stage,...] Invoke-LabTests.ps1 -Stage ...; the word
                               windows-updates adds -IncludeWindowsUpdates;
                               'parallel' makes one job per stage
        reset [vm,vm,...]      Reset-PatchwrightLab.ps1 -Name ...
        inspect [vm,vm,...]    Get-LabVMConsole.ps1 -Name ... (read-only)
        remove vm,vm,...       Remove-PatchwrightLab.ps1 -Name ... (VMs only)
        stop vm,vm,...         shuts those lab VMs down
        stop                   drops the queued jobs and ends this window
                               once the running ones finish

  A job starts when the VMs and other things it needs are free
  (LabScheduler.ps1), there is memory for the VMs it starts, and fewer than
  -MaxJobs are running. Jobs that need the same thing run in the order they
  were submitted. Each runs in its own process (Invoke-LabJob.ps1) and logs to
  C:\PatchwrightLab\unattended\<time>-<action>-<id>.log; status.txt next to it
  has one start and one done line per job.

  With -Once (the scheduled task, which ends a run after 6 hours) no job
  starts after -StartCutoffHours; jobs still queued then stay for the next
  start (and are dropped after a day). Jobs a killed runner left as running are
  picked up again, or marked interrupted when their process is gone.

  What this means for security: the scripts run with your administrator
  rights, and anyone who can edit them or write the job files (you, and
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
    # Run the queued jobs and exit when none is left (how the scheduled task
    # Register-LabRunner.ps1 makes uses it; no waiting, no initial build).
    [switch]$Once,
    [double]$StartCutoffHours = 5,
    [ValidateRange(1, 16)][int]$MaxJobs = 4,
    # Memory left to Windows, Docker and running VMs that still grow.
    [double]$ReserveGB = 8,
    # Testing the scheduling only: no elevation, no lab script, each job just
    # sleeps -StubSeconds. Needs a -Root other than C:\PatchwrightLab.
    [switch]$DryRun,
    [string]$Root = 'C:\PatchwrightLab',
    [double]$StubSeconds = 2,
    [double]$FreeGB = 64
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended
$realRoot = [IO.Path]::GetFullPath($Root).TrimEnd('\') -eq 'C:\PatchwrightLab'
if ($DryRun -and $realRoot) { throw '-DryRun needs its own -Root' }
if (-not $DryRun) {
    if (-not $realRoot) { throw '-Root is only for -DryRun' }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this from an elevated PowerShell (Run as administrator).'
    }
}
$here = $PSScriptRoot
. (Join-Path $here 'LabScheduler.ps1')
$dir = Join-Path $Root 'unattended'
$incoming = Join-Path $dir 'jobs\incoming'
$queueDir = Join-Path $dir 'jobs\queue'
$runDir = Join-Path $dir 'jobs\running'
New-Item -ItemType Directory -Force -Path $incoming, $queueDir, $runDir | Out-Null
$request = Join-Path $dir 'request.txt'
$status = Join-Path $dir 'status.txt'
$began = Get-Date
$until = $began.AddHours($Hours)
$startUntil = if ($Once) { $began.AddHours($StartCutoffHours) } else { $until }
$poll = if ($DryRun) { 0.5 } else { 5 }

function Write-Status([string]$text) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $text
    # A waiting caller may have the file open: retry.
    for ($i = 0; $i -lt 20; $i++) { try { Add-Content -Path $status -Value $line -Encoding ascii -ErrorAction Stop; break } catch { Start-Sleep -Milliseconds 250 } }
    Write-Host $line
}

$script:seq = 0
function New-JobId { $script:seq++; '{0:yyyyMMdd-HHmmss-fff}-r{1:000}' -f (Get-Date), ($script:seq % 1000) }

# Turns one submitted line into queued job files (several for 'test parallel').
function Add-Job([string]$line, [string]$id) {
    try {
        $job = ConvertTo-LabJob $line $here
        if ($job.Verb -eq 'stop' -and -not $job.Items) { Write-Status "stop requested [$id]"; $script:stopping = $true; return }
        if ($script:stopping) { throw 'the runner is stopping' }
        if ($job.Verb -eq 'build' -and -not $job.Items) { $job.Items = $VM }
        $lines = @(Split-LabTestJob $job $here)
        if ($lines.Count -gt 1 -or $job.Items -contains 'parallel') {
            Write-Status "split $($job.Verb) into $($lines.Count) jobs [$id]"
            for ($i = 0; $i -lt $lines.Count; $i++) { Set-Content -Path (Join-Path $queueDir ('{0}_{1:00}.job' -f $id, $i)) -Value $lines[$i] -Encoding ascii }
        } else {
            Set-Content -Path (Join-Path $queueDir "$id.job") -Value $lines[0] -Encoding ascii
        }
    } catch {
        Write-Status "rejected '$line': $($_.Exception.Message) [$id]"
    }
}

function Read-Incoming {
    foreach ($f in @(Get-ChildItem $incoming -Filter *.job -File | Sort-Object Name)) {
        try { $line = [string](Get-Content $f.FullName -TotalCount 1) } catch { continue }
        $id = $f.BaseName
        if ($id -notmatch '^\d{8}-\d{6}-\d{3}-[a-z0-9]{4}$') { $id = New-JobId }
        Add-Job $line $id
        Remove-Item -LiteralPath $f.FullName -Force
    }
    if (Test-Path $request) {
        try { $lines = @(Get-Content $request); Remove-Item $request -Force } catch { return }
        foreach ($l in $lines) { if ($l.Trim()) { Add-Job $l.Trim() (New-JobId) } }
    }
}

function Get-LabState {
    $vms = @{}
    if ($DryRun) {
        $f = Join-Path $Root 'vms.txt'   # "name state" lines
        if (Test-Path $f) { foreach ($l in (Get-Content $f)) { $n, $s = $l -split '\s+'; if ($n) { $vms[$n] = $s } } }
        $ready = Test-Path (Join-Path $Root 'keys\lab-password.txt')
    } else {
        foreach ($v in @(Get-VM -ErrorAction SilentlyContinue)) { $vms[$v.Name] = [string]$v.State }
        $ready = (Test-Path (Join-Path $Root 'keys\lab-password.txt')) -and (Test-Path (Join-Path $Root 'keys\patchwright_lab_ed25519')) -and
            [bool](Get-VMSwitch -Name PatchwrightLab -ErrorAction SilentlyContinue) -and [bool](Get-NetNat -Name PatchwrightLabNAT -ErrorAction SilentlyContinue)
    }
    @{ Images = Join-Path $Root 'images'; Ready = $ready; Vms = $vms }
}

function Get-QueuedJobs($lab) {
    foreach ($f in @(Get-ChildItem $queueDir -Filter *.job -File | Sort-Object Name)) {
        $id = $f.BaseName
        if ($id -notmatch '^[a-z0-9_-]+$') { Remove-Item -LiteralPath $f.FullName -Force; continue }
        try {
            # The id starts with the time of submission.
            $age = if ($id -match '^\d{8}-\d{6}') { (Get-Date) - [datetime]::ParseExact($Matches[0], 'yyyyMMdd-HHmmss', $null) } else { (Get-Date) - $f.LastWriteTime }
            if ($age.TotalDays -gt 1) { throw 'submitted more than a day ago; submit it again' }
            $job = ConvertTo-LabJob ([string](Get-Content $f.FullName -TotalCount 1)) $here
        } catch {
            if (Test-Path $f.FullName) { Write-Status "rejected $($f.Name): $($_.Exception.Message) [$id]"; Remove-Item -LiteralPath $f.FullName -Force }
            continue
        }
        $claims = [string[]]@(Get-LabClaims $job $lab)
        [pscustomobject]@{ Id = $id; File = $f.FullName; Verb = $job.Verb; Items = $job.Items; Claims = $claims; GB = (Get-LabJobGB $job $claims $lab) }
    }
}

function Get-RunningJobs {
    foreach ($f in @(Get-ChildItem $runDir -Filter *.json -File | Sort-Object Name)) {
        try { Get-Content $f.FullName -Raw | ConvertFrom-Json } catch { Remove-Item -LiteralPath $f.FullName -Force }
    }
}

# Alive and the same process (a PID can be used again).
function Test-JobAlive($r) {
    $p = Get-Process -Id $r.Pid -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    try { $p.StartTime.ToUniversalTime().Ticks -eq [long]$r.Ticks } catch { $true }
}

function Complete-Jobs {
    foreach ($r in @(Get-RunningJobs)) {
        if (Test-JobAlive $r) { continue }
        $exit = Join-Path $runDir "$($r.Id).exit"
        $code = 1; $how = ''
        if (Test-Path $exit) { $code = [int](Get-Content $exit -TotalCount 1) } else { $how = ' (interrupted: its process ended without a result)' }
        Write-Status "done  $($r.Action) exit $code$how [$($r.Id)]"
        Remove-Item (Join-Path $runDir "$($r.Id).json"), $exit -Force -ErrorAction SilentlyContinue
        if (-not $DryRun) { try { & (Join-Path $here 'Write-LabStatus.ps1') } catch { } }
    }
}

$script:lastTestStart = [datetime]::MinValue
function Start-LabJob($q, [bool]$shotsBusy) {
    # Test runs name their results file by the second they start in.
    if ($q.Verb -eq 'test') {
        $gap = 3 - ((Get-Date) - $script:lastTestStart).TotalSeconds
        if ($gap -gt 0 -and -not $DryRun) { Start-Sleep -Seconds ([math]::Ceiling($gap)) }
        $script:lastTestStart = Get-Date
    }
    $stages = @($q.Items | Where-Object { $_ -ne 'windows-updates' })
    $noShots = $q.Verb -eq 'test' -and ($shotsBusy -or ($q.Id -match '_' -and -not @($stages | Where-Object { $LabShotStages -contains $_ })))
    $log = Join-Path $dir ('{0:yyyyMMdd-HHmmss}-{1}-{2}.log' -f (Get-Date), $q.Verb, ($q.Id -replace '^\d{8}-\d{6}-', ''))
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path $here 'Invoke-LabJob.ps1')`" -Action $($q.Verb) -Id $($q.Id) -Log `"$log`" -ExitFile `"$(Join-Path $runDir "$($q.Id).exit")`""
    if ($q.Items) { $arguments += " -Items `"$($q.Items -join ',')`"" }
    if ($WslDistro -match '^[A-Za-z0-9._-]+$') { $arguments += " -WslDistro $WslDistro" }
    if ($noShots) { $arguments += ' -NoScreenshots' }
    if ($DryRun) { $arguments += " -StubSeconds $($StubSeconds.ToString([Globalization.CultureInfo]::InvariantCulture))" }
    Remove-Item (Join-Path $runDir "$($q.Id).exit") -Force -ErrorAction SilentlyContinue
    Write-Status "start $($q.Verb) $($q.Items -join ',') [$($q.Id)] -> $log"
    $p = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList $arguments
    $ticks = 0; try { $ticks = $p.StartTime.ToUniversalTime().Ticks } catch { }
    [pscustomobject]@{ Id = $q.Id; Action = $q.Verb; Items = @($q.Items); Claims = @($q.Claims); GB = $q.GB; Shots = ($q.Verb -eq 'test' -and -not $noShots)
        Pid = $p.Id; Ticks = $ticks; Started = (Get-Date).ToString('o'); Log = $log } |
        ConvertTo-Json | Set-Content -Path (Join-Path $runDir "$($q.Id).json") -Encoding ascii
    Remove-Item -LiteralPath $q.File -Force
}

function Start-ReadyJobs {
    if (-not (Get-ChildItem $queueDir -Filter *.job -File)) { return }
    $lab = Get-LabState
    $queued = @(Get-QueuedJobs $lab)
    $running = @(Get-RunningJobs)
    $free = if ($DryRun) { $FreeGB } else { (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB }
    # A job started just now has not switched its VMs on yet.
    foreach ($r in $running) { if (((Get-Date) - [datetime]$r.Started).TotalMinutes -lt 5) { $free -= $r.GB } }
    $shotsBusy = [bool]@($running | Where-Object { $_.Shots }).Count
    foreach ($q in @(Select-LabJobs $queued $running $MaxJobs ($free - $ReserveGB))) {
        try { Start-LabJob $q $shotsBusy }
        catch {
            Write-Status "rejected $($q.Verb): could not be started: $($_.Exception.Message) [$($q.Id)]"
            Remove-Item -LiteralPath $q.File -Force -ErrorAction SilentlyContinue
        }
        if ($q.Verb -eq 'test') { $shotsBusy = $true }
    }
}

# One runner at a time. The lock is an open handle, so it goes away with the
# process however that ends.
try { $lock = [IO.File]::Open((Join-Path $dir 'action.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
catch { Write-Host 'another lab runner is running; it takes the queued jobs'; return }
try {
    $script:stopping = $false
    if (-not $Once) {
        Write-Status "unattended lab runner started; ends $($until.ToString('HH:mm')) or on 'stop'"
        # A half-downloaded ISO is invisible to the build (it looks for *.iso),
        # which would start a second download of its own. Wait for ours.
        while (-not $DryRun -and (Get-ChildItem -Path $IsoDir -Filter '*.part' -ErrorAction SilentlyContinue)) {
            if ((Get-Date) -gt $until) { Write-Status 'still downloading at the deadline; stopping'; return }
            Start-Sleep -Seconds 60
        }
        Write-Status 'no downloads in progress'
        Add-Job "build $($VM -join ',')" (New-JobId)
        if ($RunTests) { Add-Job 'test' (New-JobId) }
    } elseif (-not (Test-Path $request) -and -not (Get-ChildItem $incoming, $queueDir, $runDir -File | Where-Object { $_.Extension -in '.job', '.json' })) {
        Write-Status 'once: no request'; return
    }
    foreach ($r in @(Get-RunningJobs)) { if (Test-JobAlive $r) { Write-Status "still running from an earlier runner: $($r.Action) [$($r.Id)]" } }

    while ($true) {
        try {
            Read-Incoming
            Complete-Jobs
            if ($script:stopping) {
                foreach ($f in @(Get-ChildItem $queueDir -Filter *.job -File)) { Write-Status "rejected $($f.Name): the runner is stopping [$($f.BaseName)]"; Remove-Item -LiteralPath $f.FullName -Force }
            } elseif ((Get-Date) -lt $startUntil) { Start-ReadyJobs }
        } catch {
            Write-Status "runner error: $($_.Exception.Message) ($($_.InvocationInfo.PositionMessage -replace '\s+', ' '))"
        }
        $late = (Get-Date) -ge $startUntil
        if (-not (Get-ChildItem $runDir -Filter *.json -File)) {
            $queued = @(Get-ChildItem $queueDir -Filter *.job -File).Count
            if ($script:stopping -or $late -or ($Once -and -not $queued -and -not (Get-ChildItem $incoming -Filter *.job -File) -and -not (Test-Path $request))) {
                if ($queued) { Write-Status "$queued job(s) left queued for the next start" }
                break
            }
        }
        Start-Sleep -Milliseconds ([int]($poll * 1000))
    }
    if (-not $Once) { Write-Status 'runner ended' }
} finally {
    $lock.Close()
}
