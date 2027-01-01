<#
.SYNOPSIS
  Submits lab jobs to the elevated scheduled task PatchwrightLab-Elevated
  (Register-LabRunner.ps1), without a UAC prompt, from a normal PowerShell.
.DESCRIPTION
  Writes the job to C:\PatchwrightLab\unattended\jobs\incoming, starts the task
  if it is not running (a running one picks the job up), waits for the job,
  prints its log and returns its exit code. Jobs that do not get in each
  other's way run at the same time (Start-LabUnattended.ps1). Actions (the
  runner accepts nothing else):

    build  [vm,...]      New-PatchwrightLab.ps1 -VM ...
    test   [stage,...]   Invoke-LabTests.ps1 -Stage ... (add the word
                         windows-updates for -IncludeWindowsUpdates, parallel
                         for one job per stage)
    reset  [vm,...]      Reset-PatchwrightLab.ps1 -Name ...
    remove vm,...        Remove-PatchwrightLab.ps1 -Name ...
    inspect [vm,...]     Get-LabVMConsole.ps1 -Name ...
    grow   kvmhost       make the switched-off pw-kvmhost's virtual disk 260 GB (it never shrinks)
    stop   [vm,...]      shut lab VMs down; without names, end the runner

  And about the queue itself:

    list                 running and queued jobs
    cancel <id>          drop a job that has not started
    start                start the task, for jobs left queued

  -NoWait returns the job's id instead of waiting; -JobId <id> waits for it.
.EXAMPLE
  .\Invoke-LabElevated.ps1 reset pw-ubuntu,pw-rocky
.EXAMPLE
  .\Invoke-LabElevated.ps1 build dc2,wsus -NoWait; .\Invoke-LabElevated.ps1 list
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][ValidateSet('build', 'test', 'reset', 'remove', 'inspect', 'stop', 'grow', 'list', 'cancel', 'start')][string]$Action,
    [Parameter(Position = 1)][string[]]$Items = @(),
    [int]$TimeoutMinutes = 240,
    [switch]$NoWait,
    [string]$JobId = '',
    # While waiting: drop these queued jobs when the pause file appears.
    [string[]]$CancelOnPause = @(),
    # Testing only: with another folder the scheduled task is never touched.
    [string]$Root = 'C:\PatchwrightLab'
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended
$name = 'PatchwrightLab-Elevated'
$useTask = [IO.Path]::GetFullPath($Root).TrimEnd('\') -eq 'C:\PatchwrightLab'
$dir = Join-Path $Root 'unattended'
$status = Join-Path $dir 'status.txt'
$incoming = Join-Path $dir 'jobs\incoming'
$queueDir = Join-Path $dir 'jobs\queue'
$runDir = Join-Path $dir 'jobs\running'
$idForm = '^\d{8}-\d{6}-\d{3}-[a-z0-9]{4}(_\d+)?$'

function Get-TaskRunning { $useTask -and (Get-ScheduledTask -TaskName $name).State -eq 'Running' }
function Start-Runner {
    if (-not $useTask -or (Get-TaskRunning)) { return }
    & schtasks.exe /run /tn $name | Out-Null
    if ($LASTEXITCODE) { throw "schtasks /run failed ($LASTEXITCODE)" }
}
# The job files of one id and of the stage jobs it was split into. Listed in
# the order a job moves through, so that one on the move is not missed.
function Get-JobFiles([string]$id, [string[]]$where) {
    foreach ($d in $where) { Get-ChildItem $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -ne '.exit' -and $_.Extension -ne '.tmp' -and $_.BaseName -match "^$([regex]::Escape($id))(_\d+)?$" } }
}
function Remove-QueuedJob([string]$id) {
    foreach ($f in @(Get-JobFiles $id $incoming, $queueDir)) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue; $f.BaseName }
}
function Read-Log([string]$path) {
    if (-not (Test-Path $path)) { return '' }
    $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    try { [string](New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Close() }
}

$items = @($Items | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ })

if ($Action -eq 'list') {
    foreach ($f in @(Get-ChildItem $runDir -Filter *.json -ErrorAction SilentlyContinue | Sort-Object Name)) {
        $r = Get-Content $f.FullName -Raw | ConvertFrom-Json
        [pscustomobject]@{ State = 'running'; Id = $r.Id; Job = "$($r.Action) $($r.Items -join ',')"; Since = ([datetime]$r.Started).ToString('HH:mm'); Log = $r.Log }
    }
    foreach ($f in @(Get-ChildItem $queueDir, $incoming -Filter *.job -ErrorAction SilentlyContinue | Sort-Object Name)) {
        [pscustomobject]@{ State = 'queued'; Id = $f.BaseName; Job = [string](Get-Content $f.FullName -TotalCount 1); Since = $f.LastWriteTime.ToString('HH:mm'); Log = '' }
    }
    if ($useTask -and -not (Get-TaskRunning)) { Write-Host "The task is not running: nothing above runs until '.\Invoke-LabElevated.ps1 start'." }
    return
}
if ($Action -eq 'cancel') {
    if ($items.Count -ne 1 -or $items[0] -notmatch $idForm) { throw 'cancel needs one job id (see list)' }
    $gone = @(Remove-QueuedJob $items[0])
    if (-not $gone) { throw "no queued job $($items[0]) (a running job is not stopped)" }
    Write-Host "cancelled: $($gone -join ', ')"
    return
}
if ($useTask -and -not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) {
    throw "Scheduled task $name is missing: run New-PatchwrightLab.ps1 (or Register-LabRunner.ps1) once, elevated."
}
if ($Action -eq 'start') { Start-Runner; return }
if ($env:PATCHWRIGHT_LAB_RUNNER -and -not $NoWait) { throw 'Invoke-LabElevated.ps1 was called from inside a lab job; call the lab script directly instead (it could wait for itself).' }

$id = $JobId
if ($id) {
    if ($id -notmatch $idForm) { throw "not a job id: '$id'" }
} else {
    if (-not $Action) { throw 'name an action (build, test, reset, remove, inspect, stop, grow, list, cancel, start)' }
    foreach ($i in $items) { if ($i -notmatch '^[a-z0-9-]+$') { throw "not a VM or stage name: '$i'" } }
    New-Item -ItemType Directory -Force -Path $incoming | Out-Null
    $id = '{0:yyyyMMdd-HHmmss-fff}-{1}' -f (Get-Date), [guid]::NewGuid().ToString('N').Substring(0, 4)
    $tmp = Join-Path $incoming "$id.tmp"
    Set-Content -Path $tmp -Value ("$Action " + ($items -join ',')).Trim() -Encoding ascii
    Move-Item -LiteralPath $tmp -Destination (Join-Path $incoming "$id.job")
    Write-Host "submitted job $id ($Action $($items -join ','))"
    Start-Runner
}
if ($NoWait) {
    # A runner that was just ending would not see the job: start the task again.
    for ($i = 0; $i -lt 15 -and $useTask -and (Test-Path (Join-Path $incoming "$id.job")); $i++) { Start-Sleep -Seconds 2; Start-Runner }
    return $id
}

$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$mark = "\[$([regex]::Escape($id))(_\d+)?\]"
$shown = 0; $printed = @{}; $missing = 0
while ($true) {
    if ($CancelOnPause -and (Test-Path (Join-Path $Root 'pause'))) { foreach ($c in $CancelOnPause) { $null = Remove-QueuedJob $c } }
    # Look for the job's files first, then read the status: a job writes its
    # done line before its file goes.
    $files = @(Get-JobFiles $id $incoming, $queueDir, $runDir)
    $new = @((Read-Log $status) -split "`r?`n" | Where-Object { $_ -match $mark })
    $rejected = @($new | Where-Object { $_ -match '^\S+ \S+ rejected ' })
    if ($rejected) { throw ($rejected -join "`n") }
    $total = 1
    if ("$($new -match ' split \S+ into ')" -match ' into (\d+) jobs') { $total = [int]$Matches[1] }
    $logs = @{}
    foreach ($l in $new) { if ($l -match ' start .*\[([^\]]+)\] -> (.+)$') { $logs[$Matches[1]] = $Matches[2].Trim() } }
    $done = @($new | Where-Object { $_ -match ' done  \S+ exit (\d+).*\[' })
    if ($total -eq 1 -and $logs.Count) {
        # One job: follow its log as it grows.
        $text = Read-Log (@($logs.Values)[0])
        if ($text.Length -gt $shown) { Write-Host -NoNewline $text.Substring($shown); $shown = $text.Length }
    } else {
        # One per stage: print each log when its job ends, not interleaved.
        foreach ($l in $done) {
            if ($l -match '\[([^\]]+)\]$' -and -not $printed[$Matches[1]]) {
                $k = $Matches[1]; $printed[$k] = $true
                Write-Host ''; Write-Host "######## $($l -replace '^\S+ \S+ ', '')"
                if ($logs[$k]) { Write-Host (Read-Log $logs[$k]) }
            }
        }
    }
    if ($total -gt 0 -and $done.Count -ge $total) {
        $code = ($done | ForEach-Object { [int]([regex]::Match($_, 'exit (\d+)').Groups[1].Value) } | Measure-Object -Maximum).Maximum
        Write-Host ''; exit $code
    }
    if ($files) { $missing = 0; Start-Runner }
    elseif (++$missing -ge 3) { throw "job $id is gone without a result ($($done.Count) of $total done): cancelled; see $status" }
    if ((Get-Date) -gt $deadline) { throw "no result after $TimeoutMinutes minutes for job $id; see $status" }
    Start-Sleep -Seconds $(if ($useTask) { 5 } else { 1 })
}
