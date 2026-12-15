<#
.SYNOPSIS
  Live status window for lab runs: the queued steps and, inside the running
  step, the milestones it has reached. A viewer only: closing it stops
  nothing, and it can be opened again at any time.
.DESCRIPTION
  Reads C:\PatchwrightLab\queue.log, unattended\status.txt and the running
  action's log, and redraws every few seconds.
    -Verbosity 0  queue steps and failures only
    -Verbosity 1  plus the milestones of the running step (default)
    -Verbosity 2  plus every check and the last lines of the log
  Markers: [x] done, [~] running, [ ] waiting, [!] failed, [?] warning.
.EXAMPLE
  .\Show-LabStatus.ps1 -Verbosity 2
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 2)][int]$Verbosity = 1,
    [string]$LabRoot = 'C:\PatchwrightLab',
    [int]$RefreshSeconds = 3,
    [switch]$Once,
    # Close the status window that is already open and show this one instead
    # (e.g. to change -Verbosity).
    [switch]$Replace
)
$ErrorActionPreference = 'SilentlyContinue'   # a viewer glitch never prints errors over the status
# One status window at a time: a second start (e.g. a queue restart) leaves
# the open one alone; -Replace closes it and takes over.
$pidFile = Join-Path $LabRoot 'unattended\viewer.pid'
if (-not $Once) {
    $mutex = New-Object Threading.Mutex($false, 'Local\PatchwrightLabStatusViewer')
    if (-not $mutex.WaitOne(0)) {
        if (-not $Replace) { Write-Host 'A lab status window is already open (use -Replace to restart it).'; return }
        $old = Get-Content $pidFile -ErrorAction SilentlyContinue
        if ($old) { Stop-Process -Id ([int]$old) -Force -ErrorAction SilentlyContinue }
        try { [void]$mutex.WaitOne(5000) } catch [Threading.AbandonedMutexException] { }
    }
    Set-Content -Path $pidFile -Value $PID -Encoding ascii
    $Host.UI.RawUI.WindowTitle = 'Patchwright lab status'
}
$queueLog = Join-Path $LabRoot 'queue.log'
$statusTxt = Join-Path $LabRoot 'unattended\status.txt'

function Read-Shared([string]$path) {
    # The writers keep the files open; read without locking them.
    if (-not (Test-Path $path)) { return @() }
    try {
        $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
        try { ((New-Object IO.StreamReader($fs)).ReadToEnd()) -split "`r?`n" } finally { $fs.Close() }
    } catch { @() }
}
function Write-Mark([string]$mark, [string]$text, [int]$indent = 0) {
    $color = @{ '[x]' = 'Green'; '[~]' = 'Cyan'; '[ ]' = 'DarkGray'; '[!]' = 'Red'; '[?]' = 'Yellow' }[$mark]; if (-not $color) { $color = 'Gray' }
    Write-Host ((' ' * $indent) + "$mark $text") -ForegroundColor $color
}
function Format-Age([datetime]$t) { $s = [int]((Get-Date) - $t).TotalSeconds; if ($s -ge 3600) { '{0}h{1:00}m' -f [int][math]::Floor($s / 3600), [int](($s % 3600) / 60) } else { '{0}m{1:00}s' -f [int][math]::Floor($s / 60), ($s % 60) } }

# How many checks each stage had the last times it ran, to estimate what is left.
$script:expected = @{}; $script:expectedAt = $null
function Get-ExpectedChecks {
    $files = @(Get-ChildItem (Join-Path $LabRoot 'test-results') -Filter *.json -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 40)
    if ($files -and $files[-1].LastWriteTime -ne $script:expectedAt) {
        $script:expectedAt = $files[-1].LastWriteTime; $script:expected = @{}
        foreach ($f in $files) {
            $rows = (Read-Shared $f.FullName) -join "`n" | ConvertFrom-Json
            foreach ($g in (@($rows | ForEach-Object { $_ }) | Group-Object Stage)) {
                if ($g.Count -gt $script:expected[$g.Name]) { $script:expected[$g.Name] = $g.Count }
            }
        }
    }
    $script:expected
}
# One line: the test groups and checks still to run, over all jobs.
function Get-Remaining([object[]]$running, [object[]]$waiting) {
    $expected = Get-ExpectedChecks
    $groups = 0; $checks = 0; $unknown = 0; $other = 0; $finishing = 0
    foreach ($f in $running) {
        $r = (Read-Shared $f.FullName) -join "`n" | ConvertFrom-Json
        if (-not $r) { continue }
        if ($r.Action -ne 'test') { $other++; continue }
        $seen = @{}; $cur = ''
        foreach ($l in (Read-Shared $r.Log)) {
            if ($l -match '^=== (\S+) : ') { $cur = $Matches[1]; $seen[$cur] = 0 }
            elseif ($cur -and $l -match '^\s+(PASS|FAIL|SKIP) ') { $seen[$cur]++ }
        }
        $left = 0
        foreach ($s in @($r.Items)) {
            if (-not $seen.ContainsKey($s)) { $groups++; $left++; if ($expected[$s]) { $checks += $expected[$s] } else { $unknown++ } }
            elseif ($s -eq $cur) {
                $more = [int]$expected[$s] - $seen[$s]
                if ($more -gt 0) { $groups++; $left++; $checks += $more }
            }
        }
        if (-not $left) { $finishing++ }
    }
    foreach ($f in $waiting) {
        $words = @(((Read-Shared $f.FullName) -join ' ').Trim() -split '[\s,]+' | Where-Object { $_ })
        if (-not $words -or $words[0] -ne 'test') { $other++; continue }
        foreach ($s in ($words | Select-Object -Skip 1)) {
            if ($s -eq 'parallel') { continue }
            $groups++; if ($expected[$s]) { $checks += $expected[$s] } else { $unknown++ }
        }
    }
    if (-not ($running.Count + $waiting.Count)) { return 'Still to do: nothing, all jobs have finished.' }
    $text = "Still to do: $groups test group(s), about $checks check(s)"
    if ($unknown) { $text += " plus $unknown group(s) never run before" }
    if ($other) { $text += "; $other build or other job(s)" }
    if ($finishing) { $text += "; $finishing job(s) done testing, now taking screenshots and resetting VMs" }
    $text
}
# Milestones inside one action's log (build, test, reset...).
function Show-ActionMilestones([string]$logPath, [bool]$running) {
    $lines = @(Read-Shared $logPath | Where-Object { $_ -notmatch '^(>> |PS>|\*{5}|Windows PowerShell transcript|Start time|End time|Username|RunAs|Configuration|Machine|Host Application|Process ID|PS\w+Version|PSEdition|PSCompatible|BuildVersion|CLRVersion|WSManStack|PSRemoting|Serialization)' })
    $ms = New-Object System.Collections.ArrayList
    foreach ($l in $lines) {
        if ($l -match '^==> (.+)$') { [void]$ms.Add(@{ Name = $Matches[1]; Bad = $false; Pass = 0; Fail = 0; Skip = 0; Notes = New-Object System.Collections.ArrayList }); continue }
        if ($l -match '^=== (\S+) : (.+)$') { [void]$ms.Add(@{ Name = "stage $($Matches[1]): $($Matches[2])"; Bad = $false; Pass = 0; Fail = 0; Skip = 0; Notes = New-Object System.Collections.ArrayList }); continue }
        if (-not $ms.Count) { continue }
        $m = $ms[$ms.Count - 1]
        if ($l -match '^\s+PASS ') { $m.Pass++; if ($Verbosity -ge 2) { [void]$m.Notes.Add([pscustomobject]@{ M = '[x]'; T = $l.Trim().Substring(5) }) } }
        elseif ($l -match '^\s+FAIL ') { $m.Fail++; $m.Bad = $true; [void]$m.Notes.Add([pscustomobject]@{ M = '[!]'; T = $l.Trim().Substring(5) }) }
        elseif ($l -match '^\s+SKIP ') { $m.Skip++; if ($Verbosity -ge 2) { [void]$m.Notes.Add([pscustomobject]@{ M = '[ ]'; T = 'skip: ' + $l.Trim().Substring(5) }) } }
        elseif ($l -match 'is ready\.|checkpoint lab-baseline taken|Created and started|Exists already') { [void]$m.Notes.Add([pscustomobject]@{ M = '[x]'; T = $l.Trim() }) }
        elseif ($l -match '^FAILED:|did not finish') { $m.Bad = $true; [void]$m.Notes.Add([pscustomobject]@{ M = '[!]'; T = $l.Trim() }) }
        elseif ($l -match '^WARNING:') { [void]$m.Notes.Add([pscustomobject]@{ M = '[?]'; T = $l.Trim() }) }
    }
    for ($i = 0; $i -lt $ms.Count; $i++) {
        $m = $ms[$i]
        $last = ($i -eq $ms.Count - 1)
        $mark = if ($m.Bad) { '[!]' } elseif ($last -and $running) { '[~]' } else { '[x]' }
        $counts = if ($m.Pass + $m.Fail + $m.Skip) { "  ($($m.Pass) pass, $($m.Fail) fail, $($m.Skip) skip)" } else { '' }
        Write-Mark $mark ($m.Name + $counts) 4
        $notes = @($m.Notes)
        if ($Verbosity -lt 2) { $notes = @($notes | Where-Object { $_.M -eq '[!]' -or $_.M -eq '[?]' -or ($last -and $_.M -eq '[x]' -and $m.Name -notmatch '^stage ') }) }
        foreach ($n in ($notes | Select-Object -Last 12)) { Write-Mark $n.M $n.T 8 }
    }
    if ($Verbosity -ge 2 -and $running) {
        Write-Host ''
        Write-Host '    last lines:' -ForegroundColor DarkGray
        foreach ($l in ($lines | Where-Object { $_.Trim() } | Select-Object -Last 6)) { Write-Host "      $l" -ForegroundColor DarkGray }
    }
}

do {
    $q = @(Read-Shared $queueLog)
    $startIdx = -1
    for ($i = $q.Count - 1; $i -ge 0; $i--) { if ($q[$i] -match ' queue start: ') { $startIdx = $i; break } }
    $out = New-Object System.Collections.ArrayList
    Clear-Host
    Write-Host "Patchwright lab status   $(Get-Date -Format 'HH:mm:ss')   (verbosity $Verbosity; close this window any time, the run goes on)" -ForegroundColor White
    Write-Host ''
    # A finished queue is only history: show this section while one runs.
    $finished = $startIdx -ge 0 -and @($q[$startIdx..($q.Count - 1)] -match ' queue done$').Count -gt 0
    if ($startIdx -ge 0 -and -not $finished) {
        $steps = @(($q[$startIdx] -replace '^.* queue start: ', '') -split ' \| ')
        $body = @($q[($startIdx + 1)..($q.Count - 1)] | Where-Object { $_ })
        $done = $body -match ' queue done$'
        $stepAt = @{}; $stepRes = @{}; $n = -1
        foreach ($l in $body) {
            if ($l -match '^(\S+ \S+) step: ') { $n++; $stepAt[$n] = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', $null) }
            elseif ($n -ge 0 -and $l -match '   exit (\d+)') { $stepRes[$n] = [int]$Matches[1] }
            elseif ($n -ge 0 -and $l -match '   (downloaded|already there|present:)') { $stepRes[$n] = 0 }
        }
        Write-Host "Queue (started $($q[$startIdx].Substring(0, 19)))" -ForegroundColor White
        for ($i = 0; $i -lt $steps.Count; $i++) {
            $label = $steps[$i]; if ($label.Length -gt 90) { $label = $label.Substring(0, 90) + '...' }
            if ($stepRes.ContainsKey($i)) { $mark = if ($stepRes[$i] -eq 0) { '[x]' } else { '[!]' }; $age = '' }
            elseif ($stepAt.ContainsKey($i) -and -not $done) { $mark = '[~]'; $age = "  running $(Format-Age $stepAt[$i])" }
            else { $mark = '[ ]'; $age = '' }
            Write-Mark $mark ("$label$age") 2
            $jobs = @(Get-ChildItem (Join-Path $LabRoot 'unattended\jobs\running') -Filter *.json -ErrorAction SilentlyContinue | Sort-Object Name)
            if ($Verbosity -ge 1 -and $mark -eq '[~]' -and $label -notmatch '^(download|wait-file)' -and $jobs) {
                # The runner does several jobs at once: show each.
                foreach ($f in $jobs) {
                    $r = (Read-Shared $f.FullName) -join "`n" | ConvertFrom-Json
                    if (-not $r) { continue }
                    Write-Mark '[~]' "job: $($r.Action) $($r.Items -join ',')" 4
                    Show-ActionMilestones $r.Log $true
                }
            } elseif ($Verbosity -ge 1 -and $mark -eq '[~]' -and $label -notmatch '^(download|wait-file)') {
                $st = @(Read-Shared $statusTxt)
                $cur = @($st | Where-Object { $_ -match ' start .* -> ' }) | Select-Object -Last 1
                if ($cur -and $cur -match ' -> (.+\.log)$') {
                    $logPath = $Matches[1]
                    $running = -not (@($st | Select-Object -Last 1) -match '^\S+ \S+ done ')
                    Show-ActionMilestones $logPath $running
                }
            } elseif ($mark -eq '[!]' -or ($Verbosity -ge 1 -and $mark -eq '[x]')) {
                # Failures (and, at verbosity 1+, results) the queue logged for this step.
                $k = -1; $mine = @()
                foreach ($l in $body) { if ($l -match ' step: ') { $k++; continue }; if ($k -eq $i) { $mine += $l } }
                foreach ($l in ($mine | Select-Object -First 8)) {
                    $t = ($l -replace '^\S+ \S+\s+', '')
                    if ($t -match '^exit ') { continue }
                    if ($Verbosity -ge 1 -or $t -match 'FAIL') { Write-Host "      $t" -ForegroundColor $(if ($t -match 'FAIL') { 'Red' } else { 'Gray' }) }
                }
            }
        }
    }
    # Jobs added to the scheduler directly (Invoke-LabElevated.ps1 -NoWait)
    # are in no queue: list every running and waiting job here too.
    $jobsDir = Join-Path $LabRoot 'unattended\jobs'
    $active = @(Get-ChildItem (Join-Path $jobsDir 'running') -Filter *.json -ErrorAction SilentlyContinue | Sort-Object Name)
    $waiting = @(Get-ChildItem (Join-Path $jobsDir 'queue') -Filter *.job -ErrorAction SilentlyContinue | Sort-Object Name)
    Write-Host ''
    Write-Host "Lab jobs: $($active.Count) running, $($waiting.Count) waiting" -ForegroundColor White
    Write-Host (Get-Remaining $active $waiting) -ForegroundColor Yellow
    foreach ($f in $active) {
        $r = (Read-Shared $f.FullName) -join "`n" | ConvertFrom-Json
        if (-not $r) { continue }
        Write-Mark '[~]' "$($r.Action) $($r.Items -join ',')" 2
        # The queue section above already shows these while a queue runs.
        if ($Verbosity -ge 1 -and ($startIdx -lt 0 -or $finished)) { Show-ActionMilestones $r.Log $true }
    }
    foreach ($f in $waiting) { Write-Mark '[ ]' (((Read-Shared $f.FullName) -join ' ').Trim()) 2 }
    Write-Host ''
    Write-Host "Details: $LabRoot\STATUS.md   Logs: $LabRoot\unattended\" -ForegroundColor DarkGray
    if ($Once) { break }
    Start-Sleep -Seconds $RefreshSeconds
} while ($true)
