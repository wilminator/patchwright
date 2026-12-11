# Shared by scripts that run as SYSTEM inside a one-shot scheduled task
# (the install worker and the Microsoft Update registration worker). The
# driver's runSystemTask uploads the script and params.json into a fresh
# directory, starts the task and polls progress.log, worker.pid and
# result.json in that directory (install-poll.ps1).
$dir = $PSScriptRoot
$utf8 = New-Object Text.UTF8Encoding($false)
$logPath = Join-Path $dir 'progress.log'
$resultPath = Join-Path $dir 'result.json'

function Write-PWLog {
    param([string]$Message)
    $line = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' ' + $Message + "`r`n"
    [IO.File]::AppendAllText($logPath, $line, $utf8)
}

# Write-PWProgress tells the driver (not people) what the worker is doing.
# The driver turns these lines into structured job progress and does not
# copy them to the job log. Percent is optional.
function Write-PWProgress {
    param([string]$Phase, [int]$Current = 0, [int]$Total = 0, [string]$Item = '', $Percent = $null)
    $o = @{ phase = $Phase; current = $Current; total = $Total; item = $Item }
    if ($null -ne $Percent) { $o.percent = [int]$Percent }
    Write-PWLog ('PWPROGRESS ' + (ConvertTo-Json -InputObject $o -Compress))
}

# Write to a temp file and rename so the poller never reads half a file.
function Save-PWResult {
    param($Object)
    $json = ConvertTo-Json -InputObject $Object -Depth 4 -Compress
    $tmp = $resultPath + '.tmp'
    [IO.File]::WriteAllText($tmp, $json, $utf8)
    Move-Item -Path $tmp -Destination $resultPath -Force
}

# Write-PWWorkerPid tells the poller the worker started, and lets it check
# whether the process is still alive.
function Write-PWWorkerPid {
    $pidTmp = Join-Path $dir 'worker.pid.tmp'
    [IO.File]::WriteAllText($pidTmp, [string]$PID, $utf8)
    Move-Item -Path $pidTmp -Destination (Join-Path $dir 'worker.pid') -Force
}

function Read-PWParams {
    [IO.File]::ReadAllText((Join-Path $dir 'params.json')) | ConvertFrom-Json
}
