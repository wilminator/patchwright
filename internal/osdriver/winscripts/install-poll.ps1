# Report install progress: new bytes of the worker's log since the last poll
# (base64, so a UTF-8 character split across polls survives), whether the
# worker process is still alive, and the result file once it exists.
# Liveness is checked BEFORE the result file: the worker writes the result
# before exiting, so "not alive and no result" really means it crashed.
$dir = [string]$PW.dir
$offset = [int64]$PW.offset
$logPath = Join-Path $dir 'progress.log'
$pidPath = Join-Path $dir 'worker.pid'
$resultPath = Join-Path $dir 'result.json'

$started = Test-Path -Path $pidPath
$alive = $false
if ($started) {
    $workerPid = 0
    [void][int]::TryParse(([IO.File]::ReadAllText($pidPath)).Trim(), [ref]$workerPid)
    if ($workerPid -gt 0) {
        if (Get-Process -Id $workerPid -ErrorAction SilentlyContinue) { $alive = $true }
    }
}
$done = Test-Path -Path $resultPath
$result = ''
if ($done) { $result = [IO.File]::ReadAllText($resultPath) }

$chunk = ''
if (Test-Path -Path $logPath) {
    $fs = New-Object IO.FileStream($logPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        $len = $fs.Length - $offset
        if ($len -gt 65536) { $len = 65536 }
        if ($len -gt 0) {
            [void]$fs.Seek($offset, [IO.SeekOrigin]::Begin)
            $buf = New-Object byte[] ([int]$len)
            $n = $fs.Read($buf, 0, [int]$len)
            $chunk = [Convert]::ToBase64String($buf, 0, $n)
            $offset = $offset + $n
        }
    } finally {
        $fs.Dispose()
    }
}
Write-PWResult @{ chunk = $chunk; offset = $offset; started = $started; alive = $alive; done = $done; result = $result }
