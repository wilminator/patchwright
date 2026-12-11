# Uploaded and run as SYSTEM by a scheduled task (task-start.ps1).
# Restore-Computer restarts the computer by itself; the restore completes
# during that restart. If it fails before restarting, the error is written
# to result.json, which the server checks while it waits for the restart.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
try {
    $p = Get-Content -LiteralPath (Join-Path $here 'params.json') -Raw | ConvertFrom-Json
    Restore-Computer -RestorePoint ([int]$p.sequence) -Confirm:$false
} catch {
    $msg = ConvertTo-Json -InputObject @{ error = [string]$_ } -Compress
    Set-Content -LiteralPath (Join-Path $here 'result.json') -Value $msg -Encoding ASCII
}
