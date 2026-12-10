# Shared helpers, prepended to every Patchwright Windows script.
# Target: Windows PowerShell 4.0 (Server 2012 R2) through 5.1.

# Stop on the first error so a failure never looks like an empty result.
$ErrorActionPreference = 'Stop'
# Progress records travel back over WinRM as CLIXML noise; switch them off.
$ProgressPreference = 'SilentlyContinue'

# Write-PWResult prints exactly one JSON document between marker lines so the
# Go side can ignore any banner, warning or stray output around it.
# -InputObject (not the pipeline) keeps PowerShell from unrolling arrays.
function Write-PWResult {
    param($Object)
    $json = ConvertTo-Json -InputObject $Object -Depth 4 -Compress
    Write-Output '===PW-BEGIN==='
    Write-Output $json
    Write-Output '===PW-END==='
}

# Invoke-PWNative runs an .exe and captures its exit code and output.
# Native stderr becomes an error record in Windows PowerShell; with
# ErrorActionPreference=Stop that would abort the script, so relax it here.
function Invoke-PWNative {
    param([string]$FilePath, [string[]]$ArgumentList)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& $FilePath $ArgumentList 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    New-Object PSObject -Property @{ ExitCode = $code; Output = ($lines -join "`n") }
}
