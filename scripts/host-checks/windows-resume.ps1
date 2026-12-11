# Patchwright host check: RESUME (Windows, PowerShell 4.0 or later). Use as a
# group's resume script, after validation passed.
#
# Runs $ResumeCommand (if set) to put the host back in service, then retires
# the recording of windows-drain.ps1 (kept as *.prev) so a later run cannot
# compare against an old one. Exit 0 = back in service.

# Settings: edit these lines when you add the script to Patchwright.
$ResumeCommand = ''     # e.g. 'Resume-ClusterNode -Failback Immediate' or 'Start-Service W3SVC'
$StateDir = Join-Path $env:ProgramData 'Patchwright\host-checks'

$ErrorActionPreference = 'Stop'
try {
    if ($ResumeCommand) {
        Write-Output "resuming: $ResumeCommand"
        Invoke-Expression $ResumeCommand
    }
    foreach ($f in 'services.running', 'services.failed', 'ports.tcp', 'recorded.at') {
        $p = Join-Path $StateDir $f
        if (Test-Path $p) { Move-Item -Force $p "$p.prev" }
    }
    Write-Output 'back in service'
    exit 0
} catch {
    Write-Output "resume failed: $($_.Exception.Message)"
    exit 1
}
