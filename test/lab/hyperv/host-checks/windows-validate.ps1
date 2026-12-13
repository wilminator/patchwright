# Patchwright host check: VALIDATE (Windows, PowerShell 4.0 or later). Use as
# a validation script (deployment plan or cluster group) after the reboot.
#
# Passes (exit 0) when, within $WaitSeconds:
#   - every Automatic service runs, except ones that stopped cleanly on
#     purpose (exit code 0, e.g. trigger-started services) and ones that
#     already failed before the reboot;
#   - every Automatic service that was running when windows-drain.ps1 ran
#     runs again, except ones Windows starts on demand (they have start
#     triggers) that ended without an error;
#   - every TCP port that was listening then listens again.
# Without a recording from windows-drain.ps1 only the first check runs.
# Delayed-start services get time to start: the checks repeat every 10 s.
# Give the script a Patchwright timeout longer than $WaitSeconds.

# Settings: edit these lines when you add the script to Patchwright.
$WaitSeconds = 600
$IgnoreServices = @()   # e.g. @('gupdate', 'edgeupdate', 'sppsvc')
$IgnorePorts = @()      # e.g. @(5357)
$StateDir = Join-Path $env:ProgramData 'Patchwright\host-checks'

function Read-State([string]$name) {
    $p = Join-Path $StateDir $name
    if (Test-Path $p) { @(Get-Content $p | Where-Object { $_ }) } else { $null }
}
$wasRunning = Read-State 'services.running'
$wasFailed = @(Read-State 'services.failed')
$wasPorts = Read-State 'ports.tcp'
if ($null -eq $wasRunning) { Write-Output "no recording from windows-drain.ps1 in ${StateDir}: checking Automatic services only" }

function Get-Problems {
    $problems = @()
    $svc = @(Get-WmiObject Win32_Service)
    foreach ($s in $svc) {
        if ($s.State -eq 'Running') { continue }
        if ($IgnoreServices -contains $s.Name -or $wasFailed -contains $s.Name) { continue }
        $expected = $wasRunning -and ($wasRunning -contains $s.Name)
        if ($s.StartMode -ne 'Auto' -and -not $expected) { continue }
        if ($s.State -eq 'Stopped' -and $s.ExitCode -eq 0 -and (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\TriggerInfo")) { continue }
        if ($expected -or $s.ExitCode -ne 0 -or $s.State -match 'Pending') {
            $problems += "service not running: $($s.Name) ($($s.DisplayName)), state $($s.State), exit code $($s.ExitCode)"
        }
    }
    if ($wasPorts) {
        $now = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.LocalPort })
        foreach ($p in $wasPorts) {
            if ($IgnorePorts -contains [int]$p) { continue }
            if ($now -notcontains $p) { $problems += "port not listening again: tcp/$p" }
        }
    }
    $problems
}

$deadline = (Get-Date).AddSeconds($WaitSeconds)
do {
    $problems = @(Get-Problems)
    if (-not $problems) { Write-Output 'ok: services and ports are back'; exit 0 }
    Start-Sleep -Seconds 10
} while ((Get-Date) -lt $deadline)
Write-Output "not healthy after $WaitSeconds s:"
$problems | ForEach-Object { Write-Output "  $_" }
exit 1
