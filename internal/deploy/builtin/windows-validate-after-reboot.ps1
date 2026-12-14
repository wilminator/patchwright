# Patchwright built-in: Windows - validate after reboot
# Passes when every Automatic-start service is Running (services in
# $IgnoreServices excluded). Delayed-start services get $WaitSeconds to come
# up. If "Windows - capture state before reboot" ran before the reboot, it
# also requires every service that was running then, and every TCP port
# that was listening then, to be back. A service that Windows starts on
# demand (it has start triggers) and that ended without an error is fine.
#
# Settings: set them in the plan, group or server (the form is built from the @param lines below).
# @param WaitSeconds number "Seconds to wait for delayed-start services" default="600"
# @param IgnorePorts ports "Extra TCP ports to ignore"
# @param IgnorePortsFrom number "Dynamic ports at or above this are not compared" default="49152"
$WaitSeconds = 600
# Automatic services that stop on their own or start on demand (trigger-start).
$IgnoreServices = '^(gupdate|gupdatem|edgeupdate|edgeupdatem|sppsvc|RemoteRegistry|TrustedInstaller|MapsBroker|clr_optimization.*|CDPUserSvc.*|WbioSrvc|tiledatamodelsvc|ShellHWDetection|wuauserv|BITS|DoSvc|SysmonLog)$'
$IgnorePorts = @()          # extra TCP ports to ignore, e.g. @(135, 5985)
$IgnorePortsFrom = 49152    # dynamic ports at or above this are not compared

$ErrorActionPreference = 'Stop'
$baselineFile = Join-Path (Join-Path $env:ProgramData 'Patchwright') 'baseline.json'
$baseline = $null
if (Test-Path $baselineFile) { $baseline = Get-Content -Raw -Path $baselineFile | ConvertFrom-Json }
if ($baseline) {
    Write-Output ('comparing with baseline captured ' + $baseline.captured_at)
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')
    if ($boot -eq $baseline.boot_time) { Write-Output 'NOTE: the host has not rebooted since the baseline was captured' }
} else {
    Write-Output 'NOTE: no captured baseline on this host; checking Automatic services only.'
}

# Started by Windows when something needs it, and stopped again by itself.
# One that never started since the boot has exit code 1077, not 0.
function Test-OnDemand($s) {
    $s.State -eq 'Stopped' -and $s.ExitCode -eq 0 -and (Test-Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $s.Name + '\TriggerInfo'))
}

function Get-Problems {
    $problems = @()
    $all = @(Get-CimInstance Win32_Service)
    foreach ($s in $all) {
        if ($s.StartMode -eq 'Auto' -and $s.Name -notmatch $IgnoreServices -and $s.State -ne 'Running' -and -not (Test-OnDemand $s)) {
            $problems += ('service ' + $s.Name + ' (' + $s.DisplayName + ') is ' + $s.State)
        }
    }
    if ($baseline) {
        foreach ($name in @($baseline.services)) {
            if ($name -match $IgnoreServices) { continue }
            $now = $all | Where-Object { $_.Name -eq $name }
            if (-not $now) { $problems += ('service ' + $name + ' was running before the reboot and is gone') }
            elseif ($now.State -ne 'Running' -and -not (Test-OnDemand $now)) { $problems += ('service ' + $name + ' was running before the reboot, now ' + $now.State) }
        }
        $listening = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.LocalPort })
        foreach ($p in @($baseline.tcp)) {
            if ($p -ge $IgnorePortsFrom -or $IgnorePorts -contains $p) { continue }
            if ($listening -notcontains $p) { $problems += ('tcp port ' + $p + ' was listening before the reboot and is not') }
        }
    }
    return $problems
}

$deadline = (Get-Date).AddSeconds($WaitSeconds)
do {
    $problems = @(Get-Problems)
    if ($problems.Count -eq 0) { break }
    Start-Sleep -Seconds 10
} while ((Get-Date) -lt $deadline)

if ($problems.Count -gt 0) {
    foreach ($p in $problems) { Write-Output ('MISSING: ' + $p) }
    Write-Output ('FAIL: ' + $problems.Count + ' problem(s) after ' + $WaitSeconds + 's')
    exit 1
}
Write-Output 'PASS: all Automatic services are running and the baseline (if any) is back'
