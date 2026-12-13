# Patchwright host check: DRAIN (Windows, PowerShell 4.0 or later). Use as a
# group's drain script, or as a validation script that runs before the reboot.
#
# Records what this host runs right now (Automatic services and listening TCP
# ports) so windows-validate.ps1 can check that all of it came back after the
# reboot. Then, if $DrainCommand is set, runs it to take the host out of
# service (cluster node, load balancer, ...). Exit 0 = drained.

# Settings: edit these lines when you add the script to Patchwright.
$DrainCommand = ''      # e.g. 'Suspend-ClusterNode -Drain -Wait' or 'Stop-Service W3SVC'
$StateDir = Join-Path $env:ProgramData 'Patchwright\host-checks'

$ErrorActionPreference = 'Stop'
try {
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    # Set-Content writes nothing for an empty list and would leave an old file.
    Get-ChildItem -Path $StateDir -File | Remove-Item -Force
    $running = @(Get-WmiObject Win32_Service -Filter "StartMode='Auto' AND State='Running'" | ForEach-Object { $_.Name } | Sort-Object -Unique)
    $running | Set-Content -Path (Join-Path $StateDir 'services.running') -Encoding ascii
    # Automatic services already stopped with an error before the reboot are
    # not held against the host afterwards.
    $broken = @(Get-WmiObject Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | Where-Object { $_.ExitCode -ne 0 } | ForEach-Object { $_.Name })
    $broken | Set-Content -Path (Join-Path $StateDir 'services.failed') -Encoding ascii
    # Ports from the dynamic range (49152 and up: RPC endpoints and the like)
    # get new numbers after every restart, so only fixed ports are recorded.
    $ports = @(Get-NetTCPConnection -State Listen | ForEach-Object { $_.LocalPort } | Where-Object { $_ -lt 49152 } | Sort-Object -Unique)
    $ports | Set-Content -Path (Join-Path $StateDir 'ports.tcp') -Encoding ascii
    (Get-Date).ToString('o') | Set-Content -Path (Join-Path $StateDir 'recorded.at') -Encoding ascii
    Write-Output "recorded $($running.Count) running Automatic services and $($ports.Count) listening TCP ports in $StateDir"
    if ($broken) { Write-Output "already stopped with an error before the reboot (not held against the host): $($broken -join ', ')" }

    if ($DrainCommand) {
        Write-Output "draining: $DrainCommand"
        Invoke-Expression $DrainCommand
    }
    exit 0
} catch {
    Write-Output "drain failed: $($_.Exception.Message)"
    exit 1
}
