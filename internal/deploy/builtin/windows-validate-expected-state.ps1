# Patchwright built-in: Windows - validate expected services and ports
# Passes only when every listed service is Running and every listed port is
# listening. Nothing needs to be captured before the reboot. It waits up to
# $WaitSeconds, then names exactly what is missing.
#
# Copy this script (Validation scripts > Copy) and fill in the lists.
$Services = @('W32Time')     # service names that MUST be running, e.g. @('W3SVC', 'MSSQLSERVER')
$TcpPorts = @()              # TCP ports that MUST be listening, e.g. @(443, 1433)
$UdpPorts = @()              # UDP ports that MUST be listening
$WaitSeconds = 600

$ErrorActionPreference = 'Stop'
function Get-Missing {
    $missing = @()
    foreach ($name in $Services) {
        $s = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $s) { $missing += ('service ' + $name + ' does not exist') }
        elseif ($s.Status -ne 'Running') { $missing += ('service ' + $name + ' is ' + $s.Status) }
    }
    if ($TcpPorts.Count -gt 0) {
        $t = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.LocalPort })
        foreach ($p in $TcpPorts) { if ($t -notcontains $p) { $missing += ('tcp port ' + $p + ' is not listening') } }
    }
    if ($UdpPorts.Count -gt 0) {
        $u = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.LocalPort })
        foreach ($p in $UdpPorts) { if ($u -notcontains $p) { $missing += ('udp port ' + $p + ' is not listening') } }
    }
    return $missing
}

$deadline = (Get-Date).AddSeconds($WaitSeconds)
do {
    $missing = @(Get-Missing)
    if ($missing.Count -eq 0) { break }
    Start-Sleep -Seconds 10
} while ((Get-Date) -lt $deadline)

if ($missing.Count -gt 0) {
    foreach ($m in $missing) { Write-Output ('MISSING: ' + $m) }
    Write-Output 'FAIL: the expected state was not reached'
    exit 1
}
Write-Output 'PASS: all expected services are running and all expected ports are listening'
