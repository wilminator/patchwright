# Patchwright host check: EXPECT (Windows, PowerShell 4.0 or later). Use as a
# validation script (deployment plan or cluster group) after the reboot.
#
# Passes (exit 0) when, within $WaitSeconds, every service you list below is
# running and every port you list is listening. Needs no drain step.

# Settings: edit these lines when you add the script to Patchwright.
$RequiredServices = @()  # service names, e.g. @('W3SVC', 'MSSQLSERVER')
$RequiredPorts = @()     # TCP by default, 'udp/53' for UDP, e.g. @(80, 443, 'udp/53')
$WaitSeconds = 600       # give the script a Patchwright timeout longer than this

if (-not $RequiredServices -and -not $RequiredPorts) {
    Write-Output 'nothing to check: set $RequiredServices and/or $RequiredPorts at the top of the script'
    exit 1
}

function Get-Problems {
    $problems = @()
    foreach ($n in $RequiredServices) {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if (-not $s) { $problems += "service not found: $n" }
        elseif ($s.Status -ne 'Running') { $problems += "service not running: $n ($($s.Status))" }
    }
    if ($RequiredPorts) {
        $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.LocalPort })
        $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.LocalPort })
        foreach ($p in $RequiredPorts) {
            $p = [string]$p
            if ($p -like 'udp/*') { $port = $p.Substring(4); if ($udp -notcontains $port) { $problems += "port not listening: udp/$port" } }
            else { $port = $p -replace '^tcp/', ''; if ($tcp -notcontains $port) { $problems += "port not listening: tcp/$port" } }
        }
    }
    $problems
}

$deadline = (Get-Date).AddSeconds($WaitSeconds)
do {
    $problems = @(Get-Problems)
    if (-not $problems) { Write-Output "ok: services [$($RequiredServices -join ', ')] running, ports [$($RequiredPorts -join ', ')] listening"; exit 0 }
    Start-Sleep -Seconds 10
} while ((Get-Date) -lt $deadline)
Write-Output "not healthy after $WaitSeconds s:"
$problems | ForEach-Object { Write-Output "  $_" }
exit 1
