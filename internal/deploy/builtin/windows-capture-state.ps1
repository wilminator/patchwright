# Patchwright built-in: Windows - capture state before reboot
# Records which Automatic-start services are running and which TCP/UDP
# ports are listening, in C:\ProgramData\Patchwright\baseline.json.
# "Windows - validate after reboot" compares the host to it afterwards.
# Run it as a deployment plan's capture script (before the install) or just
# before a reboot. Needs no edits. PowerShell 4.0 compatible.
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramData 'Patchwright'
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$services = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto'" | Where-Object { $_.State -eq 'Running' } | ForEach-Object { $_.Name } | Sort-Object)
$tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
$udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')

$baseline = @{ captured_at = (Get-Date).ToUniversalTime().ToString('o'); boot_time = $boot; services = $services; tcp = $tcp; udp = $udp }
$tmp = Join-Path $dir 'baseline.json.tmp'
$baseline | ConvertTo-Json | Set-Content -Path $tmp -Encoding ASCII
Move-Item -Force -Path $tmp -Destination (Join-Path $dir 'baseline.json')

Write-Output ('baseline saved in ' + (Join-Path $dir 'baseline.json'))
Write-Output ('running automatic services: ' + $services.Count)
Write-Output ('listening tcp ports: ' + $tcp.Count + ', udp ports: ' + $udp.Count)
