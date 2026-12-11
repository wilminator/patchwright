# LastBootUpTime is fixed for one boot, so it identifies the boot.
$os = Get-WmiObject Win32_OperatingSystem
Write-PWResult @{ boot = [string]$os.LastBootUpTime }
