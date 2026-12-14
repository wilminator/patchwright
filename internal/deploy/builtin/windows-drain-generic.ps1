# Patchwright built-in: Windows - drain (generic)
# Takes this host out of service before its reboot. Does nothing until you
# fill in a setting, so the unchanged built-in is a harmless no-op.
# Set the values in the HA group dialog (the @param lines below declare the form).
# Steps, in order, each only when set:
#   1. create $MaintFile (a marker other tools can look at)
#   2. run $Hook (PowerShell text, e.g. a call that disables this node
#      in the load balancer)
#   3. stop $StopServices in the order given
# @param StopServices services "Services to stop, in order"
# @param Hook text "PowerShell to run (a terminating error fails the drain)"
# @param MaintFile text "Marker file to create"
$StopServices = @()     # e.g. @('W3SVC', 'WAS')
$Hook = ''              # PowerShell text; a terminating error fails the drain
$MaintFile = ''         # e.g. 'C:\ProgramData\Patchwright\maintenance'

$ErrorActionPreference = 'Stop'
if ($StopServices.Count -eq 0 -and $Hook -eq '' -and $MaintFile -eq '') {
    Write-Output 'drain: nothing configured, no action taken'
    exit 0
}
if ($MaintFile -ne '') {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $MaintFile) | Out-Null
    New-Item -ItemType File -Force -Path $MaintFile | Out-Null
    Write-Output ('created ' + $MaintFile)
}
if ($Hook -ne '') {
    Write-Output 'running drain hook'
    Invoke-Expression $Hook
}
foreach ($name in $StopServices) {
    Write-Output ('stopping ' + $name)
    Stop-Service -Name $name -Force
}
Write-Output 'drain done'
