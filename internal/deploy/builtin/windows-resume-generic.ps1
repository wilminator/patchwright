# Patchwright built-in: Windows - resume (generic)
# Puts this host back into service after its reboot validated. The mirror
# of "Windows - drain (generic)": keep both scripts' settings in step.
# Does nothing until you fill in a setting.
# Steps, in order, each only when set:
#   1. start $StartServices in the order given
#   2. run $Hook (e.g. a call that re-enables this node in the load balancer)
#   3. remove $MaintFile
# @param StartServices services "Services to start, in order"
# @param Hook text "PowerShell to run (a terminating error fails the resume)"
# @param MaintFile text "Marker file to remove (the one the drain created)"
$StartServices = @()    # e.g. @('WAS', 'W3SVC') (services that are not Automatic)
$Hook = ''              # PowerShell text; a terminating error fails the resume
$MaintFile = ''         # the same path the drain script created

$ErrorActionPreference = 'Stop'
if ($StartServices.Count -eq 0 -and $Hook -eq '' -and $MaintFile -eq '') {
    Write-Output 'resume: nothing configured, no action taken'
    exit 0
}
foreach ($name in $StartServices) {
    Write-Output ('starting ' + $name)
    Start-Service -Name $name
}
if ($Hook -ne '') {
    Write-Output 'running resume hook'
    Invoke-Expression $Hook
}
if ($MaintFile -ne '') {
    Remove-Item -Force -Path $MaintFile -ErrorAction SilentlyContinue
    Write-Output ('removed ' + $MaintFile)
}
Write-Output 'resume done'
