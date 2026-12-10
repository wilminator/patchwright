# Remove the scheduled task, and the work directory when asked. The task is
# only deleted, never ended: stopping Windows Update mid-install can leave
# the servicing stack in a bad state.
$task = [string]$PW.task
$dir = [string]$PW.dir
$r = Invoke-PWNative 'schtasks.exe' @('/Delete', '/TN', $task, '/F')
$removed = $false
if ($PW.removeDir -and (Test-Path -Path $dir)) {
    Remove-Item -Path $dir -Recurse -Force
    $removed = $true
}
Write-PWResult @{ taskDeleted = ($r.ExitCode -eq 0); output = $r.Output; removed = $removed }
