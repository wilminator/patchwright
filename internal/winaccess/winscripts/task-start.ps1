# Register and start a one-shot scheduled task that runs windows-remote-access.ps1 as
# SYSTEM. Why not run it directly? Changing WinRM listeners from inside a
# WinRM (or SSH) session means talking to the local WinRM service from a
# network logon, which can fail with "access denied"; as SYSTEM on the
# machine itself it always works, and the result does not depend on which
# transport Patchwright used. The /ST time is in the past on purpose: the
# task only runs when we call /Run.
$task = [string]$PW.task
$script = [string]$PW.script
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$tr = $ps + ' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $script + '" -ParamsFile params.json'
$r = Invoke-PWNative 'schtasks.exe' @('/Create', '/F', '/TN', $task, '/RU', 'SYSTEM', '/RL', 'HIGHEST', '/SC', 'ONCE', '/ST', '00:00', '/TR', $tr)
if ($r.ExitCode -ne 0) { throw ('schtasks /Create failed: ' + $r.Output) }
$r = Invoke-PWNative 'schtasks.exe' @('/Run', '/TN', $task)
if ($r.ExitCode -ne 0) { throw ('schtasks /Run failed: ' + $r.Output) }
Write-PWResult @{ task = $task; started = $true }
