# Register and start a one-shot scheduled task that runs the worker as
# SYSTEM. schtasks.exe works the same on 2012 R2 and 2025, unlike the
# ScheduledTasks module. The /ST time is in the past on purpose: the task
# never fires by itself, it only runs when we call /Run.
$task = [string]$PW.task
$script = [string]$PW.script
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$tr = $ps + ' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $script
$r = Invoke-PWNative 'schtasks.exe' @('/Create', '/F', '/TN', $task, '/RU', 'SYSTEM', '/RL', 'HIGHEST', '/SC', 'ONCE', '/ST', '00:00', '/TR', $tr)
if ($r.ExitCode -ne 0) { throw ('schtasks /Create failed: ' + $r.Output) }
$r = Invoke-PWNative 'schtasks.exe' @('/Run', '/TN', $task)
if ($r.ExitCode -ne 0) { throw ('schtasks /Run failed: ' + $r.Output) }
Write-PWResult @{ task = $task; started = $true }
