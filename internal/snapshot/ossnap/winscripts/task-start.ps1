# Register and start a one-shot scheduled task that runs a worker script as
# SYSTEM. wusa.exe and Restore-Computer refuse to run from a remote
# (WinRM/SSH) session, which is why this indirection exists. The /ST time
# is in the past on purpose: the task only runs when we call /Run.
$task = [string]$PW.task
$script = [string]$PW.script
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$tr = $ps + ' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $script
$r = Invoke-PWNative 'schtasks.exe' @('/Create', '/F', '/TN', $task, '/RU', 'SYSTEM', '/RL', 'HIGHEST', '/SC', 'ONCE', '/ST', '00:00', '/TR', $tr)
if ($r.ExitCode -ne 0) { throw ('schtasks /Create failed: ' + $r.Output) }
$r = Invoke-PWNative 'schtasks.exe' @('/Run', '/TN', $task)
if ($r.ExitCode -ne 0) { throw ('schtasks /Run failed: ' + $r.Output) }
Write-PWResult @{ task = $task; started = $true }
