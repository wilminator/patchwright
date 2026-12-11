# Restart in 10 seconds so this command returns before the connection
# drops. Exit code 1190 means a shutdown is already scheduled.
$r = Invoke-PWNative 'shutdown.exe' @('/r', '/t', '10', '/c', 'Patchwright snapshot revert')
if ($r.ExitCode -ne 0 -and $r.ExitCode -ne 1190) { throw ('shutdown.exe exit ' + $r.ExitCode + ': ' + $r.Output) }
Write-PWResult @{ exitCode = [int]$r.ExitCode }
