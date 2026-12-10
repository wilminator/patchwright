# Schedule a restart 10 seconds out so this command can return before the
# connection drops. Exit code 1190 means a shutdown is already scheduled.
$r = Invoke-PWNative 'shutdown.exe' @('/r', '/t', '10', '/c', 'Patchwright')
Write-PWResult @{ exitCode = [int]$r.ExitCode; output = $r.Output }
