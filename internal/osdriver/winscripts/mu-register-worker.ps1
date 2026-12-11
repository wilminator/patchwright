# Runs as SYSTEM inside a scheduled task: registers the Microsoft Update
# service so a server set to "microsoft_update" can search it. Windows
# refuses this registration from a remote logon session on many builds.
try {
    Write-PWWorkerPid
    Write-PWLog 'Registering the Microsoft Update service'
    $already = Test-PWMicrosoftUpdateRegistered
    if (-not $already) { Register-PWMicrosoftUpdate }
    $ok = Test-PWMicrosoftUpdateRegistered
    Write-PWLog ('Microsoft Update registered: ' + $ok)
    Save-PWResult @{ registered = $ok; alreadyRegistered = $already; error = '' }
} catch {
    $msg = $_.Exception.Message
    try { Write-PWLog ('Failed: ' + $msg) } catch { }
    Save-PWResult @{ registered = $false; alreadyRegistered = $false; error = $msg }
}
