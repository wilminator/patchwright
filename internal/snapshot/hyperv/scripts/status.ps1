# status: a VM's state, heartbeat and whether a checkpoint still exists.
# $PW.vmId, $PW.snapshotId (optional)
try {
    $vm = Get-PWVM $PW.vmId
    if (-not $vm) {
        Write-PWResult @{ notFound = 'vm' }
        return
    }
    $r = Get-PWVMStatus $vm
    $r.checkpointExists = $false
    if ($PW.snapshotId) {
        if (Get-PWCheckpoint $vm $PW.snapshotId) { $r.checkpointExists = $true }
    }
    Write-PWResult $r
} catch {
    Write-PWResult @{ error = $_.Exception.Message }
}
