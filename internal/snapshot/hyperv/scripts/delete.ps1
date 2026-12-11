# delete: remove one checkpoint (not its children, which Hyper-V re-parents).
# $PW.vmId, $PW.snapshotId
try {
    $vm = Get-PWVM $PW.vmId
    if (-not $vm) {
        Write-PWResult @{ notFound = 'vm' }
        return
    }
    $cp = Get-PWCheckpoint $vm $PW.snapshotId
    if (-not $cp) {
        Write-PWResult @{ notFound = 'checkpoint' }
        return
    }
    # The checkpoint disappears from the list at once; merging its
    # differencing disk (.avhdx) back into the parent continues in the
    # background. The Go side polls for that.
    Hyper-V\Remove-VMSnapshot -VMSnapshot $cp -Confirm:$false
    $r = Get-PWVMStatus (Get-PWVM $PW.vmId)
    Write-PWResult $r
} catch {
    Write-PWResult @{ error = $_.Exception.Message }
}
