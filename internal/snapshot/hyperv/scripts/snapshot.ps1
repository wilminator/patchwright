# snapshot: take a checkpoint of one VM.
# $PW.vmId, $PW.name, $PW.checkpointType ('' = use the VM's own setting,
# 'Standard' or 'ProductionOnly').
try {
    $vm = Get-PWVM $PW.vmId
    if (-not $vm) {
        Write-PWResult @{ notFound = 'vm' }
        return
    }
    # Recorded so a revert knows whether to start the VM again: applying a
    # production checkpoint always leaves the VM off.
    $before = [string]$vm.State
    # Checkpoint-VM has no "type" parameter: the type is a VM setting. To
    # force one, change the setting for this one checkpoint and put it back
    # afterwards, even if the checkpoint fails.
    $hasType = [bool]$vm.PSObject.Properties['CheckpointType']
    $used = ''
    if ($hasType) { $used = [string]$vm.CheckpointType }
    $restore = ''
    if ($PW.checkpointType) {
        if (-not $hasType) { throw 'this Hyper-V version has no checkpoint types (needs Windows Server 2016 or Windows 10); remove checkpoint_type from the provider settings' }
        if ($used -ne $PW.checkpointType) {
            Hyper-V\Set-VM -VM $vm -CheckpointType $PW.checkpointType
            $restore = $used
        }
        $used = $PW.checkpointType
    }
    try {
        $cp = Hyper-V\Checkpoint-VM -VM $vm -SnapshotName $PW.name -Passthru
    } finally {
        if ($restore) { Hyper-V\Set-VM -VM $vm -CheckpointType $restore }
    }
    Write-PWResult @{
        snapshotId     = ([string]$cp.Id).ToLower()
        name           = $cp.Name
        state          = $before
        checkpointType = $used
        created        = $cp.CreationTime.ToUniversalTime().ToString('o')
    }
} catch {
    Write-PWResult @{ error = $_.Exception.Message }
}
