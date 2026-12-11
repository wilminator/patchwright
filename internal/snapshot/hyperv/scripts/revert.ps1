# revert: apply a checkpoint and, when $PW.start is true, start the VM.
# $PW.vmId, $PW.snapshotId, $PW.start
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
    # Applying a checkpoint throws away the VM's current state anyway.
    # Turning it off first (no guest shutdown: the disks are about to be
    # replaced) makes the restore behave the same on every Hyper-V version.
    $s = [string]$vm.State
    if ($s -eq 'Running' -or $s -eq 'Paused') { Hyper-V\Stop-VM -VM $vm -TurnOff -Force }
    Hyper-V\Restore-VMSnapshot -VMSnapshot $cp -Confirm:$false
    $vm = Get-PWVM $PW.vmId
    # A production checkpoint restores to Off; a standard one taken while
    # running restores to Saved. Start-VM handles both (it resumes a saved
    # VM) and returns once the VM is running, not once the guest has booted.
    $started = $false
    if ($PW.start -and [string]$vm.State -ne 'Running') {
        Hyper-V\Start-VM -VM $vm
        $started = $true
        $vm = Get-PWVM $PW.vmId
    }
    $r = Get-PWVMStatus $vm
    $r.started = $started
    Write-PWResult $r
} catch {
    Write-PWResult @{ error = $_.Exception.Message }
}
