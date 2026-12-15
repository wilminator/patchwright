# kit-stages.ps1 - the stages that run the hypervisor test kit
# (test\kit\hypervisors). Dot-sourced by Invoke-LabTests.ps1.
#
#   hyperv-snapshots  the kit against the nested host pw-hv, with settings made
#                     here (no file needed), plus the Hyper-V import source
#   hypervisor-kit    the kit against your own hypervisors and clouds: one
#                     settings file each in <LabRoot>\hypervisors

# Runs the kit and turns its rows into lab results. A warning (something the
# kit could not check) counts as a skip.
function Invoke-LabKit([hashtable]$kitArgs) {
    $kit = Join-Path $PSScriptRoot '..\..\kit\hypervisors\Test-HypervisorSnapshots.ps1'
    # 6>$null: the kit's own console lines; Add-Result prints them again.
    $kitRows = @(& $kit -Url $BaseUrl -PasswordFile $AdminPasswordFile -SkipCertificateCheck -PassThru @kitArgs 6>$null)
    if (-not $kitRows.Count) { Add-Result FAIL 'hypervisor test kit' 'it returned no results'; return }
    foreach ($r in $kitRows) {
        $status = $r.Status; $detail = $r.Detail
        if ($status -eq 'WARN') { $status = 'SKIP'; $detail = "warning: $detail" }
        Add-Result $status "kit $($r.Provider): $($r.Check)" $detail
    }
}

# ===========================================================================
Invoke-Stage 'hyperv-snapshots' 'hypervisor test kit and import source on the nested host pw-hv' {
    if (-not (Get-PwServer -Name 'pw-hv')) { Add-Result SKIP 'Hyper-V provider' 'pw-hv is not in the lab (build with -VM ...,hv)'; return }
    # Nothing else starts the nested host, and a host reboot leaves it off.
    Reset-LabVM @('pw-hv')
    $hv = Get-ServerId 'pw-hv'
    $null = Set-PwServer $hv @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id; winrm_insecure = $true }
    $null = Start-PwScan $hv | Wait-PwJob -TimeoutSec 1200
    # What an earlier run left: the guest (with its snapshot target), then the
    # import source and the provider.
    $old = Get-PwServer -Name 'pw-nested'
    if ($old) {
        foreach ($s in @((Invoke-PwApi GET "/servers/$($old.id)/snapshots").items) | Where-Object { $_.status -eq 'ready' -or $_.status -eq 'reverted' }) {
            try { $null = Remove-PwSnapshot $s.id -TimeoutSec 600 } catch { Write-Warning "snapshot $($s.id): $($_.Exception.Message)" }
        }
        Remove-PwServer -Id $old.id
    }
    Remove-LabLeftovers /import-sources 'lab-hyperv'
    Remove-LabLeftovers /snapshot-providers 'lab-hyperv'
    Update-ServerMap

    # A file on the VM's disk is changed after the snapshot, and the revert
    # must bring the old text back. The VM has no OS, so it is turned off and
    # its disk mounted on pw-hv to reach the file. PowerShell Direct into
    # pw-hv, then Hyper-V cmdlets there. (Hyper-V keeps a VM's Notes out of a
    # revert, so they prove nothing.) The names start with "lab" because the
    # script blocks run from inside the kit, which has variables of its own.
    $labHvCred = New-Object System.Management.Automation.PSCredential('pw-hv\Administrator', (ConvertTo-SecureString $LabPassword -AsPlainText -Force))
    # Writes $text to the disk if given; returns what the file says.
    $labMark = { param([string]$text) Invoke-Command -VMName pw-hv -Credential $labHvCred -ArgumentList $text -ScriptBlock {
        param([string]$text)
        $ErrorActionPreference = 'Stop'
        if ((Get-VM -Name pw-nested).State -ne 'Off') { Stop-VM -Name pw-nested -TurnOff -Force }
        $vhd = (Get-VMHardDiskDrive -VMName pw-nested)[0].Path
        $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
        try {
            if ($disk.PartitionStyle -eq 'RAW') { $null = $disk | Initialize-Disk -PartitionStyle MBR -PassThru | New-Partition -UseMaximumSize | Format-Volume -FileSystem NTFS -Confirm:$false }
            $part = Get-Partition -DiskNumber $disk.Number | Select-Object -First 1
            if (-not ([string]$part.DriveLetter).Trim([char]0, ' ')) { $part | Add-PartitionAccessPath -AssignDriveLetter; $part = Get-Partition -DiskNumber $disk.Number | Select-Object -First 1 }
            $file = "$($part.DriveLetter):\mark.txt"
            if ($text) { [IO.File]::WriteAllText($file, $text) }
            [IO.File]::ReadAllText($file)
        } finally { Dismount-VHD -Path $vhd; Start-VM -Name pw-nested }
    } }
    $labCanDirect = $true
    try { $null = & $labMark 'before snapshot' } catch { $labCanDirect = $false; $labNoDirect = $_.Exception.Message }

    Invoke-LabKit @{
        ProviderSettings = @{ hyperv = @{ HOST_SERVER = 'pw-hv'; VM_NAME = 'pw-nested'; REVERT = 'yes'; SKIP_HEARTBEAT = 'yes' } }
        # The kit's "asked directly" check, here over PowerShell Direct.
        DirectCheck = {
            param($c)
            $n = Invoke-Command -VMName pw-hv -Credential $labHvCred -ArgumentList $c.Snapshot.ref.vm.id, $c.Snapshot.ref.id -ScriptBlock {
                param($vm, $id)
                $ErrorActionPreference = 'Stop'
                @(Get-VM -Id $vm | Get-VMSnapshot | Where-Object { "$($_.Id)" -eq $id }).Count
            }
            if ($n) { 'present' } else { 'absent' }
        }
        AfterSnapshot = { if ($labCanDirect) { $null = & $labMark 'after snapshot' } }
        AfterRevert = {
            if (-not $labCanDirect) { return "VM contents not checked: $labNoDirect" }
            $n = & $labMark
            if ($n -ne 'before snapshot') { throw "the file on its disk says '$n'" }
            "file on its disk back to '$n'"
        }
    }

    # Beyond the kit: the import source finds the VM and links its snapshot
    # target, and a checkpoint works through that target.
    $prov = $null
    if (-not (Test-Step 'provider lab-hyperv (host_server_id = pw-hv) passes Test' {
        $script:prov = Invoke-PwApi POST /snapshot-providers @{ name = 'lab-hyperv'; kind = 'hyperv'; retention_hours = 24
            settings = @{ host_server_id = $hv; skip_heartbeat = $true } }
        $t = Invoke-PwApi POST "/snapshot-providers/$($script:prov.id)/test"
        Assert-True $t.ok $t.error; $true
    })) { return }
    $src = $null
    $null = Test-Step 'import source lab-hyperv lists pw-nested and links its snapshot target' {
        $script:src = Invoke-PwApi POST /import-sources @{ name = 'lab-hyperv'; kind = 'hyperv'; provider_id = $script:prov.id; settings = @{ include_powered_off = $true } }
        $run = Invoke-PwApi POST "/import-sources/$($script:src.id)/preview"
        $c = @($run.items | Where-Object { $_.name -eq 'pw-nested' })
        Assert-True ($c.Count -eq 1) ('candidates: ' + (($run.items | ForEach-Object { $_.name }) -join ', '))
        $applied = Invoke-PwApi POST "/import-sources/$($script:src.id)/apply" @{ run_id = $run.id; candidates = @($c[0].key); options = @{ snapshot_targets = $true; tags = @('lab') } }
        Assert-True ($applied.status -eq 'ok' -and -not @($applied.items | Where-Object { $_.status -in 'conflict', 'invalid', 'error' })) "apply status $($applied.status)"
        $true
    }
    Update-ServerMap
    $nid = Get-ServerId 'pw-nested'
    $null = Test-Step 'pw-nested: snapshot target points at lab-hyperv and locates the VM' {
        $t = Invoke-PwApi GET "/servers/$nid/snapshot-target"
        Assert-True ($t.provider_id -eq $script:prov.id) "provider $($t.provider_id)"
        $ref = Invoke-PwApi POST "/servers/$nid/snapshot-target/locate"
        "vm $($ref.name) $($ref.id)"
    }
    $null = Test-Step 'pw-nested: checkpoint through the imported target taken and deleted' {
        $s = New-PwSnapshot $nid -Label 'lab hyperv'
        $null = Remove-PwSnapshot $s.id
        "checkpoint $($s.ref.name)"
    }
}

# ===========================================================================
Invoke-Stage 'hypervisor-kit' 'hypervisor test kit against your own hypervisors and clouds' {
    $dir = Join-Path $LabRoot 'hypervisors'
    if (-not (Test-Path (Join-Path $dir '*.txt'))) { Add-Result SKIP 'hypervisor test kit' "no settings files in $dir"; return }
    Invoke-LabKit @{ SettingsDir = $dir }
}
