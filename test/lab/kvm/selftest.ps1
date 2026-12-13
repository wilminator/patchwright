#!/usr/bin/env pwsh
# Checks LabVM-libvirt.psm1 against a real KVM guest: list, stop, start,
# memory, MAC, commands in the guest and a snapshot with memory that reverts.
# Run it with run-selftest.ps1 (needs Docker on a machine with /dev/kvm).
# Invoke-Direct needs a Windows guest and is not covered.
$ErrorActionPreference = 'Stop'
$work = '/var/lib/pwkvm'
$image = 'https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img'
$vm = 'pw-kvmtest'
$script:failed = 0

function Test-Step([string]$name, [scriptblock]$block) {
    try { $r = & $block; Write-Host "PASS $name $(if ($r -is [string]) { "($r)" })" }
    catch { $script:failed++; Write-Host "FAIL $name - $($_.Exception.Message)" }
}
function Assert-True($cond, [string]$message) { if (-not $cond) { throw $message } }

& virtlogd -d
& libvirtd -d
Start-Sleep -Seconds 3
Import-Module (Join-Path $PSScriptRoot 'LabVM-libvirt.psm1') -Force

New-Item -ItemType Directory -Force $work | Out-Null
if (-not (Test-Path "$work/base.img")) {
    Write-Host 'downloading the Ubuntu cloud image'
    & curl -fsSL -o "$work/base.part" $image
    if ($LASTEXITCODE) { throw 'download failed' }
    Move-Item "$work/base.part" "$work/base.img"
}
Remove-Item "$work/disk.qcow2", "$work/seed.iso" -ErrorAction SilentlyContinue
& qemu-img create -q -f qcow2 -b "$work/base.img" -F qcow2 "$work/disk.qcow2" 8G
"#cloud-config`npackage_update: true`npackages: [qemu-guest-agent]`nruncmd: [[systemctl, start, qemu-guest-agent]]`n" | Set-Content "$work/user-data"
"instance-id: $vm`nlocal-hostname: $vm`n" | Set-Content "$work/meta-data"
& cloud-localds "$work/seed.iso" "$work/user-data" "$work/meta-data"
@"
<domain type='kvm'>
  <name>$vm</name>
  <description>patchwright-lab:selftest</description>
  <memory unit='MiB'>2048</memory>
  <vcpu>2</vcpu>
  <os><type arch='x86_64' machine='q35'>hvm</type></os>
  <features><acpi/><apic/></features>
  <cpu mode='host-passthrough'/>
  <devices>
    <disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='$work/disk.qcow2'/><target dev='vda' bus='virtio'/></disk>
    <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='$work/seed.iso'/><target dev='sda' bus='sata'/><readonly/></disk>
    <interface type='user'><mac address='52:54:00:25:00:0b'/><model type='virtio'/></interface>
    <serial type='pty'/><console type='pty'/>
    <channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0'/></channel>
  </devices>
</domain>
"@ | Set-Content "$work/domain.xml"
& virsh -c qemu:///system define "$work/domain.xml" | Out-Null
if ($LASTEXITCODE) { throw 'virsh define failed' }

try {
    Test-Step 'Get-VM lists the lab VM, off, with its note' {
        $m = Get-VM -Name $vm
        Assert-True ($m.State -eq 'Off' -and $m.Notes -like 'patchwright-lab:*') "state $($m.State), notes '$($m.Notes)'"
    }
    Test-Step 'Get-VM by wildcard' { Assert-True (@(Get-VM -Name 'pw-*').Count -eq 1) 'not found' }
    Test-Step 'MAC is reported as Hyper-V does' { $mac = (Get-VMNetworkAdapter -VMName $vm).MacAddress; Assert-True ($mac -eq '52540025000B') $mac; $mac }
    Test-Step 'Set-VMMemory and Get-VMMemory' {
        Set-VMMemory -VMName $vm -StartupBytes 3GB -MinimumBytes 3GB -MaximumBytes 3GB
        $b = (Get-VMMemory -VMName $vm).Startup
        Assert-True ($b -eq 3GB) "$b"
    }
    Test-Step 'Start-VM, and the guest agent answers' {
        Start-VM $vm
        $until = (Get-Date).AddMinutes(10)
        while ($true) {
            try { $r = Invoke-GuestProcess $vm '/bin/sh' @('-c', 'cloud-init status --wait >/dev/null; echo up'); break }
            catch { if ((Get-Date) -gt $until) { throw }; Start-Sleep -Seconds 10 }
        }
        Assert-True ($r.Stdout.Trim() -eq 'up') $r.Stdout
    }
    Test-Step 'Invoke-GuestProcess returns output and exit code' {
        $r = Invoke-GuestProcess $vm '/bin/sh' @('-c', 'echo out; echo err >&2; exit 3')
        Assert-True ($r.Code -eq 3 -and $r.Stdout.Trim() -eq 'out' -and $r.Stderr.Trim() -eq 'err') "$($r.Code) '$($r.Stdout)' '$($r.Stderr)'"
    }
    Test-Step 'a snapshot of the running VM reverts disk and memory' {
        $null = Invoke-GuestProcess $vm '/bin/sh' @('-c', 'echo before > /root/marker; echo mem > /dev/shm/marker; sync')
        Checkpoint-VM -Name $vm -SnapshotName 'lab-baseline'
        $null = Invoke-GuestProcess $vm '/bin/sh' @('-c', 'echo after > /root/marker; rm /dev/shm/marker; sync')
        $snap = Get-VMSnapshot -VMName $vm -Name 'lab-baseline'
        Assert-True $snap 'snapshot not listed'
        Restore-VMSnapshot -VMSnapshot $snap
        Start-VM $vm
        $r = Invoke-GuestProcess $vm '/bin/sh' @('-c', 'cat /root/marker /dev/shm/marker')
        Assert-True (($r.Stdout -split '\s+' -join ' ').Trim() -eq 'before mem') "'$($r.Stdout)' $($r.Stderr)"
    }
    Test-Step 'Stop-VM shuts the guest down' { Stop-VM $vm; Assert-True ((Get-VM -Name $vm).State -eq 'Off') 'still on' }
} finally {
    & virsh -c qemu:///system destroy $vm 2>$null | Out-Null
    & virsh -c qemu:///system undefine $vm --snapshots-metadata 2>$null | Out-Null
}
Write-Host "$(if ($script:failed) { 'FAILED' } else { 'OK' }): $($script:failed) failed"
exit $(if ($script:failed) { 1 } else { 0 })
