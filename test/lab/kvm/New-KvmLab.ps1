#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Builds the Linux VMs of the lab on KVM. Run inside the lab container.
.DESCRIPTION
  The VM definitions, cloud-init user-data, first-boot check, baseline and
  import CSV are the Hyper-V lab's own: their functions are read out of
  ..\hyperv\New-PatchwrightLab.ps1, and the seed ISO is made by
  ..\hyperv\linux-image.sh. This script only supplies the KVM versions of the
  Hyper-V commands those functions call.

  Differences from the Hyper-V lab: the guests boot with BIOS firmware, they
  get qemu-guest-agent instead of the Hyper-V daemons, and lab-baseline is an
  internal qcow2 snapshot of the VM shut off (as a Production checkpoint,
  which holds no memory).
.EXAMPLE
  pwsh New-KvmLab.ps1                        # pw-ubuntu and pw-rocky
  pwsh New-KvmLab.ps1 -VM ubuntu,rocky,debian12
#>
[CmdletBinding()]
param(
    [string[]]$VM = @('ubuntu', 'rocky'),
    [int]$WaitMinutes = 25
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'
Import-Module (Join-Path $PSScriptRoot 'LabVM-libvirt.psm1') -Force

$HyperV = Join-Path $PSScriptRoot '../hyperv'
$LabRoot = '/lab'
$IsoDir = '/lab/iso'
$SubnetPrefix = '192.168.250'
$HostIP = "$SubnetPrefix.1"
$LabSubnet = "$SubnetPrefix.0/24"
$DnsServers = @('1.1.1.1', '8.8.8.8')
$DomainName = 'pwlab.test'
$DomainNetbios = 'PWLAB'
$script:KeyPath = '/lab/keys/patchwright_lab_ed25519'
$script:PubKey = ([IO.File]::ReadAllText("$($script:KeyPath).pub")).Trim()
$script:LabPassword = ([IO.File]::ReadAllText('/lab/keys/lab-password.txt')).Trim()

# ---- the Hyper-V lab's definitions and functions ---------------------------
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path (Join-Path $HyperV 'New-PatchwrightLab.ps1')), [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw "New-PatchwrightLab.ps1 does not parse: $($parseErrors[0].Message)" }
$defs = $ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$Defs' }, $true)
if (-not $defs) { throw '$Defs not found in New-PatchwrightLab.ps1' }
. ([scriptblock]::Create($defs.Extent.Text))
foreach ($name in 'Write-Step', 'Write-Note', 'Get-LabMac', 'Format-Mac', 'New-LinuxVM', 'Test-Port', 'Invoke-LabSsh', 'Test-LabReady', 'Set-LabBaseline', 'Write-Inventory',
    'New-Unattend', 'Wait-InVM', 'Initialize-LabDomain') {
    $f = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $f) { throw "function $name not found in New-PatchwrightLab.ps1" }
    $text = $f.Extent.Text
    if ($name -eq 'Initialize-LabDomain') {
        # The repository's scripts folder is mounted at /repo-scripts (compose.yaml).
        $text = $text.Replace("(Join-Path `$PSScriptRoot '..\..\..\scripts\gmsa\Set-PatchwrightGmsaDelegation.ps1')", "'/repo-scripts/gmsa/Set-PatchwrightGmsaDelegation.ps1'")
        if ($text -notlike "*'/repo-scripts/gmsa/*") { throw 'Initialize-LabDomain changed: the gMSA script path was not found' }
    }
    . ([scriptblock]::Create($text))
}

# ---- KVM versions of what New-LinuxVM calls --------------------------------
function ConvertTo-WslPath([string]$path) { $path }

# linux-image.sh's image table is the source of the file names; the download
# goes to the writable /lab/iso, taking a mounted copy first.
function Get-CloudImage([string]$distro, [string]$out) {
    $sh = Get-Content -Raw (Join-Path $HyperV 'linux-image.sh')
    $m = [regex]::Match($sh, "(?ms)^\s+$distro\)\s.*?\bfile=([^;\s]+)")
    if (-not $m.Success -or $m.Groups[1].Value.StartsWith('$')) { throw "no fixed image file name for '$distro' in linux-image.sh" }
    $file = $m.Groups[1].Value
    $base = [regex]::Match($sh, "(?ms)^\s+$distro\)\s.*?\bbase=([^;\s]+)").Groups[1].Value
    if (Test-Path "/images/$file") {
        Write-Note "using the mounted image $file"
        # Ubuntu: "<hash> *<file>". Rocky: "SHA256 (<file>) = <hash>".
        $want = Get-ChildItem /images -Filter "$distro.*" -ErrorAction SilentlyContinue | Get-Content | ForEach-Object {
            $p = $_ -split '\s+'
            if ($p.Count -ge 2 -and $p[1].TrimStart('*') -eq $file) { $p[0] } elseif ($p[0] -eq 'SHA256' -and $p[1] -eq "($file)") { $p[3] }
        } | Select-Object -First 1
        Copy-Item "/images/$file" $out
        if ($want) {
            if ((Get-FileHash $out -Algorithm SHA256).Hash -ne $want) { Remove-Item $out; throw "checksum mismatch for $file" }
            Write-Note 'checksum ok'
        }
    } else {
        if (-not $base) { throw "no download address for $file" }
        Write-Note "downloading $base/$file"
        & curl -fsSL -o "$out.part" "$base/$file"
        if ($LASTEXITCODE) { throw "download of $file failed" }
        Move-Item "$out.part" $out
    }
}

function Invoke-LinuxHelper([string[]]$argument, [string]$stdin) {
    if ($argument[0] -eq 'image') {
        # qcow2 here, under the name New-LinuxVM expects.
        Get-CloudImage $argument[1] $argument[3]
        return
    }
    # seed: the Hyper-V daemons are of no use on KVM; the guest agent is.
    $file = Join-Path $argument[1] 'user-data'
    $text = [IO.File]::ReadAllText($file)
    $new = $text -replace '(?m)^packages: .*$', 'packages: [curl, qemu-guest-agent]' `
        -replace '(?m)^  - \[sh, -c, "systemctl enable --now \S+ \|\| systemctl start .*$', '  - [sh, -c, "systemctl start qemu-guest-agent || true"]'
    if ($new -eq $text) { throw 'the user-data of New-LinuxVM changed: nothing to adapt' }
    [IO.File]::WriteAllText($file, $new)
    $stdin | & bash (Join-Path $HyperV 'linux-image.sh') @argument
    if ($LASTEXITCODE) { throw "linux-image.sh $($argument[0]) failed" }
}

function Get-VHD([string]$Path) { [pscustomobject]@{ Size = [long]((& qemu-img info --output=json $Path | ConvertFrom-Json).'virtual-size') } }
function Resize-VHD([string]$Path, [long]$SizeBytes) {
    & qemu-img resize -q $Path $SizeBytes
    if ($LASTEXITCODE) { throw "qemu-img resize $Path failed" }
}
function Set-VMFirmware { }

function Invoke-LabVirsh {
    $o = & virsh -c qemu:///system @args 2>&1
    if ($LASTEXITCODE) { throw "virsh $($args -join ' '): $($o -join ' ')" }
}

function New-LabVMShell($d, [string]$vhd, [string]$secureBootTemplate) {
    $mac = (Format-Mac (Get-LabMac $d.Octet) ':').ToLower()
    $key = $d.Name -replace '^pw-', ''
    $xml = "$(Split-Path $vhd)/domain.xml"
    @"
<domain type='kvm'>
  <name>$($d.Name)</name>
  <description>patchwright-lab:$key</description>
  <memory unit='bytes'>$($d.Max)</memory>
  <vcpu>$($d.Cpu)</vcpu>
  <os><type arch='x86_64' machine='q35'>hvm</type><boot dev='hd'/></os>
  <features><acpi/><apic/></features>
  <cpu mode='host-passthrough'/>
  <clock offset='utc'/>
  <devices>
    <disk type='file' device='disk'><driver name='qemu' type='qcow2' discard='unmap'/><source file='$vhd'/><target dev='vda' bus='virtio'/></disk>
    <interface type='bridge'><source bridge='pwbr0'/><mac address='$mac'/><model type='virtio'/></interface>
    <!-- Rocky's kernel hangs in its real-mode setup without a video card. -->
    <video><model type='vga'/></video>
    <serial type='pty'><log file='$(Split-Path $vhd)/console.log' append='off'/></serial>
    <console type='pty'/>
    <!-- Debian's cloud kernel has no SATA driver: the seed CD is on SCSI. -->
    <controller type='scsi' model='virtio-scsi'/>
    <channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0'/></channel>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
  </devices>
</domain>
"@ | Set-Content $xml
    Invoke-LabVirsh define $xml
}

function Add-VMDvdDrive([string]$VMName, [string]$Path) {
    Invoke-LabVirsh attach-disk $VMName $Path sda --targetbus scsi --type cdrom --mode readonly --config
}

# ---- Windows guests ----------------------------------------------------------
# The Hyper-V lab applies the ISO's image to a VHDX once per edition
# (images\<edition>.vhdx) and copies it for each VM. The KVM lab takes that
# base disk as it is: copy it to ~/images of the Docker host (it is mounted at
# /images), and it is converted to qcow2 here. Windows boots it from SATA with
# an Intel e1000e network card, which it has drivers for; no driver is added.
#
# The answer file, first-boot script and settings the Hyper-V lab writes into
# the disk go on a small USB disk instead: Windows takes an Unattend.xml from
# the root of removable media during setup, and a command in it copies the
# rest to C:\.

# Commands inside a Windows guest: SSH, as the lab key logs in as any administrator.
function Get-LabCred([string]$user) {
    New-Object System.Management.Automation.PSCredential($user, (ConvertTo-SecureString $script:LabPassword -AsPlainText -Force))
}
function Invoke-InVM([string]$vmName, $cred, [scriptblock]$block, [object[]]$argList = @()) {
    Invoke-Direct $vmName $block $argList -User $cred.UserName
}

function Get-WindowsBaseDisk($d) {
    $ver = if ($d.Ver) { $d.Ver } else { '2025' }
    $edition = if ($d.Tpm) { 'win11-enterprise' } elseif ($d.Client) { "win$ver-enterprise" } else { "server$ver-core" }
    $base = "/lab/images/$edition.qcow2"
    if (Test-Path $base) { return $base }
    $source = "/images/$edition.vhdx"
    if (-not (Test-Path $source)) {
        throw "$($d.Name): the base disk $edition.vhdx is not in ~/images of the Docker host. Build it with the Hyper-V lab ($($d.Name)), then copy C:\PatchwrightLab\images\$edition.vhdx there."
    }
    New-Item -ItemType Directory -Force /lab/images | Out-Null
    Write-Note "converting $edition.vhdx to qcow2 (once)"
    & qemu-img convert -f vhdx -O qcow2 $source "$base.part"
    if ($LASTEXITCODE) { Remove-Item "$base.part" -ErrorAction SilentlyContinue; throw "qemu-img convert of $source failed" }
    Move-Item "$base.part" $base
    $base
}

function New-WindowsConfigDisk($d, [string]$path) {
    $stage = Join-Path ([IO.Path]::GetTempPath()) "pw-cfg-$($d.Name)"
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force "$stage/Lab" | Out-Null
    $enc = New-Object System.Text.UTF8Encoding $false
    # The first pass of setup copies the disk's files to where the Hyper-V lab writes them.
    $arch = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"'
    # A command in an answer file may be 259 characters at most: the copying is in pwlab.cmd on the disk.
    $copy = 'cmd.exe /c for %d in (D E F G H I J K L M N O P Q R S T U V W X Y Z) do @if exist %d:\pwlab.cmd call %d:\pwlab.cmd %d:'
    $deployment = "<component name=`"Microsoft-Windows-Deployment`" $arch><RunSynchronous><RunSynchronousCommand wcm:action=`"add`"><Order>1</Order><Path>$copy</Path></RunSynchronousCommand></RunSynchronous></component>"
    $unattend = (New-Unattend $d)
    $open = '<settings pass="specialize">'
    if (-not $unattend.Contains($open)) { throw 'New-Unattend changed: no specialize pass to add the copy command to' }
    $unattend = $unattend.Replace($open, "$open`n    $deployment")
    [IO.File]::WriteAllText("$stage/Unattend.xml", $unattend, $enc)
    $cmd = "@echo off`r`nmkdir C:\Lab`r`nmkdir C:\Windows\Setup\Scripts`r`nxcopy /e /y /q %1\Lab\* C:\Lab\`r`ncopy /y %1\SetupComplete.cmd C:\Windows\Setup\Scripts\`r`n"
    [IO.File]::WriteAllText("$stage/pwlab.cmd", $cmd, $enc)
    Copy-Item (Join-Path $HyperV 'guest/windows-setup.ps1') "$stage/Lab/"
    Copy-Item (Join-Path $HyperV 'guest/SetupComplete.cmd') "$stage/"
    $cfg = @{ Password = $script:LabPassword; IP = "$SubnetPrefix.$($d.Octet)"; LabSubnet = $LabSubnet; SshPublicKey = $script:PubKey }
    [IO.File]::WriteAllText("$stage/Lab/lab.json", ($cfg | ConvertTo-Json), $enc)

    Remove-Item $path -ErrorAction SilentlyContinue
    & mkfs.vfat -C -n PWCONFIG $path 8192 | Out-Null
    if ($LASTEXITCODE) { throw 'mkfs.vfat failed' }
    foreach ($item in 'Unattend.xml', 'pwlab.cmd', 'SetupComplete.cmd', 'Lab') {
        & mcopy -i $path -s "$stage/$item" '::/'
        if ($LASTEXITCODE) { throw "mcopy $item failed" }
    }
    Remove-Item $stage -Recurse -Force
}

function New-WindowsVM($d) {
    $base = Get-WindowsBaseDisk $d
    $dir = "$LabRoot/vms/$($d.Name)"
    New-Item -ItemType Directory -Force $dir | Out-Null
    $disk = "$dir/$($d.Name).qcow2"
    # A layer on top of the base disk (it stays as it is): the VM holds only what it changes.
    Remove-Item $disk -ErrorAction SilentlyContinue
    & qemu-img create -q -f qcow2 -b $base -F qcow2 $disk
    if ($LASTEXITCODE) { throw "making the disk of $($d.Name) failed" }
    $size = [long]$d.Disk
    if ((Get-VHD $disk).Size -lt $size) { Resize-VHD $disk $size }
    $config = "$dir/config.img"
    New-WindowsConfigDisk $d $config

    $mac = (Format-Mac (Get-LabMac $d.Octet) ':').ToLower()
    $key = $d.Name -replace '^pw-', ''
    $memory = if ($d.Max) { $d.Max } else { $d.Start }
    $tpm = if ($d.Tpm) { "<tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>" } else { '' }
    @"
<domain type='kvm'>
  <name>$($d.Name)</name>
  <description>patchwright-lab:$key</description>
  <memory unit='bytes'>$memory</memory>
  <vcpu>$($d.Cpu)</vcpu>
  <os firmware='efi'>
    <type arch='x86_64' machine='q35'>hvm</type>
    <firmware><feature enabled='no' name='enrolled-keys'/><feature enabled='no' name='secure-boot'/></firmware>
  </os>
  <features>
    <acpi/><apic/>
    <hyperv mode='custom'><relaxed state='on'/><vapic state='on'/><spinlocks state='on' retries='8191'/></hyperv>
  </features>
  <cpu mode='host-passthrough'/>
  <clock offset='timezone' timezone='America/Los_Angeles'><timer name='hypervclock' present='yes'/></clock>
  <devices>
    <disk type='file' device='disk'><driver name='qemu' type='qcow2' discard='unmap'/><source file='$disk'/><target dev='sda' bus='sata'/><boot order='1'/></disk>
    <controller type='usb' model='qemu-xhci'/>
    <disk type='file' device='disk'><driver name='qemu' type='raw'/><source file='$config'/><target dev='sdb' bus='usb' removable='on'/></disk>
    <interface type='bridge'><source bridge='pwbr0'/><mac address='$mac'/><model type='e1000e'/></interface>
    <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'/>
    <video><model type='vga'/></video>
    $tpm
  </devices>
</domain>
"@ | Set-Content "$dir/domain.xml"
    Invoke-LabVirsh define "$dir/domain.xml"
}

# ---- build ------------------------------------------------------------------
# "pwsh -File x.ps1 -VM a,b" passes one string.
$picked = foreach ($k in @($VM | ForEach-Object { $_ -split ',' } | Where-Object { $_ })) {
    if (-not $Defs.Contains($k) -or $Defs[$k].Standalone -or $Defs[$k].NestedHyperV -or $Defs[$k].Legacy) { throw "'$k' is not a VM the KVM lab builds" }
    $Defs[$k]
}
$picked = @($picked)
if ($picked | Where-Object { $_.Kind -eq 'windows' }) { $WaitMinutes = [Math]::Max($WaitMinutes, 45) }
$existing = @(Get-VM | ForEach-Object Name)
$created = @()
foreach ($d in $picked) {
    if ($existing -contains $d.Name) { Write-Note "$($d.Name): exists, skipped"; continue }
    Write-Step "$($d.Name): $($d.Os)"
    if ($d.Kind -eq 'linux') { New-LinuxVM $d } else { New-WindowsVM $d }
    $created += $d
}
$deadline = (Get-Date).AddMinutes($WaitMinutes)
$failed = 0
$ready = @()
foreach ($d in $picked) {
    if (Get-VMSnapshot -VMName $d.Name -Name 'lab-baseline') { continue }
    Start-VM -Name $d.Name
}
foreach ($d in $picked) {
    if (Get-VMSnapshot -VMName $d.Name -Name 'lab-baseline') { continue }
    Write-Note "$($d.Name): waiting for the first boot"
    while (-not (Test-LabReady $d)) {
        if ((Get-Date) -gt $deadline) { break }
        Start-Sleep -Seconds 10
    }
    if (-not (Test-LabReady $d)) { Write-Warning "$($d.Name): not ready within $WaitMinutes minutes (console log in $LabRoot/vms/$($d.Name))"; $failed++; continue }
    Write-Note "$($d.Name): ready"
    $ready += $d
}
# Windows: the domain controller, then the members that join it.
$dc = $ready | Where-Object { $_.Dc }
$joiners = @($ready | Where-Object { $_.Kind -eq 'windows' -and -not $_.Dc -and -not $_.Workgroup })
if ($dc) { Initialize-LabDomain $dc $joiners }
foreach ($d in $ready) {
    Stop-VM -Name $d.Name
    if ($d.Kind -eq 'windows') {
        # The config disk held the lab password; it is not needed again.
        try { Invoke-LabVirsh detach-disk $d.Name sdb --config } catch { Write-Warning "$($d.Name): could not detach the config disk: $($_.Exception.Message)" }
        Remove-Item "$LabRoot/vms/$($d.Name)/config.img" -ErrorAction SilentlyContinue
    }
    Set-LabBaseline $d
    Start-VM -Name $d.Name
}
$csv = Write-Inventory @($Defs.Values | Where-Object { -not $_.Standalone -and (@(Get-VM | ForEach-Object Name) -contains $_.Name) })
Write-Note "import CSV: $csv"
if ($failed) { exit 1 }
exit 0
