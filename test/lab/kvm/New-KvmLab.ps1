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
foreach ($name in 'Write-Step', 'Write-Note', 'Get-LabMac', 'Format-Mac', 'New-LinuxVM', 'Test-Port', 'Invoke-LabSsh', 'Test-LabReady', 'Set-LabBaseline', 'Write-Inventory') {
    $f = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $f) { throw "function $name not found in New-PatchwrightLab.ps1" }
    . ([scriptblock]::Create($f.Extent.Text))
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

# ---- build ------------------------------------------------------------------
# "pwsh -File x.ps1 -VM a,b" passes one string.
$picked = foreach ($k in @($VM | ForEach-Object { $_ -split ',' } | Where-Object { $_ })) {
    if (-not $Defs.Contains($k) -or $Defs[$k].Kind -ne 'linux') { throw "'$k' is not a Linux VM of the lab" }
    $Defs[$k]
}
$existing = @(Get-VM | ForEach-Object Name)
foreach ($d in $picked) {
    if ($existing -contains $d.Name) { Write-Note "$($d.Name): exists, skipped"; continue }
    Write-Step "$($d.Name): $($d.Os)"
    New-LinuxVM $d
}
$deadline = (Get-Date).AddMinutes($WaitMinutes)
$failed = 0
foreach ($d in $picked) {
    if (Get-VMSnapshot -VMName $d.Name -Name 'lab-baseline') { continue }
    Start-VM -Name $d.Name
    Write-Note "$($d.Name): waiting for the first boot"
    while (-not (Test-LabReady $d)) {
        if ((Get-Date) -gt $deadline) { break }
        Start-Sleep -Seconds 10
    }
    if (-not (Test-LabReady $d)) { Write-Warning "$($d.Name): not ready within $WaitMinutes minutes (console log in $LabRoot/vms/$($d.Name))"; $failed++; continue }
    Write-Note "$($d.Name): ready"
    Stop-VM -Name $d.Name
    Set-LabBaseline $d
    Start-VM -Name $d.Name
}
$csv = Write-Inventory @($Defs.Values | Where-Object { $_.Kind -eq 'linux' -and (@(Get-VM | ForEach-Object Name) -contains $_.Name) })
Write-Note "import CSV: $csv"
if ($failed) { exit 1 }
exit 0
