#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Tears the Patchwright Hyper-V lab down again.
.DESCRIPTION
  Removes every VM whose Notes start with "patchwright-lab:" (or only the
  ones named with -Name), their checkpoints and disks. With -All it also
  removes the lab switch, NAT and firewall rule. The downloaded ISOs and
  cloud images in -IsoDir, the converted base disks (images\) and the lab
  key/password (keys\) are kept unless you add -IncludeImages / -IncludeKeys.
.EXAMPLE
  .\Remove-PatchwrightLab.ps1 -Name pw-rocky       # rebuild just one VM afterwards
.EXAMPLE
  .\Remove-PatchwrightLab.ps1 -All
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string[]]$Name,
    [string]$LabRoot = 'C:\PatchwrightLab',
    [switch]$All,
    [switch]$IncludeImages,
    [switch]$IncludeKeys
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended

# Deletes only what belongs to the lab: VMs whose Notes start with
# "patchwright-lab:", and folders inside $LabRoot. Every deletion is logged
# first as a "DELETE ..." line; anything else is refused and logged as "REFUSED".
$root = [IO.Path]::GetFullPath($LabRoot).TrimEnd('\')
function Test-LabPath([string]$path) {
    # Inside $LabRoot after resolving "..", and no junction/symlink on the way
    # or anywhere below (a recursive delete must not follow one out of the lab).
    $full = [IO.Path]::GetFullPath($path).TrimEnd('\')
    if (-not $full.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { return "outside $root" }
    $p = $full
    while ($p.Length -ge $root.Length) {
        if ((Test-Path -LiteralPath $p) -and ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { return "$p is a junction or link" }
        $p = Split-Path $p -Parent
    }
    if (Test-Path -LiteralPath $full -PathType Container) {
        $link = Get-ChildItem -LiteralPath $full -Recurse -Force -Attributes ReparsePoint -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($link) { return "$($link.FullName) inside it is a junction or link" }
    }
    $null
}
function Remove-LabPath([string]$path, [string]$what) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    $why = Test-LabPath $path
    if ($why) { Write-Warning "REFUSED delete of $path ($what): $why"; return }
    Write-Host "DELETE $what`: $([IO.Path]::GetFullPath($path))"
    Remove-Item -LiteralPath $path -Recurse -Force
}

$vms = @(Get-VM | Where-Object { $_.Notes -like 'patchwright-lab:*' })
if ($Name) {
    foreach ($n in $Name) {
        if (-not ($vms | Where-Object { $_.Name -eq $n })) {
            if (Get-VM -Name $n -ErrorAction SilentlyContinue) { Write-Warning "REFUSED delete of VM $n`: its Notes do not start with 'patchwright-lab:'" }
            else { Write-Host "No VM named $n." }
        }
    }
    $vms = @($vms | Where-Object { $Name -contains $_.Name })
}
foreach ($v in $vms) {
    if (-not $PSCmdlet.ShouldProcess($v.Name, 'Delete VM and its disks')) { continue }
    $dir = Join-Path (Join-Path $LabRoot 'vms') $v.Name
    # Its disks must all be in the lab's folder for this VM.
    $disks = @(Get-VMHardDiskDrive -VM $v | ForEach-Object { $_.Path })
    $outside = @($disks | Where-Object { -not ([IO.Path]::GetFullPath($_)).StartsWith(([IO.Path]::GetFullPath($dir).TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase) })
    if ($outside) { Write-Warning "REFUSED delete of VM $($v.Name): disk(s) outside ${dir}: $($outside -join ', ')"; continue }
    $why = Test-LabPath $dir
    if ($why -and (Test-Path -LiteralPath $dir)) { Write-Warning "REFUSED delete of VM $($v.Name): $why"; continue }
    Write-Host "DELETE VM $($v.Name) (Id $($v.Id), Notes '$($v.Notes)'), its checkpoints and $dir"
    # Give a RHEL VM's subscription back before it is deleted (best effort).
    if ($v.Name -like 'pw-rhel*') {
        try {
            if ($v.State -ne 'Running') { Start-VM -VM $v }
            $mac = (Get-VMNetworkAdapter -VM $v | Select-Object -First 1).MacAddress
            $ip = "192.168.250.$([Convert]::ToInt32($mac.Substring(10, 2), 16))"
            $key = Join-Path $LabRoot 'keys\patchwright_lab_ed25519'
            for ($i = 1; $i -le 18; $i++) {
                # cmd: PowerShell 5.1 turns a native command's stderr into errors.
                $null = cmd.exe /c "ssh.exe -F NUL -i `"$key`" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o LogLevel=ERROR pwremote@$ip `"sudo -n sh -c 'subscription-manager unregister'`" 2>&1"
                if ($LASTEXITCODE -ne 255) { break }
                Start-Sleep -Seconds 10
            }
            if ($LASTEXITCODE) { Write-Warning "$($v.Name): not unregistered; remove it at console.redhat.com" }
            else { Write-Host "$($v.Name): subscription unregistered" }
        } catch { Write-Warning "$($v.Name): not unregistered: $($_.Exception.Message)" }
        $global:LASTEXITCODE = 0
    }
    if ($v.State -ne 'Off') { Stop-VM -VM $v -TurnOff -Force }
    foreach ($s in @(Get-VMSnapshot -VM $v)) { Write-Host "DELETE checkpoint $($v.Name)/$($s.Name)"; $s | Remove-VMSnapshot -Confirm:$false }
    # Checkpoint merges run in the background; wait so the disk files are free.
    while ((Get-VM -Id $v.Id).Status -match 'Merging') { Start-Sleep -Seconds 2 }
    Remove-VM -VM $v -Force
    Remove-LabPath $dir "folder of VM $($v.Name)"
    Write-Host "Removed $($v.Name)"
}

if ($All -and $PSCmdlet.ShouldProcess('lab network', 'Remove switch, NAT and firewall rule')) {
    Write-Host 'DELETE lab network: NAT PatchwrightLabNAT, switch PatchwrightLab, firewall rules PW-Lab-Gateway/PW-Lab-Web, task PatchwrightLab-Elevated'
    Get-NetNat -Name PatchwrightLabNAT -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false
    Get-VMSwitch -Name PatchwrightLab -ErrorAction SilentlyContinue | Remove-VMSwitch -Force
    Get-NetFirewallRule -Name PW-Lab-Gateway, PW-Lab-Web -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Host 'Removed the lab switch, NAT and firewall rules.'
    & (Join-Path $PSScriptRoot 'Register-LabRunner.ps1') -Unregister
    Remove-LabPath (Join-Path $LabRoot 'unattended') 'lab runner folder'
}
if ($IncludeImages) { Remove-LabPath (Join-Path $LabRoot 'images') 'base disks' }
if ($IncludeKeys) { Remove-LabPath (Join-Path $LabRoot 'keys') 'lab key and password' }