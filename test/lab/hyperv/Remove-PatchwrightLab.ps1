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

$vms = Get-VM | Where-Object { $_.Notes -like 'patchwright-lab:*' }
if ($Name) { $vms = $vms | Where-Object { $Name -contains $_.Name } }
foreach ($v in $vms) {
    if (-not $PSCmdlet.ShouldProcess($v.Name, 'Delete VM and its disks')) { continue }
    if ($v.State -ne 'Off') { Stop-VM -VM $v -TurnOff -Force }
    Get-VMSnapshot -VM $v | Remove-VMSnapshot -Confirm:$false
    # Checkpoint merges run in the background; wait so the disk files are free.
    while ((Get-VM -Id $v.Id).Status -match 'Merging') { Start-Sleep -Seconds 2 }
    $dir = Join-Path (Join-Path $LabRoot 'vms') $v.Name
    Remove-VM -VM $v -Force
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
    Write-Host "Removed $($v.Name)"
}

if ($All -and $PSCmdlet.ShouldProcess('lab network', 'Remove switch, NAT and firewall rule')) {
    Get-NetNat -Name PatchwrightLabNAT -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false
    Get-VMSwitch -Name PatchwrightLab -ErrorAction SilentlyContinue | Remove-VMSwitch -Force
    Get-NetFirewallRule -Name PW-Lab-Gateway, PW-Lab-Web -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Host 'Removed the lab switch, NAT and firewall rules.'
    & (Join-Path $PSScriptRoot 'Register-LabRunner.ps1') -Unregister
    Remove-Item (Join-Path $LabRoot 'unattended') -Recurse -Force -ErrorAction SilentlyContinue
}
if ($IncludeImages) { Remove-Item (Join-Path $LabRoot 'images') -Recurse -Force -ErrorAction SilentlyContinue }
if ($IncludeKeys) { Remove-Item (Join-Path $LabRoot 'keys') -Recurse -Force -ErrorAction SilentlyContinue }
