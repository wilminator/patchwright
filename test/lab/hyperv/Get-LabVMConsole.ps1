<#
.SYNOPSIS
  Read-only look at lab VMs for troubleshooting: state, uptime, IPs Hyper-V
  sees, heartbeat, and a PNG of the VM's console screen.
.DESCRIPTION
  Needs Hyper-V rights (elevated, or the PatchwrightLab-Elevated task:
  Invoke-LabElevated.ps1 inspect pw-rocky). Writes
  C:\PatchwrightLab\unattended\<vm>-console.png and prints the rest. Changes
  nothing.
#>
[CmdletBinding()]
param(
    [string[]]$Name = @(),
    [string]$OutDir = 'C:\PatchwrightLab\unattended',
    [int]$Width = 1024,
    [int]$Height = 768
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended
Add-Type -AssemblyName System.Drawing
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$vms = @(Get-VM | Where-Object { $_.Notes -like 'patchwright-lab:*' -and (-not $Name -or $Name -contains $_.Name) })
foreach ($vm in $vms) {
    $nic = Get-VMNetworkAdapter -VM $vm
    $hb = Get-VMIntegrationService -VM $vm | Where-Object { $_.Name -eq 'Heartbeat' }
    Write-Host ("{0}: state {1}, uptime {2}, cpu {3}%, mem {4:N0} MB, heartbeat {5}, mac {6}, ips {7}" -f `
        $vm.Name, $vm.State, $vm.Uptime, $vm.CPUUsage, ($vm.MemoryAssigned / 1MB), $hb.PrimaryStatusDescription,
        $nic.MacAddress, ($nic.IPAddresses -join ','))
    # The console picture: Msvm_VirtualSystemManagementService.GetVirtualSystemThumbnailImage
    # returns raw RGB565 pixels.
    try {
        $svc = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_VirtualSystemManagementService
        $vs = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_VirtualSystemSettingData -Filter "ElementName='$($vm.Name)' AND VirtualSystemType='Microsoft:Hyper-V:System:Realized'"
        $r = Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -Arguments @{ TargetSystem = $vs; WidthPixels = [uint16]$Width; HeightPixels = [uint16]$Height }
        $data = [byte[]]$r.ImageData
        if (-not $data) { throw "no image (return value $($r.ReturnValue))" }
        $bmp = New-Object System.Drawing.Bitmap($Width, $Height, [System.Drawing.Imaging.PixelFormat]::Format16bppRgb565)
        $rect = New-Object System.Drawing.Rectangle(0, 0, $Width, $Height)
        $bd = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::WriteOnly, $bmp.PixelFormat)
        [System.Runtime.InteropServices.Marshal]::Copy($data, 0, $bd.Scan0, [Math]::Min($data.Length, $bd.Stride * $Height))
        $bmp.UnlockBits($bd)
        $file = Join-Path $OutDir "$($vm.Name)-console.png"
        $bmp.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
        Write-Host "  console: $file"
    } catch {
        Write-Warning "$($vm.Name) console: $($_.Exception.Message)"
    }
}
if (-not $vms) { Write-Host 'No lab VMs found.' }
