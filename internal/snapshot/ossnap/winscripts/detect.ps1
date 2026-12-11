# Report what this host offers for OS-level snapshots. Read-only.
# ProductType: 1 = workstation (has System Restore), 2 = domain controller,
# 3 = server (no System Restore).
$os = Get-WmiObject Win32_OperatingSystem
$key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
$pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore'
$enabled = $false
$policy = $false
if ([int]$os.ProductType -eq 1) {
    # RPSessionInterval is 1 while System Protection is on for any drive.
    # There is no cmdlet that reports it per drive in PowerShell 4.0.
    $v = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
    if ($v -ne $null -and $v.RPSessionInterval -eq 1) { $enabled = $true }
    $pv = Get-ItemProperty -Path $pol -ErrorAction SilentlyContinue
    if ($pv -ne $null -and $pv.DisableSR -eq 1) { $policy = $true }
}
$vss = $false
if (Get-Service -Name VSS -ErrorAction SilentlyContinue) { $vss = $true }
Write-PWResult @{ productType = [int]$os.ProductType; caption = [string]$os.Caption; systemDrive = [string]$env:SystemDrive; restoreEnabled = $enabled; policyDisabled = $policy; vss = $vss }
