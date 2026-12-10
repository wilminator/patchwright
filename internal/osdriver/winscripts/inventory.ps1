# Installed software from the registry Uninstall keys (what Programs and
# Features shows), installed hotfixes, and the configured WSUS server.
$packages = New-Object System.Collections.ArrayList
$views = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Arch = 'x64' },
    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Arch = 'x86' }
)
foreach ($v in $views) {
    if (-not (Test-Path -Path $v.Path)) { continue }
    foreach ($k in @(Get-ItemProperty -Path ($v.Path + '\*') -ErrorAction SilentlyContinue)) {
        $name = ([string]$k.DisplayName).Trim()
        if ($name -eq '') { continue }
        [void]$packages.Add(@{
            name            = $name
            version         = ([string]$k.DisplayVersion).Trim()
            publisher       = ([string]$k.Publisher).Trim()
            arch            = $v.Arch
            systemComponent = ([string]$k.SystemComponent -eq '1')
            parentKey       = [string]$k.ParentKeyName
            key             = [string]$k.PSChildName
        })
    }
}

$hotfixes = New-Object System.Collections.ArrayList
foreach ($h in @(Get-HotFix -ErrorAction SilentlyContinue)) {
    $id = ([string]$h.HotFixID).Trim()
    if ($id -eq '') { continue }
    [void]$hotfixes.Add(@{ id = $id; description = ([string]$h.Description).Trim() })
}

$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$wu = Get-ItemProperty -Path $policy -ErrorAction SilentlyContinue
$au = Get-ItemProperty -Path ($policy + '\AU') -ErrorAction SilentlyContinue
$wsus = @{ wuServer = ''; statusServer = ''; useWUServer = $false }
if ($wu) {
    $wsus.wuServer = ([string]$wu.WUServer).Trim()
    $wsus.statusServer = ([string]$wu.WUStatusServer).Trim()
}
if ($au) { $wsus.useWUServer = ([string]$au.UseWUServer -eq '1') }

Write-PWResult @{ packages = $packages; hotfixes = $hotfixes; wsus = $wsus }
