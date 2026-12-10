# Collect every common "a reboot is pending" signal; Go turns them into reasons.
$cbs = Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$wu = Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$renames = 0
$sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
if ($sm) {
    foreach ($e in @($sm.PendingFileRenameOperations)) {
        if (([string]$e).Trim() -ne '') { $renames++ }
    }
}
$sysInfo = $false
$sysErr = ''
try {
    $sysInfo = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
} catch {
    $sysErr = $_.Exception.Message
}
Write-PWResult @{
    cbsRebootPending         = $cbs
    wuRebootRequired         = $wu
    pendingFileRenames       = $renames
    systemInfoRebootRequired = $sysInfo
    systemInfoError          = $sysErr
}
