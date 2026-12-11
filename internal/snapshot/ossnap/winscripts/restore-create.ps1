# Create a System Restore point named $PW.name and print its sequence number.
$key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
$name = [string]$PW.name
if ($PW.enable) { Enable-ComputerRestore -Drive ($env:SystemDrive + '\') }
# Windows silently skips a restore point if another was made in the last
# 24 hours (SystemRestorePointCreationFrequency, in minutes; default 1440).
# 0 lifts the limit for this call; the previous value is put back after.
$prev = Get-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue
New-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -Value 0 -PropertyType DWord -Force | Out-Null
try {
    Checkpoint-Computer -Description $name -RestorePointType 'MODIFY_SETTINGS'
} finally {
    if ($prev -ne $null) {
        Set-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -Value $prev.SystemRestorePointCreationFrequency
    } else {
        Remove-ItemProperty -Path $key -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue
    }
}
# Checkpoint-Computer only warns when it skips, so look for the point.
$rp = Get-ComputerRestorePoint | Where-Object { $_.Description -eq $name } | Sort-Object SequenceNumber | Select-Object -Last 1
if ($rp -eq $null) { throw 'the restore point was not created (is System Protection on for the system drive?)' }
Write-PWResult @{ sequence = [int]$rp.SequenceNumber }
