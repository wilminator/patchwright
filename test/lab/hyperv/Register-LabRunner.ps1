<#
.SYNOPSIS
  Registers (or removes) the on-demand scheduled task "PatchwrightLab-Elevated"
  so the lab scripts can run elevated later without a UAC prompt.
.DESCRIPTION
  Run once from an elevated PowerShell. The task runs, with your highest
  rights and only while you are signed in:

    powershell -File Start-LabUnattended.ps1 -Once

  which executes the lines in C:\PatchwrightLab\unattended\request.txt
  (build / test / reset / remove of lab VMs; see Start-LabUnattended.ps1)
  and exits. It has no trigger; start it with

    schtasks /run /tn PatchwrightLab-Elevated

  Security: whoever can edit the scripts in this folder or write the
  request file (you, and tools running as you) can have them run as
  administrator through this task. Remove it when the lab work is done:
  .\Register-LabRunner.ps1 -Unregister (Remove-PatchwrightLab.ps1 -All
  does it too).
#>
[CmdletBinding()]
param([switch]$Unregister, [string]$WslDistro = '')
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended
$name = 'PatchwrightLab-Elevated'
if ($Unregister) {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'PatchwrightLab-Queue' -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "Removed scheduled task $name (if it existed)."
    return
}
$runner = Join-Path $PSScriptRoot 'Start-LabUnattended.ps1'
$arg = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$runner`" -Once"
if ($WslDistro) { $arg += " -WslDistro $WslDistro" }
# conhost --headless: no window at all. -WindowStyle Hidden alone still shows one
# when Windows Terminal is the default console.
$action = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument "--headless powershell.exe $arg" -WorkingDirectory $PSScriptRoot
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -Priority 4 -ExecutionTimeLimit (New-TimeSpan -Hours 6) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Force `
    -Description 'Patchwright Hyper-V lab: runs the lab scripts named in C:\PatchwrightLab\unattended\request.txt, elevated, on demand. Remove with Register-LabRunner.ps1 -Unregister.' | Out-Null
Write-Host "Registered $name. Start it with: schtasks /run /tn $name"
# PatchwrightLab-Queue: NOT elevated, on demand. Runs Start-LabQueue.ps1 with
# C:\PatchwrightLab\queue.txt as its own process tree, so a queue keeps going
# whatever started it (a terminal or an assistant session that ends).
$qa = New-ScheduledTaskAction -Execute 'conhost.exe' -WorkingDirectory $PSScriptRoot -Argument ("--headless powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"" + (Join-Path $PSScriptRoot 'Start-LabQueue.ps1') + "`" -StepsFile C:\PatchwrightLab\queue.txt")
$qp = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
$qs = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Days 2) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'PatchwrightLab-Queue' -Action $qa -Principal $qp -Settings $qs -Force -Description 'Patchwright Hyper-V lab: runs the steps in C:\PatchwrightLab\queue.txt (Start-LabQueue.ps1), not elevated.' | Out-Null
Write-Host 'Registered PatchwrightLab-Queue. Start it with: schtasks /run /tn PatchwrightLab-Queue'
