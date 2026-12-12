<#
.SYNOPSIS
  Runs the whole Patchwright lab test suite unattended, from one command.
.DESCRIPTION
  Start it and walk away. It

   1. asks for administrator rights with one UAC prompt, unless it already
      runs as administrator (resetting the lab VMs needs them),
   2. checks that Docker, the lab VMs and the lab's keys are there, and
      starts Docker Desktop if it is not running,
   3. builds Patchwright from this checkout and starts it (Start-LabStack.ps1),
   4. runs Invoke-LabTests.ps1, which asks nothing,
   5. ends with exit code 0 when no check failed, 1 when one did, and 2 when
      the suite could not run to its end.

  Every check compares what Patchwright did with a fixed expected result.
  The suite uses no AI and no CI service, only this computer and its VMs.

  The computer stays awake while the suite runs; a laptop must be plugged in
  with its lid open. Log: C:\PatchwrightLab\unattended\<time>-test.log.
  Results: C:\PatchwrightLab\test-results\<time>.json.
.EXAMPLE
  .\Start-LabTestSuite.ps1
.EXAMPLE
  .\Start-LabTestSuite.ps1 -Stage health,setup,import,ssh-linux
.EXAMPLE
  .\Start-LabTestSuite.ps1 -Build        # first build the VMs that are missing
.EXAMPLE
  .\Start-LabTestSuite.ps1 -CheckOnly    # only say whether the suite could run
#>
[CmdletBinding()]
param(
    # Stages to run (see Invoke-LabTests.ps1); default all.
    [string[]]$Stage,
    # Run New-PatchwrightLab.ps1 first. It builds missing VMs and skips the others.
    [switch]$Build,
    # Test the lab Patchwright that is already running instead of building one.
    [switch]$SkipStack,
    [switch]$IncludeWindowsUpdates,
    [switch]$NoScreenshots,
    [switch]$CheckOnly,
    # Set by this script for its elevated window, which then waits for a key
    # at the end only if something went wrong.
    [switch]$Relaunched
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'
$LabRoot = 'C:\PatchwrightLab'
$Runs = Join-Path $LabRoot 'unattended'
# -File passes a list as one string.
$Stage = @($Stage | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ })
$known = @((Get-Command (Join-Path $PSScriptRoot 'Invoke-LabTests.ps1')).Parameters['Stage'].Attributes |
    Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] } | ForEach-Object { $_.ValidValues })
foreach ($s in $Stage) {
    if ($known -notcontains $s) { Write-Host "Not a stage: '$s'. Stages: $($known -join ', ')" -ForegroundColor Red; exit 2 }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-Docker {
    # cmd: PowerShell 5.1 turns a native command's stderr into errors.
    cmd.exe /c 'docker info >nul 2>nul'
    $LASTEXITCODE -eq 0
}

# Starts Docker Desktop and waits for it. explorer.exe starts it with normal
# rights even from an elevated window, as if you had clicked it.
function Start-Docker {
    if (Test-Docker) { return }
    $exe = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (-not (Test-Path $exe)) { throw 'Docker Desktop is not installed.' }
    Write-Host 'Starting Docker Desktop...'
    Start-Process explorer.exe -ArgumentList "`"$exe`""
    $until = (Get-Date).AddMinutes(5)
    while (-not (Test-Docker)) {
        if ((Get-Date) -gt $until) { throw 'Docker Desktop did not start within 5 minutes.' }
        Start-Sleep -Seconds 5
    }
}

# What stops the suite from running, as sentences; empty when nothing does.
function Get-Problem {
    if (-not $Build) {
        foreach ($f in 'keys\lab-password.txt', 'keys\patchwright_lab_ed25519') {
            if (-not (Test-Path (Join-Path $LabRoot $f))) { "$LabRoot\$f is missing: the lab is not built. Run this script with -Build." }
        }
    }
    if (Test-Path (Join-Path $LabRoot 'pause')) { "$LabRoot\pause exists, which stops every run. Delete it first." }
    $lock = Join-Path $Runs 'action.lock'
    if (Test-Path $lock) {
        try { [IO.File]::Open($lock, 'Open', 'ReadWrite', 'None').Close() }
        catch { 'Another lab run is in progress (action.lock is in use). Wait for it to finish.' }
    }
}

if ($CheckOnly) {
    $problems = @(Get-Problem)
    if (-not (Test-Docker)) { Write-Host 'Docker is not running; the suite starts it.' }
    if (-not (Test-Admin)) { Write-Host 'Not running as administrator; the suite asks with a UAC prompt.' }
    if ($problems) { $problems | ForEach-Object { Write-Host $_ -ForegroundColor Red }; exit 2 }
    Write-Host 'The suite can run.' -ForegroundColor Green
    exit 0
}

# ---------------------------------------------------------------------------
# 1. Administrator rights
# ---------------------------------------------------------------------------
if (-not (Test-Admin)) {
    $problems = @(Get-Problem)
    if ($problems) { $problems | ForEach-Object { Write-Host $_ -ForegroundColor Red }; exit 2 }
    $list = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Relaunched')
    if ($Stage) { $list += @('-Stage', ($Stage -join ',')) }
    foreach ($n in 'Build', 'SkipStack', 'IncludeWindowsUpdates', 'NoScreenshots') {
        if ($PSBoundParameters.ContainsKey($n) -and $PSBoundParameters[$n]) { $list += "-$n" }
    }
    Write-Host 'The suite needs administrator rights: confirm the UAC prompt. It continues in a new window.'
    try { $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $list -PassThru }
    catch { Write-Host "Not started: the UAC prompt was declined ($($_.Exception.Message))." -ForegroundColor Red; exit 2 }
    $null = $p.Handle   # keeps the exit code readable after the process ends
    $p.WaitForExit()
    exit $p.ExitCode
}

# ---------------------------------------------------------------------------
# 2-4. The run
# ---------------------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $Runs | Out-Null
$statusFile = Join-Path $Runs 'status.txt'
# The same lines Start-LabUnattended.ps1 writes, so Show-LabStatus.ps1 works.
function Write-Status([string]$text) { Add-Content -Path $statusFile -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $text) -Encoding ascii }

# Tells Windows that this process needs the computer awake. It changes no
# power setting and ends with the process.
Add-Type -Namespace PwLab -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint flags);'
$null = [PwLab.Power]::SetThreadExecutionState([uint32]2147483649)   # ES_CONTINUOUS | ES_SYSTEM_REQUIRED

$code = 2
$lock = $null; $log = $null
try {
    $problems = @(Get-Problem)
    if ($problems) { throw ($problems -join "`n") }
    $lock = [IO.File]::Open((Join-Path $Runs 'action.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    $log = Join-Path $Runs ('{0:yyyyMMdd-HHmmss}-test.log' -f (Get-Date))
    Write-Status "start test $($Stage -join ',') -> $log"
    Start-Transcript -Path $log | Out-Null

    Start-Docker
    if ($Build) {
        $global:LASTEXITCODE = 0
        & (Join-Path $PSScriptRoot 'New-PatchwrightLab.ps1')
        if ($LASTEXITCODE -eq 3010) { throw 'Hyper-V was just turned on. Restart Windows, then run this script again.' }
        if ($LASTEXITCODE) { throw "The lab build failed (exit code $LASTEXITCODE)." }
    }
    if (-not (Get-VM -ErrorAction SilentlyContinue | Where-Object { $_.Notes -like 'patchwright-lab:*' })) { throw 'There are no lab VMs. Run this script with -Build.' }
    if (-not $SkipStack) { & (Join-Path $PSScriptRoot 'Start-LabStack.ps1') }

    $prm = @{}
    if ($Stage) { $prm.Stage = $Stage }
    if ($IncludeWindowsUpdates) { $prm.IncludeWindowsUpdates = $true }
    if ($NoScreenshots) { $prm.NoScreenshots = $true }
    & (Join-Path $PSScriptRoot 'Invoke-LabTests.ps1') @prm
    $code = if ($LASTEXITCODE -eq 2) { 2 } elseif ($LASTEXITCODE) { 1 } else { 0 }
} catch {
    $code = 2
    Write-Host "The suite could not run: $($_.Exception.Message)" -ForegroundColor Red
} finally {
    $null = [PwLab.Power]::SetThreadExecutionState([uint32]2147483648)   # ES_CONTINUOUS: back to normal
    if ($log) {
        try { Stop-Transcript | Out-Null } catch { }
        Write-Status "done  test exit $code"
        Write-Host "Log: $log"
    }
    if ($lock) { $lock.Close() }
}
if ($Relaunched -and $code) { $null = Read-Host 'Press Enter to close this window' }
exit $code