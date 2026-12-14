<#
.SYNOPSIS
  Invoke-LabTests.ps1 in two lanes side by side. Stages that share no VM run
  at the same time; 'setup' and 'import' run first and alone, and the stages
  that need the whole lab or VMs of both lanes run last and alone.
.DESCRIPTION
  Lane B (older Windows and the other Linux distros) has its own VMs. It takes
  no screenshots: two headless browsers would share a debugging port.
  Each lane writes its own log; all are printed when the lanes end.
  Exit code 1 when any part had a failure.
#>
[CmdletBinding()]
param(
    [string[]]$Stage,
    [switch]$IncludeWindowsUpdates,
    [string]$LabRoot = 'C:\PatchwrightLab'
)
. (Join-Path $PSScriptRoot 'Invoke-SelfElevate.ps1'); Invoke-SelfElevate $PSCommandPath $PSBoundParameters
$ErrorActionPreference = 'Stop'
$tests = Join-Path $PSScriptRoot 'Invoke-LabTests.ps1'
if (-not $Stage) {
    $Stage = (Get-Command $tests).Parameters['Stage'].Attributes |
        Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] } | ForEach-Object { $_.ValidValues }
    $Stage = @($Stage | Where-Object { $_ -ne 'enterprise' })   # only when named
}
$first = 'health', 'setup', 'import'
$laneB = 'older-windows', 'linux-distros'
# Stages of the bigger setup with VMs of their own: one lane each.
$alone = 'second-dc', 'wsus'
# windows-update-source uses pw-win2022, which older-windows (lane B) and wsus
# (its own lane) reset too.
# agent-update serves test builds of the agent from the lab container: no other
# lane may deploy an agent meanwhile.
$last = 'windows-update-source', 'release-lock','catch-up', 'baselines', 'reboot-callback', 'agent-update', 'enterprise', 'reports', 'audit'
$dir = Join-Path $LabRoot 'unattended'
New-Item -ItemType Directory -Force $dir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

function Start-Lane([string]$name, [string[]]$stages, [switch]$NoScreenshots) {
    $log = Join-Path $dir "$stamp-lane-$name.log"
    $list = ($stages | ForEach-Object { "'$_'" }) -join ','
    $opt = ''
    if ($IncludeWindowsUpdates) { $opt += ' -IncludeWindowsUpdates' }
    if ($NoScreenshots) { $opt += ' -NoScreenshots' }
    $cmd = "& '$($tests.Replace("'", "''"))' -Stage $list$opt *> '$log'; exit `$LASTEXITCODE"
    Write-Host "lane $name : $($stages -join ', ') -> $log"
    $p = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "`"$cmd`""
    $null = $p.Handle   # without this ExitCode stays empty
    [pscustomobject]@{ Name = $name; Process = $p; Log = $log }
}

$failed = $false
function Wait-Lanes($lanes) {
    foreach ($l in $lanes) {
        $l.Process.WaitForExit()
        if ($l.Process.ExitCode) { $script:failed = $true }
    }
    foreach ($l in $lanes) {
        Write-Host ''
        Write-Host "######## lane $($l.Name) (exit $($l.Process.ExitCode))"
        if (Test-Path $l.Log) { Get-Content $l.Log | ForEach-Object { Write-Host $_ } }
    }
}

$p1 = @($Stage | Where-Object { $first -contains $_ })
$pb = @($Stage | Where-Object { $laneB -contains $_ })
$p3 = @($Stage | Where-Object { $last -contains $_ })
$pa = @($Stage | Where-Object { $first -notcontains $_ -and $laneB -notcontains $_ -and $alone -notcontains $_ -and $last -notcontains $_ })
if ($p1) { Wait-Lanes @(Start-Lane 'start' $p1) }
$lanes = @()
if ($pa) { $lanes += Start-Lane 'a' $pa }
if ($pb) {
    # Two runs starting in the same second would share a results file.
    Start-Sleep -Seconds 3
    $lanes += Start-Lane 'b' $pb -NoScreenshots
}
foreach ($s in @($Stage | Where-Object { $alone -contains $_ })) {
    Start-Sleep -Seconds 3
    $lanes += Start-Lane $s @($s) -NoScreenshots
}
if ($lanes) { Wait-Lanes $lanes }
if ($p3) { Wait-Lanes @(Start-Lane 'end' $p3) }
if ($failed) { exit 1 }
exit 0
