<#
.SYNOPSIS
  Runs a list of lab steps one after another, unattended, through the
  elevated task (Invoke-LabElevated.ps1), logging to C:\PatchwrightLab\queue.log.
.DESCRIPTION
  Each step is "<action> [items]" (build/test/reset/inspect), or
  "wait-memory <GB>" to wait for free memory, "wait-file <path>" to wait until a file exists (e.g. an ISO download), or
  "download <file> <url>" to fetch an ISO into D:\ISOs with resume.
  A failed step is logged and the queue goes on. STATUS.md is refreshed
  after each step. Start it detached so it outlives the window:
    Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File Start-LabQueue.ps1 -StepsFile C:\PatchwrightLab\queue-a.txt'
.EXAMPLE
  .\Start-LabQueue.ps1 -Steps 'build win2022,win2019', 'test health,setup,older-windows'
#>
[CmdletBinding()]
param(
    # One step per element, or one per line of -StepsFile (use that with -File:
    # powershell -File cannot pass an array).
    [string[]]$Steps = @(),
    [string]$StepsFile = '',
    [string]$IsoDir = $(if (Test-Path 'C:\PatchwrightLab\isodir.txt') { (Get-Content 'C:\PatchwrightLab\isodir.txt' -Raw).Trim() } else { 'D:\ISOs' }),
    [int]$TimeoutMinutes = 600,
    # Status window (Show-LabStatus.ps1): 0 steps only, 1 plus milestones of
    # the running step, 2 plus every check and the latest log lines.
    [ValidateRange(0, 2)][int]$Verbosity = 1,
    # No status window. The window only views the run; closing it stops nothing.
    [switch]$NoWindow
)
if (-not $NoWindow) {
    $viewer = Join-Path $PSScriptRoot 'Show-LabStatus.ps1'
    Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$viewer`" -Verbosity $Verbosity" | Out-Null
}
$ErrorActionPreference = 'Continue'
$ConfirmPreference = 'None'
$log = 'C:\PatchwrightLab\queue.log'
function Write-Q([string]$t) { $l = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $t"; Add-Content -Path $log -Value $l -Encoding ascii; Write-Host $l }
if ($StepsFile) { $Steps = @(Get-Content $StepsFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') }) }
if (-not $Steps) { throw 'no steps' }
Write-Q "queue start: $($Steps -join ' | ')"
foreach ($s in $Steps) {
    if (Test-Path 'C:\PatchwrightLab\pause') { Write-Q "paused (C:\PatchwrightLab\pause exists); not run: $s"; continue }
    $w = @($s -split '\s+' | Where-Object { $_ })
    Write-Q "step: $s"
    switch ($w[0]) {
        'wait-memory' {
            # Wait (up to 2 h) until this many GB of physical memory are free.
            $need = [double]$w[1]
            for ($i = 0; $i -lt 120; $i++) {
                $free = [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB, 1)
                if ($free -ge $need) { Write-Q "  $free GB free"; break }
                if ($i -eq 0) { Write-Q "  only $free GB free, waiting for $need GB" }
                Start-Sleep -Seconds 60
            }
        }
        'wait-file' { while (-not (Test-Path $w[1])) { Start-Sleep -Seconds 60 }; Write-Q "  present: $($w[1])" }
        'download' {
            $dest = Join-Path $IsoDir $w[1]
            if (Test-Path $dest) { Write-Q '  already there'; break }
            for ($i = 1; $i -le 40; $i++) {
                & curl.exe -L --fail -C - -s -S --speed-limit 50000 --speed-time 60 --connect-timeout 30 -o "$dest.part" $w[2]
                if ($LASTEXITCODE -eq 0) { Move-Item "$dest.part" $dest -Force; Write-Q "  downloaded $dest"; break }
                Write-Q "  curl exit $LASTEXITCODE, resuming ($i/40)"; Start-Sleep -Seconds 15
            }
        }
        default {
            $items = if ($w.Count -gt 1) { $w[1] } else { '' }
            $out = & (Join-Path $PSScriptRoot 'Invoke-LabElevated.ps1') $w[0] $items -TimeoutMinutes $TimeoutMinutes *>&1 | ForEach-Object { "$_" }
            $summary = @($out | Where-Object { $_ -match '^\s+(FAIL)\b|pass .* fail .* skip|FAILED:|No failures|Results:' })
            foreach ($l in $summary) { Write-Q "  $($l.Trim())" }
            Write-Q "  exit $LASTEXITCODE"
        }
    }
    try { & (Join-Path $PSScriptRoot 'Write-LabStatus.ps1') } catch { }
}
Write-Q 'queue done'
