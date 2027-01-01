<#
.SYNOPSIS
  Runs one job of the lab runner in its own process: one lab script, its own
  log, its exit code written to -ExitFile. Started by Start-LabUnattended.ps1,
  which has already checked the names; not meant to be called by hand.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('build', 'test', 'reset', 'remove', 'inspect', 'stop', 'grow')][string]$Action,
    [string]$Items = '',
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z0-9_-]+$')][string]$Id,
    [Parameter(Mandatory = $true)][string]$Log,
    [Parameter(Mandatory = $true)][string]$ExitFile,
    [string]$WslDistro = '',
    [switch]$NoScreenshots,
    # Dry run of the runner: only sleep this long, run no lab script.
    [double]$StubSeconds = -1
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'
$env:PATCHWRIGHT_LAB_RUNNER = '1'   # Invoke-LabElevated.ps1 refuses to submit and wait from inside a job
$names = @($Items -split ',' | Where-Object { $_ -match '^[a-z0-9][a-z0-9-]*$' })
$here = $PSScriptRoot

if ($StubSeconds -ge 0) {
    Set-Content -Path $Log -Value "stub $Action $($names -join ',') noscreenshots=$($NoScreenshots.IsPresent)" -Encoding ascii
    Start-Sleep -Milliseconds ([int]($StubSeconds * 1000))
    Set-Content -Path $ExitFile -Value 0 -Encoding ascii
    exit 0
}

# Jobs side by side must not share temporary files with fixed names
# (New-PatchwrightLab.ps1's diskpart script, the tests' artifacts).
$temp = Join-Path $env:TEMP "pwlab-job-$Id"
New-Item -ItemType Directory -Force $temp | Out-Null
$env:TEMP = $temp; $env:TMP = $temp

$code = 0
try {
    Start-Transcript -Path $Log | Out-Null
    $prm = @{}
    switch ($Action) {
        'build' {
            $script = Join-Path $here 'New-PatchwrightLab.ps1'
            $prm.VM = $names
            $prm.NoElevatedRunner = $true   # do not re-register the task this runs in
            if ($WslDistro) { $prm.WslDistro = $WslDistro }
        }
        'test' {
            $script = Join-Path $here 'Invoke-LabTests.ps1'
            if ($names -contains 'windows-updates') { $prm.IncludeWindowsUpdates = $true }
            if ($NoScreenshots) { $prm.NoScreenshots = $true }
            $stages = @($names | Where-Object { $_ -ne 'windows-updates' -and $_ -ne 'parallel' })
            if ($stages) { $prm.Stage = $stages }
        }
        'reset' { $script = Join-Path $here 'Reset-PatchwrightLab.ps1'; if ($names) { $prm.Name = $names } }
        'inspect' { $script = Join-Path $here 'Get-LabVMConsole.ps1'; if ($names) { $prm.Name = $names } }
        'remove' {
            if (-not $names) { throw 'remove needs VM names' }
            $script = Join-Path $here 'Remove-PatchwrightLab.ps1'; $prm.Name = $names; $prm.Confirm = $false
        }
        'grow' {
            # Make the lab host VM's virtual disk bigger: to the fixed size below, never smaller, and
            # only for the VM tagged as a lab VM, switched off. The guest grows its partition at boot.
            $script = {
                param($Name, $SizeGB)
                foreach ($n in $Name) {
                    if ($n -ne 'kvmhost') { throw "grow knows only kvmhost, not '$n'" }
                    $v = Get-VM -Name 'pw-kvmhost' -ErrorAction Stop
                    if ($v.Notes -notlike 'patchwright-lab:*') { throw 'pw-kvmhost is not tagged as a lab VM' }
                    if ($v.State -ne 'Off') { throw "pw-kvmhost is $($v.State): switch it off first (stop kvmhost)" }
                    $disk = @(Get-VMHardDiskDrive -VM $v)[0]
                    if (-not $disk) { throw 'pw-kvmhost has no virtual disk' }
                    $now = (Get-VHD -Path $disk.Path).Size
                    $target = [int64]$SizeGB * 1GB
                    if ($now -ge $target) { Write-Host "pw-kvmhost disk is already $([math]::Round($now / 1GB)) GB: nothing to do"; continue }
                    Write-Host "pw-kvmhost disk $([math]::Round($now / 1GB)) GB -> $SizeGB GB ($($disk.Path))"
                    Resize-VHD -Path $disk.Path -SizeBytes $target
                    Write-Host "now $([math]::Round((Get-VHD -Path $disk.Path).Size / 1GB)) GB"
                }
            }
            if (-not $names) { throw 'grow needs kvmhost' }
            $prm.Name = $names
            $prm.SizeGB = 260
        }
        'stop' {
            # Shut down lab VMs (only ones tagged as lab VMs) to free memory.
            $script = { param($Name) foreach ($n in $Name) { $v = Get-VM -Name $n -ErrorAction SilentlyContinue; if ($v -and $v.Notes -like 'patchwright-lab:*' -and $v.State -ne 'Off') { Write-Host "stopping $n"; Stop-VM -VM $v -Force } } }
            $prm.Name = $names
        }
    }
    & $script @prm
    if ($LASTEXITCODE) { $code = $LASTEXITCODE }
} catch {
    $code = 1
    Write-Host "FAILED: $($_.Exception.Message)"
    Write-Host $_.ScriptStackTrace
} finally {
    try { Stop-Transcript | Out-Null } catch { }
    Set-Content -Path $ExitFile -Value $code -Encoding ascii
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
exit $code
