<#
.SYNOPSIS
  Drives the KVM lab (compose.yaml) from the machine that runs Docker.
.DESCRIPTION
  Works with Windows PowerShell 5.1 (Docker Desktop) and PowerShell 7 (Linux).
  Actions:
    all    up, build, test (default)
    up     build the images and start the lab host, Postgres and Patchwright
    build  build the VMs
    test   run the suite (-Stage picks stages)
    reset  put the VMs back to lab-baseline
    down   stop and delete the lab, its VMs and volumes
.EXAMPLE
  .\run-lab.ps1
.EXAMPLE
  .\run-lab.ps1 test -Stage health,setup,import,ssh-linux
.EXAMPLE
  .\run-lab.ps1 all -ImageDir 'D:\ISOs\cloud-images'
#>
[CmdletBinding()]
param(
    [ValidateSet('all', 'up', 'build', 'test', 'reset', 'down')][string]$Action = 'all',
    [string[]]$VM = @('ubuntu', 'rocky'),
    [string[]]$Stage,
    # A folder with cloud images already downloaded (mounted read-only).
    [string]$ImageDir,
    # 'up' with the images as they are.
    [switch]$NoImageBuild
)
$ErrorActionPreference = 'Continue'
if ($ImageDir) { $env:PW_KVM_IMAGES = (Resolve-Path $ImageDir).Path }
$compose = @('compose', '-f', (Join-Path $PSScriptRoot 'compose.yaml'))
function Invoke-Lab([string[]]$argument) {
    & docker @compose @argument
    if ($LASTEXITCODE) { Write-Host "docker compose $($argument -join ' ') failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
}
$exec = @('exec', '-T', 'lab', 'pwsh', '-NoProfile', '-File')

# Two VMs fit the default limit; each further one needs more (up to 10g keeps
# the whole lab under 12 GB).
if ($VM.Count -gt 2 -and -not $env:PW_KVM_LAB_MEMORY) { $env:PW_KVM_LAB_MEMORY = '10g' }
if ($Action -in 'all', 'up') {
    $build = if ($NoImageBuild) { '--no-build' } else { '--build' }
    Invoke-Lab @('up', '-d', $build, '--wait', '--wait-timeout', '600')
}
if ($Action -in 'all', 'build') { Invoke-Lab ($exec + @('/testlab/kvm/New-KvmLab.ps1', '-VM', ($VM -join ','))) }
if ($Action -in 'all', 'test') {
    $a = $exec + '/testlab/kvm/Invoke-KvmLabTests.ps1'
    if ($Stage) { $a += @('-Stage', ($Stage -join ',')) }
    Invoke-Lab $a
}
if ($Action -eq 'reset') {
    Invoke-Lab @('exec', '-T', 'lab', 'pwsh', '-NoProfile', '-Command',
        'Import-Module /testlab/kvm/LabVM-libvirt.psm1; & /testlab/hyperv/Reset-PatchwrightLab.ps1 -LabRoot /lab; exit $LASTEXITCODE')
}
if ($Action -eq 'down') { Invoke-Lab @('down', '-v', '--remove-orphans') }
exit 0
