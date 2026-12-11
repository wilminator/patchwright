<#
.SYNOPSIS
  Runs Patchwright in Docker Desktop, wired up for the Hyper-V lab.
.DESCRIPTION
  The normal stack (deploy/compose.yaml: Postgres + one Patchwright
  container) plus compose.lab.yaml, which tells Patchwright that the VMs
  reach it at 192.168.250.1 and how to find the pwlab.test domain.

  It runs as its own Compose project, "patchwright-lab", with its own
  database volume, so it never touches a real deployment's data. It does
  share deploy\secrets\ and deploy\.env (made by scripts\setup.ps1, which
  this script runs first if they are missing) and ports 8080/8443, so only
  one of the two can run at a time.

  The image is built from this checkout by default, so the tests always
  run the code you are looking at. -Pull uses PATCHWRIGHT_IMAGE_TAG from
  deploy\.env instead (needs `docker login ghcr.io` while the repo is
  private).
.EXAMPLE
  .\Start-LabStack.ps1              # build and start
.EXAMPLE
  .\Start-LabStack.ps1 -Down        # stop it and delete its database
#>
[CmdletBinding()]
param(
    [switch]$Pull,
    [switch]$Down,
    [int]$HealthTimeout = 300
)
. (Join-Path $PSScriptRoot '..\..\..\scripts\lib.ps1')

# lib.ps1 points docker compose at deploy/compose.yaml; these add the lab
# overlay and keep the lab's containers and volumes in their own project.
$env:PW_COMPOSE_FILES = 'test/lab/hyperv/compose.lab.yaml'
$env:COMPOSE_PROJECT_NAME = 'patchwright-lab'

Assert-PwDocker

if ($Down) {
    Write-PwInfo 'Stopping the lab stack and deleting its volumes'
    $null = Invoke-PwComposeChange @('down', '-v', '--remove-orphans')
    return
}

# Ports 8080/8443 must be free: a real deployment (project "patchwright")
# would hold them.
$other = Invoke-PwQuiet 'docker' @('ps', '--filter', 'label=com.docker.compose.project=patchwright', '--format', '{{.Names}}')
if ($other) {
    Stop-Pw "Another Patchwright stack is running ($(@($other) -join ', ')). Stop it first: docker compose -f deploy/compose.yaml down"
}

if (-not (Test-Path (Join-Path $script:SecretsDir 'patchwright_master_key'))) {
    Write-PwInfo 'No deploy\secrets yet: running scripts\setup.ps1'
    & (Join-Path $script:RepoRoot 'scripts\setup.ps1')
}

if ($Pull) {
    $null = Invoke-PwComposeChange @('pull', 'patchwright')
    $null = Invoke-PwComposeChange @('up', '-d', '--no-build')
} else {
    Write-PwInfo 'Building the image from this checkout (the first build takes several minutes)'
    $null = Invoke-PwComposeChange @('up', '-d', '--build')
}
Wait-PwHealthy $HealthTimeout
Write-PwInfo 'Patchwright is up: http://localhost:8080 (user admin, password in deploy\secrets\patchwright_admin_password)'
Write-PwInfo 'Lab VMs reach it at http://192.168.250.1:8080 and 192.168.250.1:8443 (agents).'
