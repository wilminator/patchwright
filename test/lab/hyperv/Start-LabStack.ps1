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
  this script runs first if they are missing), but publishes on its own
  ports, 18444 (web/API, HTTPS) and 18443 (agent gateway), so it can run next to
  a normal deployment on 8444/8443.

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

# deploy/compose.yaml publishes ${PATCHWRIGHT_HTTP_PORT} and
# ${PATCHWRIGHT_GATEWAY_PORT}; a value in the environment beats deploy\.env.
$env:PATCHWRIGHT_HTTP_PORT = '18444'
$env:PATCHWRIGHT_GATEWAY_PORT = '18443'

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
# Docker's Linux VM keeps the files of a build cached, several GB that the
# lab's VMs then lack. Harmless where Docker does not run on WSL.
cmd.exe /c 'wsl.exe -d docker-desktop sh -c "sync; echo 3 > /proc/sys/vm/drop_caches" >nul 2>&1'
$global:LASTEXITCODE = 0
Write-PwInfo 'Patchwright is up: https://localhost:18444 (user admin, password in deploy\secrets\patchwright_admin_password)'
Write-PwInfo 'Lab VMs reach it at https://192.168.250.1:18444 and 192.168.250.1:18443 (agents).'
