<#
.SYNOPSIS
  Runs the KVM module's self-test (selftest.ps1) in a container that uses the
  host's /dev/kvm. Works with Docker Desktop (nested virtualization) and on
  Linux. The guest image is kept in the Docker volume pwkvm-images.
#>
$ErrorActionPreference = 'Continue'
& docker build -q -t patchwright-kvm-selftest -f (Join-Path $PSScriptRoot 'Dockerfile.selftest') $PSScriptRoot
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& docker run --rm --device /dev/kvm -v pwkvm-images:/var/lib/pwkvm -v "$($PSScriptRoot):/kvm:ro" patchwright-kvm-selftest pwsh -NoProfile -File /kvm/selftest.ps1
exit $LASTEXITCODE
