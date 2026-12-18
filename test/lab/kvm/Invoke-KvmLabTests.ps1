#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Runs ..\hyperv\Invoke-LabTests.ps1 against the KVM lab. Run inside the lab
  container, after New-KvmLab.ps1.
.DESCRIPTION
  The test file is the Hyper-V lab's, unchanged in the repository. A copy of
  that folder is made in /tmp with two differences: Invoke-SelfElevate.ps1 does
  nothing, and kvm-overrides.ps1 is dot-sourced before the first stage.
  Reset-PatchwrightLab.ps1 runs as it is, on top of LabVM-libvirt.psm1.

  The default stages are those that apply to Linux. Checks in them that need a
  Windows VM are reported as SKIP.
.EXAMPLE
  pwsh Invoke-KvmLabTests.ps1
  pwsh Invoke-KvmLabTests.ps1 -Stage health,setup,import,ssh-linux
#>
[CmdletBinding()]
param(
    [string[]]$Stage,
    [switch]$NoReset,
    # Install real Windows updates (slow; the Hyper-V suite's switch of the same name).
    [switch]$IncludeWindowsUpdates
)
$ErrorActionPreference = 'Stop'
$env:TEMP = '/tmp'
# "pwsh -File x.ps1 -Stage a,b" passes one string.
$Stage = @($Stage | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
if (-not $Stage) {
    # The Hyper-V suite's stages, minus those that need Hyper-V itself (hyperv-snapshots,
    # hypervisor-kit), the other Linux distributions (linux-distros, release-lock), Keycloak
    # (sso) and the enterprise scenario. Checks whose VMs are not in the lab are SKIP rows.
    $Stage = 'health', 'setup', 'import', 'ssh-linux', 'ssh-windows', 'winrm-ntlm', 'winrm-kerberos', 'winrm-https', 'rpc', 'agent', 'agent-removal',
        'gmsa', 'windows-update-source', 'older-windows', 'ha-groups', 'win-install-progress', 'patching', 'os-snapshots', 'host-checks', 'deployments',
        'artifacts', 'apps', 'rbac', 'ad-import', 'catch-up', 'baselines', 'reboot-callback', 'agent-update', 'script-settings', 'group-admin',
        'password-logout', 'second-dc', 'wsus', 'ha-cluster', 'reports', 'audit'
}

Import-Module (Join-Path $PSScriptRoot 'LabVM-libvirt.psm1') -Force -Global

# The same depth as in the repository: Write-LabStatus.ps1 names the folder
# three levels up.
$suite = '/tmp/pw-suite/test/lab/hyperv'
Remove-Item /tmp/pw-suite -Recurse -Force -ErrorAction SilentlyContinue
$null = New-Item -ItemType Directory -Force (Split-Path $suite)
Copy-Item (Join-Path $PSScriptRoot '../hyperv') $suite -Recurse
Copy-Item (Join-Path $PSScriptRoot 'kvm-overrides.ps1') $suite
Set-Content "$suite/Invoke-SelfElevate.ps1" 'function Invoke-SelfElevate { }'
$test = Get-Content -Raw "$suite/Invoke-LabTests.ps1"
$first = [regex]::Matches($test, "(?m)^Invoke-Stage 'health' ")
if ($first.Count -ne 1) { throw "Invoke-LabTests.ps1: expected one 'health' stage, found $($first.Count)" }
Set-Content "$suite/Invoke-LabTests.ps1" ($test.Insert($first[0].Index, ". (Join-Path `$PSScriptRoot 'kvm-overrides.ps1')`n"))

# Trust the lab Patchwright's self-signed certificate inside this container, so
# PowerShell 7 verifies it like any other.
$pem = $null
for ($i = 0; $i -lt 60 -and -not $pem; $i++) {
    $out = ('' | & openssl s_client -connect localhost:18444 2>$null) -join "`n"
    $pem = [regex]::Match($out, '(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----').Value
    if (-not $pem) { Start-Sleep -Seconds 2 }
}
if (-not $pem) { throw 'Patchwright does not answer on localhost:18444' }
Set-Content /usr/local/share/ca-certificates/patchwright-kvm-lab.crt $pem
$null = & update-ca-certificates 2>&1

# PatchwrightLab.psm1 compiles a certificate callback for Windows PowerShell
# 5.1 unless the type exists; PowerShell 7 refuses to compile it and does not
# need it, the certificate being trusted above.
if (-not ('PatchwrightLabTls' -as [type])) { Add-Type -TypeDefinition 'public static class PatchwrightLabTls { public static void Enable() { } }' }

& "$suite/Invoke-LabTests.ps1" -BaseUrl 'https://localhost:18444' -AdminPasswordFile /secrets/patchwright_admin_password `
    -LabRoot /lab -Stage $Stage -NoScreenshots -NoReset:$NoReset -IncludeWindowsUpdates:$IncludeWindowsUpdates
exit $LASTEXITCODE
