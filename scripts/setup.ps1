<#
.SYNOPSIS
Prepare a fresh clone of Patchwright for deployment (PowerShell version of
setup.sh).

.DESCRIPTION
Creates:
  deploy\secrets\   (only you, SYSTEM and Administrators can open it)
    patchwright_master_key           32 random bytes, base64
    patchwright_master_key_previous  empty (only used while rotating)
    patchwright_cookie_key           32 random bytes, base64
    patchwright_admin_password       random 32-character password
    patchwright_db_password          random 32-character password
  deploy\.env      non-secret settings, from deploy\.env.example

Secret files are written without a byte order mark and without a trailing
newline, because either would become part of the key the containers read.
Do not open and save them in an editor that adds one.

Running it twice is safe: without -Force it refuses to touch anything that
already exists.

Works on Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER PublicUrl
URL users browse to (asked for in a terminal; default https://localhost:8444).

.PARAMETER GatewayAddr
host:port that agents dial (default <host of PublicUrl>:8443).

.PARAMETER ImageTag
Image tag to run (asked for in a terminal; default main).

.PARAMETER Force
Overwrite existing secrets and .env. DANGEROUS on a deployment with data: a
new master key makes every stored credential unreadable. Use
rotate-keys.ps1 instead. The old files are saved in deploy\secrets\backup\.

.PARAMETER CI
Non-interactive mode for CI: prints nothing secret and no next steps.

.PARAMETER SkipDockerCheck
Only write files; do not look for Docker.

.EXAMPLE
.\scripts\setup.ps1

.EXAMPLE
.\scripts\setup.ps1 -PublicUrl https://patchwright.lab.example:8444

.EXAMPLE
.\scripts\setup.ps1 -WhatIf
Shows what would be created; changes nothing.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$PublicUrl = '',
    [string]$GatewayAddr = '',
    [string]$ImageTag = '',
    [switch]$Force,
    [switch]$CI,
    [switch]$SkipDockerCheck
)

. (Join-Path $PSScriptRoot 'lib.ps1')
$script:PwDryRun = [bool]$WhatIfPreference
if ($script:PwDryRun) { Write-PwInfo 'DRY RUN (-WhatIf): nothing will be changed' }

# Anything not given as a parameter is asked for in a terminal.
if (-not $CI -and [Environment]::UserInteractive) {
    if (-not $PublicUrl) {
        $a = Read-Host 'DNS name (or IP) users and agents use to reach this server [localhost]'
        if (-not $a) { $a = 'localhost' }
        $PublicUrl = "https://${a}:8444"
    }
    if (-not $ImageTag) {
        $ImageTag = Read-Host 'Image tag to run (a version such as 0.1.0, or main for the newest) [main]'
    }
}
if (-not $PublicUrl) { $PublicUrl = 'https://localhost:8444' }
if (-not $ImageTag) { $ImageTag = 'main' }

# Default gateway address: same host as the public URL, port 8443.
if (-not $GatewayAddr) {
    $h = $PublicUrl -replace '^[A-Za-z][A-Za-z0-9+.-]*://', ''   # strip scheme
    $h = ($h -split '/')[0]                                      # strip path
    $h = $h -replace ':[^:]*$', ''                               # strip port
    $GatewayAddr = "${h}:8443"
}

# --- 1. Prerequisites --------------------------------------------------------
Write-PwInfo 'Checking prerequisites'
if (-not $SkipDockerCheck) {
    Assert-PwDocker
}
$example = Join-Path $script:DeployDir '.env.example'
if (-not (Test-Path -LiteralPath $example -PathType Leaf)) {
    Stop-Pw "missing $example"
}

# --- 2. Refuse to overwrite unless -Force ------------------------------------
$existing = @()
foreach ($n in $script:SecretNames) {
    if (Test-Path -LiteralPath (Join-Path $script:SecretsDir $n)) { $existing += "deploy\secrets\$n" }
}
if (Test-Path -LiteralPath $script:EnvFile) { $existing += 'deploy\.env' }
if ($existing.Count -gt 0) {
    if (-not $Force) {
        Stop-Pw ("already set up; these exist: " + ($existing -join ' ') + "`n" +
            "       To change keys on a running system use scripts\rotate-keys.ps1.`n" +
            "       To start over on a system with NO data, re-run with -Force.")
    }
    Write-PwWarn ("-Force: overwriting " + ($existing -join ' '))
    # Keep what we overwrite, just in case.
    Initialize-PwSecretsDir
    $bdir = Backup-PwSecretFiles $script:SecretNames
    if (Test-Path -LiteralPath $script:EnvFile -PathType Leaf) {
        if ($script:PwDryRun) { Write-PwDryRun "copy deploy\.env to $bdir\env" }
        else { Copy-Item -LiteralPath $script:EnvFile -Destination (Join-Path $bdir 'env') -Force }
    }
    Write-PwWarn "previous files saved in $bdir"
}

# --- 3. Secrets ---------------------------------------------------------------
Write-PwInfo 'Generating secrets in deploy\secrets\'
Initialize-PwSecretsDir
Write-PwSecret 'patchwright_master_key' (New-PwKey)
Write-PwSecret 'patchwright_master_key_previous' ''   # must exist, may be empty
Write-PwSecret 'patchwright_cookie_key' (New-PwKey)
Write-PwSecret 'patchwright_admin_password' (New-PwPassword)
Write-PwSecret 'patchwright_db_password' (New-PwPassword)
# Placeholders for deploy\compose.kms.yaml (enterprise KMS); empty = unused.
foreach ($n in 'patchwright_kms_transit_token', 'patchwright_kms_transit_secret_id', 'patchwright_kms_azure_client_secret') {
    if (-not (Test-Path -LiteralPath (Join-Path $script:SecretsDir $n))) { Write-PwSecret $n '' }
}

# --- 4. deploy\.env -----------------------------------------------------------
# Copy the example and replace the values of the keys we know. Every other
# line (comments, OIDC settings) is kept as written. Written with LF line
# endings and no BOM, whatever line endings git checked the example out with.
Write-PwInfo 'Writing deploy\.env'
$settings = [ordered]@{
    'PATCHWRIGHT_IMAGE_TAG'           = $ImageTag
    'PATCHWRIGHT_PUBLIC_URL'          = $PublicUrl
    'PATCHWRIGHT_GATEWAY_PUBLIC_ADDR' = $GatewayAddr
}
$text = $script:PwUtf8NoBom.GetString([System.IO.File]::ReadAllBytes($example))
$lines = New-Object System.Collections.Generic.List[string]
foreach ($line in ($text -split "`r?`n")) { $lines.Add($line) }
# -split leaves one empty element after the final newline; drop it.
if ($lines.Count -gt 0 -and $lines[$lines.Count - 1] -eq '') { $lines.RemoveAt($lines.Count - 1) }
foreach ($key in $settings.Keys) {
    $done = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].StartsWith("$key=")) {
            $lines[$i] = "$key=$($settings[$key])"
            $done = $true
        }
    }
    if (-not $done) { $lines.Add("$key=$($settings[$key])") }
}
if ($script:PwDryRun) {
    foreach ($key in $settings.Keys) { Write-PwDryRun "set $key=$($settings[$key]) in $($script:EnvFile)" }
}
else {
    [System.IO.File]::WriteAllBytes($script:EnvFile, $script:PwUtf8NoBom.GetBytes((($lines.ToArray()) -join "`n") + "`n"))
    Set-PwPrivateAcl $script:EnvFile
}

# --- 5. Next steps ------------------------------------------------------------
if ($CI) {
    Write-PwInfo 'Setup complete (CI mode).'
    exit 0
}

$health = $PublicUrl.TrimEnd('/') + '/healthz'
Write-Host ''
Write-Host 'Patchwright is ready to deploy.' -ForegroundColor White
Write-Host @"

  Settings:        deploy\.env   (public URL $PublicUrl, image tag $ImageTag)
  Secrets:         deploy\secrets\   (never commit these; git ignores them)
  Admin login:     user "admin", password in deploy\secrets\patchwright_admin_password
                     Get-Content deploy\secrets\patchwright_admin_password

Next steps:
  1. Review deploy\.env (public URL, gateway address, SSO).
  2. Start it:     docker compose -f deploy/compose.yaml up -d
                   (add --build to build the image from this clone instead
                   of pulling it; see docs\deployment\windows-docker.md)
  3. Check it:     Invoke-RestMethod $health
  4. Log in, then change the admin password or set up SSO.
"@
Write-Host @"
  5. Back up deploy\secrets\ somewhere safe and separate from your
     database backups. Without patchwright_master_key, the stored
     server credentials cannot be decrypted, even from a backup.
"@ -ForegroundColor Yellow
Write-Host @"

Later: scripts\rotate-keys.ps1 rotates keys and passwords,
       scripts\backup.ps1 / scripts\restore.ps1 back up and restore data.
"@
exit 0
