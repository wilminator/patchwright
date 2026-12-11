<#
.SYNOPSIS
Rotate Patchwright's keys and passwords on a running deployment created
with setup.ps1 or setup.sh (PowerShell version of rotate-keys.sh).

.DESCRIPTION
What to rotate (one at a time):

  master          the master key that wraps every stored secret's data key.
                  Steps: back up old key files, new key -> current, old key
                  -> previous, restart app, run `patchwright rewrap-secrets`
                  (re-wraps every data key with the new key), then empty
                  previous and restart again. Take a database backup first.
  cookie          the key that signs short-lived SSO login cookies.
                  Effect: SSO logins that are in progress at that moment
                  fail and must be started again. Logged-in sessions are
                  NOT affected (they are stored in the database).
  db-password     the Postgres password of role "patchwright". Changes it
                  in Postgres (ALTER ROLE), then in the secret file, then
                  restarts the app.
  rewrap          only run `patchwright rewrap-secrets`: after rotating a
                  KMS key (Vault/AWS/Azure), after moving onto a KMS, or
                  to finish an interrupted master rotation.
  admin-password  the local "admin" user's password: new random password,
                  written to deploy\secrets\patchwright_admin_password and
                  set with `patchwright reset-admin-password`. Also unlocks
                  the account; use it when the admin password is lost.

Works on Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER What
master, cookie, db-password, admin-password or rewrap.

.PARAMETER Yes
Do not ask for confirmation (for automation).

.EXAMPLE
.\scripts\rotate-keys.ps1 master -WhatIf
Prints what would happen; changes nothing (same as --dry-run in bash).

.EXAMPLE
.\scripts\rotate-keys.ps1 master
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('master', 'cookie', 'db-password', 'admin-password', 'rewrap')]
    [string]$What,
    [Alias('y')]
    [switch]$Yes
)

. (Join-Path $PSScriptRoot 'lib.ps1')
$script:PwDryRun = [bool]$WhatIfPreference

# Confirm-Rotation asks a yes/no question unless -Yes or -WhatIf was given.
function Confirm-Rotation([string]$Question) {
    if ($Yes -or $script:PwDryRun) { return }
    Confirm-PwAction $Question
}

$rewrapCmd = 'docker compose -f deploy/compose.yaml run --rm --no-deps patchwright rewrap-secrets'

Assert-PwDocker
if (-not (Test-Path -LiteralPath $script:SecretsDir -PathType Container)) {
    Stop-Pw 'no deploy\secrets\; run scripts\setup.ps1 first'
}
if ($script:PwDryRun) { Write-PwInfo 'DRY RUN (-WhatIf): nothing will be changed' }

# Get-PwKmsProvider returns PATCHWRIGHT_KMS as compose resolves it ('' = none).
function Get-PwKmsProvider {
    $json = Invoke-PwCompose @('config', '--format', 'json') | Out-String
    if ($json -match '"PATCHWRIGHT_KMS":\s*"([^"]*)"') { return $Matches[1] }
    return ''
}

# --- master key ---------------------------------------------------------------
function Invoke-RotateMaster {
    $kms = Get-PwKmsProvider
    if ($kms) {
        Stop-Pw ("PATCHWRIGHT_KMS=$kms" + ': data keys are wrapped by the KMS, not by the master key file.' + "`n" +
            '       Rotate the key in the KMS instead (docs/maintenance/keys-and-rotation.md,' + "`n" +
            '       "Rotating a KMS key"), then run:  .\scripts\rotate-keys.ps1 rewrap')
    }
    $prevContent = Read-PwSecret 'patchwright_master_key_previous'
    if ($prevContent) {
        Stop-Pw ("patchwright_master_key_previous is not empty: an earlier rotation did not finish.`n" +
            "       Finish it first:  $rewrapCmd`n" +
            "       and when that succeeds, empty the file and restart the app.")
    }

    Write-Host 'Before rotating the master key, take a database backup:' -ForegroundColor White
    Write-Host @"
    .\scripts\backup.ps1
  (it runs pg_dump through compose). If the rotation fails half-way, that
  backup plus the old key files saved below get you back.
"@
    Confirm-Rotation 'Do you have a current backup and want to rotate the master key?'

    # 1. Save the old key files. Keep them until no backup needs them.
    $bdir = Backup-PwSecretFiles @('patchwright_master_key', 'patchwright_master_key_previous')
    Write-PwInfo "Old key files saved in $bdir"

    # 2. old current -> previous, new key -> current. The app unwraps with
    #    either key and wraps new data with the current one.
    $oldKey = Read-PwSecret 'patchwright_master_key'
    Write-PwSecret 'patchwright_master_key_previous' $oldKey
    Write-PwSecret 'patchwright_master_key' (New-PwKey)
    Write-PwInfo 'New master key written; old key moved to patchwright_master_key_previous'

    # 3. Restart so the app loads both keys.
    Restart-PwApp
    Wait-PwHealthy 180

    # 4. Re-wrap every data key with the new key. Until this succeeds the old
    #    key is still needed, so on failure we stop and leave previous in place.
    Write-PwInfo 'Re-wrapping all sealed data keys with the new master key'
    if (-not (Invoke-PwApp @('rewrap-secrets'))) {
        Stop-Pw ("rewrap-secrets failed. The app is running with BOTH keys, so nothing is lost.`n" +
            "       Fix the cause (see: docker compose -f deploy/compose.yaml logs patchwright)`n" +
            "       and run:  $rewrapCmd`n" +
            "       Then empty deploy\secrets\patchwright_master_key_previous and restart the app.`n" +
            "       Old keys are in $bdir.")
    }

    # 5. Nothing is wrapped with the old key any more: forget it and restart.
    Write-PwSecret 'patchwright_master_key_previous' ''
    Restart-PwApp
    Wait-PwHealthy 180

    Write-Host ''
    Write-Host 'Master key rotated.' -ForegroundColor Green
    Write-Host 'IMPORTANT: ' -ForegroundColor Yellow -NoNewline
    Write-Host @"
the old key is still in $bdir
  Database backups made BEFORE this rotation can only be read with it.
  - Store it with those backups (offline, encrypted), or
  - destroy it (Remove-Item -Recurse '$bdir') once those backups are
    deleted. On an SSD, deleting is not a secure wipe; full-disk
    encryption (BitLocker) is what protects deleted keys.
  Also replace your off-site copy of deploy\secrets\ with the new key.
"@
}

# --- cookie key ---------------------------------------------------------------
function Invoke-RotateCookie {
    Write-Host @"
Rotating the cookie key: SSO (OIDC) logins in progress right now will fail
and the user has to click "Sign in" again. Existing sessions stay logged in.
"@
    Confirm-Rotation 'Rotate the cookie key?'
    $null = Backup-PwSecretFiles @('patchwright_cookie_key')
    Write-PwSecret 'patchwright_cookie_key' (New-PwKey)
    Restart-PwApp
    Wait-PwHealthy 180
    Write-PwInfo 'Cookie key rotated.'
}

# --- database password --------------------------------------------------------
# Set-PostgresPassword pipes ALTER ROLE into psql in the postgres container.
# stdout is discarded, stderr shown as text (see Invoke-PwNative in lib.ps1).
function Set-PostgresPassword([string]$Password) {
    $ErrorActionPreference = 'Continue'
    $base = Get-PwComposeArgs
    $sql = "ALTER ROLE patchwright PASSWORD '$Password';"
    $sql | & docker @base exec -T postgres psql -v ON_ERROR_STOP=1 -q -U patchwright -d patchwright 2>&1 |
        ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { Write-Host ([string]$_) } }
    return ($LASTEXITCODE -eq 0)
}

function Invoke-RotateDbPassword {
    Confirm-Rotation "Change the Postgres password for role 'patchwright' and restart the app?"
    $newpw = New-PwPassword
    $bdir = Backup-PwSecretFiles @('patchwright_db_password')

    # 1. Change it in Postgres first. psql inside the postgres container
    #    connects over the local socket, which the official image trusts, so
    #    it needs no password. The SQL goes in on stdin so the password never
    #    appears in a process list. New-PwPassword only makes [A-Za-z0-9], so
    #    it is safe inside the quotes.
    Write-PwInfo 'Changing the password in Postgres'
    if ($script:PwDryRun) {
        Write-PwDryRun "docker compose exec postgres psql: ALTER ROLE patchwright PASSWORD '***'"
    }
    else {
        if (-not (Set-PostgresPassword $newpw)) { Stop-Pw 'ALTER ROLE failed; nothing was changed.' }
    }

    # 2. Then the secret file, which the app (and Postgres on a fresh volume)
    #    read. From here until the restart, new app connections would fail;
    #    existing pooled connections keep working.
    Write-PwSecret 'patchwright_db_password' $newpw
    Restart-PwApp
    Wait-PwHealthy 180
    Write-PwInfo "Database password rotated (old one saved in $bdir)."
}

# --- admin password -------------------------------------------------------------
function Invoke-RotateAdminPassword {
    Confirm-Rotation "Set a new random password for the local 'admin' user?"
    $bdir = Backup-PwSecretFiles @('patchwright_admin_password')
    Write-PwSecret 'patchwright_admin_password' (New-PwPassword)
    # reset-admin-password reads the new password from the same secret file
    # (/run/secrets/patchwright_admin_password) in the one-off container.
    if (-not (Invoke-PwApp @('reset-admin-password', '--username', 'admin'))) {
        Stop-Pw "reset-admin-password failed; old password file is in $bdir"
    }
    Write-PwInfo 'Admin password changed. It is in deploy\secrets\patchwright_admin_password'
}

# --- rewrap only -----------------------------------------------------------------
function Invoke-RewrapOnly {
    $kms = Get-PwKmsProvider
    if (-not $kms) { $kms = 'local master key' }
    Write-PwInfo "Re-wrapping every stored data key with the current key ($kms)"
    if (-not (Invoke-PwApp @('rewrap-secrets'))) {
        Stop-Pw 'rewrap-secrets failed; nothing was lost, fix the cause and run it again'
    }
    Write-PwInfo 'Done. Every stored secret now uses the current key.'
}

switch ($What) {
    'master' { Invoke-RotateMaster }
    'rewrap' { Invoke-RewrapOnly }
    'cookie' { Invoke-RotateCookie }
    'db-password' { Invoke-RotateDbPassword }
    'admin-password' { Invoke-RotateAdminPassword }
}
exit 0
