<#
.SYNOPSIS
Restore a backup made by backup.ps1 or backup.sh (PowerShell version of
restore.sh).

.DESCRIPTION
Steps: stop the app, restore the database (pg_restore --clean: existing
tables are dropped and re-created from the dump), replace the artifacts
volume's content, start the app.

deploy\secrets\patchwright_master_key must be the key that was current when
the backup was made (or, right after a rotation, put that old key in
patchwright_master_key_previous and run `rotate-keys.ps1 master` after the
restore). restore.ps1 compares the key's fingerprint with the manifest and
stops if they differ.

How it differs from restore.sh: the dump is copied into the postgres
container with `docker cp` and the artifacts tarball is read through a
read-only bind mount, because Windows PowerShell 5.1 cannot pipe binary
data into a native program.

Environment: PW_ARTIFACT_DIR, PW_HELPER_IMAGE, PW_COMPOSE_FILES, as for
restore.sh.

Works on Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER BackupDir
The backup directory (contains db.dump, and usually artifacts.tar.gz and
manifest.txt).

.PARAMETER Yes
Do not ask for confirmation (for automation).

.EXAMPLE
.\scripts\restore.ps1 backups\20261211T023000Z -WhatIf

.EXAMPLE
.\scripts\restore.ps1 backups\20261211T023000Z
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$BackupDir,
    [Alias('y')]
    [switch]$Yes
)

. (Join-Path $PSScriptRoot 'lib.ps1')
$script:PwDryRun = [bool]$WhatIfPreference

$artifactDir = '/var/lib/patchwright/artifacts'
if ($env:PW_ARTIFACT_DIR) { $artifactDir = $env:PW_ARTIFACT_DIR }
$helperImage = 'alpine:3.20'
if ($env:PW_HELPER_IMAGE) { $helperImage = $env:PW_HELPER_IMAGE }

$src = Resolve-PwPath $BackupDir
$dbFile = Join-Path $src 'db.dump'
if (-not (Test-Path -LiteralPath $dbFile -PathType Leaf)) { Stop-Pw "$dbFile not found" }

Assert-PwDocker

# Does the current master key match the one used for the backup? Checking
# both current and previous covers the "restore, then rotate" case.
$manifestFile = Join-Path $src 'manifest.txt'
if (Test-Path -LiteralPath $manifestFile -PathType Leaf) {
    $want = ''
    foreach ($line in (Get-Content -LiteralPath $manifestFile)) {
        if ($line -match '^master_key_sha256_12=(.*)$') { $want = $Matches[1].Trim() }
    }
    $cur = Get-PwSecretFingerprint 'patchwright_master_key'
    $prev = Get-PwSecretFingerprint 'patchwright_master_key_previous'
    if ($want -and $want -ne $cur -and $want -ne $prev) {
        Stop-Pw ("the backup was made with a different master key (fingerprint $want).`n" +
            "       Put that key in deploy\secrets\patchwright_master_key (check`n" +
            "       deploy\secrets\backup\ for old keys) and run restore.ps1 again.")
    }
}

Write-PwWarn "This REPLACES the current database and artifacts with $src."
if (-not $Yes -and -not $script:PwDryRun) {
    Confirm-PwAction 'Continue?'
}

# 1. Stop the app so nothing writes while we restore; Postgres stays up.
Write-PwInfo 'Stopping the app'
$null = Invoke-PwComposeChange @('up', '-d', 'postgres')
$null = Invoke-PwComposeChange @('stop', 'patchwright')

# 2. Database. --clean --if-exists drops each object before re-creating it;
#    --no-owner avoids errors if role names differ; one transaction means
#    all or nothing. The dump is copied into the container first.
Write-PwInfo 'Restoring the database'
if ($script:PwDryRun) {
    Write-PwDryRun "docker cp $dbFile into postgres, then pg_restore --clean --if-exists"
}
else {
    $pgId = Get-PwContainerId 'postgres'
    if (-not $pgId) { Stop-Pw 'no running postgres container' }
    $tmpDump = '/tmp/patchwright-restore-' + (Get-PwUtcStamp) + '.dump'
    try {
        Invoke-PwDocker @('cp', $dbFile, "${pgId}:$tmpDump") 'copying the dump into the postgres container failed'
        $ok = Invoke-PwComposeChange @('exec', '-T', 'postgres', 'pg_restore', '-U', 'patchwright', '-d', 'patchwright',
            '--clean', '--if-exists', '--no-owner', '--single-transaction', $tmpDump) -AllowFailure
        if (-not $ok) { Stop-Pw 'pg_restore failed; the database was left unchanged (single transaction).' }
    }
    finally {
        $null = Invoke-PwCompose @('exec', '-T', 'postgres', 'rm', '-f', $tmpDump)
    }
}

# 3. Artifacts: empty the directory in the volume, then untar into it. tar
#    runs as root in the helper and keeps the files' original owner.
$tarFile = Join-Path $src 'artifacts.tar.gz'
if ((Test-Path -LiteralPath $tarFile -PathType Leaf) -and ((Get-Item -LiteralPath $tarFile).Length -gt 0)) {
    Write-PwInfo 'Restoring artifacts'
    $null = Invoke-PwComposeChange @('create', 'patchwright')   # make sure the container (and volume) exist
    $appId = Get-PwContainerId 'patchwright' -All
    $parent = (Split-PwLinuxPath $artifactDir)[0]
    if ($script:PwDryRun) {
        if (-not $appId) { $appId = '<app>' }
        Write-PwDryRun "replace $artifactDir in container $appId from $tarFile"
    }
    else {
        if (-not $appId) { Stop-Pw 'no patchwright container found' }
        $sh = "mkdir -p '$artifactDir' && find '$artifactDir' -mindepth 1 -delete && tar xzf /backup/artifacts.tar.gz -C '$parent'"
        Invoke-PwDocker @('run', '--rm', '--volumes-from', $appId, '-v', "${src}:/backup:ro", $helperImage, 'sh', '-c', $sh) 'artifact restore failed'
    }
}

# 4. Start the app again. It runs any newer migrations on start.
Write-PwInfo 'Starting the app'
$null = Invoke-PwComposeChange @('up', '-d', 'patchwright')
Wait-PwHealthy 180
Write-PwInfo 'Restore complete.'
exit 0
