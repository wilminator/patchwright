<#
.SYNOPSIS
Back up a running Patchwright deployment (PowerShell version of backup.sh).

.DESCRIPTION
Writes OutputDir (default backups\<UTC timestamp>\) containing:
  db.dump            pg_dump of the "patchwright" database (custom format,
                     restore with restore.ps1, restore.sh or pg_restore)
  artifacts.tar.gz   the uploaded artifacts (installers) volume
  manifest.txt       when, which image, and a FINGERPRINT of the master key
                     (not the key) so restore.ps1 can check it matches

The result has the same layout as a backup made by backup.sh, so either
restore script can read it.

It does NOT copy deploy\secrets\. Stored credentials in the dump are
encrypted with the master key, so a dump is useless without that key, and
the key must never sit next to the dump. Back up deploy\secrets\
separately (e.g. a password manager or an offline encrypted drive).

How it differs from backup.sh: Windows PowerShell 5.1 cannot pipe binary
data to or from a native program without corrupting it, so the dump is
written inside the postgres container and copied out with `docker cp`, and
the artifacts tarball is written through a bind mount of OutputDir.

Environment: PW_ARTIFACT_DIR (default /var/lib/patchwright/artifacts),
PW_HELPER_IMAGE (default alpine:3.20), PW_COMPOSE_FILES, as for backup.sh.

Works on Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER OutputDir
Where to write the backup. Default: backups\<UTC timestamp> in the repo.

.EXAMPLE
.\scripts\backup.ps1

.EXAMPLE
.\scripts\backup.ps1 D:\patchwright-backups\today -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Position = 0)]
    [string]$OutputDir = ''
)

. (Join-Path $PSScriptRoot 'lib.ps1')
$script:PwDryRun = [bool]$WhatIfPreference

# Where the app keeps artifacts inside its container (PATCHWRIGHT_ARTIFACT_DIR).
$artifactDir = '/var/lib/patchwright/artifacts'
if ($env:PW_ARTIFACT_DIR) { $artifactDir = $env:PW_ARTIFACT_DIR }
# Small image used to read the artifacts volume (the app image has no shell).
$helperImage = 'alpine:3.20'
if ($env:PW_HELPER_IMAGE) { $helperImage = $env:PW_HELPER_IMAGE }

if (-not $OutputDir) {
    $OutputDir = Join-Path (Join-Path $script:RepoRoot 'backups') (Get-PwUtcStamp)
}
$out = Resolve-PwPath $OutputDir

Assert-PwDocker
Write-PwInfo "Backing up to $out"
if ($script:PwDryRun) {
    Write-PwDryRun "create $out"
}
else {
    New-Item -ItemType Directory -Path $out -Force | Out-Null
}
Set-PwPrivateAcl $out -Container

# 1. Database. pg_dump runs inside the postgres container (local socket, no
#    password needed) and writes a file there, which `docker cp` copies to
#    the host byte for byte. -Fc = custom format: compressed, and
#    pg_restore can restore it selectively.
Write-PwInfo 'Dumping the database'
$dbFile = Join-Path $out 'db.dump'
if ($script:PwDryRun) {
    Write-PwDryRun "docker compose exec postgres pg_dump -Fc, then docker cp to $dbFile"
}
else {
    $pgId = Get-PwContainerId 'postgres'
    if (-not $pgId) { Stop-Pw 'pg_dump failed: no running postgres container (is the stack running?)' }
    $tmpDump = '/tmp/patchwright-backup-' + (Get-PwUtcStamp) + '.dump'
    try {
        $ok = Invoke-PwComposeChange @('exec', '-T', 'postgres', 'pg_dump', '-U', 'patchwright', '-d', 'patchwright', '-Fc', '-f', $tmpDump) -AllowFailure
        if (-not $ok) { Stop-Pw 'pg_dump failed (is the stack running?)' }
        Invoke-PwDocker @('cp', "${pgId}:$tmpDump", $dbFile) 'copying the dump out of the postgres container failed'
    }
    finally {
        $null = Invoke-PwCompose @('exec', '-T', 'postgres', 'rm', '-f', $tmpDump)
    }
    if (-not $script:PwOnWindows) { & chmod 0600 $dbFile }
}

# 2. Artifacts. A throwaway container borrows the app container's volumes
#    (--volumes-from), bind-mounts the backup directory at /backup and
#    writes the tarball there. If the directory does not exist the tarball
#    is empty, as with backup.sh.
Write-PwInfo 'Archiving artifacts'
$appId = Get-PwContainerId 'patchwright' -All
$parts = Split-PwLinuxPath $artifactDir
$parent = $parts[0]
$leaf = $parts[1]
if (-not $appId) {
    Write-PwWarn 'no patchwright container found; skipping artifacts'
}
elseif ($script:PwDryRun) {
    Write-PwDryRun "tar $artifactDir from container $appId > $(Join-Path $out 'artifacts.tar.gz')"
}
else {
    # chmod may be refused on a Windows bind mount; that is harmless there.
    $sh = "set -e; if [ -d '$artifactDir' ]; then tar czf /backup/artifacts.tar.gz -C '$parent' '$leaf'; else : > /backup/artifacts.tar.gz; fi; chmod 0600 /backup/artifacts.tar.gz 2>/dev/null || true"
    Invoke-PwDocker @('run', '--rm', '--volumes-from', $appId, '-v', "${out}:/backup", $helperImage, 'sh', '-c', $sh) 'artifact archive failed'
}

# 3. Manifest. Same keys as backup.sh; LF line endings, no BOM.
if (-not $script:PwDryRun) {
    $tag = ''
    if (Test-Path -LiteralPath $script:EnvFile -PathType Leaf) {
        foreach ($line in (Get-Content -LiteralPath $script:EnvFile)) {
            if ($line -match '^PATCHWRIGHT_IMAGE_TAG=(.*)$') { $tag = $Matches[1].Trim() }
        }
    }
    $created = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    # A short hash of the key identifies it without revealing it.
    $fp = Get-PwSecretFingerprint 'patchwright_master_key'
    $manifest = "created=$created`nimage_tag=$tag`nmaster_key_sha256_12=$fp`n"
    [System.IO.File]::WriteAllBytes((Join-Path $out 'manifest.txt'), $script:PwUtf8NoBom.GetBytes($manifest))
}

Write-PwInfo "Backup complete: $out"
Write-PwWarn ("This backup does NOT contain deploy\secrets\. Keep a separate, safe copy`n" +
    "         of the master key that was current now; without it the stored`n" +
    "         credentials in this backup cannot be decrypted.")
exit 0
