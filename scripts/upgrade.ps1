<#
.SYNOPSIS
Move a Patchwright install to another image version (PowerShell version of
upgrade.sh).

.DESCRIPTION
Backs up (database and secrets), sets the image tag in deploy\.env, pulls
the image, restarts Patchwright and waits until it is healthy. Database
migrations run on start. The previous settings are kept as
deploy\.env.before-upgrade so you can go back.
Works on Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER ImageTag
Version to run, for example 0.1.1 or sha-1a2b3c4. Asked for in a terminal.

.PARAMETER NoBackup
Skip the backup (not recommended).

.PARAMETER AllowMovingTag
Accept a moving tag such as main.

.PARAMETER Yes
Do not ask for confirmation.

.EXAMPLE
.\scripts\upgrade.ps1 -ImageTag 0.1.1
#>
[CmdletBinding()]
param(
    [string]$ImageTag = '',
    [switch]$NoBackup,
    [switch]$AllowMovingTag,
    [switch]$Yes
)

. (Join-Path $PSScriptRoot 'lib.ps1')

if (-not (Test-Path -LiteralPath $script:EnvFile -PathType Leaf)) {
    Stop-Pw 'deploy\.env not found: nothing to upgrade (run scripts\setup.ps1 first)'
}
Assert-PwDocker
$current = ''
foreach ($l in (Get-Content -LiteralPath $script:EnvFile)) {
    if ($l.StartsWith('PATCHWRIGHT_IMAGE_TAG=')) { $current = $l.Substring(22) }
}
Write-PwInfo "Running version tag: $current"
if (-not $ImageTag -and -not $Yes) { $ImageTag = Read-Host 'New image tag' }
if (-not $ImageTag) { Stop-Pw '-ImageTag is required' }
if (-not $AllowMovingTag -and ($ImageTag -eq 'main' -or $ImageTag -eq 'latest')) {
    Stop-Pw "'$ImageTag' moves with every build. Use a version or sha- tag, or pass -AllowMovingTag."
}
if (-not $Yes) {
    $a = Read-Host "Upgrade $current -> ${ImageTag}? Patchwright restarts; running jobs finish first. [y/N]"
    if ($a -notmatch '^[yY]') { Stop-Pw 'cancelled' }
}

if (-not $NoBackup) {
    Write-PwInfo 'Backing up'
    & (Join-Path $PSScriptRoot 'backup.ps1')
}

Write-PwInfo "Pulling ghcr.io/wilminator/patchwright:$ImageTag"
Copy-Item -LiteralPath $script:EnvFile -Destination "$($script:EnvFile).before-upgrade" -Force
$lines = New-Object System.Collections.Generic.List[string]
$done = $false
foreach ($l in (Get-Content -LiteralPath $script:EnvFile)) {
    if ($l.StartsWith('PATCHWRIGHT_IMAGE_TAG=')) { $lines.Add("PATCHWRIGHT_IMAGE_TAG=$ImageTag"); $done = $true }
    else { $lines.Add($l) }
}
if (-not $done) { $lines.Add("PATCHWRIGHT_IMAGE_TAG=$ImageTag") }
[System.IO.File]::WriteAllBytes($script:EnvFile, $script:PwUtf8NoBom.GetBytes((($lines.ToArray()) -join "`n") + "`n"))
if (-not (Invoke-PwComposeChange @('pull', 'patchwright') -AllowFailure)) {
    Copy-Item -LiteralPath "$($script:EnvFile).before-upgrade" -Destination $script:EnvFile -Force
    Stop-Pw "could not pull tag $ImageTag; deploy\.env is unchanged. `"unauthorized`" can also mean the tag is not published yet or the image package is private"
}
Write-Host 'To go back: copy deploy\.env.before-upgrade over deploy\.env, then: cd deploy; docker compose up -d'
Write-PwInfo 'Restarting'
Invoke-PwComposeChange @('up', '-d', '--no-deps', 'patchwright') | Out-Null
Wait-PwHealthy 180
Write-PwInfo "Upgraded to $ImageTag and healthy"
exit 0
