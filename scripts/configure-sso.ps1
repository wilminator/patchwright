<#
.SYNOPSIS
Guided setup of single sign-on with OpenID Connect (PowerShell version of
configure-sso.sh).

.DESCRIPTION
Asks for the values your identity provider (IdP) gave you, checks that the
IdP answers and that its issuer matches, then:
  1. stores the client secret as deploy\secrets\patchwright_oidc_client_secret,
  2. writes the PATCHWRIGHT_OIDC_* settings to deploy\.env,
  3. adds compose.sso.yaml to COMPOSE_FILE in deploy\.env,
  4. offers to restart Patchwright so the settings take effect.
Run it again to change a setting; existing values are offered as defaults.
Works on Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER Issuer
OIDC issuer URL, exactly as the IdP reports it.

.PARAMETER ClientId
Client (application) ID.

.PARAMETER SecretFile
Read the client secret from this file instead of asking.

.PARAMETER RoleClaim
ID-token claim holding group or role names (default groups).

.PARAMETER DisplayName
Text on the login button (default SSO).

.PARAMETER SkipCheck
Do not contact the IdP.

.PARAMETER NoRestart
Write the files but do not restart.

.PARAMETER Yes
Do not ask for confirmation (needs the other values as parameters).

.EXAMPLE
.\scripts\configure-sso.ps1
#>
[CmdletBinding()]
param(
    [string]$Issuer = '',
    [string]$ClientId = '',
    [string]$SecretFile = '',
    [string]$RoleClaim = '',
    [string]$DisplayName = '',
    [switch]$SkipCheck,
    [switch]$NoRestart,
    [switch]$Yes
)

. (Join-Path $PSScriptRoot 'lib.ps1')

if (-not (Test-Path -LiteralPath $script:EnvFile -PathType Leaf)) {
    Stop-Pw 'deploy\.env not found: run scripts\setup.ps1 (or install-production.ps1) first'
}
if (-not (Test-Path -LiteralPath $script:SecretsDir -PathType Container)) {
    Stop-Pw 'deploy\secrets not found: run scripts\setup.ps1 first'
}

function Get-EnvValue([string]$Key) {
    foreach ($l in (Get-Content -LiteralPath $script:EnvFile)) {
        if ($l.StartsWith("$Key=")) { $v = $l.Substring($Key.Length + 1) }
    }
    return $v
}
function Set-EnvValue([string]$Key, [string]$Value) {
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($l in (Get-Content -LiteralPath $script:EnvFile)) { $lines.Add($l) }
    $done = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].StartsWith("$Key=")) { $lines[$i] = "$Key=$Value"; $done = $true }
    }
    if (-not $done) { $lines.Add("$Key=$Value") }
    [System.IO.File]::WriteAllBytes($script:EnvFile, $script:PwUtf8NoBom.GetBytes((($lines.ToArray()) -join "`n") + "`n"))
}
function Read-Value([string]$Current, [string]$Question, [string]$Default) {
    if ($Current) { return $Current }
    if ($Yes) { return $Default }
    $a = Read-Host ($Question + $(if ($Default) { " [$Default]" } else { '' }))
    if ($a) { return $a } else { return $Default }
}

$publicUrl = Get-EnvValue 'PATCHWRIGHT_PUBLIC_URL'
Write-PwInfo 'Single sign-on setup'
Write-Host @"
Register Patchwright at your IdP first, with this redirect URI:
  $publicUrl/api/v1/auth/oidc/callback
(authorization code flow with PKCE; scopes openid profile email;
ID tokens signed with RS256).

"@

$Issuer = Read-Value $Issuer 'Issuer URL (the "issuer" value of the IdP discovery document)' (Get-EnvValue 'PATCHWRIGHT_OIDC_ISSUER')
$ClientId = Read-Value $ClientId 'Client ID' (Get-EnvValue 'PATCHWRIGHT_OIDC_CLIENT_ID')
$cur = Get-EnvValue 'PATCHWRIGHT_OIDC_ROLE_CLAIM'; if (-not $cur) { $cur = 'groups' }
$RoleClaim = Read-Value $RoleClaim 'ID-token claim with group names' $cur
$cur = Get-EnvValue 'PATCHWRIGHT_OIDC_DISPLAY_NAME'; if (-not $cur) { $cur = 'SSO' }
$DisplayName = Read-Value $DisplayName 'Text on the login button' $cur

if (-not $Issuer.StartsWith('https://')) { Stop-Pw 'the issuer must start with https://' }
if (-not $ClientId) { Stop-Pw 'a client ID is required' }

$secretPath = Join-Path $script:SecretsDir 'patchwright_oidc_client_secret'
$secret = ''
if ($SecretFile) {
    if (-not (Test-Path -LiteralPath $SecretFile -PathType Leaf)) { Stop-Pw "cannot read $SecretFile" }
    $secret = ([System.IO.File]::ReadAllText($SecretFile)).TrimEnd("`r", "`n")
}
elseif (-not $Yes) {
    $have = (Test-Path -LiteralPath $secretPath) -and ((Get-Item -LiteralPath $secretPath).Length -gt 0)
    $prompt = $(if ($have) { 'Client secret (Enter keeps the stored one)' } else { 'Client secret' })
    $ss = Read-Host $prompt -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
    try { $secret = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}
if (-not $secret -and -not ((Test-Path -LiteralPath $secretPath) -and ((Get-Item -LiteralPath $secretPath).Length -gt 0))) {
    Stop-Pw 'a client secret is required'
}

if (-not $SkipCheck) {
    $url = $Issuer.TrimEnd('/') + '/.well-known/openid-configuration'
    Write-PwInfo "Checking $url"
    try {
        $doc = Invoke-RestMethod -Uri $url -TimeoutSec 15 -UseBasicParsing
        if (-not $doc.issuer) { Write-PwWarn 'the answer has no "issuer": is this an OpenID Connect discovery URL?' }
        elseif ($doc.issuer -ne $Issuer) {
            Stop-Pw "issuer mismatch: you entered '$Issuer' but the IdP reports '$($doc.issuer)'. Use the reported value exactly."
        }
        else { Write-PwInfo 'IdP reachable, issuer matches' }
    }
    catch {
        Write-PwWarn "could not reach the IdP from this machine: $($_.Exception.Message)"
        if (-not $Yes) {
            $a = Read-Host 'Continue anyway? [y/N]'
            if ($a -notmatch '^[yY]') { Stop-Pw 'cancelled' }
        }
    }
}

if (-not $Yes) {
    Write-Host "About to write: issuer $Issuer, client $ClientId, claim $RoleClaim, button `"$DisplayName`"."
    $a = Read-Host 'Write these settings? [y/N]'
    if ($a -notmatch '^[yY]') { Stop-Pw 'cancelled' }
}

if ($secret) { Write-PwSecret 'patchwright_oidc_client_secret' $secret }
Set-EnvValue 'PATCHWRIGHT_OIDC_ISSUER' $Issuer
Set-EnvValue 'PATCHWRIGHT_OIDC_CLIENT_ID' $ClientId
Set-EnvValue 'PATCHWRIGHT_OIDC_ROLE_CLAIM' $RoleClaim
Set-EnvValue 'PATCHWRIGHT_OIDC_DISPLAY_NAME' $DisplayName
$sep = [System.IO.Path]::PathSeparator
$cf = Get-EnvValue 'COMPOSE_FILE'
if (-not $cf) {
    $cf = 'compose.yaml'
    if (Test-Path -LiteralPath (Join-Path $script:DeployDir 'compose.production.yaml')) { $cf = "$cf${sep}compose.production.yaml" }
}
if (-not (($cf -split [regex]::Escape([string]$sep)) -contains 'compose.sso.yaml')) { $cf = "$cf${sep}compose.sso.yaml" }
Set-EnvValue 'COMPOSE_FILE' $cf
Write-PwInfo 'SSO settings written to deploy\.env'

$restart = -not $NoRestart
if ($restart -and -not $Yes) {
    $a = Read-Host 'Restart Patchwright now? Users stay signed in; running jobs finish first. [y/N]'
    if ($a -notmatch '^[yY]') { $restart = $false }
}
if ($restart) {
    Assert-PwDocker
    Restart-PwApp
    Wait-PwHealthy 120
    Write-PwInfo 'Patchwright restarted'
}
else {
    Write-Host 'Apply later with: cd deploy; docker compose up -d --force-recreate patchwright'
}

Write-Host @"

Next:
  1. Open $publicUrl/api/v1/auth/providers: "oidc" should be enabled.
  2. Sign in with the "$DisplayName" button in a private window.
  3. Give your IdP groups roles under Administration > Role mappings.
"@
exit 0
