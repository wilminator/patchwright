<#
.SYNOPSIS
  Tests single sign-on against a real Keycloak (docs/deployment/sso-oidc.md).
  Builds Patchwright from this checkout, starts it next to a throwaway
  Keycloak, runs sso_test.py inside their network, then removes everything.
  Needs only Docker. No prompts; every password is made up for the run.
.EXAMPLE
  .\test\sso\keycloak\run.ps1
  .\test\sso\keycloak\run.ps1 -Keep      # leave the stack up to look at it
#>
[CmdletBinding()]
param([switch]$Keep, [switch]$NoBuild)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$dir = Join-Path ([IO.Path]::GetTempPath()) ('pw-sso-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null

function New-Secret([switch]$Plain) {
    $b = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    $s = [Convert]::ToBase64String($b)
    if ($Plain) { $s -replace '[/+=]', '' } else { $s }
}
function Write-Text([string]$Name, [string]$Text) { [IO.File]::WriteAllText((Join-Path $dir $Name), $Text) }

Write-Text patchwright_master_key (New-Secret)
Write-Text patchwright_master_key_previous ''
Write-Text patchwright_cookie_key (New-Secret)
Write-Text patchwright_db_password (New-Secret -Plain)
$adminPassword = 'Aa1-' + (New-Secret -Plain)
Write-Text patchwright_admin_password $adminPassword

$env:SSO_DIR = $dir -replace '\\', '/'
$env:SSO_KC_ADMIN_PASSWORD = New-Secret -Plain
$env:SSO_CLIENT_SECRET = New-Secret -Plain
$env:SSO_USER_PASSWORD = 'Aa1-' + (New-Secret -Plain)
$env:SSO_ADMIN_PASSWORD = $adminPassword
$env:PATCHWRIGHT_IMAGE_TAG = 'ssotest'

# One user per role, plus one with no role at all.
$users = @{ 'sso-admin' = @('patch-admin'); 'sso-viewer' = @('patch-viewer'); 'sso-webops' = @('patch-web-ops'); 'sso-nobody' = @() }
$realm = @{
    realm   = 'pwtest'
    enabled = $true
    roles   = @{ realm = @(@{ name = 'patch-admin' }, @{ name = 'patch-viewer' }, @{ name = 'patch-web-ops' }) }
    clients = @(@{
            clientId = 'patchwright'; secret = $env:SSO_CLIENT_SECRET; publicClient = $false
            standardFlowEnabled = $true; redirectUris = @('https://patchwright:8444/api/v1/auth/oidc/callback')
            # "Add to ID token" for realm roles, as the documentation says to switch on.
            protocolMappers = @(@{
                    name = 'realm roles in the ID token'; protocol = 'openid-connect'; protocolMapper = 'oidc-usermodel-realm-role-mapper'
                    config = @{ 'claim.name' = 'realm_access.roles'; 'jsonType.label' = 'String'; multivalued = 'true'; 'id.token.claim' = 'true' }
                })
        })
    users   = @($users.Keys | ForEach-Object {
            @{ username = $_; enabled = $true; firstName = $_; lastName = 'Test'; email = "$_@example.test"; emailVerified = $true
                realmRoles = @($users[$_]); credentials = @(@{ type = 'password'; value = $env:SSO_USER_PASSWORD; temporary = $false }) }
        })
}
Write-Text realm.json (ConvertTo-Json $realm -Depth 10)

$compose = @('compose', '-p', 'pw-sso', '-f', (Join-Path $repo 'deploy\compose.yaml'), '-f', (Join-Path $PSScriptRoot 'compose.sso.yaml'))
$code = 1
# docker writes its progress to stderr, which Windows PowerShell turns into errors.
$ErrorActionPreference = 'Continue'
try {
    $up = @('up', '-d', '--wait')
    if (-not $NoBuild) { $up += '--build' }
    & docker @compose @up
    if ($LASTEXITCODE -ne 0) { throw "docker compose up failed ($LASTEXITCODE)" }
    & docker run --rm --network pw-sso_default -e SSO_USER_PASSWORD -e SSO_ADMIN_PASSWORD -e SSO_KC_ADMIN_PASSWORD `
        -v "$($PSScriptRoot):/test:ro" python:3.13-slim python -I /test/sso_test.py
    $code = $LASTEXITCODE
    if ($code -ne 0) { & docker @compose logs --tail 40 patchwright }
} finally {
    if (-not $Keep) {
        & docker @compose down -v --remove-orphans
        Remove-Item -Recurse -Force $dir
    } else { Write-Host "Left running (project pw-sso). Secrets: $dir" }
}
exit $code
