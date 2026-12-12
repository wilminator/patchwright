<#
.SYNOPSIS
Installs a certificate in Patchwright's web UI without restarting it.

.DESCRIPTION
Run it anywhere that can reach Patchwright, for example from win-acme's
"script" installation step. Works in Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
.\deploy-cert.ps1 -Url https://patchwright.example.com:8444 `
  -CertFile C:\certs\fullchain.pem -KeyFile C:\certs\key.pem -TokenFile C:\certs\deploy-token.txt

.PARAMETER Insecure
Do not verify Patchwright's current certificate (first installation over the
generated self-signed certificate).
#>
param(
    [Parameter(Mandatory)][string]$Url,
    [Parameter(Mandatory)][string]$CertFile,
    [Parameter(Mandatory)][string]$KeyFile,
    [string]$TokenFile,
    [switch]$Insecure
)
$ErrorActionPreference = 'Stop'
$token = $env:PATCHWRIGHT_CERT_DEPLOY_TOKEN
if (-not $token -and $TokenFile) { $token = (Get-Content -Raw $TokenFile).Trim() }
if (-not $token) { throw 'Give -TokenFile or set PATCHWRIGHT_CERT_DEPLOY_TOKEN.' }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
if ($Insecure) {
    Add-Type -TypeDefinition 'using System.Net; using System.Net.Security; using System.Security.Cryptography.X509Certificates; public static class PwTrustAll { public static RemoteCertificateValidationCallback Callback = (s, c, ch, e) => true; }'
    [Net.ServicePointManager]::ServerCertificateValidationCallback = [PwTrustAll]::Callback
}
$body = @{ certificate_pem = (Get-Content -Raw $CertFile); private_key_pem = (Get-Content -Raw $KeyFile) } | ConvertTo-Json
$r = Invoke-RestMethod -Method Post -Uri ($Url.TrimEnd('/') + '/api/v1/tls/certificate') `
    -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' -Body $body
Write-Host "Patchwright now serves $($r.subject), valid until $($r.not_after)"
