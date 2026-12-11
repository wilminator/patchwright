# Test helper: run winrm-https.ps1's Invoke-PWConfigure in what-if mode on
# recorded facts and print the planned actions as JSON. What-if mode never
# calls a cmdlet that changes anything, so this runs on Linux pwsh.
param([string]$Script, [string]$FactsFile, [string]$OptionsJson)
$ErrorActionPreference = 'Stop'
. $Script
$o = ConvertFrom-Json $OptionsJson
$script:WhatIfMode = $true
$script:Actions = @()
if ($o.thumbprint) { $Thumbprint = [string]$o.thumbprint }
$CreateSelfSigned = [bool]$o.create_self_signed
$OpenFirewall = [bool]$o.open_firewall
$HardenAuth = [bool]$o.harden_auth
$InstallRenewalTask = [bool]$o.install_renewal_task
if ($o.firewall_remote_address) { $FirewallRemoteAddress = @($o.firewall_remote_address) }
$facts = ConvertFrom-Json ([IO.File]::ReadAllText($FactsFile))
$findings = Get-PWFindings $facts ([datetime]'2026-12-11')
$err = ''
try { if ($o.mode -eq 'Rebind') { Invoke-PWRebind $facts } else { Invoke-PWConfigure $facts $findings } } catch { $err = $_.Exception.Message }
ConvertTo-Json -InputObject @{ actions = $script:Actions; error = $err } -Depth 5 -Compress
