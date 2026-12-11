# Test helper: evaluate recorded facts with winrm-https.ps1's Get-PWFindings
# and print the findings as JSON. Used by findings_test.go (needs pwsh).
param([string]$Script, [string]$FactsFile, [string]$Now)
$ErrorActionPreference = 'Stop'
. $Script
$facts = ConvertFrom-Json ([IO.File]::ReadAllText($FactsFile))
$findings = Get-PWFindings $facts ([datetime]::Parse($Now, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal))
$out = @{ findings = $findings; summary = (Get-PWSummary $findings) }
ConvertTo-Json -InputObject $out -Depth 6 -Compress
