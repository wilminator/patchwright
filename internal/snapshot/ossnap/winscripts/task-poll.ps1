# Report the worker's result.json once it exists.
$f = Join-Path ([string]$PW.dir) 'result.json'
if (Test-Path -LiteralPath $f) {
    Write-PWResult @{ done = $true; result = [string](Get-Content -LiteralPath $f -Raw) }
} else {
    Write-PWResult @{ done = $false; result = '' }
}
