# Report the tool's result.json once it exists. The tool writes it under a
# temporary name and renames it, so a file that exists is complete.
$f = Join-Path ([string]$PW.dir) 'result.json'
if (Test-Path -LiteralPath $f) {
    Write-PWResult @{ done = $true; result = [IO.File]::ReadAllText($f) }
} else {
    Write-PWResult @{ done = $false; result = '' }
}
