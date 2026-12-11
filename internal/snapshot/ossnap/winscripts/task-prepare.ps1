# Create the working directory for a SYSTEM scheduled task and clear any
# result left by an earlier run.
$dir = [string]$PW.dir
if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
Remove-Item -LiteralPath (Join-Path $dir 'result.json') -Force -ErrorAction SilentlyContinue
Write-PWResult @{ dir = $dir }
