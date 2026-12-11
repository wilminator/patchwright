# Remove the scheduled task and its working directory.
$null = Invoke-PWNative 'schtasks.exe' @('/Delete', '/F', '/TN', [string]$PW.task)
if ($PW.dir) { Remove-Item -LiteralPath ([string]$PW.dir) -Recurse -Force -ErrorAction SilentlyContinue }
Write-PWResult @{ ok = $true }
