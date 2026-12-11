# Remove the one-shot scheduled task and its working directory. The
# renewal task and its copy of the script (in the root) are kept.
$null = Invoke-PWNative 'schtasks.exe' @('/Delete', '/F', '/TN', [string]$PW.task)
if ($PW.dir) { Remove-Item -LiteralPath ([string]$PW.dir) -Recurse -Force -ErrorAction SilentlyContinue }
Write-PWResult @{ ok = $true }
