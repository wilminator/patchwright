# Create the working directory for one run of windows-remote-access.ps1.
# The tool runs as SYSTEM from a scheduled task, so a local non-admin user
# must not be able to swap the script: the root gets an owner and ACL of
# SYSTEM + Administrators only (by SID, so any display language works).
# The root also holds the renewal task's copy of the script.
$root = [string]$PW.root
$dir = [string]$PW.dir
if (-not (Test-Path -LiteralPath $root)) { New-Item -ItemType Directory -Path $root -Force | Out-Null }
$r = Invoke-PWNative 'icacls.exe' @($root, '/setowner', '*S-1-5-32-544', '/T', '/C', '/Q')
if ($r.ExitCode -ne 0) { throw ('icacls /setowner failed: ' + $r.Output) }
$r = Invoke-PWNative 'icacls.exe' @($root, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/C', '/Q')
if ($r.ExitCode -ne 0) { throw ('icacls /grant failed: ' + $r.Output) }
# Never /T with the grant: on a file it leaves no permissions at all. Files
# left like that (the renewal script) inherit from the folder again.
$null = Invoke-PWNative 'icacls.exe' @((Join-Path $root '*'), '/reset', '/C', '/Q')
if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
New-Item -ItemType Directory -Path $dir | Out-Null
Write-PWResult @{ dir = $dir }
