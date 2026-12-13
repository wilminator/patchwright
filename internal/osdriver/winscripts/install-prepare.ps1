# Create the working directory for one install run.
# The scheduled task runs our script as SYSTEM, so a local non-admin user
# must not be able to swap the script. The parent folder therefore gets an
# owner and ACL of SYSTEM + Administrators only (by SID, so it works on any
# display language), replacing whatever was there before.
$root = [string]$PW.root
$dir = [string]$PW.dir
if (-not (Test-Path -Path $root)) {
    New-Item -ItemType Directory -Path $root | Out-Null
}
$r = Invoke-PWNative 'icacls.exe' @($root, '/setowner', '*S-1-5-32-544', '/T', '/C', '/Q')
if ($r.ExitCode -ne 0) { throw ('icacls /setowner failed: ' + $r.Output) }
$r = Invoke-PWNative 'icacls.exe' @($root, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/C', '/Q')
if ($r.ExitCode -ne 0) { throw ('icacls /grant failed: ' + $r.Output) }
# The grant is on the folder only, never with /T: on a file an (OI)(CI) entry
# is dropped and the file is left with no permissions at all, which stopped
# the agent (its folder is under this one) at its next start. Files left like
# that go back to inheriting from their folder.
foreach ($sub in 'agent', 'winrm-https') {
    if (Test-Path -Path (Join-Path $root $sub)) { $null = Invoke-PWNative 'icacls.exe' @((Join-Path $root "$sub\*"), '/reset', '/C', '/Q') }
}
if (Test-Path -Path $dir) { throw ('work directory already exists: ' + $dir) }
New-Item -ItemType Directory -Path $dir | Out-Null
Write-PWResult @{ dir = $dir }
