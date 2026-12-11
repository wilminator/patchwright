# Record the installed KBs (the baseline a revert compares against) and,
# if asked, take a VSS shadow copy of the system drive for manual file
# recovery. Win32_ShadowCopy.Create works on Server editions only.
$kbs = @(Get-HotFix | ForEach-Object { [string]$_.HotFixID } | Where-Object { $_ -match '^KB\d+$' } | Sort-Object -Unique)
$shadow = ''
if ($PW.vss) {
    $r = ([wmiclass]'root\cimv2:Win32_ShadowCopy').Create($env:SystemDrive + '\', 'ClientAccessible')
    if ($r.ReturnValue -ne 0) { throw ('VSS shadow copy failed: Win32_ShadowCopy.Create returned ' + $r.ReturnValue) }
    $shadow = [string]$r.ShadowID
}
Write-PWResult @{ kbs = $kbs; shadowId = $shadow }
