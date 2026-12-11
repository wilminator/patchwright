# Delete the shadow copy $PW.id. A missing one is not an error.
$id = [string]$PW.id
$s = Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $id }
if ($s -ne $null) { $s.Delete() }
Write-PWResult @{ deleted = ($s -ne $null) }
