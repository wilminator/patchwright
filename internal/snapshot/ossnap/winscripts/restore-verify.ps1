# After the restart: 0 = the last restore failed, 1 = succeeded,
# 2 = interrupted.
$r = ([wmiclass]'root\default:SystemRestore').GetLastRestoreStatus()
Write-PWResult @{ status = [int]$r.ReturnValue }
