# Search for applicable updates with the Windows Update Agent. Searching is
# allowed from a remote session; only download/install is blocked.
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'Patchwright'
$searcher = $session.CreateUpdateSearcher()
$res = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$list = New-Object System.Collections.ArrayList
foreach ($u in $res.Updates) { [void]$list.Add((ConvertTo-PWUpdate $u)) }
Write-PWResult @{ resultCode = [int]$res.ResultCode; updates = $list }
