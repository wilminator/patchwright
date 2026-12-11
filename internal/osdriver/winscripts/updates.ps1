# Search for applicable updates with the Windows Update Agent. Searching is
# allowed from a remote session; only download/install is blocked.
# $PW.source picks the update source (see Set-PWServerSelection).
$source = ''
if ($PW -and $PW.source) { $source = [string]$PW.source }
if ($source -eq 'microsoft_update' -and -not (Test-PWMicrosoftUpdateRegistered)) {
    # Not registered yet. Registering is usually refused from a remote
    # session, so report it and let the driver register it as SYSTEM.
    Write-PWResult @{ needsMicrosoftUpdate = $true }
    return
}
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'Patchwright'
$searcher = $session.CreateUpdateSearcher()
Set-PWServerSelection $searcher $source
$res = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$list = New-Object System.Collections.ArrayList
foreach ($u in $res.Updates) { [void]$list.Add((ConvertTo-PWUpdate $u)) }
Write-PWResult @{ resultCode = [int]$res.ResultCode; updates = $list; source = $source }
