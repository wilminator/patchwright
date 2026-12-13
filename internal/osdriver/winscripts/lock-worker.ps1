# Runs as SYSTEM inside a scheduled task (the Windows Update Agent refuses
# changes from a remote logon session). Hides or unhides updates by KB number:
# a hidden update is not offered by Windows Update. Reads params.json
# ({"hide": [...], "unhide": [...]}) and writes result.json with the KB
# numbers it changed. workercommon.ps1 and wuhelpers.ps1 come first.

$changed = New-Object System.Collections.ArrayList
$fatal = ''

try {
    Write-PWWorkerPid
    Write-PWLog 'Patchwright lock worker started'
    $params = Read-PWParams
    $hide = @()
    if ($params.hide) { $hide = @($params.hide | ForEach-Object { ([string]$_).ToUpperInvariant() }) }
    $unhide = @()
    if ($params.unhide) { $unhide = @($params.unhide | ForEach-Object { ([string]$_).ToUpperInvariant() }) }

    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'Patchwright'
    $searcher = $session.CreateUpdateSearcher()
    Write-PWLog 'Searching for updates'
    $search = $searcher.Search("IsInstalled=0 and Type='Software'")
    foreach ($u in $search.Updates) {
        $kbs = @()
        foreach ($k in $u.KBArticleIDs) { $kbs += ('KB' + [string]$k) }
        foreach ($kb in $kbs) {
            if ($hide -contains $kb -and -not $u.IsHidden) {
                $u.IsHidden = $true
                [void]$changed.Add($kb)
                Write-PWLog ($kb + ': hidden')
            } elseif ($hide -contains $kb) {
                [void]$changed.Add($kb)
            }
            if ($unhide -contains $kb) {
                if ($u.IsHidden) { $u.IsHidden = $false; Write-PWLog ($kb + ': unhidden') }
                [void]$changed.Add($kb)
            }
        }
    }
} catch {
    $fatal = $_.Exception.Message
    try { Write-PWLog ('Fatal: ' + $fatal) } catch { }
}

Save-PWResult @{
    changed = $changed
    error   = $fatal
}
