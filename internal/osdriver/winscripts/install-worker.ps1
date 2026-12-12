# Runs as SYSTEM inside a scheduled task, because the Windows Update Agent
# refuses to download or install from a remote (WinRM/SSH) logon session.
# It reads params.json, installs the selected updates one at a time, appends
# progress lines to progress.log, and finally writes result.json.
# workercommon.ps1 (included before this file) has the logging helpers.
# params.source picks the update source (see Set-PWServerSelection).

# Find-PWWanted returns the requested names that match this update: a KB
# number (with or without the "KB" prefix) or the exact title.
function Find-PWWanted {
    param($Info, $Wanted)
    $hits = @()
    foreach ($w in $Wanted) {
        $name = ([string]$w).Trim()
        $kb = $name.ToUpperInvariant()
        if ($kb.StartsWith('KB')) { $kb = $kb.Substring(2) }
        $match = $false
        foreach ($k in $Info.kbs) { if ([string]$k -eq $kb) { $match = $true } }
        if ($Info.title -eq $name) { $match = $true }
        if ($match) { $hits += $w }
    }
    return ,$hits
}

$installed = New-Object System.Collections.ArrayList
$failed = New-Object System.Collections.ArrayList
$notFound = New-Object System.Collections.ArrayList
$rebootRequired = $false
$fatal = ''

try {
    Write-PWWorkerPid
    Write-PWLog 'Patchwright install worker started'

    $params = Read-PWParams
    $wanted = @()
    if ($params.packages) { $wanted = @($params.packages) }
    $securityOnly = [bool]$params.securityOnly
    $downloadOnly = [bool]$params.downloadOnly
    $source = ''
    if ($params.source) { $source = [string]$params.source }
    if ($source -eq 'microsoft_update' -and -not (Test-PWMicrosoftUpdateRegistered)) {
        # We are SYSTEM in a local session here, so registering is allowed.
        Write-PWLog 'Registering the Microsoft Update service'
        Register-PWMicrosoftUpdate
    }
    if ($source -ne '') { Write-PWLog ('Update source: ' + $source) }

    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'Patchwright'
    $searcher = $session.CreateUpdateSearcher()
    Set-PWServerSelection $searcher $source
    Write-PWLog 'Searching for updates'
    Write-PWProgress 'scanning'
    $search = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")

    $selected = New-Object System.Collections.ArrayList
    $matched = @{}
    foreach ($u in $search.Updates) {
        $info = ConvertTo-PWUpdate $u
        if ($securityOnly -and -not $info.security) { continue }
        if ($wanted.Count -gt 0) {
            $hits = Find-PWWanted $info $wanted
            if ($hits.Count -eq 0) { continue }
            foreach ($h in $hits) { $matched[[string]$h] = $true }
        }
        [void]$selected.Add(@{ update = $u; info = $info })
    }
    foreach ($w in $wanted) {
        if (-not $matched.ContainsKey([string]$w)) { [void]$notFound.Add([string]$w) }
    }
    Write-PWLog ('Selected ' + $selected.Count + ' update(s)')

    $i = 0
    foreach ($s in $selected) {
        $i++
        $u = $s.update
        $info = $s.info
        $label = '[' + $i + '/' + $selected.Count + '] ' + $info.title
        try {
            if ($u.InstallationBehavior.CanRequestUserInput) {
                $info.error = 'update can request user input; install it interactively'
                [void]$failed.Add($info)
                Write-PWLog ($label + ': skipped, ' + $info.error)
                continue
            }
            if (-not $u.EulaAccepted) { $u.AcceptEula() }
            $coll = New-Object -ComObject Microsoft.Update.UpdateColl
            [void]$coll.Add($u)
            if (-not $u.IsDownloaded) {
                Write-PWLog ($label + ': downloading')
                $downloader = $session.CreateUpdateDownloader()
                Set-PWServerSelection $downloader $source
                $downloader.Updates = $coll
                Write-PWProgress 'downloading' $i $selected.Count $info.title 0
                $dr = $null; $dj = $null
                try {
                    # Asynchronous, so the job's percent can be read while it runs.
                    $dj = $downloader.BeginDownload($null, $null, $null)
                    while (-not $dj.IsCompleted) {
                        Start-Sleep -Seconds 2
                        Write-PWProgress 'downloading' $i $selected.Count $info.title ($dj.GetProgress().PercentComplete)
                    }
                    $dr = $downloader.EndDownload($dj)
                } catch {
                    if ($null -eq $dj) { $dr = $downloader.Download() } else { throw }
                }
                if ($dr.ResultCode -ne 2 -and $dr.ResultCode -ne 3) {
                    $info.error = 'download failed, result code ' + [int]$dr.ResultCode + ', hresult ' + ('0x{0:X8}' -f $dr.HResult)
                    [void]$failed.Add($info)
                    Write-PWLog ($label + ': ' + $info.error)
                    continue
                }
            }
            if ($downloadOnly) {
                # Staging: the download is the whole job. "installed" in the
                # result then means "downloaded".
                [void]$installed.Add($info)
                Write-PWLog ($label + ': downloaded')
                continue
            }
            Write-PWLog ($label + ': installing')
            $installer = $session.CreateUpdateInstaller()
            try { $installer.ForceQuiet = $true } catch { }
            $installer.Updates = $coll
            Write-PWProgress 'installing' $i $selected.Count $info.title 0
            $ir = $null; $ij = $null
            try {
                $ij = $installer.BeginInstall($null, $null, $null)
                while (-not $ij.IsCompleted) {
                    Start-Sleep -Seconds 2
                    Write-PWProgress 'installing' $i $selected.Count $info.title ($ij.GetProgress().PercentComplete)
                }
                $ir = $installer.EndInstall($ij)
            } catch {
                if ($null -eq $ij) { $ir = $installer.Install() } else { throw }
            }
            $ur = $ir.GetUpdateResult(0)
            $info.resultCode = [int]$ur.ResultCode
            $info.hresult = '0x{0:X8}' -f $ur.HResult
            if ($ur.RebootRequired) {
                $rebootRequired = $true
                $info.rebootRequired = $true
            }
            if ($ur.ResultCode -eq 2 -or $ur.ResultCode -eq 3) {
                [void]$installed.Add($info)
                Write-PWLog ($label + ': installed')
            } else {
                $info.error = 'install failed, result code ' + $info.resultCode + ', hresult ' + $info.hresult
                [void]$failed.Add($info)
                Write-PWLog ($label + ': ' + $info.error)
            }
        } catch {
            $info.error = $_.Exception.Message
            [void]$failed.Add($info)
            Write-PWLog ($label + ': error: ' + $info.error)
        }
    }

    try {
        if ((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) { $rebootRequired = $true }
    } catch { }
} catch {
    $fatal = $_.Exception.Message
    try { Write-PWLog ('Fatal: ' + $fatal) } catch { }
}

Save-PWResult @{
    installed      = $installed
    failed         = $failed
    notFound       = $notFound
    rebootRequired = $rebootRequired
    error          = $fatal
}
Write-PWLog ('Finished: ' + $installed.Count + ' installed, ' + $failed.Count + ' failed, reboot required: ' + $rebootRequired)
