# Runs as SYSTEM inside a scheduled task, because the Windows Update Agent
# refuses to download or install from a remote (WinRM/SSH) logon session.
# It reads params.json, installs the selected updates one at a time, appends
# progress lines to progress.log, and finally writes result.json.
$dir = $PSScriptRoot
$utf8 = New-Object Text.UTF8Encoding($false)
$logPath = Join-Path $dir 'progress.log'
$resultPath = Join-Path $dir 'result.json'

function Write-PWLog {
    param([string]$Message)
    $line = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' ' + $Message + "`r`n"
    [IO.File]::AppendAllText($logPath, $line, $utf8)
}

# Write to a temp file and rename so the poller never reads half a file.
function Save-PWResult {
    param($Object)
    $json = ConvertTo-Json -InputObject $Object -Depth 4 -Compress
    $tmp = $resultPath + '.tmp'
    [IO.File]::WriteAllText($tmp, $json, $utf8)
    Move-Item -Path $tmp -Destination $resultPath -Force
}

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
    $pidTmp = Join-Path $dir 'worker.pid.tmp'
    [IO.File]::WriteAllText($pidTmp, [string]$PID, $utf8)
    Move-Item -Path $pidTmp -Destination (Join-Path $dir 'worker.pid') -Force
    Write-PWLog 'Patchwright install worker started'

    $params = [IO.File]::ReadAllText((Join-Path $dir 'params.json')) | ConvertFrom-Json
    $wanted = @()
    if ($params.packages) { $wanted = @($params.packages) }
    $securityOnly = [bool]$params.securityOnly

    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'Patchwright'
    $searcher = $session.CreateUpdateSearcher()
    Write-PWLog 'Searching for updates'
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
                $downloader.Updates = $coll
                $dr = $downloader.Download()
                if ($dr.ResultCode -ne 2 -and $dr.ResultCode -ne 3) {
                    $info.error = 'download failed, result code ' + [int]$dr.ResultCode + ', hresult ' + ('0x{0:X8}' -f $dr.HResult)
                    [void]$failed.Add($info)
                    Write-PWLog ($label + ': ' + $info.error)
                    continue
                }
            }
            Write-PWLog ($label + ': installing')
            $installer = $session.CreateUpdateInstaller()
            try { $installer.ForceQuiet = $true } catch { }
            $installer.Updates = $coll
            $ir = $installer.Install()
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
