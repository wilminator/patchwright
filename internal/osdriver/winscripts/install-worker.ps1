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

# Start-PWAsync starts BeginDownload/BeginInstall, so the job's percent can
# be read while it runs. Windows insists on callback objects of its own
# interface types, which PowerShell cannot make, so a small C# class provides
# callbacks that do nothing. Returns $null, after logging why, when it fails;
# the caller then uses the synchronous call and the job shows no percent.
function Start-PWAsync {
    param($Com, [string]$Method, [string]$Label)
    try {
        if (-not ('Patchwright.UpdateCallbacks' -as [type])) {
            # The ids are those of IDownloadProgressChangedCallback and its
            # siblings in wuapi.dll's type library.
            Add-Type -TypeDefinition (@(
                'using System;',
                'using System.Reflection;',
                'using System.Runtime.InteropServices;',
                'namespace Patchwright {',
                '  [ComImport, Guid("8C3F1CDD-6173-4591-AEBD-A56A53CA77C1"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]',
                '  public interface IDownloadProgress { void Invoke(IntPtr job, IntPtr args); }',
                '  [ComImport, Guid("77254866-9F5B-4C8E-B9E2-C77A8530D64B"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]',
                '  public interface IDownloadCompleted { void Invoke(IntPtr job, IntPtr args); }',
                '  [ComImport, Guid("E01402D5-F8DA-43BA-A012-38894BD048F1"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]',
                '  public interface IInstallProgress { void Invoke(IntPtr job, IntPtr args); }',
                '  [ComImport, Guid("45F4F6F3-D602-4F98-9A8A-3EFA152AD2D3"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]',
                '  public interface IInstallCompleted { void Invoke(IntPtr job, IntPtr args); }',
                '  [ComVisible(true), ClassInterface(ClassInterfaceType.None)]',
                '  public class UpdateCallbacks : IDownloadProgress, IDownloadCompleted, IInstallProgress, IInstallCompleted {',
                '    public void Invoke(IntPtr job, IntPtr args) { }',
                '    public static object Begin(object target, string method) {',
                '      UpdateCallbacks cb = new UpdateCallbacks();',
                '      object[] a = new object[] { new UnknownWrapper(cb), new UnknownWrapper(cb), null };',
                '      return target.GetType().InvokeMember(method, BindingFlags.InvokeMethod, null, target, a);',
                '    }',
                '  }',
                '}'
            ) -join [string][char]10)
        }
        return [Patchwright.UpdateCallbacks]::Begin($Com, $Method)
    } catch {
        Write-PWLog ($Label + ': progress: sync fallback, ' + $Method + ' failed (' + $_.Exception.Message + ')')
    }
    return $null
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
                # Windows' own update client may be fetching the same update at the same
                # time. The download then fails (sharing violation) and works a little later.
                for ($try = 1; $try -le 3; $try++) {
                    Write-PWLog ($label + ': downloading')
                    $downloader = $session.CreateUpdateDownloader()
                    # An update remembers the service the searcher found it on; the
                    # downloader itself has no ServerSelection property.
                    $downloader.Updates = $coll
                    Write-PWProgress 'downloading' $i $selected.Count $info.title 0
                    # Asynchronous, so the job's percent can be read while it runs.
                    $dj = Start-PWAsync $downloader 'BeginDownload' $label
                    if ($null -eq $dj) {
                        $dr = $downloader.Download()
                    } else {
                        Write-PWLog ($label + ': progress: async download')
                        while (-not $dj.IsCompleted) {
                            Start-Sleep -Seconds 2
                            Write-PWProgress 'downloading' $i $selected.Count $info.title ($dj.GetProgress().PercentComplete)
                        }
                        $dr = $downloader.EndDownload($dj)
                    }
                    $downloaded = $dr.ResultCode -eq 2 -or $dr.ResultCode -eq 3
                    if ($downloaded -or $try -eq 3) { break }
                    Write-PWLog ($label + ': download failed, hresult ' + ('0x{0:X8}' -f $dr.HResult) + ', trying again in 90 s')
                    Start-Sleep -Seconds 90
                }
                if (-not $downloaded) {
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
            $ij = Start-PWAsync $installer 'BeginInstall' $label
            if ($null -eq $ij) {
                $ir = $installer.Install()
            } else {
                Write-PWLog ($label + ': progress: async install')
                while (-not $ij.IsCompleted) {
                    Start-Sleep -Seconds 2
                    Write-PWProgress 'installing' $i $selected.Count $info.title ($ij.GetProgress().PercentComplete)
                }
                $ir = $installer.EndInstall($ij)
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
