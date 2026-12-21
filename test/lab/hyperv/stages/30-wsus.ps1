# Stage 'wsus' (dot-sourced by Invoke-LabTests.ps1): a real WSUS server on
# pw-wsus, one client (pw-win2022) pointed at it by policy, and Patchwright's
# behaviour against it (docs/windows-update-source.md).
#
# pw-wsus is never reset: the first synchronization is slow. Every setup step
# first checks whether it is already done. Every call into a VM and every wait
# has a timeout. Keep this file pure ASCII.

# What WSUS synchronizes: deliberately small. Server 2022 (pw-win2022) and
# Defender definitions, English only. Only approved updates are downloaded.
$script:WsusProducts = @('Microsoft Server operating system-21H2', 'Microsoft Defender Antivirus', 'Windows Defender')
$script:WsusClassifications = @('Definition Updates', 'Security Updates', 'Update Rollups')

# PowerShell Direct with a timeout (Invoke-Direct would wait forever).
function Invoke-WsusStageVm([string]$vm, [int]$timeoutSec, [scriptblock]$block, [object[]]$arguments = @()) {
    $job = Invoke-Command -VMName $vm -Credential (Get-VmCred $vm) -ScriptBlock $block -ArgumentList $arguments -AsJob -ErrorAction Stop
    try {
        if (-not (Wait-Job $job -Timeout $timeoutSec)) { throw "$vm`: no answer from the command within ${timeoutSec}s" }
        Receive-Job $job -ErrorAction Stop
    } finally { Remove-Job $job -Force -ErrorAction SilentlyContinue }
}

function Wait-WsusStageVm([string]$vm, [int]$minutes = 10) {
    $deadline = (Get-Date).AddMinutes($minutes)
    while ($true) {
        try { $null = Invoke-WsusStageVm $vm 60 { $env:COMPUTERNAME }; return }
        catch {
            if ((Get-Date) -gt $deadline) { throw "$vm does not answer over PowerShell Direct after $minutes minutes: $($_.Exception.Message)" }
            Start-Sleep -Seconds 10
        }
    }
}

# Starts a synchronization (unless one already runs) and waits for it.
function Invoke-WsusStageSync([bool]$categoriesOnly, [int]$minutes) {
    $what = if ($categoriesOnly) { 'category synchronization' } else { 'synchronization' }
    $started = Invoke-WsusStageVm 'pw-wsus' 300 {
        param($categoriesOnly)
        $sub = (Get-WsusServer).GetSubscription()
        $before = 0
        try { $before = $sub.GetLastSynchronizationInfo().StartTime.Ticks } catch { }
        $running = [string]$sub.GetSynchronizationStatus() -ne 'NotProcessing'
        if (-not $running) {
            if ($categoriesOnly) { $sub.StartSynchronizationForCategoryOnly() } else { $sub.StartSynchronization() }
        }
        [pscustomobject]@{ Before = [long]$before; WasRunning = $running }
    } @($categoriesOnly)
    Write-Host "  .... WSUS $what $(if ($started.WasRunning) { 'was already running' } else { 'started' }); limit $minutes minutes"
    $t0 = Get-Date
    $deadline = $t0.AddMinutes($minutes)
    $sawRunning = $started.WasRunning
    while ($true) {
        Start-Sleep -Seconds 30
        $s = $null
        try {
            $s = Invoke-WsusStageVm 'pw-wsus' 300 {
                $sub = (Get-WsusServer).GetSubscription()
                $last = $null
                try { $last = $sub.GetLastSynchronizationInfo() } catch { }
                $p = $sub.GetSynchronizationProgress()
                [pscustomobject]@{
                    Status = [string]$sub.GetSynchronizationStatus()
                    Phase = [string]$p.Phase; Done = $p.ProcessedItems; Total = $p.TotalItems
                    Start = $(if ($last) { [long]$last.StartTime.Ticks } else { [long]0 })
                    Result = $(if ($last) { [string]$last.Result } else { '' })
                    Error = $(if ($last) { "$($last.Error) $($last.ErrorText)".Trim() } else { '' })
                }
            }
        } catch { Write-Host "  .... WSUS did not answer, asking again: $($_.Exception.Message)" }
        $mins = [int]((Get-Date) - $t0).TotalMinutes
        if ($s) {
            if ($s.Status -ne 'NotProcessing') { $sawRunning = $true }
            $recorded = $s.Start -gt $started.Before
            if ($s.Status -eq 'NotProcessing' -and ($recorded -or $sawRunning -or $mins -ge 5)) {
                # A category-only run may leave no history entry; the caller
                # then checks that the products are there.
                if (-not $recorded -and $categoriesOnly) { return "$what finished after $mins min" }
                if (-not ($recorded -or $started.WasRunning)) { throw "WSUS $what stopped after $mins min without a history entry: $($s.Error)" }
                if ($s.Result -ne 'Succeeded') { throw "WSUS $what $($s.Result): $($s.Error) (check pw-wsus has internet; for timeouts or 'invalid update identity' see Microsoft KB5121986)" }
                return "$what succeeded after $mins min"
            }
            Write-Host "  .... $what $($s.Status) $($s.Phase) $($s.Done)/$($s.Total) ($mins min)"
        }
        if ((Get-Date) -gt $deadline) { throw "WSUS $what still not finished after $minutes minutes (it keeps running; run the stage again)" }
    }
}

# Role, post-install, IIS tuning, settings, synchronization. Idempotent.
function Initialize-WsusStageServer {
    Write-Host '  .... WSUS role'
    $restart = Invoke-WsusStageVm 'pw-wsus' 2400 {
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        # WSUS does not pull in request logging, and the stage reads the log to
        # see that the client downloaded from here.
        if (-not (Get-WindowsFeature Web-Http-Logging).Installed) { $null = Install-WindowsFeature Web-Http-Logging }
        if ((Get-WindowsFeature UpdateServices).Installed -and (Get-WindowsFeature UpdateServices-WidDB).Installed) { return 'No' }
        $r = Install-WindowsFeature -Name UpdateServices -IncludeManagementTools
        if (-not $r.Success) { throw "Install-WindowsFeature UpdateServices failed ($($r.ExitCode))" }
        [string]$r.RestartNeeded
    }
    if ($restart -eq 'Yes') {
        Write-Host '  .... restarting pw-wsus to finish the role install'
        $boot = Invoke-WsusStageVm 'pw-wsus' 120 { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToFileTimeUtc() }
        try { Invoke-WsusStageVm 'pw-wsus' 120 { Restart-Computer -Force } } catch { }
        $deadline = (Get-Date).AddMinutes(20)
        while ($true) {
            Start-Sleep -Seconds 15
            $now = 0
            try { $now = Invoke-WsusStageVm 'pw-wsus' 60 { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToFileTimeUtc() } } catch { }
            if ($now -gt $boot) { break }
            if ((Get-Date) -gt $deadline) { throw 'pw-wsus did not come back within 20 minutes' }
        }
    }

    Write-Host '  .... WSUS post-install (content in C:\WSUS), IIS settings, firewall'
    Invoke-WsusStageVm 'pw-wsus' 2700 {
        $ErrorActionPreference = 'Stop'
        $ready = $false
        try { $null = (Get-WsusServer).GetConfiguration(); $ready = $true } catch { }
        if (-not $ready) {
            New-Item -ItemType Directory -Force C:\WSUS | Out-Null
            $ErrorActionPreference = 'Continue'
            $out = & "$env:ProgramFiles\Update Services\Tools\wsusutil.exe" postinstall CONTENT_DIR=C:\WSUS 2>&1 | Out-String
            $code = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            if ($code -ne 0) { throw "wsusutil postinstall exit $code`: $out" }
        }
        foreach ($svc in 'W3SVC', 'WsusService') { if ((Get-Service $svc).Status -ne 'Running') { Start-Service $svc } }
        # The default WsusPool limits make the pool recycle, and the console
        # and clients fail, while WSUS is busy.
        Import-Module WebAdministration
        $pool = 'IIS:\AppPools\WsusPool'
        if ((Get-ItemProperty $pool -Name recycling.periodicRestart.privateMemory).Value -ne 0) {
            Set-ItemProperty $pool -Name recycling.periodicRestart.privateMemory -Value 0
            Set-ItemProperty $pool -Name queueLength -Value 2000
            Set-ItemProperty $pool -Name processModel.idleTimeout -Value ([TimeSpan]::Zero)
            Set-ItemProperty $pool -Name recycling.periodicRestart.time -Value ([TimeSpan]::Zero)
            Restart-WebAppPool WsusPool
        }
        if (-not (Get-NetFirewallRule -Name PW-Lab-WSUS -ErrorAction SilentlyContinue)) {
            $null = New-NetFirewallRule -Name PW-Lab-WSUS -DisplayName 'WSUS 8530 (Patchwright lab)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8530 -Profile Any
        }
        $w = Get-WsusServer
        $cfg = $w.GetConfiguration()
        if ($cfg.AllUpdateLanguagesEnabled -or $cfg.DownloadExpressPackages -or -not $cfg.OobeInitialized -or -not $cfg.SyncFromMicrosoftUpdate) {
            $cfg.SyncFromMicrosoftUpdate = $true
            $cfg.AllUpdateLanguagesEnabled = $false
            $cfg.SetEnabledUpdateLanguages('en')
            $cfg.DownloadExpressPackages = $false
            $cfg.OobeInitialized = $true
            $cfg.Save()
        }
    }

    # Product titles exist only after a first category synchronization.
    $known = Invoke-WsusStageVm 'pw-wsus' 600 {
        param($products)
        $titles = @((Get-WsusServer).GetUpdateCategories() | ForEach-Object { $_.Title })
        ($titles -contains $products[0]) -and (($titles -contains $products[1]) -or ($titles -contains $products[2]))
    } @(, $script:WsusProducts)
    if (-not $known) { $null = Invoke-WsusStageSync $true 120 }

    $changed = Invoke-WsusStageVm 'pw-wsus' 900 {
        param($products, $classes)
        $ErrorActionPreference = 'Stop'
        $w = Get-WsusServer
        $sub = $w.GetSubscription()
        $cats = @($w.GetUpdateCategories() | Where-Object { $products -contains $_.Title })
        $clss = @($w.GetUpdateClassifications() | Where-Object { $classes -contains $_.Title })
        if (-not @($cats | Where-Object { $_.Title -eq $products[0] })) { throw "product '$($products[0])' is not offered by Microsoft Update" }
        if ($cats.Count -lt 2) { throw "no Defender product found (looked for $($products[1..2] -join ', '))" }
        if ($clss.Count -ne $classes.Count) { throw "classifications found: $(($clss | ForEach-Object Title) -join ', ')" }
        $have = (@($sub.GetUpdateCategories() | ForEach-Object Title) + @($sub.GetUpdateClassifications() | ForEach-Object Title) | Sort-Object) -join '|'
        $want = (@($cats | ForEach-Object Title) + @($clss | ForEach-Object Title) | Sort-Object) -join '|'
        if ($have -eq $want) { return $false }
        $c1 = New-Object Microsoft.UpdateServices.Administration.UpdateCategoryCollection
        foreach ($c in $cats) { [void]$c1.Add($c) }
        $c2 = New-Object Microsoft.UpdateServices.Administration.UpdateClassificationCollection
        foreach ($c in $clss) { [void]$c2.Add($c) }
        $sub.SetUpdateCategories($c1)
        $sub.SetUpdateClassifications($c2)
        $sub.Save()
        $true
    } @($script:WsusProducts, $script:WsusClassifications)

    # Definitions are published several times a day; an incremental
    # synchronization is quick, so one a day keeps the approvals current.
    $fresh = Invoke-WsusStageVm 'pw-wsus' 600 {
        $w = Get-WsusServer
        try {
            $last = $w.GetSubscription().GetLastSynchronizationInfo()
            $recent = [string]$last.Result -eq 'Succeeded' -and ([DateTime]::UtcNow - $last.StartTime).TotalHours -lt 24
            $recent -and @($w.SearchUpdates('KB2267602')).Count -gt 0
        } catch { $false }
    }
    if ($changed -or -not $fresh) { return Invoke-WsusStageSync $false 240 }
    'already synchronized within the last 24 hours'
}

# Approves the newest .NET Framework cumulative update (required), the Malicious
# Software Removal Tool (when present) and
# waits until WSUS has downloaded their files. Returns the definition title,
# the titles just chosen and every approved title.
function Approve-WsusStageUpdates {
    $chosen = @(Invoke-WsusStageVm 'pw-wsus' 1200 {
        $ErrorActionPreference = 'Stop'
        $w = Get-WsusServer
        $group = $w.GetComputerTargetGroups() | Where-Object { $_.Name -eq 'All Computers' }
        foreach ($want in @(
                @{ Kind = 'required'; Search = '.NET Framework'; Like = '*Cumulative Update for .NET Framework*x64*' },
                @{ Kind = 'msrt'; Search = 'KB890830'; Like = '*Malicious Software Removal Tool x64*' })) {
            $u = @($w.SearchUpdates($want.Search) | Where-Object {
                    $_.Title -like $want.Like -and -not $_.IsDeclined -and -not $_.IsSuperseded -and $_.Title -notmatch 'Preview|Beta|Staged|ARM64'
                } | Sort-Object CreationDate -Descending) | Select-Object -First 1
            if (-not $u) { continue }
            if ($u.RequiresLicenseAgreementAcceptance) { $u.AcceptLicenseAgreement() }
            $null = $u.Approve([Microsoft.UpdateServices.Administration.UpdateApprovalAction]::Install, $group)
            [pscustomobject]@{ Kind = $want.Kind; Id = $u.Id.UpdateId.ToString(); Title = $u.Title.Trim() }
        }
    })
    $required = @($chosen | Where-Object { $_.Kind -eq 'required' }) | Select-Object -First 1
    if (-not $required) { throw 'WSUS has no current .NET Framework cumulative update to approve' }
    Write-Host "  .... approved: $(($chosen | ForEach-Object Title) -join '; ')"

    $deadline = (Get-Date).AddMinutes(90)
    while ($true) {
        $p = Invoke-WsusStageVm 'pw-wsus' 600 {
            param($ids)
            $w = Get-WsusServer
            $waiting = @(foreach ($i in $ids) {
                    $u = $w.GetUpdate((New-Object Microsoft.UpdateServices.Administration.UpdateRevisionId([guid]$i)))
                    if ([string]$u.State -ne 'Ready') { "$($u.Title) [$($u.State)]" }
                })
            $d = $w.GetContentDownloadProgress()
            [pscustomobject]@{ Waiting = ($waiting -join '; '); Done = [long]$d.DownloadedBytes; Total = [long]$d.TotalBytesToDownload }
        } @(, @($chosen | ForEach-Object { $_.Id }))
        if (-not $p.Waiting) { break }
        if ((Get-Date) -gt $deadline) { throw "content not downloaded after 90 minutes: $($p.Waiting)" }
        Write-Host ("  .... WSUS downloading content: {0:N0} of {1:N0} MB" -f ($p.Done / 1MB), ($p.Total / 1MB))
        Start-Sleep -Seconds 30
    }

    $approved = @(Invoke-WsusStageVm 'pw-wsus' 600 {
        $w = Get-WsusServer
        $scope = New-Object Microsoft.UpdateServices.Administration.UpdateScope
        $scope.ApprovedStates = [Microsoft.UpdateServices.Administration.ApprovedStates]'LatestRevisionApproved, HasStaleUpdateApprovals'
        $w.GetUpdates($scope) | ForEach-Object { $_.Title.Trim() }
    })
    [pscustomobject]@{ Required = $required.Title; Chosen = @($chosen | ForEach-Object { $_.Title }); Approved = $approved }
}

# Points the client at WSUS by policy. The earlier policy and Defender setting
# are saved in the guest once, so a repeated run cannot overwrite them.
function Set-WsusStageClient([string]$url) {
    Invoke-WsusStageVm 'pw-win2022' 600 {
        param($url)
        $ErrorActionPreference = 'Stop'
        $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        New-Item -ItemType Directory -Force C:\Lab | Out-Null
        if (-not (Test-Path C:\Lab\wsus-stage.json)) {
            $had = Test-Path $key
            if ($had) {
                & reg.exe export 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' C:\Lab\wsus-stage-policy.reg /y | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'could not save the Windows Update policy' }
            }
            $fallback = ''
            try { $fallback = [string](Get-MpPreference).SignatureFallbackOrder } catch { }
            @{ HadPolicy = $had; Fallback = $fallback } | ConvertTo-Json | Set-Content C:\Lab\wsus-stage.json
        }
        New-Item -Path "$key\AU" -Force | Out-Null
        Set-ItemProperty $key WUServer $url
        Set-ItemProperty $key WUStatusServer $url
        Set-ItemProperty "$key\AU" UseWUServer 1 -Type DWord
        # Nothing may install behind the test's back.
        Set-ItemProperty "$key\AU" NoAutoUpdate 1 -Type DWord
        # The policy alone does not stop the Update Orchestrator, which has been seen to
        # download and install the approved updates by itself. Patchwright installs through
        # the Windows Update Agent, which does not need it. The reset at the end undoes this.
        $ErrorActionPreference = 'Continue'
        & sc.exe config UsoSvc start= disabled | Out-Null
        Stop-Service UsoSvc -Force -ErrorAction SilentlyContinue
        Get-ScheduledTask -TaskPath '\Microsoft\Windows\UpdateOrchestrator\' -ErrorAction SilentlyContinue |
            Disable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null
        # An update the guest fetched from Microsoft before this point would be installed
        # from its cache, and nothing would be asked of WSUS.
        Stop-Service wuauserv, bits -Force -ErrorAction SilentlyContinue
        # The whole folder: its database remembers the downloads (deleting only the files gives
        # 0x80246010 at install). The service makes it again.
        Remove-Item C:\Windows\SoftwareDistribution -Recurse -Force -ErrorAction SilentlyContinue
        $ErrorActionPreference = 'Stop'
        try {
            Set-MpPreference -SignatureFallbackOrder 'InternalDefinitionUpdateServer'
        } catch { Write-Warning "Defender: $($_.Exception.Message)" }
        for ($i = 1; $i -le 12; $i++) {
            try { Restart-Service wuauserv -Force; break } catch { if ($i -eq 12) { throw }; Start-Sleep -Seconds 10 }
        }
        $r = Invoke-WebRequest "$url/ClientWebService/client.asmx" -UseBasicParsing -TimeoutSec 120
        if ($r.StatusCode -ne 200) { throw "WSUS client web service answered $($r.StatusCode)" }
    } @($url)
}

function Restore-WsusStageClient {
    Invoke-WsusStageVm 'pw-win2022' 600 {
        if (-not (Test-Path C:\Lab\wsus-stage.json)) { return }
        $saved = Get-Content C:\Lab\wsus-stage.json -Raw | ConvertFrom-Json
        $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        if (Test-Path $key) { Remove-Item $key -Recurse -Force }
        if ($saved.HadPolicy) {
            $ErrorActionPreference = 'Continue'   # reg.exe reports success on stderr
            & reg.exe import C:\Lab\wsus-stage-policy.reg 2>$null
        }
        if ($saved.Fallback) { try { Set-MpPreference -SignatureFallbackOrder $saved.Fallback } catch { } }
        Remove-Item C:\Lab\wsus-stage.json, C:\Lab\wsus-stage-policy.reg -Force -ErrorAction SilentlyContinue
        try { Restart-Service wuauserv -Force -ErrorAction Stop } catch { }
    }
}

# ===========================================================================
Invoke-Stage 'wsus' 'a real WSUS server: approvals, scan, install, Microsoft Update bypass' {
    foreach ($n in 'pw-wsus', 'pw-win2022') {
        if (-not (Get-VM -Name $n -ErrorAction SilentlyContinue)) { Add-Result SKIP 'WSUS' "$n is not built (New-PatchwrightLab.ps1 -VM wsus,win2022)"; return }
    }
    $url = "http://$($Ip['pw-wsus']):8530"
    $ctx = @{}

    # ---- 1. The WSUS server (kept between runs, never reset here)
    if (-not (Test-Step 'pw-wsus is running' {
                if ((Get-VM -Name pw-wsus).State -ne 'Running') { Start-VM -Name pw-wsus }
                Wait-WsusStageVm 'pw-wsus'
                $true
            })) { return }
    if (-not (Test-Step 'WSUS installed, configured and synchronized' { [string](Initialize-WsusStageServer) })) { return }
    if (-not (Test-Step 'updates approved and their content downloaded' {
                $ctx.Wsus = Approve-WsusStageUpdates
                "$($ctx.Wsus.Chosen.Count) chosen, $($ctx.Wsus.Approved.Count) approved in total"
            })) { return }

    # ---- 2. The client
    Reset-LabVM @('pw-win2022')
    if (-not (Test-Step 'pw-win2022 is running' {
                if ((Get-VM -Name pw-win2022).State -ne 'Running') { Start-VM -Name pw-win2022 }
                Wait-WsusStageVm 'pw-win2022'
                $true
            })) { return }

    $id = $null
    $setSource = { param($src) $null = Invoke-PwApi PUT "/servers/$id/windows-update" @{ source = $src } }
    $scan = {
        $j = Start-PwScan $id | Wait-PwJob -TimeoutSec 3600 -AllowFailure
        if ($j.status -ne 'succeeded') { throw "scan $($j.status): $($j.error)" }
        [pscustomobject]@{ Log = [string]$j.output; Updates = @((Invoke-PwApi GET "/servers/$id/updates").items) }
    }
    try {
        if (-not (Test-Step "pw-win2022 points at $url by policy" { Set-WsusStageClient $url; $true })) { return }
        if (-not (Test-Step 'pw-win2022 is in Patchwright, over WinRM, source inherit' {
                    $cred = New-PwCredential -Name lab-windows -Kind winrm_password -Username '.\pwremote' -Password $LabPassword
                    Update-CredMap
                    if (-not (Get-PwServer -Name pw-win2022)) { $null = New-PwServer -Name pw-win2022 -Address $Ip['pw-win2022'] -Transports winrm -CredentialId $cred.id -WinRMInsecure -Tags lab }
                    Update-ServerMap
                    $script:WsusStageId = Get-ServerId 'pw-win2022'
                    $null = Set-PwServer $script:WsusStageId @{ transports = @('winrm'); credential_id = $cred.id; winrm_insecure = $true }
                    "server $script:WsusStageId"
                })) { return }
        $id = $script:WsusStageId
        & $setSource 'inherit'

        # ---- 3. Scan through WSUS
        if (-not (Test-Step 'scan through WSUS succeeds' {
                    $v = Invoke-PwApi GET "/servers/$id/windows-update"
                    Assert-True ($v.effective -eq 'device') "effective $($v.effective) ($($v.effective_reason)); a group overrides the source"
                    $ctx.Scan = & $scan
                    "$($ctx.Scan.Updates.Count) updates offered"
                })) { return }
        $null = Test-Step 'the scan records WSUS as the detected source' {
            $v = Invoke-PwApi GET "/servers/$id/windows-update"
            Assert-True ($v.detected -and $v.detected.wsus_server -eq $url) "wsus_server '$($v.detected.wsus_server)'"
            Assert-True ($v.detected.wsus_status_server -eq $url) "wsus_status_server '$($v.detected.wsus_status_server)'"
            Assert-True ($v.detected.use_wsus) 'use_wsus is false'
            Assert-True ($ctx.Scan.Log -match 'Windows update source: device') 'the log does not name the source device'
            Assert-True ($ctx.Scan.Log -match [regex]::Escape("device update configuration: wsus:$url")) 'the log does not name the WSUS server'
            "default service '$($v.detected.default_service)'"
        }
        $null = Test-Step 'the offered updates are approved ones, the required .NET update among them' {
            $titles = @($ctx.Scan.Updates | ForEach-Object { $_.title })
            $extra = @($titles | Where-Object { $ctx.Wsus.Approved -notcontains $_ })
            Assert-True ($extra.Count -eq 0) "offered but not approved: $($extra -join '; ')"
            Assert-True ($titles -contains $ctx.Wsus.Required) "'$($ctx.Wsus.Required)' not offered; offered: $($titles -join '; ')"
            $titles -join '; '
        }
        $null = Test-Step 'WSUS knows the client' {
            $seen = Invoke-WsusStageVm 'pw-wsus' 600 { @((Get-WsusServer).SearchComputerTargets('pw-win2022') | ForEach-Object { "$($_.FullDomainName) $($_.IPAddress)" }) -join ', ' }
            Assert-True $seen 'pw-win2022 did not register with WSUS'
            [string]$seen
        }

        # ---- 4. Per-server bypass
        $null = Test-Step 'microsoft_update bypasses WSUS: updates WSUS did not approve are offered' {
            & $setSource 'microsoft_update'
            $m = & $scan
            Assert-True ($m.Log -match 'Windows update source: microsoft_update') 'the log does not name the source'
            $v = Invoke-PwApi GET "/servers/$id/windows-update"
            Assert-True ($v.effective -eq 'microsoft_update') "effective $($v.effective)"
            Assert-True ($v.detected.wsus_server -eq $url) 'the machine policy changed'
            $extra = @($m.Updates | Where-Object { $ctx.Wsus.Approved -notcontains $_.title })
            Assert-True ($extra.Count -gt 0) "nothing beyond the approved updates among $($m.Updates.Count)"
            "$($m.Updates.Count) offered, $($extra.Count) not approved in WSUS"
        }

        # ---- 5. Install from WSUS
        & $setSource 'inherit'
        $null = Test-Step 'install from WSUS installs the approved updates' {
            $s = & $scan
            $why = ''
            if (@($s.Updates | ForEach-Object { $_.title }) -notcontains $ctx.Wsus.Required) {
                $why = [string](Invoke-WsusStageVm 'pw-win2022' 300 {
                        (Get-WinEvent -FilterHashtable @{ LogName = 'System', 'Setup'; StartTime = (Get-Date).AddMinutes(-20) } -ErrorAction SilentlyContinue |
                            Where-Object { $_.ProviderName -match 'WindowsUpdateClient|Servicing|User32' } | Sort-Object TimeCreated |
                            ForEach-Object { '{0:HH:mm:ss} {1} {2}' -f $_.TimeCreated, $_.Id, ($_.Message -replace '\s+', ' ') }) -join ' | '
                    })
            }
            Assert-True (-not $why -and @($s.Updates | ForEach-Object { $_.title }) -contains $ctx.Wsus.Required) "the required update is not offered after going back to WSUS ($($s.Updates.Count) offered; guest events: $why)"
            # A fresh restore keeps the servicing stack busy for a while; an install started then
            # fails with 0x80240016 (another installation in progress). Wait it out.
            $null = Invoke-WsusStageVm 'pw-win2022' 600 { for ($i = 0; $i -lt 50 -and (Get-Process TiWorker -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 10 }; $true }
            $ctx.Since = [string](Invoke-WsusStageVm 'pw-wsus' 120 { [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') })
            $j = Install-PwUpdates $id | Wait-PwJob -TimeoutSec 5400
            $ctx.InstallLog = (([string]$j.output -replace '\s+', ' ').Trim())
            # What installed on the guest and who asked for it, for a failure.
            $ctx.Events = [string](Invoke-WsusStageVm 'pw-win2022' 300 {
                    (Get-WinEvent -ProviderName Microsoft-Windows-WindowsUpdateClient -MaxEvents 12 -ErrorAction SilentlyContinue |
                        ForEach-Object { '{0:HH:mm:ss} {1} {2}' -f $_.TimeCreated, $_.Id, ($_.Message -replace '\s+', ' ') }) -join ' | '
                })
            Assert-True ([string]$j.output -match 'Windows update source: device') 'the log does not name the source'
            Assert-True ([string]$j.output -match ([regex]::Escape($ctx.Wsus.Required) + ': installed')) "the log does not show '$($ctx.Wsus.Required): installed'"
            "job $($j.id)"
        }
        $null = Test-Step 'the client downloaded the files from WSUS (IIS log on pw-wsus)' {
            Assert-True $ctx.Since 'no install ran'
            $hits = Invoke-WsusStageVm 'pw-wsus' 600 {
                param($client, $since)
                & netsh.exe http flush logbuffer | Out-Null
                Start-Sleep -Seconds 10
                @(Get-ChildItem C:\inetpub\logs\LogFiles -Recurse -Filter *.log |
                        Select-String -SimpleMatch '/Content/' |
                        Where-Object { $_.Line.Length -gt 19 -and $_.Line -like "* $client *" -and [string]::CompareOrdinal($_.Line.Substring(0, 19), $since) -ge 0 }).Count
            } @($Ip['pw-win2022'], $ctx.Since)
            Assert-True ($hits -gt 0) "no /Content/ request from pw-win2022 since the install started (guest update events: $($ctx.Events))"
            "$hits content requests"
        }
        $null = Test-Step 'a new scan no longer offers the installed update' {
            $s = & $scan
            Assert-True (@($s.Updates | ForEach-Object { $_.title }) -notcontains $ctx.Wsus.Required) 'still offered'
            "$($s.Updates.Count) updates left"
        }
    } finally {
        if ($id) { try { & $setSource 'inherit' } catch { Write-Warning "update source of pw-win2022: $($_.Exception.Message)" } }
        $null = Test-Step 'pw-win2022 has its earlier update policy back' { Restore-WsusStageClient; $true }
        # Also undoes the installed updates.
        try { Reset-LabVM @('pw-win2022') } catch { Write-Warning "reset pw-win2022: $($_.Exception.Message)" }
    }
}
