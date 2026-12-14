<#
.SYNOPSIS
  End-to-end tests of Patchwright against the Hyper-V lab: "all the things".
.DESCRIPTION
  Drives a running Patchwright (Start-LabStack.ps1) through its REST API
  against the lab VMs (New-PatchwrightLab.ps1) and checks that each
  feature does what the docs say. Stages run in this order; -Stage picks
  some of them:

    health            /healthz, admin login
    setup             removes what an earlier run left (everything named lab-*,
                      servers tagged lab), creates the lab credentials
    import            CSV import (preview + apply) of the lab VMs
    ssh-linux         scan pw-ubuntu / pw-rocky over SSH (key, sudo -n)
    ssh-windows       scan pw-win2025 over OpenSSH (administrators_authorized_keys)
    winrm-ntlm        scan pw-win2025 over WinRM HTTPS with a local account (NTLM)
    winrm-kerberos    scan pw-win2025 and pw-dc over WinRM with a domain account (Kerberos)
    winrm-https       the WinRM HTTPS tool: check / preview / apply / switch through Patchwright,
                      the downloadable winrm-https.ps1 by hand, a GPO-owned setting left alone
    rpc               RPC over SMB 445 with WinRM off: local/domain NTLM, Kerberos, fallback,
                      cancel cleanup, agent deploy, no leftover service, Defender
    agent             agent deployed with local accounts only (pw-win11 in a workgroup over
                      WinRM, SSH and RPC; pw-win2025 with .\pwremote): scan, install, reboot,
                      remote removal, then a direct check that nothing is left
    agent-removal     remote removal in every mode (graceful, purge+keep_account, agent
                      offline so the server falls back, force + manual uninstall), each
                      checked over ssh.exe / PowerShell Direct, not through Patchwright
    windows-update-source  update source per server/group (device, windows_update,
                      microsoft_update), WSUS bypass (against pw-wsus with client
                      pw-win2022 once the wsus stage set it up, else a dead WSUS URL),
                      MU registration, catalog import + deploy, over every transport
                      (skips until the feature exists)
    older-windows     Server 2022/2019/2012 R2 if built: scan (WinRM, SSH, RPC), install,
                      reboot, agent + remote removal; 2012 R2 must refuse the agent
    ha-groups         HA cluster group over the Linux VMs: one node down at a time, drain,
                      settle, validate, resume; group -> group dependency; shared group credential
    win-install-progress  per-device install progress (phase, N of M, percent) on a real
                      Windows Update install over SSH, WinRM NTLM/Kerberos, RPC and the agent
    gmsa              Patchwright creates a gMSA (pw-dc), deploys the agent as it on
                      pw-win2025, removes it, tears the gMSA down
    patching          install updates, reboot (boot id changes), update history
    os-snapshots      os provider: capabilities, snapshot, change, revert, delete
    hyperv-snapshots  hyperv provider on the nested host pw-hv: import, snapshot, revert
    host-checks       built-in capture/validate scripts and the lab's own, side by side, through real reboots
    deployments       validation scripts (versioned), reboot ordering, a plan
                      that succeeds, one that fails validation and reverts, schedules
    artifacts         upload + deploy a Linux sh and a Windows ps1 artifact
    apps              third-party app check
    rbac              group-scoped viewer and operator: 404 / 403 where expected
    ad-import         Active Directory import over LDAPS from pw-dc
    linux-distros     the scale profile's other Linux distros, if built: scan, patch,
                      reboot; RHEL subscription check
    reports           every report, JSON and CSV
    audit             audit log and user-activity report

  Only when named with -Stage (it deletes and builds 16 VMs of its own and
  needs about 32 GB of memory):

    enterprise        test and production forests, each with HA pairs of DCs, DB and
                      web stand-ins: test patched first, baselines from it,
                      production patched from them (stages\50-enterprise.ps1)

  Before each transport stage the VMs it uses go back to their lab-baseline
  checkpoint (Reset-PatchwrightLab.ps1), so every transport is tested on a
  clean VM. That needs an elevated PowerShell or membership in "Hyper-V
  Administrators"; -NoReset skips it (the tests still run, on whatever
  state the VMs are in).

  Windows Update installs take long (30-90 min), so Windows only gets scans,
  a reboot and snapshots unless you add -IncludeWindowsUpdates.

  Results: a table at the end, and $LabRoot\test-results\<time>.json.
  Exit code 0 = no FAIL.

  The stages leave the configuration they made (groups, HA settings, plans,
  scripts, baselines, a disabled schedule, users, sources) in Patchwright, to
  look at afterwards. Each stage removes what it needs gone when it starts;
  'setup' removes all of it.
.EXAMPLE
  .\Invoke-LabTests.ps1
.EXAMPLE
  .\Invoke-LabTests.ps1 -Stage health,setup,import,agent
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = 'https://localhost:18444',
    [string]$AdminPasswordFile = '',   # default: deploy\secrets\patchwright_admin_password in this checkout
    [string]$LabRoot = 'C:\PatchwrightLab',
    [ValidateSet('health', 'setup', 'import', 'ssh-linux', 'ssh-windows', 'winrm-ntlm', 'winrm-kerberos', 'winrm-https', 'rpc', 'agent', 'agent-removal', 'gmsa', 'windows-update-source', 'older-windows', 'ha-groups', 'win-install-progress',
        'patching', 'os-snapshots', 'hyperv-snapshots', 'host-checks', 'deployments', 'artifacts', 'apps', 'rbac', 'ad-import', 'linux-distros', 'release-lock', 'catch-up', 'baselines', 'reboot-callback', 'sso', 'second-dc', 'wsus', 'ha-cluster', 'enterprise', 'reports', 'audit')]
    [string[]]$Stage,
    [switch]$NoReset,
    [switch]$IncludeWindowsUpdates,
    # Skip the UI screenshots (Capture-LabScreenshots.ps1, headless Edge).
    [switch]$NoScreenshots,
    [string]$SubnetPrefix = '192.168.250',
    [string]$DomainName = 'pwlab.test'
)
# Self-elevate: one UAC prompt when started from a normal window.
. (Join-Path $PSScriptRoot 'Invoke-SelfElevate.ps1'); Invoke-SelfElevate $PSCommandPath $PSBoundParameters
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended
# ($PSScriptRoot is empty in parameter defaults under Windows PowerShell -File.)
if (-not $AdminPasswordFile) { $AdminPasswordFile = Join-Path $PSScriptRoot '..\..\..\deploy\secrets\patchwright_admin_password' }
Import-Module (Join-Path $PSScriptRoot 'PatchwrightLab.psm1') -Force

# The scheduled task runs at below-normal priority, which the headless browser
# used for screenshots inherits.
try { (Get-Process -Id $PID).PriorityClass = 'Normal' } catch { }
# Without 'enterprise', which runs only when named.
$AllStages = @('health', 'setup', 'import', 'ssh-linux', 'ssh-windows', 'winrm-ntlm', 'winrm-kerberos', 'winrm-https', 'rpc', 'agent', 'agent-removal', 'gmsa', 'windows-update-source', 'older-windows', 'ha-groups', 'win-install-progress',
    'patching', 'os-snapshots', 'hyperv-snapshots', 'host-checks', 'deployments', 'artifacts', 'apps', 'rbac', 'ad-import', 'linux-distros', 'release-lock', 'catch-up', 'baselines', 'reboot-callback', 'sso', 'second-dc', 'wsus', 'ha-cluster', 'reports', 'audit')
if (-not $Stage) { $Stage = $AllStages }

$KeyPath = Join-Path $LabRoot 'keys\patchwright_lab_ed25519'
$LabPassword = [IO.File]::ReadAllText((Join-Path $LabRoot 'keys\lab-password.txt')).Trim()
$Gateway = "$SubnetPrefix.1:18443"
$Download = "https://$SubnetPrefix.1:18444"
$Ip = @{ 'pw-ubuntu' = "$SubnetPrefix.11"; 'pw-rocky' = "$SubnetPrefix.12"; 'pw-dc' = "$SubnetPrefix.20"; 'pw-win2025' = "$SubnetPrefix.21"; 'pw-win11' = "$SubnetPrefix.22"; 'pw-hv' = "$SubnetPrefix.30"; 'pw-win2022' = "$SubnetPrefix.23"; 'pw-win2019' = "$SubnetPrefix.24"; 'pw-win2012r2' = "$SubnetPrefix.25"; 'pw-win2016' = "$SubnetPrefix.26"; 'pw-win10' = "$SubnetPrefix.27"; 'pw-dc2' = "$SubnetPrefix.28"; 'pw-wsus' = "$SubnetPrefix.29" }

# ---------------------------------------------------------------------------
# Tiny test harness: every check is one result row; a failed check does not
# stop the run, a failed prerequisite ends its stage.
# ---------------------------------------------------------------------------
$Results = New-Object System.Collections.ArrayList
$script:CurrentStage = ''

function Add-Result([string]$status, [string]$check, [string]$detail = '') {
    [void]$Results.Add([pscustomobject]@{ Stage = $script:CurrentStage; Check = $check; Status = $status; Detail = $detail })
    $color = @{ PASS = 'Green'; FAIL = 'Red'; SKIP = 'Yellow' }[$status]
    $line = "  {0,-4} {1}" -f $status, $check
    if ($detail) { $line += "  ($detail)" }
    Write-Host $line -ForegroundColor $color
}

# Test-Step runs $block; a $false/$null result or an exception is a FAIL.
# A string result is shown as detail. Returns $true when it passed.
function Test-Step([string]$check, [scriptblock]$block) {
    try {
        $r = & $block
        if ($r -is [string]) { Add-Result PASS $check $r; return $true }
        if ($r -eq $false -or $null -eq $r) { Add-Result FAIL $check 'check returned false'; return $false }
        Add-Result PASS $check
        return $true
    } catch {
        Add-Result FAIL $check ($_.Exception.Message -replace '\s+', ' ')
        return $false
    }
}

function Invoke-Stage([string]$name, [string]$what, [scriptblock]$body) {
    if ($Stage -notcontains $name) { return }
    # C:\PatchwrightLab\pause (any content) stops the run before the next stage.
    if (Test-Path (Join-Path $LabRoot 'pause')) { if (-not $script:Paused) { Write-Host ''; Write-Host "=== paused: $LabRoot\pause exists; $name and later stages not run" -ForegroundColor Yellow }; $script:Paused = $true; return }
    $script:CurrentStage = $name
    Write-Host ''
    Write-Host "=== $name : $what" -ForegroundColor Cyan
    # Without 'setup' in this run nothing has read the credentials yet, and a
    # stage would then take a server's credential away instead of setting it.
    if (-not $script:Cred.Count) { try { Update-CredMap } catch { } }
    try { & $body } catch { Add-Result FAIL 'stage aborted' ($_.Exception.Message -replace '\s+', ' ') }
    Save-RunResults
}

# Results so far, after every stage, and STATUS.md (Write-LabStatus.ps1).
$script:RunFile = Join-Path (Join-Path $LabRoot 'test-results') ((Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
function Save-RunResults {
    New-Item -ItemType Directory -Force (Split-Path $script:RunFile) | Out-Null
    $Results | ConvertTo-Json -Depth 3 | Set-Content -Path $script:RunFile -Encoding ascii
    try { & (Join-Path $PSScriptRoot 'Write-LabStatus.ps1') -LabRoot $LabRoot } catch { Write-Warning "STATUS.md: $($_.Exception.Message)" }
}

function Assert-True($cond, [string]$message) { if (-not $cond) { throw $message } }

# ---------------------------------------------------------------------------
# Lab helpers
# ---------------------------------------------------------------------------
$script:CanReset = $null
function Reset-LabVM([string[]]$names) {
    if ($NoReset) { return }
    if ($null -eq $script:CanReset) {
        $script:CanReset = $false
        # Elevated (also when running inside the PatchwrightLab-Elevated task): reset
        # directly. Asking the task to reset from inside the task would wait on itself.
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($admin) { $script:CanReset = $true }
        else { try { $script:CanReset = @(Get-VM -ErrorAction SilentlyContinue | Where-Object { $_.Notes -like 'patchwright-lab:*' }).Count -gt 0 } catch { } }
        if (-not $script:CanReset -and (Get-ScheduledTask -TaskName PatchwrightLab-Elevated -ErrorAction SilentlyContinue)) { $script:CanReset = 'task' }
        if (-not $script:CanReset) { Write-Warning 'Cannot see the lab VMs (not elevated / not in Hyper-V Administrators) and no PatchwrightLab-Elevated task: VMs are NOT reset between stages.' }
    }
    if (-not $script:CanReset) { return }
    # -is [string]: "$true -eq 'task'" is true in PowerShell (the string converts to a bool).
    if ($script:CanReset -is [string] -and $script:CanReset -eq 'task') {
        # Not elevated: the on-demand task does the reset (Invoke-LabElevated.ps1).
        Write-Host "  .... resetting $($names -join ', ') to lab-baseline (elevated task)" -ForegroundColor DarkGray
        $null = & (Join-Path $PSScriptRoot 'Invoke-LabElevated.ps1') reset $names *>&1
        Start-Sleep -Seconds 20
        return
    }
    Write-Host "  .... resetting $($names -join ', ') to lab-baseline" -ForegroundColor DarkGray
    & (Join-Path $PSScriptRoot 'Reset-PatchwrightLab.ps1') -Name $names -SubnetPrefix $SubnetPrefix | Out-Null
    # SSH and WinRM answer before every service is up; give them a moment.
    Start-Sleep -Seconds 20
    if ($names -contains 'pw-dc') { Wait-LabDomain }
}

# Right after a restore the DC answers WinRM but its KDC still refuses
# tickets (KDC_ERR_SVC_UNAVAILABLE) until AD has finished starting.
function Wait-LabDomain {
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalMinutes -lt 10) {
        $ok = $false
        try {
            $ok = Invoke-Direct 'pw-dc' {
                param($d)
                Import-Module ActiveDirectory -ErrorAction Stop
                $null = Get-ADDomain -ErrorAction Stop
                $null = & nltest.exe "/dsgetdc:$d" /kdc /force 2>&1
                $LASTEXITCODE -eq 0
            } @($DomainName)
        } catch { }
        if ($ok) { Start-Sleep -Seconds 45; return }
        Start-Sleep -Seconds 15
    }
    Write-Warning 'pw-dc: the domain did not come up within 10 minutes after the reset'
}

function Invoke-LabSsh([string]$ip, [string]$user, [string]$command) {
    $ErrorActionPreference = 'Continue'
    $out = & ssh.exe -n -F NUL -i $KeyPath -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o StrictHostKeyChecking=no `
        -o UserKnownHostsFile=NUL -o LogLevel=ERROR "$user@$ip" $command 2>&1
    [pscustomobject]@{ Code = $LASTEXITCODE; Text = (($out | ForEach-Object { [string]$_ }) -join "`n").Trim() }
}

$script:Srv = @{}
$script:Cred = @{}
function Update-ServerMap { $script:Srv = @{}; foreach ($s in (Get-PwServer)) { $script:Srv[$s.name] = $s } }
function Update-CredMap { $script:Cred = @{}; foreach ($c in (Get-PwItems /credentials)) { $script:Cred[$c.name] = $c } }
function Get-ServerId([string]$name) {
    if (-not $script:Srv.ContainsKey($name)) { Update-ServerMap }
    if (-not $script:Srv.ContainsKey($name)) { throw "server $name is not in Patchwright (run the import stage)" }
    $script:Srv[$name].id
}

# After a failed step on a Windows server, keeps its recent warnings and errors:
# a later reset to the checkpoint would lose them.
function Save-WindowsEvents([string]$name) {
    try {
        $code = @"
`$ProgressPreference='SilentlyContinue'
foreach(`$l in 'System','Application','Microsoft-Windows-WinRM/Operational'){
  "--- `$l"
  Get-WinEvent -FilterHashtable @{LogName=`$l;StartTime=(Get-Date).AddMinutes(-20);Level=1,2,3} -ErrorAction SilentlyContinue |
    Select-Object -First 100 TimeCreated,Id,ProviderName,Message | Format-List | Out-String -Width 200
}
"@
        $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
        $ErrorActionPreference = 'Continue'
        $out = & ssh.exe -n -F NUL -i $KeyPath -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o LogLevel=ERROR "pwremote@$($Ip[$name])" "powershell -NoProfile -EncodedCommand $enc" 2>&1
        $file = Join-Path $LabRoot "unattended\$(Get-Date -Format yyyyMMdd-HHmmss)-$name-events.txt"
        @($out | ForEach-Object { [string]$_ }) | Set-Content -Path $file -Encoding utf8
        Write-Host "  .... $name events saved to $file (ssh exit $LASTEXITCODE)"
    } catch { Write-Warning "could not collect the events of ${name}: $($_.Exception.Message)" }
}
# Points a server at one transport + credential, scans it and checks what
# Patchwright found. Returns the server.
function Test-ScanVia([string]$name, [string[]]$transports, [string]$cred, [string]$family, [string]$driver, [string]$osId = '') {
    $id = Get-ServerId $name
    if (-not $script:Cred.ContainsKey($cred)) { Update-CredMap }
    $null = Set-PwServer $id @{ transports = @($transports); credential_id = $script:Cred[$cred].id; winrm_insecure = $true }
    $label = "$name via $($transports -join '+') ($cred)"
    if (-not (Test-Step "$label`: scan job succeeds" { $r = Start-PwScan $id; if (-not ($r -and $r.PSObject.Properties['id'])) { throw "scan request returned no job: $(($r | ConvertTo-Json -Compress -Depth 3))" }; $j = Wait-PwJob -Id $r.id -TimeoutSec 1500; "job $($j.id)" })) {
        if ($family -eq 'windows') { Save-WindowsEvents $name }
        return $null
    }
    $s = Get-PwServer -Id $id
    $null = Test-Step "$label`: os_family $family, driver $driver" {
        Assert-True ($s.os_family -eq $family -and $s.driver -eq $driver) "got os_family '$($s.os_family)', driver '$($s.driver)'"
        "$($s.os_name) $($s.os_version)"
    }
    if ($osId) { $null = Test-Step "$label`: os_id $osId" { Assert-True ($s.os_id -eq $osId) "got '$($s.os_id)'"; $true } }
    $null = Test-Step "$label`: last_scan_status ok" { Assert-True ($s.last_scan_status -eq 'ok') "$($s.last_scan_status): $($s.last_scan_error)"; $true }
    $null = Test-Step "$label`: time zone detected" {
        Assert-True ($s.timezone) 'timezone is empty after the scan'; $s.timezone
    }
    $null = Test-Step "$label`: packages and updates listed" {
        $n = @((Invoke-PwApi GET "/servers/$id/packages").items).Count
        $u = @((Invoke-PwApi GET "/servers/$id/updates").items).Count
        # Server Core has almost no installed programs: its inventory is the hotfixes.
        $min = if ($family -eq 'windows' -and $s.os_name -match 'Server Core') { 1 } elseif ($s.os_name -match '\(client\)') { 5 } else { 10 }
        Assert-True ($n -ge $min) "only $n packages"
        "$n packages, $u updates pending"
    }
    $s
}

function Wait-PwDeployment([long]$id, [int]$timeoutSec = 5400) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ($true) {
        $d = Invoke-PwApi GET "/deployments/$id"
        if (@('succeeded', 'incomplete', 'failed', 'cancelled') -contains $d.status) { return $d }
        if ((Get-Date) -gt $deadline) { throw "deployment $id still $($d.status) after ${timeoutSec}s" }
        Start-Sleep -Seconds 10
    }
}

# Stages leave their configuration in Patchwright when they end. They can also
# run again without 'setup' (which starts from an empty lab), so each one first
# removes what an earlier run of it left, whatever it got to.
function Remove-LabLeftovers([string]$path, [string]$namePattern) {
    foreach ($x in @((Invoke-PwApi GET $path).items)) {
        if ($namePattern -and $x.name -notlike $namePattern) { continue }
        try { $null = Invoke-PwApi DELETE "$path/$($x.id)" } catch { Write-Warning "cleanup $path/$($x.id): $($_.Exception.Message)" }
    }
}

# Removes server -> server reboot rules: those between two of $serverIds, or
# all of them without it.
function Remove-LabServerRebootRules([long[]]$serverIds) {
    foreach ($e in @((Invoke-PwApi GET /reboot-dependencies).items)) {
        if (-not ($e.PSObject.Properties['before_server_id'] -and $e.before_server_id -and $e.PSObject.Properties['after_server_id'] -and $e.after_server_id)) { continue }
        if ($serverIds -and ($serverIds -notcontains $e.before_server_id -or $serverIds -notcontains $e.after_server_id)) { continue }
        try { $null = Invoke-PwApi DELETE /reboot-dependencies @{ before_server_id = $e.before_server_id; after_server_id = $e.after_server_id } }
        catch { Write-Warning "cleanup reboot rule: $($_.Exception.Message)" }
    }
}

# Before a stage deploys to some servers: what other stages left must not hold
# them back. A lab-* HA cluster holding one of them stays, as a plain group (a
# server in two clusters needs room in both), and reboot rules between two of
# them go (they would put them in separate waves).
function Clear-LabRolloutLimits([long[]]$serverIds) {
    foreach ($g in @((Invoke-PwApi GET /groups).items)) {
        if ($g.name -notlike 'lab-*' -or -not $g.ha_cluster) { continue }
        if (-not @(@($g.server_ids) | Where-Object { $serverIds -contains $_ }).Count) { continue }
        try { $null = Invoke-PwApi PATCH "/groups/$($g.id)" @{ ha_cluster = $false } } catch { Write-Warning "cleanup cluster $($g.name): $($_.Exception.Message)" }
    }
    Remove-LabServerRebootRules $serverIds
}

# UI screenshots into one folder per run ($LabRoot\screenshots\<time>).
$script:ShotDir = Join-Path $LabRoot ('screenshots\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
function Save-Shots([hashtable[]]$shots) {
    if ($NoScreenshots) { return }
    try { $null = & (Join-Path $PSScriptRoot 'Capture-LabScreenshots.ps1') -BaseUrl $BaseUrl -AdminPasswordFile $AdminPasswordFile -OutDir $script:ShotDir -Shots $shots }
    catch { Write-Warning "screenshots: $($_.Exception.Message)" }
}

function Get-OrCreateOsProvider {
    $p = @((Invoke-PwApi GET /snapshot-providers).items | Where-Object { $_.kind -eq 'os' }) | Select-Object -First 1
    if ($p) { return $p }
    Invoke-PwApi POST /snapshot-providers @{ name = 'lab-os'; kind = 'os'; retention_hours = 24; settings = @{} }
}


# ---------------------------------------------------------------------------
# Looking at a VM without Patchwright: PowerShell Direct (Windows, through
# the Hyper-V VM bus, no network) and ssh.exe as labadmin (Linux). These are
# how the agent tests confirm on the host itself what the API claims.
# ---------------------------------------------------------------------------
function Get-VmCred([string]$vm) {
    $user = if ($vm -eq 'pw-dc') { 'PWLAB\Administrator' } else { "$vm\Administrator" }
    New-Object System.Management.Automation.PSCredential($user, (ConvertTo-SecureString $LabPassword -AsPlainText -Force))
}
function Invoke-Direct([string]$vm, [scriptblock]$block, [object[]]$arguments = @()) {
    if ($vm -eq 'pw-win2012r2') {
        # No PowerShell Direct before Server 2016: WinRM HTTPS to the lab IP.
        $so = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck
        return Invoke-Command -ComputerName $Ip[$vm] -UseSSL -Port 5986 -SessionOption $so -Credential (Get-VmCred $vm) -ScriptBlock $block -ArgumentList $arguments -ErrorAction Stop
    }
    Invoke-Command -VMName $vm -Credential (Get-VmCred $vm) -ScriptBlock $block -ArgumentList $arguments -ErrorAction Stop
}
function Test-IsLinuxVM([string]$vm) { @('pw-ubuntu', 'pw-rocky') -contains $vm }

# What of the agent is on the host right now. Windows: the service and its
# account, files, logon rights and Administrators entries for the account's
# SID, processes and connections to the gateway port. Linux: unit, binary,
# sudoers, shims, account, config, process, connection.
function Get-AgentFootprint([string]$vm, [string]$sid = '') {
    if (Test-IsLinuxVM $vm) {
        $cmd = 'sudo -n sh -c ''for p in /etc/systemd/system/patchwright-agent.service /usr/local/bin/patchwright-agent /etc/sudoers.d/patchwright /usr/local/lib/patchwright-agent /etc/patchwright-agent /var/lib/patchwright-agent; do [ -e "$p" ] && echo "path $p"; done; id -u patchwright >/dev/null 2>&1 && echo account; pgrep -x patchwright-agent >/dev/null && echo process; ss -tn 2>/dev/null | grep -q ":18443 " && echo connection; true'''
        $r = Invoke-LabSsh $Ip[$vm] 'pwremote' $cmd
        if ($r.Code -ne 0) { throw "ssh to $vm failed: $($r.Text)" }
        $l = @($r.Text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        return [pscustomobject]@{
            Service = $l -contains 'path /etc/systemd/system/patchwright-agent.service'
            Binary = $l -contains 'path /usr/local/bin/patchwright-agent'
            Elevation = ($l -contains 'path /etc/sudoers.d/patchwright') -or ($l -contains 'path /usr/local/lib/patchwright-agent')
            Account = $l -contains 'account'
            Config = $l -contains 'path /etc/patchwright-agent'
            Process = $l -contains 'process'
            Connection = $l -contains 'connection'
            RunAs = ''; Sid = ''
            Raw = ($l -join '; ')
        }
    }
    Invoke-Direct $vm {
        param($sidBefore)
        $svc = Get-CimInstance Win32_Service -Filter "Name='PatchwrightAgent'"
        $runAs = if ($svc) { $svc.StartName } else { '' }
        $sid = $sidBefore
        if ($runAs -and -not $sid) {
            $n = $runAs -replace '^\.\\', "$env:COMPUTERNAME\"
            try { $sid = (New-Object Security.Principal.NTAccount($n)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
        }
        $rights = @()
        if ($sid) {
            $inf = Join-Path $env:TEMP 'pw-rights.inf'
            secedit /export /cfg $inf /areas USER_RIGHTS | Out-Null
            $rights = @(Get-Content $inf | Where-Object { $_ -match "\*$sid(,|$)" } | ForEach-Object { ($_ -split '=')[0].Trim() })
            Remove-Item $inf -ErrorAction SilentlyContinue
        }
        $admin = $false
        if ($sid -and -not ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4)) {
            if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) { $admin = @(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $sid }).Count -gt 0 }
            else { $admin = [bool](([ADSI]'WinNT://./Administrators,group').psbase.Invoke('Members') | Where-Object { (New-Object Security.Principal.SecurityIdentifier($_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null), 0)).Value -eq $sid }) }
        }
        $procs = @(Get-Process -Name patchwright-agent -ErrorAction SilentlyContinue)
        $conn = @(Get-NetTCPConnection -RemotePort 18443 -State Established -ErrorAction SilentlyContinue)
        [pscustomobject]@{
            Service = [bool]$svc
            Binary = Test-Path 'C:\Program Files\Patchwright\patchwright-agent.exe'
            Elevation = ($rights.Count -gt 0) -or $admin
            Account = [bool](Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND Name='patchwright-svc'" -ErrorAction SilentlyContinue)
            Config = Test-Path 'C:\ProgramData\Patchwright\agent'
            Process = $procs.Count -gt 0
            Connection = $conn.Count -gt 0
            RunAs = $runAs; Sid = $sid
            Raw = "service=$([bool]$svc) runas=$runAs rights=$($rights -join ',') admin=$admin"
        }
    } @($sid)
}

# Deploys the agent and waits until it is active and connected. Returns the agent.
function Install-LabAgent([string]$vm, [string[]]$transports, [string]$cred, [hashtable]$extra = @{}) {
    $id = Get-ServerId $vm
    if (-not $script:Cred.ContainsKey($cred)) { Update-CredMap }
    $null = Set-PwServer $id @{ transports = @($transports); credential_id = $script:Cred[$cred].id; winrm_insecure = $true }
    if (-not (Get-PwServer -Id $id).os_family) { $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500 }
    $script:LastAgentJob = Install-PwAgent $id -GatewayUrl $Gateway -DownloadUrl $Download @extra | Wait-PwJob -TimeoutSec 1200
    $deadline = (Get-Date).AddMinutes(3)
    do {
        $a = @(Get-PwAgent -ServerId $id | Where-Object { $_.status -eq 'active' }) | Select-Object -First 1
        if ($a -and $a.connected) { return $a }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    throw "no connected agent on $vm"
}

# Central removal through the tunnel only asks the agent to remove itself: the
# job succeeds at once and a detached uninstaller starts 3 s later. So the host
# is polled until $Done says it is in its final state (at most 2 minutes), and
# the last footprint is returned. Without this a check can run before the
# uninstaller, and a redeploy made right after is torn down by it.
function Wait-AgentFootprint([string]$vm, [string]$sid, [scriptblock]$Done) {
    $deadline = (Get-Date).AddMinutes(2)
    do {
        $f = Get-AgentFootprint $vm $sid
        if (& $Done $f) { break }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    $f
}

# The API side after a removal: agent removed/revoked, agent transport gone.
function Assert-AgentRemovedInApi([string]$vm, $agent) {
    $after = Get-PwAgent -Id $agent.id
    $s = Get-PwServer -Id (Get-ServerId $vm)
    Assert-True (@('removed', 'revoked') -contains $after.status) "agent status $($after.status)"
    Assert-True (-not ($s.transports -contains 'agent')) "transports still list agent: $($s.transports -join ',')"
    "agent $($after.status); transports $($s.transports -join ',')"
}

# ===========================================================================
Invoke-Stage 'health' 'Patchwright answers and admin can log in' {
    $null = Test-Step 'GET /healthz is ok' {
        $h = $null
        for ($i = 0; $i -lt 30; $i++) { try { $h = Invoke-RestMethod "$BaseUrl/healthz" -TimeoutSec 5; break } catch { Start-Sleep -Seconds 2 } }
        if (-not $h) {
            # Not answering (e.g. Docker Desktop not started after a restart): bring the lab stack up once.
            Write-Host '  .... Patchwright does not answer; starting the lab stack (Start-LabStack.ps1)'
            $dd = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
            if ((Test-Path $dd) -and -not (Get-Process 'Docker Desktop' -ErrorAction SilentlyContinue)) { Start-Process $dd }
            for ($i = 0; $i -lt 60; $i++) { & docker.exe info *> $null; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep -Seconds 5 }
            try { & (Join-Path $PSScriptRoot 'Start-LabStack.ps1') *> $null } catch { }
            for ($i = 0; $i -lt 60; $i++) { try { $h = Invoke-RestMethod "$BaseUrl/healthz" -TimeoutSec 5; break } catch { Start-Sleep -Seconds 5 } }
        }
        Assert-True ($h -and $h.status -eq 'ok') 'healthz did not answer ok'
        "version $($h.version)"
    }
    $null = Test-Step 'admin logs in' { $s = Connect-Patchwright -BaseUrl $BaseUrl -PasswordFile $AdminPasswordFile; "as $($s.User.username)" }
}
try { $null = Invoke-PwApi GET /auth/me } catch { $null = Connect-Patchwright -BaseUrl $BaseUrl -PasswordFile $AdminPasswordFile }

# ===========================================================================
Invoke-Stage 'setup' 'clean up an earlier run, create the lab credentials' {
    # Order matters: plans before scripts, servers before credentials.
    foreach ($s in (Get-PwItems /schedules)) { $null = Invoke-PwApi DELETE "/schedules/$($s.id)" }
    foreach ($p in (Get-PwItems /deployment-plans) | Where-Object { $_.name -like 'lab-*' }) { $null = Invoke-PwApi DELETE "/deployment-plans/$($p.id)" }
    foreach ($v in (Get-PwItems /validation-scripts) | Where-Object { $_.name -like 'lab-*' }) { $null = Invoke-PwApi DELETE "/validation-scripts/$($v.id)" }
    foreach ($e in (Get-PwItems /reboot-dependencies)) { $b = @{}; foreach ($k in 'before_server_id', 'after_server_id', 'before_group_id', 'after_group_id') { if ($e.PSObject.Properties[$k] -and $e.$k) { $b[$k] = $e.$k } }; try { $null = Invoke-PwApi DELETE /reboot-dependencies $b } catch { } }
    foreach ($i in @((Invoke-PwApi GET /import-sources).items) | Where-Object { $_.name -like 'lab-*' }) { $null = Invoke-PwApi DELETE "/import-sources/$($i.id)" }
    foreach ($a in (Get-PwAgent)) { if ($a.status -eq 'active') { try { $null = Invoke-PwApi POST "/agents/$($a.id)/revoke" } catch { } } }
    foreach ($s in (Get-PwServer) | Where-Object { $_.tags -contains 'lab' -or $_.name -like 'pw-*' }) {
        foreach ($snap in @((Invoke-PwApi GET "/servers/$($s.id)/snapshots").items) | Where-Object { $_.status -eq 'ready' -or $_.status -eq 'reverted' }) {
            try { $null = Remove-PwSnapshot $snap.id -TimeoutSec 600 } catch { Write-Warning "snapshot $($snap.id): $($_.Exception.Message)" }
        }
        try { $null = Invoke-PwApi DELETE "/servers/$($s.id)" } catch { Write-Warning "server $($s.name): $($_.Exception.Message)" }
    }
    foreach ($p in @((Invoke-PwApi GET /snapshot-providers).items) | Where-Object { $_.name -like 'lab-*' }) { try { $null = Invoke-PwApi DELETE "/snapshot-providers/$($p.id)" } catch { Write-Warning $_.Exception.Message } }
    # Before the groups; their assignments go with them, holds go with servers and groups.
    try { Remove-LabLeftovers /baselines 'lab-*' } catch { Write-Warning "baselines: $($_.Exception.Message)" }
    foreach ($g in (Get-PwItems /groups) | Where-Object { $_.name -like 'lab-*' -or $_.name -eq 'hyperv-lab' }) { $null = Invoke-PwApi DELETE "/groups/$($g.id)" }
    foreach ($u in (Get-PwItems /users) | Where-Object { $_.username -like 'lab-*' }) { $null = Invoke-PwApi DELETE "/users/$($u.id)" }
    foreach ($a in (Get-PwItems /artifacts) | Where-Object { $_.name -like 'lab-*' }) { foreach ($v in @($a.versions)) { try { $null = Invoke-PwApi DELETE "/artifacts/$($v.id)" } catch { } } }
    # The Microsoft Update Catalog imports have the catalog's names, not lab-*.
    try { foreach ($i in (Get-PwItems /microsoft-catalog/imports) | Where-Object { $_.artifact_id }) { try { $null = Invoke-PwApi DELETE "/artifacts/$($i.artifact_id)" } catch { } } } catch { }
    # A run that stopped in the gmsa stage leaves a profile that uses lab-gmsa-ad.
    foreach ($g in @((Invoke-PwApi GET /gmsa).items) | Where-Object { $_.name -eq 'pwlabagent' }) {
        if ($g.state -eq 'provisioned') { try { $null = Invoke-PwApi POST "/gmsa/$($g.id)/teardown" @{ force = $true } } catch { Write-Warning "gMSA teardown: $($_.Exception.Message)" } }
        try { $null = Invoke-PwApi DELETE "/gmsa/$($g.id)" } catch { Write-Warning "gMSA profile $($g.name): $($_.Exception.Message)" }
    }
    foreach ($c in (Get-PwItems /credentials) | Where-Object { $_.name -like 'lab-*' }) { try { $null = Invoke-PwApi DELETE "/credentials/$($c.id)" } catch { Write-Warning "credential $($c.name): $($_.Exception.Message)" } }
    Add-Result PASS 'leftovers of earlier runs removed'

    $null = Test-Step 'credential lab-ssh-key (ssh_key, pwremote, sudo)' { (New-PwCredential -Name lab-ssh-key -Kind ssh_key -Username pwremote -PrivateKeyFile $KeyPath -Sudo).kind }
    $null = Test-Step 'credential lab-ssh-win (ssh_key, pwremote, Windows)' { (New-PwCredential -Name lab-ssh-win -Kind ssh_key -Username pwremote -PrivateKeyFile $KeyPath).kind }
    $null = Test-Step 'credential lab-windows (winrm_password, .\pwremote)' { (New-PwCredential -Name lab-windows -Kind winrm_password -Username '.\pwremote' -Password $LabPassword).kind }
    $null = Test-Step "credential lab-kerberos (winrm_kerberos, svc-patchwright@$DomainName)" { (New-PwCredential -Name lab-kerberos -Kind winrm_kerberos -Username "svc-patchwright@$DomainName" -Password $LabPassword).kind }
    $null = Test-Step 'credential lab-ldap (AD bind account svc-ldap-read)' { (New-PwCredential -Name lab-ldap -Kind winrm_password -Username "svc-ldap-read@$DomainName" -Password $LabPassword).kind }
    $null = Test-Step 'a winrm_kerberos user without @domain is rejected' {
        $null = Invoke-PwApi POST /credentials @{ name = 'lab-bad'; kind = 'winrm_kerberos'; username = 'PWLAB\svc-patchwright'; secret = @{ password = 'x' } } -ExpectStatus 400
        $true
    }
    Update-CredMap
}

# ===========================================================================
Invoke-Stage 'import' 'CSV import of the lab VMs' {
    $csv = Join-Path $LabRoot 'patchwright-import.csv'
    $run = $null
    if (-not (Test-Step 'CSV preview' {
        $script:run = Import-PwCsv -Path $csv
        $bad = @($script:run.items | Where-Object { $_.status -eq 'invalid' -or $_.status -eq 'conflict' })
        Assert-True ($bad.Count -eq 0) ("invalid/conflict: " + (($bad | ForEach-Object { "$($_.name): $($_.errors) $($_.reason)" }) -join '; '))
        "$(@($script:run.items).Count) candidates"
    })) { return }
    $null = Test-Step 'CSV apply creates the servers and the hyperv-lab group' {
        $keys = @($script:run.items | ForEach-Object { $_.key })
        $applied = Invoke-PwApi POST /import/csv/apply @{ run_id = $script:run.id; candidates = $keys; options = @{ create_groups = $true; tags = @('imported') } }
        # The apply run reports status and per-state counts (total/new/update/unchanged/conflict/invalid/linked).
        $bad = @($applied.items | Where-Object { $_.status -in 'conflict', 'invalid', 'error' -or $_.error })
        Assert-True ($applied.status -eq 'ok' -and $bad.Count -eq 0) ("status $($applied.status); " + (($bad | ForEach-Object { "$($_.name): $($_.status) $($_.error)" }) -join '; '))
        Assert-True (@(Get-PwItems /groups | Where-Object { $_.name -eq 'hyperv-lab' }).Count -eq 1) 'group hyperv-lab missing'
        "new $($applied.summary.new), updated $($applied.summary.update), unchanged $($applied.summary.unchanged), linked $($applied.summary.linked)"
    }
    $null = Test-Step 'applying the same run again changes nothing' {
        $keys = @($script:run.items | ForEach-Object { $_.key })
        $again = Invoke-PwApi POST /import/csv/apply @{ run_id = $script:run.id; candidates = $keys }
        Assert-True ($again.summary.new -eq 0 -and $again.summary.update -eq 0) "second apply: new $($again.summary.new), update $($again.summary.update)"
        $true
    }
    Update-ServerMap
    # The lab's WinRM listeners use self-signed certificates.
    foreach ($s in $script:Srv.Values | Where-Object { $_.os_family -eq 'windows' -or $_.transports -contains 'winrm' }) {
        $null = Set-PwServer $s.id @{ winrm_insecure = $true }
    }
}

# ===========================================================================
Invoke-Stage 'ssh-linux' 'agentless SSH to Linux (key, sudo -n sh)' {
    Reset-LabVM @('pw-ubuntu', 'pw-rocky')
    $null = Test-ScanVia 'pw-ubuntu' @('ssh') 'lab-ssh-key' 'linux' 'apt' 'ubuntu'
    $null = Test-ScanVia 'pw-rocky' @('ssh') 'lab-ssh-key' 'linux' 'dnf' 'rocky'
    $null = Test-Step 'SSH host key was pinned on first use' {
        $s = Get-PwServer -Id (Get-ServerId 'pw-ubuntu'); Assert-True ($s.host_key_fingerprint -like 'SHA256:*') 'no fingerprint'; $s.host_key_fingerprint
    }
}

# ===========================================================================
Invoke-Stage 'ssh-windows' 'agentless SSH to Windows (OpenSSH, PowerShell)' {
    Reset-LabVM @('pw-win2025')
    $null = Test-ScanVia 'pw-win2025' @('ssh') 'lab-ssh-win' 'windows' 'windows'
}

# ===========================================================================
Invoke-Stage 'winrm-ntlm' 'agentless WinRM HTTPS with a local account (NTLM)' {
    Reset-LabVM @('pw-win2025')
    $null = Test-ScanVia 'pw-win2025' @('winrm') 'lab-windows' 'windows' 'windows'
}

# ===========================================================================
Invoke-Stage 'winrm-kerberos' 'agentless WinRM with a domain account (Kerberos)' {
    if (-not (Get-PwServer -Name 'pw-dc')) { Add-Result SKIP 'Kerberos' 'pw-dc is not in the lab (build with -VM ...,dc)'; return }
    Reset-LabVM @('pw-dc', 'pw-win2025')
    # Kerberos needs the DNS name: the ticket is for HTTP/<fqdn>, and an IP
    # has no SPN. A second server object points at the same VM by name.
    $fqdn = "pw-win2025.$DomainName"
    $k = Get-PwServer -Name 'pw-win2025-kerberos'
    if (-not $k) { $k = New-PwServer -Name 'pw-win2025-kerberos' -Address $fqdn -Transports winrm -CredentialId $script:Cred['lab-kerberos'].id -WinRMInsecure -Tags lab }
    Update-ServerMap
    $null = Test-ScanVia 'pw-win2025-kerberos' @('winrm') 'lab-kerberos' 'windows' 'windows'
    $null = Test-ScanVia 'pw-dc' @('winrm') 'lab-kerberos' 'windows' 'windows'
    $null = Test-Step 'Kerberos to an IP address fails with a hint (no SPN for an IP)' {
        $old = Get-PwServer -Name 'lab-kerberos-by-ip'
        if ($old) { Remove-PwServer -Id $old.id }
        $ipSrv = New-PwServer -Name 'lab-kerberos-by-ip' -Address $Ip['pw-win2025'] -Transports winrm -CredentialId $script:Cred['lab-kerberos'].id -WinRMInsecure -Tags lab
        $j = Start-PwScan $ipSrv.id | Wait-PwJob -AllowFailure -TimeoutSec 300
        Remove-PwServer -Id $ipSrv.id
        Assert-True ($j.status -eq 'failed') "status $($j.status)"
        ($j.error -replace '\s+', ' ').Substring(0, [Math]::Min(120, $j.error.Length))
    }
}

# ===========================================================================
Invoke-Stage 'winrm-https' 'WinRM HTTPS check / configure tool (decision 41, docs/clients/winrm-https.md)' {
    # A) Through Patchwright on a VM that only has WinRM over HTTP: check,
    #    preview, apply, check again, switch the server to HTTPS, scan.
    # B) The downloadable winrm-https.ps1 run by hand on another VM.
    # C) A GPO-owned WinRM setting on the domain member: reported as GPO,
    #    never overwritten.
    $vmA = if (Get-PwServer -Name 'pw-win11') { 'pw-win11' } else { 'pw-win2025' }
    $vmB = if ($vmA -eq 'pw-win11') { 'pw-win2025' } else { $null }
    Reset-LabVM @(@($vmA, $vmB) | Where-Object { $_ })
    $stripHttps = {
        # Take the lab's HTTPS listener away and make sure WinRM over HTTP works.
        Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Remove-Item -Recurse -Force
        Get-NetFirewallRule -Name 'PW-Lab-WinRM-HTTPS*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        if (-not (Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTP' })) { winrm quickconfig -q | Out-Null }
        Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$env:COMPUTERNAME" } | Remove-Item -Force
    }
    $port5986 = {
        param($ip) $c = New-Object System.Net.Sockets.TcpClient; $o = $false
        try { $o = $c.ConnectAsync($ip, 5986).Wait(3000) } catch { }; $c.Close(); $o
    }
    $finding = { param($res, $id) @($res.report.findings | Where-Object { $_.id -eq $id }) | Select-Object -First 1 }

    # ---- A: through Patchwright
    $id = Get-ServerId $vmA
    $null = Test-Step "$vmA`: HTTPS listener removed, only HTTP 5985 left" {
        Invoke-Direct $vmA $stripHttps
        Assert-True (-not (& $port5986 $Ip[$vmA])) '5986 still answers'; $true
    }
    # The check runs over whatever works: SSH here (WinRM HTTPS is gone).
    $null = Set-PwServer $id @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-win'].id; winrm_insecure = $true; winrm_https = $false; port = 0 }
    $null = Test-Step "$vmA`: check reports HTTPS not configured, not ready" {
        $r = Invoke-PwApi GET "/servers/$id/winrm-https"
        $f = & $finding $r 'listener.https'
        Assert-True (-not $r.ready) 'ready although there is no HTTPS listener'
        Assert-True ($f -and $f.status -ne 'ok') "listener.https: $($f.status)"
        "via $($r.transport_used); listener.https=$($f.status): $($f.message)"
    }
    $cfg = @{ port = 5986; create_self_signed = $true; open_firewall = $true; firewall_remote_address = @("$SubnetPrefix.0/24") }
    $null = Test-Step "$vmA`: preview (what_if) lists the changes and changes nothing" {
        $r = Invoke-PwApi POST "/servers/$id/winrm-https/configure" ($cfg + @{ what_if = $true })
        Assert-True (@($r.report.actions).Count -gt 0) 'no planned actions'
        Assert-True (-not (& $port5986 $Ip[$vmA])) '5986 answers after a preview'
        (@($r.report.actions | ForEach-Object { "$($_.action)=$($_.status)" }) -join ' ')
    }
    $null = Test-Step "$vmA`: apply creates the listener, certificate and firewall rule" {
        $r = Invoke-PwApi POST "/servers/$id/winrm-https/configure" $cfg
        $failed = @($r.report.actions | Where-Object { $_.status -eq 'failed' })
        Assert-True ($failed.Count -eq 0) (($failed | ForEach-Object { "$($_.action): $($_.detail)" }) -join '; ')
        Assert-True (& $port5986 $Ip[$vmA]) '5986 does not answer'
        (@($r.report.actions | ForEach-Object { "$($_.action)=$($_.status)" }) -join ' ')
    }
    # The check still runs over SSH with the key. The HTTPS login test uses the
    # server's credential, and an SSH key cannot log on over WinRM: the listener
    # and TLS are fine, the login is refused, and the server is not ready.
    $res = $null
    $null = Test-Step "$vmA`: check again: HTTPS listener ok and TLS works; an SSH-key credential cannot log on, so not ready" {
        $script:res = Invoke-PwApi GET "/servers/$id/winrm-https?port=5986"
        $r = $script:res
        Assert-True ((& $finding $r 'listener.https').status -eq 'ok') "listener.https: $((& $finding $r 'listener.https').message)"
        Assert-True ($r.tls.reachable) "TLS probe: $($r.tls.error)"
        Assert-True (-not $r.login.ok -and $r.login.error -match 'cannot be used for winrm') "login: ok $($r.login.ok), $($r.login.error)"
        Assert-True (-not $r.ready) 'ready with an SSH-key credential'
        "cert $($r.tls.subject), names $(@($r.tls.dns_names) -join ',') $(@($r.tls.ip_addresses) -join ','); name_match $($r.tls.name_match), trusted $($r.tls.trusted) (self-signed: expected false)"
    }
    $null = Test-Step "$vmA`: with a WinRM password credential the HTTPS login works and the server is ready" {
        $null = Set-PwServer $id @{ transports = @('winrm'); winrm_https = $true; winrm_insecure = $true; credential_id = $script:Cred['lab-windows'].id; port = 0 }
        $r = Invoke-PwApi GET "/servers/$id/winrm-https?port=5986"
        Assert-True ($r.login.ok) "login: $($r.login.error)"
        Assert-True $r.ready ('not ready: ' + (@($r.advice | ForEach-Object { $_.message }) -join ' | '))
        "via $($r.transport_used), ready"
    }    $null = Test-Step "$vmA`: switch to HTTPS (as the UI does) and scan over WinRM HTTPS only" {
        $null = Set-PwServer $id @{ winrm_https = $true; transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id; port = 0 }
        Invoke-Direct $vmA { Stop-Service sshd -ErrorAction SilentlyContinue }   # proves the scan did not use SSH
        $j = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500
        $s = Get-PwServer -Id $id
        Assert-True ($s.winrm_https -and $s.last_scan_status -eq 'ok') "winrm_https $($s.winrm_https), scan $($s.last_scan_status)"
        "job $($j.id)"
    }

    # ---- B: the downloadable script by hand
    if ($vmB) {
        $null = Test-Step "$vmB`: GET /winrm-https/script downloads the tool" {
            $script:toolText = Invoke-PwApi GET /winrm-https/script -Raw
            Assert-True ($script:toolText -match 'Mode') 'not the script'; "$($script:toolText.Length) bytes"
        }
        $null = Test-Step "$vmB`: by hand: -Mode Configure -CreateSelfSigned -OpenFirewall, then a check says ok" {
            $r = Invoke-Direct $vmB {
                param($text, $net, $strip)
                & ([scriptblock]::Create($strip))
                $f = 'C:\Lab\winrm-https.ps1'; [IO.File]::WriteAllText($f, $text)
                $null = & powershell -NoProfile -ExecutionPolicy Bypass -File $f -Mode Configure -CreateSelfSigned -OpenFirewall -FirewallRemoteAddress $net -Json
                (& powershell -NoProfile -ExecutionPolicy Bypass -File $f -Json) -join "`n"
            } @($script:toolText, "$SubnetPrefix.0/24", $stripHttps.ToString())
            $j = $r | ConvertFrom-Json
            $h = @($j.findings | Where-Object { $_.id -eq 'listener.https' })[0]
            Assert-True ($h.status -eq 'ok') "listener.https $($h.status): $($h.message)"
            Assert-True (& $port5986 $Ip[$vmB]) '5986 does not answer'
            "summary: $($j.summary | ConvertTo-Json -Compress)"
        }
        $null = Test-Step "$vmB`: Patchwright's own check agrees (TLS probe + HTTPS login)" {
            $vid = Get-ServerId $vmB
            $null = Set-PwServer $vid @{ transports = @('winrm'); winrm_https = $true; winrm_insecure = $true; credential_id = $script:Cred['lab-windows'].id; port = 0 }
            $r = Invoke-PwApi GET "/servers/$vid/winrm-https"
            Assert-True ($r.tls.reachable -and $r.login.ok) "tls $($r.tls.error) login $($r.login.error)"; "ready $($r.ready)"
        }
    }

    # ---- C: a setting Group Policy owns
    if (-not (Get-PwServer -Name 'pw-dc')) { Add-Result SKIP 'GPO-owned WinRM setting' 'pw-dc is not in the lab'; return }
    $gpo = 'Patchwright Lab WinRM test'
    $vid = Get-ServerId 'pw-win2025'
    try {
        $null = Test-Step 'pw-dc: GPO linked to the domain sets WinRM Service AllowBasic = 1; pw-win2025 gpupdate' {
            Invoke-Direct 'pw-dc' {
                param($name, $dn)
                if (-not (Get-GPO -Name $name -ErrorAction SilentlyContinue)) { $null = New-GPO -Name $name }
                $null = Set-GPRegistryValue -Name $name -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' -ValueName AllowBasic -Type DWord -Value 1
                $null = New-GPLink -Name $name -Target $dn -ErrorAction SilentlyContinue
            } @($gpo, ('DC=' + ($DomainName -replace '\.', ',DC=')))
            $v = Invoke-Direct 'pw-win2025' { gpupdate /target:computer /force | Out-Null; (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' -ErrorAction SilentlyContinue).AllowBasic }
            Assert-True ($v -eq 1) "policy value on pw-win2025: '$v'"; $true
        }
        $null = Test-Step 'pw-win2025: check reports auth.basic as set by Group Policy' {
            $r = Invoke-PwApi GET "/servers/$vid/winrm-https"
            $f = & $finding $r 'auth.basic'
            Assert-True ($f -and $f.source -match '(?i)gpo') "auth.basic: status $($f.status), source '$($f.source)'"
            "auth.basic $($f.status), source $($f.source)"
        }
        $null = Test-Step 'pw-win2025: configure with harden_auth leaves it alone and says blocked' {
            $r = Invoke-PwApi POST "/servers/$vid/winrm-https/configure" @{ port = 5986; harden_auth = $true }
            $b = @($r.report.actions | Where-Object { $_.status -eq 'blocked' -and $_.action -match 'basic' })
            Assert-True ($b.Count -gt 0) ('no blocked action for Basic: ' + (@($r.report.actions | ForEach-Object { "$($_.action)=$($_.status)" }) -join ' '))
            $v = Invoke-Direct 'pw-win2025' { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service').AllowBasic }
            Assert-True ($v -eq 1) "policy value changed to '$v'"
            $b[0].detail
        }
    } finally {
        try {
            Invoke-Direct 'pw-dc' { param($name) Remove-GPO -Name $name -ErrorAction SilentlyContinue } @($gpo)
            Invoke-Direct 'pw-win2025' { gpupdate /target:computer /force | Out-Null }
        } catch { Write-Warning "GPO cleanup: $($_.Exception.Message)" }
    }
}

# ===========================================================================
Invoke-Stage 'rpc' 'RPC over SMB (TCP 445) with WinRM switched off' {
    # docs/clients/windows-server.md "Agentless alternative: RPC over SMB" and
    # decision 38: SMB 3 on 445, a temporary PatchwrightRPC-* service per
    # connection, files in ADMIN$ (C:\Windows\Temp\patchwright-rpc-*).
    $id = Get-ServerId 'pw-win2025'
    $before = Get-PwServer -Id $id
    $ok = $true
    try { $null = Set-PwServer $id @{ transports = @('rpc') } } catch { $ok = $false }
    if (-not $ok) { Add-Result SKIP 'scan over rpc' 'RPC transport not available yet (the server refuses transport "rpc")'; return }
    $null = Set-PwServer $id @{ transports = @($before.transports) }

    Reset-LabVM @('pw-win2025')
    $cred = New-Object System.Management.Automation.PSCredential('pw-win2025\Administrator', (ConvertTo-SecureString $LabPassword -AsPlainText -Force))
    $inVM = { param([scriptblock]$b, $a) Invoke-Command -VMName pw-win2025 -Credential $cred -ScriptBlock $b -ArgumentList $a -ErrorAction Stop }
    # Defender detections and SCM events before the RPC runs, to compare after.
    $mark = & $inVM { [pscustomobject]@{ Threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue).Count; Since = Get-Date } }

    # The point of RPC is reaching Windows where WinRM is off or blocked.
    $null = Test-Step 'pw-win2025: WinRM stopped and disabled, SMB 445 answers' {
        & $inVM { Stop-Service WinRM -Force; Set-Service WinRM -StartupType Disabled }
        $p5986 = $false; $p445 = $false
        $c = New-Object System.Net.Sockets.TcpClient; try { $p5986 = $c.ConnectAsync($Ip['pw-win2025'], 5986).Wait(3000) } catch { }; $c.Close()
        $c = New-Object System.Net.Sockets.TcpClient; try { $p445 = $c.ConnectAsync($Ip['pw-win2025'], 445).Wait(3000) } catch { }; $c.Close()
        Assert-True (-not $p5986) 'port 5986 still answers'
        Assert-True $p445 'port 445 does not answer'; $true
    }

    # Three ways to log on over SMB: local account (NTLM), domain account
    # (NTLM), domain account (Kerberos, SPN cifs/<fqdn>, so the FQDN address).
    $null = Test-ScanVia 'pw-win2025' @('rpc') 'lab-windows' 'windows' 'windows'
    if (Get-PwServer -Name 'pw-dc') {
        if (-not $script:Cred.ContainsKey('lab-domain-ntlm')) {
            $null = New-PwCredential -Name lab-domain-ntlm -Kind winrm_password -Username 'PWLAB\svc-patchwright' -Password $LabPassword
            Update-CredMap
        }
        $null = Test-ScanVia 'pw-win2025' @('rpc') 'lab-domain-ntlm' 'windows' 'windows'
        if (-not (Get-PwServer -Name 'pw-win2025-kerberos')) {
            $null = New-PwServer -Name 'pw-win2025-kerberos' -Address "pw-win2025.$DomainName" -Transports rpc -CredentialId $script:Cred['lab-kerberos'].id -WinRMInsecure -Tags lab
            Update-ServerMap
        }
        $null = Test-ScanVia 'pw-win2025-kerberos' @('rpc') 'lab-kerberos' 'windows' 'windows'
    } else {
        Add-Result SKIP 'rpc with domain accounts (NTLM, Kerberos)' 'pw-dc is not in the lab'
    }

    # Fallback: winrm first, rpc second. WinRM is off, so the scan must still work.
    $null = Test-ScanVia 'pw-win2025' @('winrm', 'rpc') 'lab-windows' 'windows' 'windows'

    $null = Set-PwServer $id @{ transports = @('rpc'); credential_id = $script:Cred['lab-windows'].id }
    $null = Test-Step 'artifact deploy over rpc runs a script as SYSTEM' {
        $tmp = Join-Path $env:TEMP 'pwlab-artifacts'; New-Item -ItemType Directory -Force $tmp | Out-Null
        $ver = 'rpc.' + (Get-Date -Format 'yyyyMMddHHmmss')
        $ps = Join-Path $tmp 'lab-rpc.ps1'
        [IO.File]::WriteAllText($ps, "Set-Content -Path C:\Lab\pw-rpc.txt -Value ('$ver ' + [Security.Principal.WindowsIdentity]::GetCurrent().Name)`r`n")
        $a = Send-PwArtifact -Name lab-rpc-windows -Version $ver -OSFamily windows -File $ps -InstallCommand 'powershell -NoProfile -ExecutionPolicy Bypass -File {file}'
        $null = Install-PwArtifact $id -ArtifactId $a.id | Wait-PwJob -TimeoutSec 600
        $t = & $inVM { Get-Content C:\Lab\pw-rpc.txt }
        Assert-True ($t -match [regex]::Escape($ver)) "file says: $t"; "file says: $t"
    }
    if ($IncludeWindowsUpdates) {
        $null = Test-Step 'install security updates over rpc' { $j = Install-PwUpdates $id -SecurityOnly | Wait-PwJob -TimeoutSec 7200; "job $($j.id)" }
    } else {
        Add-Result SKIP 'install over rpc' 'slow; add -IncludeWindowsUpdates'
    }

    $null = Test-Step 'cancel a running rpc job: process killed, temp files removed' {
        $j = Start-PwScan $id
        $deadline = (Get-Date).AddSeconds(120)
        do { Start-Sleep -Seconds 3; $s = (Invoke-PwApi GET "/jobs/$($j.id)").status } while ($s -eq 'queued' -and (Get-Date) -lt $deadline)
        Start-Sleep -Seconds 8   # let the remote PowerShell start
        $null = Invoke-PwApi POST "/jobs/$($j.id)/cancel" -ExpectStatus 200, 202, 409
        $r = Wait-PwJob $j.id -AllowFailure -TimeoutSec 300
        if ($r.status -eq 'succeeded') { return 'the scan finished before the cancel arrived; nothing to check' }
        Start-Sleep -Seconds 20
        $left = & $inVM {
            [pscustomobject]@{
                Procs = @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*patchwright-rpc*' }).Count
                Files = @(Get-ChildItem C:\Windows\Temp -Filter 'patchwright-rpc-*' -ErrorAction SilentlyContinue).Count
            }
        }
        Assert-True ($r.status -eq 'cancelled') "job status $($r.status)"
        Assert-True ($left.Procs -eq 0) "$($left.Procs) process(es) still running"
        Assert-True ($left.Files -eq 0) "$($left.Files) patchwright-rpc-* file(s) left in C:\Windows\Temp"
        $true
    }

    $null = Test-Step 'agent deployed over rpc connects, then is removed' {
        $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1200
        $null = Install-PwAgent $id -GatewayUrl $Gateway -DownloadUrl $Download | Wait-PwJob -TimeoutSec 1200
        $a = @(Get-PwAgent -ServerId $id | Where-Object { $_.status -eq 'active' }) | Select-Object -First 1
        Assert-True ($a -and $a.connected) 'no connected agent'
        $r = Remove-PwAgent $a.id -Purge
        if ($r.PSObject.Properties['kind']) { $null = Wait-PwJob $r.id -TimeoutSec 900 }
        "agent $($a.id) $($a.version)"
    }

    $null = Test-Step 'no PatchwrightRPC-* service is left behind' {
        Start-Sleep -Seconds 10
        $svc = & $inVM { @(Get-Service -Name 'PatchwrightRPC-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) }
        Assert-True (@($svc).Count -eq 0) ("left: " + (@($svc) -join ', ')); $true
    }
    # Facts the RPC work could not check without real Windows (decision 38).
    $null = Test-Step 'System log during the rpc runs (7045 install, 7000/7009 start, 1053 timeouts)' {
        $since = $mark.Since
        $ev = & $inVM {
            param($t)
            $e = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7045, 7000, 7009; StartTime = $t } -ErrorAction SilentlyContinue)
            [pscustomobject]@{
                Installed = @($e | Where-Object { $_.Id -eq 7045 -and $_.Message -like '*PatchwrightRPC*' }).Count
                StartFail = @($e | Where-Object { $_.Id -eq 7000 }).Count
                Timeout30 = @($e | Where-Object { $_.Id -eq 7009 }).Count
                Err1053 = @($e | Where-Object { $_.Message -like '*1053*' }).Count
            }
        } $since
        "7045=$($ev.Installed) 7000=$($ev.StartFail) 7009(30 s timeout)=$($ev.Timeout30) mentions 1053=$($ev.Err1053)"
    }
    $null = Test-Step 'Microsoft Defender raised no detections during the rpc runs' {
        $now = & $inVM { @(Get-MpThreatDetection -ErrorAction SilentlyContinue) | ForEach-Object { "$($_.ThreatID) $($_.Resources -join ',')" } }
        $n = @($now).Count
        Assert-True ($n -le $mark.Threats) ("new detections: " + (@($now) -join '; ')); "$n detections in total (before: $($mark.Threats))"
    }
    $null = Set-PwServer $id @{ transports = @($before.transports); credential_id = $before.credential_id }
}

# ===========================================================================
Invoke-Stage 'agent' 'agent deployed centrally with local accounts only, used, then removed' {
    # No domain account anywhere in this stage: pw-win11 is in a workgroup, and
    # pw-win2025 (a domain member) is reached with its LOCAL .\pwremote
    # account. Install creates its own local service account (patchwright-svc).
    $vms = @('pw-ubuntu', 'pw-rocky', 'pw-win2025')
    if (Get-PwServer -Name 'pw-win11') { $vms += 'pw-win11' } else { Add-Result SKIP 'workgroup Windows 11 (pw-win11)' 'not in the lab' }
    Reset-LabVM $vms
    $plan = @(
        @{ Name = 'pw-ubuntu'; T = @('ssh'); C = 'lab-ssh-key'; F = 'linux'; D = 'apt' },
        @{ Name = 'pw-rocky'; T = @('ssh'); C = 'lab-ssh-key'; F = 'linux'; D = 'dnf' },
        @{ Name = 'pw-win2025'; T = @('winrm'); C = 'lab-windows'; F = 'windows'; D = 'windows' },
        @{ Name = 'pw-win11'; T = @('winrm'); C = 'lab-windows'; F = 'windows'; D = 'windows' },
        @{ Name = 'pw-win11'; T = @('ssh'); C = 'lab-ssh-win'; F = 'windows'; D = 'windows' },
        @{ Name = 'pw-win11'; T = @('rpc'); C = 'lab-windows'; F = 'windows'; D = 'windows' }
    ) | Where-Object { $vms -contains $_.Name }
    # The web server's certificate is self-signed, so the VMs do not trust it:
    # the agent download works only through the pin Patchwright hands out.
    $null = Test-Step 'pw-ubuntu: agent download needs the pinned certificate (none fails, wrong pin fails, pin works)' {
        $cmd = (Invoke-PwApi GET '/agents/install-command?os=linux').command
        Assert-True ($cmd -match "--pinnedpubkey '(sha256//[A-Za-z0-9+/=]+)'") "no pin in the install command: $cmd"
        $pin = $Matches[1]; $url = "$Download/agent/v1/download/linux/amd64"
        $r = Invoke-LabSsh $Ip['pw-ubuntu'] 'labadmin' "curl -fsS -o /dev/null '$url'; echo rc=`$?"
        Assert-True ($r.Text -match 'rc=60') "without the pin: $($r.Text)"
        $r = Invoke-LabSsh $Ip['pw-ubuntu'] 'labadmin' "curl -fsS -k --pinnedpubkey 'sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' -o /dev/null '$url'; echo rc=`$?"
        Assert-True ($r.Text -match 'rc=90') "with a wrong pin: $($r.Text)"
        $r = Invoke-LabSsh $Ip['pw-ubuntu'] 'labadmin' "curl -fsS -k --pinnedpubkey '$pin' -o /tmp/pw-pin-test '$url' && stat -c %s /tmp/pw-pin-test; rm -f /tmp/pw-pin-test; echo rc=`$?"
        Assert-True ($r.Text -match '(?m)^(\d{7,})\s*$') "with the pin: $($r.Text)"
        "pin $pin; $($Matches[1]) bytes with it; curl exit 60 without it, 90 with a wrong one"
    }
    $null = Test-Step 'pw-win2025: agent download needs the pinned certificate (none fails, wrong pin fails, pin works)' {
        $cmd = (Invoke-PwApi GET '/agents/install-command?os=windows').command
        Assert-True ($cmd -match "\[PwPin\]::Pin = '([0-9a-f]{64})'") "no pin in the install command: $cmd"
        $hash = $Matches[1]; $snippet = $cmd.Substring(0, $cmd.IndexOf('$f = '))
        $url = "$Download/agent/v1/download/windows/amd64"
        $try = {
            param($snippet, $url)
            if ($snippet) { Invoke-Expression $snippet }
            $f = Join-Path $env:TEMP 'pw-pin-test.exe'
            try { Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $f -TimeoutSec 60; $n = (Get-Item $f).Length; Remove-Item $f; "ok $n" }
            catch { "error: $($_.Exception.Message)" }
        }
        $none = Invoke-Direct 'pw-win2025' $try @('', $url)
        Assert-True ($none -match '^error') "without the pin: $none"
        $wrong = Invoke-Direct 'pw-win2025' $try @($snippet.Replace($hash, ('0' * 64)), $url)
        Assert-True ($wrong -match '^error') "with a wrong pin: $wrong"
        $ok = Invoke-Direct 'pw-win2025' $try @($snippet, $url)
        Assert-True ($ok -match '^ok \d{7,}') "with the pin: $ok"
        "certificate SHA-256 $hash; $ok with it; refused without it and with a wrong one"
    }
    foreach ($p in $plan) {
        $id = Get-ServerId $p.Name
        $label = "$($p.Name) via $($p.T -join '+')"
        $agent = $null
        if (-not (Test-Step "$label`: deploy_agent installs, enrolls and connects (credential $($p.C))" {
            $script:agent = Install-LabAgent $p.Name $p.T $p.C
            "agent $($script:agent.id), $($script:agent.os)/$($script:agent.arch) $($script:agent.version)"
        })) { continue }
        $agent = $script:agent
        $null = Test-Step "$label`: transports now start with agent" {
            $s = Get-PwServer -Id $id; Assert-True ($s.transports[0] -eq 'agent') "transports $($s.transports -join ',')"; ($s.transports -join ',')
        }
        $null = Test-Step "$label`: on the host, the service runs as the account install created" {
            $f = Get-AgentFootprint $p.Name
            if ($p.F -eq 'linux') {
                $r = Invoke-LabSsh $Ip[$p.Name] 'labadmin' 'ps -o user= -C patchwright-agent | sort -u'
                Assert-True ($r.Text -match 'patchwright') "ps says: $($r.Text)"; return "process user $($r.Text)"
            }
            Assert-True ($f.RunAs -match '^(\.|[^\\]+)\\patchwright-svc$') "service runs as '$($f.RunAs)'"
            Assert-True $f.Account 'local account patchwright-svc missing'
            Assert-True $f.Elevation 'no logon rights / Administrators entry for the account'
            $f.Raw
        }
        # Agent only from here: proves each job really went through the tunnel.
        $null = Set-PwServer $id @{ transports = @('agent') }
        $null = Test-Step "$label`: scan through the agent only" {
            $j = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500
            $s = Get-PwServer -Id $id
            Assert-True ($s.os_family -eq $p.F -and $s.driver -eq $p.D) "os_family $($s.os_family), driver $($s.driver)"
            "job $($j.id)"
        }
        if ($p.T[0] -eq 'winrm' -or $p.F -eq 'linux') {
            # Once per VM (the other pw-win11 passes only check deploy + removal).
            $null = Test-Step "$label`: install through the agent" {
                if ($p.F -eq 'linux') { $j = Install-PwUpdates $id -SecurityOnly | Wait-PwJob -TimeoutSec 3600; return "updates job $($j.id)" }
                $tmp = Join-Path $env:TEMP 'pwlab-artifacts'; New-Item -ItemType Directory -Force $tmp | Out-Null
                $ver = 'agent.' + (Get-Date -Format 'yyyyMMddHHmmss')
                $ps = Join-Path $tmp 'lab-agent.ps1'
                [IO.File]::WriteAllText($ps, "Set-Content -Path C:\Lab\pw-agent.txt -Value '$ver'`r`n")
                $a = Send-PwArtifact -Name lab-agent-windows -Version $ver -OSFamily windows -File $ps -InstallCommand 'powershell -NoProfile -ExecutionPolicy Bypass -File {file}'
                $null = Install-PwArtifact $id -ArtifactId $a.id | Wait-PwJob -TimeoutSec 900
                $t = Invoke-Direct $p.Name { Get-Content C:\Lab\pw-agent.txt }
                Assert-True ($t -eq $ver) "file says '$t'"
                if ($IncludeWindowsUpdates) { $null = Install-PwUpdates $id -SecurityOnly | Wait-PwJob -TimeoutSec 7200 }
                "artifact $ver installed"
            }
            $null = Test-Step "$label`: reboot through the agent; the agent reconnects" {
                $j = Restart-PwServer $id | Wait-PwJob -TimeoutSec 1800
                $deadline = (Get-Date).AddMinutes(10)
                do { Start-Sleep -Seconds 10; $a = Get-PwAgent -Id $agent.id } while (-not $a.connected -and (Get-Date) -lt $deadline)
                Assert-True $a.connected 'agent did not reconnect after the reboot'
                "job $($j.id)"
            }
        }
        $null = Set-PwServer $id @{ transports = @('agent') + $p.T }
        $sid = (Get-AgentFootprint $p.Name).Sid
        $null = Test-Step "$label`: remote removal (graceful, purge) drops the agent in the API" {
            $r = Remove-PwAgent $agent.id -Purge
            if ($r.PSObject.Properties['kind']) { $null = Wait-PwJob $r.id -TimeoutSec 900 }
            Assert-AgentRemovedInApi $p.Name $agent
        }
        $null = Test-Step "$label`: connecting directly, nothing of the agent is left" {
            # The agent uninstalls itself a few seconds after the API drops it.
            $deadline = (Get-Date).AddMinutes(2)
            do {
                $f = Get-AgentFootprint $p.Name $sid
                $left = $f.Service -or $f.Binary -or $f.Elevation -or $f.Account -or $f.Config -or $f.Process -or $f.Connection
                if ($left) { Start-Sleep -Seconds 10 }
            } while ($left -and (Get-Date) -lt $deadline)
            Assert-True (-not ($f.Service -or $f.Binary -or $f.Elevation -or $f.Account -or $f.Config -or $f.Process -or $f.Connection)) "left: $($f.Raw)"
            'service, binary, rights, account, config, process, connection: all gone'
        }
    }
}

# ===========================================================================
Invoke-Stage 'agent-removal' 'remote agent removal in every mode, checked on the host' {
    # docs/agent.md "Removing the agent". Every case deploys a fresh agent,
    # removes it remotely, then connects WITHOUT the agent (ssh.exe as
    # labadmin, PowerShell Direct) and checks what is left.
    $vms = @('pw-ubuntu', 'pw-rocky', 'pw-win2025')
    if (Get-PwServer -Name 'pw-win11') { $vms += 'pw-win11' }
    Reset-LabVM $vms
    $cases = @(
        @{ Case = 'graceful'; Mode = 'graceful'; Purge = $false; Keep = $false; Offline = $false },
        @{ Case = 'graceful, purge, keep_account'; Mode = 'graceful'; Purge = $true; Keep = $true; Offline = $false },
        @{ Case = 'agent offline (server falls back to SSH/WinRM/RPC), purge'; Mode = 'graceful'; Purge = $true; Keep = $false; Offline = $true },
        @{ Case = 'force (revoke only), then uninstall by hand'; Mode = 'force'; Purge = $true; Keep = $false; Offline = $false }
    )
    foreach ($vm in $vms) {
        $linux = Test-IsLinuxVM $vm
        # Windows: vary the deploy transport so the offline fallback also
        # runs over SSH and RPC, not only WinRM.
        $how = if ($linux) { @(, @('ssh', 'lab-ssh-key')) * 4 } else {
            @(@('winrm', 'lab-windows'), @('ssh', 'lab-ssh-win'), @('rpc', 'lab-windows'), @('winrm', 'lab-windows'))
        }
        for ($i = 0; $i -lt $cases.Count; $i++) {
            $c = $cases[$i]; $t = $how[$i][0]; $cred = $how[$i][1]
            $label = "$vm, $($c.Case) [deployed via $t]"
            $agent = $null
            if (-not (Test-Step "$label`: agent deployed and connected" { $script:agent = Install-LabAgent $vm @($t) $cred; "agent $($script:agent.id)" })) { continue }
            $agent = $script:agent
            $sid = (Get-AgentFootprint $vm).Sid
            if ($c.Offline) {
                $null = Test-Step "$label`: agent service stopped on the host" {
                    if ($linux) { $r = Invoke-LabSsh $Ip[$vm] 'pwremote' "sudo -n sh -c 'systemctl stop patchwright-agent'"; Assert-True ($r.Code -eq 0) $r.Text }
                    else { Invoke-Direct $vm { Stop-Service PatchwrightAgent -Force } }
                    $deadline = (Get-Date).AddMinutes(2)
                    do { Start-Sleep -Seconds 5; $a = Get-PwAgent -Id $agent.id } while ($a.connected -and (Get-Date) -lt $deadline)
                    Assert-True (-not $a.connected) 'API still shows the agent connected'; $true
                }
            }
            $null = Test-Step "$label`: POST /agents/{id}/remove succeeds" {
                $r = Remove-PwAgent $agent.id -Mode $c.Mode -Purge:$c.Purge -KeepAccount:$c.Keep
                if ($r.PSObject.Properties['kind']) { $j = Wait-PwJob $r.id -TimeoutSec 900; return "job $($j.id) $($j.status)" }
                'no job (revoke only)'
            }
            $null = Test-Step "$label`: API shows it removed/revoked, no agent transport" { Assert-AgentRemovedInApi $vm $agent }
            if ($c.Mode -eq 'force') {
                $null = Test-Step "$label`: force left the host untouched (as documented)" {
                    $f = Get-AgentFootprint $vm $sid; Assert-True ($f.Binary -and $f.Service) "expected the agent still installed: $($f.Raw)"; $f.Raw
                }
                $null = Test-Step "$label`: a revoked agent stops connecting" {
                    Start-Sleep -Seconds 30
                    $a = Get-PwAgent -Id $agent.id; Assert-True (-not $a.connected) 'revoked agent still connected'; $true
                }
                $null = Test-Step "$label`: 'patchwright-agent uninstall --purge' on the host cleans up" {
                    if ($linux) { $r = Invoke-LabSsh $Ip[$vm] 'pwremote' "sudo -n sh -c '/usr/local/bin/patchwright-agent uninstall --purge'"; Assert-True ($r.Code -eq 0) $r.Text }
                    else { Invoke-Direct $vm { & 'C:\Program Files\Patchwright\patchwright-agent.exe' uninstall --purge; if ($LASTEXITCODE) { throw "exit $LASTEXITCODE" } } }
                    $true
                }
            }
            $null = Test-Step "$label`: connecting directly, the host is clean" {
                $f = Wait-AgentFootprint $vm $sid {
                    param($x)
                    -not ($x.Service -or $x.Binary -or $x.Elevation -or $x.Process -or $x.Connection) -and $x.Account -eq $c.Keep -and $x.Config -eq (-not $c.Purge)
                }
                $left = @()
                foreach ($k in 'Service', 'Binary', 'Elevation', 'Process', 'Connection') { if ($f.$k) { $left += $k } }
                if ($c.Keep) { if (-not $f.Account) { $left += 'account DELETED although keep_account' } } elseif ($f.Account) { $left += 'Account' }
                if ($c.Purge) { if ($f.Config) { $left += 'Config (purge)' } } elseif (-not $f.Config) { $left += 'config DELETED without purge' }
                Assert-True ($left.Count -eq 0) ("wrong: $($left -join ', ') [$($f.Raw)]")
                "account $(if ($f.Account) { 'kept' } else { 'deleted' }), config $(if ($f.Config) { 'kept' } else { 'purged' })"
            }
            # Leave the next case a clean host: drop a kept account / config.
            if ($c.Keep -or -not $c.Purge) {
                if ($linux) { $null = Invoke-LabSsh $Ip[$vm] 'pwremote' "sudo -n sh -c 'userdel -r patchwright 2>/dev/null; groupdel patchwright 2>/dev/null; rm -rf /etc/patchwright-agent /var/lib/patchwright-agent'" }
                else { Invoke-Direct $vm { Remove-LocalUser -Name patchwright-svc -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force 'C:\ProgramData\Patchwright' -ErrorAction SilentlyContinue } }
            }
        }
    }
}

# ===========================================================================
Invoke-Stage 'gmsa' 'Patchwright creates a gMSA in AD and runs the Windows agent as it' {
    # docs/gmsa.md. The lab build delegated OU=Patchwright gMSA and
    # OU=Patchwright Hosts to PWLAB\svc-pw-gmsa and created a KDS root key.
    if (-not (Get-PwServer -Name 'pw-dc')) { Add-Result SKIP 'gMSA' 'pw-dc is not in the lab'; return }
    Reset-LabVM @('pw-dc', 'pw-win2025')
    $dn = 'DC=' + ($DomainName -replace '\.', ',DC=')
    foreach ($g in @((Invoke-PwApi GET /gmsa).items) | Where-Object { $_.name -eq 'pwlabagent' }) {
        try { $null = Invoke-PwApi POST "/gmsa/$($g.id)/teardown" @{ force = $true } } catch { }
        try { $null = Invoke-PwApi DELETE "/gmsa/$($g.id)" } catch { }
    }
    $credId = (New-PwCredential -Name lab-gmsa-ad -Kind winrm_password -Username "PWLAB\svc-pw-gmsa" -Password $LabPassword).id
    $gprof = $null
    if (-not (Test-Step 'gMSA profile created (nothing in AD yet)' {
        $script:gprof = Invoke-PwApi POST /gmsa @{
            name = 'pwlabagent'; credential_id = $credId
            ldap = @{ url = "ldaps://pw-dc.$DomainName"; insecure = $true }
            account_ou = "OU=Patchwright gMSA,$dn"; group_ou = "OU=Patchwright Hosts,$dn"
            description = 'Patchwright lab test'
        }
        "profile $($script:gprof.id), state $($script:gprof.state)"
    })) { return }
    $gid = $script:gprof.id
    $null = Test-Step 'check: preflight passes (domain, DC level, schema, KDS key, delegation)' {
        $r = Invoke-PwApi POST "/gmsa/$gid/check"
        # The answer is the profile; the report is its last_check.
        $r = $r.last_check
        Assert-True ($r -and @($r.checks).Count -gt 0) 'the report has no checks'
        $bad = @($r.checks | Where-Object { $_.status -eq 'fail' })
        Assert-True ($bad.Count -eq 0) (($bad | ForEach-Object { "$($_.name): $($_.detail)" }) -join '; ')
        ($r.checks | ForEach-Object { "$($_.name)=$($_.status)" }) -join ' '
    }
    if (-not (Test-Step 'provision creates the gMSA and the hosts group in AD' {
        $p = Invoke-PwApi POST "/gmsa/$gid/provision"
        Assert-True ($p.created_account -and $p.created_group) "created_account $($p.created_account), created_group $($p.created_group)"
        "$($p.domain)\pwlabagent`$ state $($p.state)"
    })) { return }
    $null = Test-Step 'on pw-dc: gMSA exists, only the hosts group may read its password' {
        $r = Invoke-Direct 'pw-dc' {
            $a = Get-ADServiceAccount pwlabagent -Properties PrincipalsAllowedToRetrieveManagedPassword, DNSHostName
            [pscustomobject]@{ Allowed = @($a.PrincipalsAllowedToRetrieveManagedPassword); Dns = $a.DNSHostName; Group = [bool](Get-ADGroup -Filter "Name -eq 'pwlabagent-hosts'") }
        }
        Assert-True $r.Group 'group pwlabagent-hosts missing'
        Assert-True (@($r.Allowed).Count -eq 1 -and $r.Allowed[0] -like 'CN=pwlabagent-hosts,*') "allowed: $($r.Allowed -join '; ')"
        "dns $($r.Dns); allowed $($r.Allowed[0])"
    }
    $null = Test-Step 'a domain controller is refused as a gMSA host' {
        $null = Invoke-PwApi POST "/gmsa/$gid/hosts" @{ server_id = (Get-ServerId 'pw-dc') } -ExpectStatus 400, 409, 422; $true
    }
    $id = Get-ServerId 'pw-win2025'
    $agent = $null
    if (-not (Test-Step 'deploy the agent on pw-win2025 with gmsa_id (local .\pwremote over WinRM)' {
        $script:agent = Install-LabAgent 'pw-win2025' @('winrm') 'lab-windows' @{ GmsaId = $gid }
        "agent $($script:agent.id)"
    })) { return }
    $agent = $script:agent
    $null = Test-Step 'on pw-dc: pw-win2025 was added to pwlabagent-hosts' {
        $m = Invoke-Direct 'pw-dc' { @(Get-ADGroupMember pwlabagent-hosts | ForEach-Object { $_.SamAccountName }) }
        Assert-True (@($m) -contains 'PW-WIN2025$') "members: $($m -join ', ')"; ($m -join ', ')
    }
    $null = Test-Step 'on pw-win2025: Test-ADServiceAccount pwlabagent is True' {
        $ok = Invoke-Direct 'pw-win2025' { Test-ADServiceAccount pwlabagent }
        Assert-True $ok 'Test-ADServiceAccount returned False'; $true
    }
    $sid = $null
    $null = Test-Step 'on pw-win2025: the service runs as PWLAB\pwlabagent$, no local account was created' {
        $f = Get-AgentFootprint 'pw-win2025'
        $script:sid = $f.Sid
        Assert-True ($f.RunAs -eq 'PWLAB\pwlabagent$') "service runs as '$($f.RunAs)'"
        Assert-True (-not $f.Account) 'a local patchwright-svc account exists'
        Assert-True $f.Elevation 'gMSA has no logon right / admin entry'
        $f.Raw
    }
    $sid = $script:sid
    $null = Set-PwServer $id @{ transports = @('agent') }
    $null = Test-Step 'scan through the gMSA agent' { $r = Start-PwScan $id; if (-not ($r -and $r.PSObject.Properties['id'])) { throw "scan request returned no job: $(($r | ConvertTo-Json -Compress -Depth 3))" }; $j = Wait-PwJob -Id $r.id -TimeoutSec 1500; "job $($j.id)" }
    $null = Test-Step 'install through the gMSA agent (artifact as the agent account)' {
        $tmp = Join-Path $env:TEMP 'pwlab-artifacts'; New-Item -ItemType Directory -Force $tmp | Out-Null
        $ver = 'gmsa.' + (Get-Date -Format 'yyyyMMddHHmmss')
        $ps = Join-Path $tmp 'lab-gmsa.ps1'
        [IO.File]::WriteAllText($ps, "Set-Content -Path C:\Lab\pw-gmsa.txt -Value ('$ver ' + [Security.Principal.WindowsIdentity]::GetCurrent().Name)`r`n")
        $a = Send-PwArtifact -Name lab-gmsa-windows -Version $ver -OSFamily windows -File $ps -InstallCommand 'powershell -NoProfile -ExecutionPolicy Bypass -File {file}'
        $null = Install-PwArtifact $id -ArtifactId $a.id | Wait-PwJob -TimeoutSec 900
        $t = Invoke-Direct 'pw-win2025' { Get-Content C:\Lab\pw-gmsa.txt }
        Assert-True ($t -match [regex]::Escape($ver)) "file says '$t'"; "ran as: $(($t -split ' ', 2)[1])"
    }
    $null = Set-PwServer $id @{ transports = @('agent', 'winrm') }
    $null = Test-Step 'remote removal (graceful, purge)' {
        $r = Remove-PwAgent $agent.id -Purge
        if ($r.PSObject.Properties['kind']) { $null = Wait-PwJob $r.id -TimeoutSec 900 }
        Assert-AgentRemovedInApi 'pw-win2025' $agent
    }
    $null = Test-Step 'connecting directly: agent gone, gMSA rights removed' {
        $f = Wait-AgentFootprint 'pw-win2025' $sid { param($x) -not ($x.Service -or $x.Binary -or $x.Elevation -or $x.Config -or $x.Process) }
        Assert-True (-not ($f.Service -or $f.Binary -or $f.Elevation -or $f.Config -or $f.Process)) "left: $($f.Raw)"; $true
    }
    $null = Test-Step 'on pw-dc: host taken out of the group, the gMSA itself kept' {
        $r = Invoke-Direct 'pw-dc' { [pscustomobject]@{ M = @(Get-ADGroupMember pwlabagent-hosts | ForEach-Object { $_.SamAccountName }); G = [bool](Get-ADServiceAccount -Filter "Name -eq 'pwlabagent'") } }
        Assert-True (-not (@($r.M) -contains 'PW-WIN2025$')) "still a member: $($r.M -join ', ')"
        Assert-True $r.G 'the gMSA was deleted by the agent removal'; $true
    }
    $null = Test-Step 'teardown deletes the gMSA and the group from AD; profile deleted' {
        $null = Invoke-PwApi POST "/gmsa/$gid/teardown" @{ force = $false }
        $r = Invoke-Direct 'pw-dc' { [pscustomobject]@{ G = [bool](Get-ADServiceAccount -Filter "Name -eq 'pwlabagent'"); H = [bool](Get-ADGroup -Filter "Name -eq 'pwlabagent-hosts'") } }
        Assert-True (-not $r.G -and -not $r.H) "still in AD: gMSA $($r.G), group $($r.H)"
        $null = Invoke-PwApi DELETE "/gmsa/$gid"; $true
    }
    $null = Test-Step 'the gmsa.* changes are in the audit log' {
        $acts = @((Invoke-PwApi GET '/audit?limit=500').items | ForEach-Object { $_.action } | Where-Object { $_ -like 'gmsa.*' } | Sort-Object -Unique)
        foreach ($x in 'gmsa.create', 'gmsa.provision', 'gmsa.add_host', 'gmsa.remove_host', 'gmsa.teardown') { Assert-True ($acts -contains $x) "missing $x (have: $($acts -join ', '))" }
        ($acts -join ', ')
    }
}

# ===========================================================================
Invoke-Stage 'windows-update-source' 'Windows update source (WSUS bypass, Microsoft Update, catalog import)' {
    # docs/windows-update-source.md. Skips until the server has the feature.
    try { $null = Invoke-PwApi GET '/windows-update/groups' } catch { Add-Result SKIP 'windows update source' 'not in this Patchwright build (/windows-update/groups missing)'; return }
    $vms = @('pw-win2025', 'pw-win11', 'pw-dc') | Where-Object { Get-PwServer -Name $_ }
    if (-not $vms) { Add-Result SKIP 'windows update source' 'no Windows VMs'; return }
    Reset-LabVM $vms
    $grp = @{}
    foreach ($n in 'lab-wus-a', 'lab-wus-b') {
        $g = @(Get-PwItems /groups | Where-Object { $_.name -eq $n }) | Select-Object -First 1
        if (-not $g) { $g = Invoke-PwApi POST /groups @{ name = $n; description = 'lab: windows update source'; server_ids = @(Get-ServerId 'pw-win2025') } }
        else { $g = Invoke-PwApi PATCH "/groups/$($g.id)" @{ server_ids = @(Get-ServerId 'pw-win2025') } }
        $grp[$n] = $g
    }
    $setServer = { param($id, $src) $null = Invoke-PwApi PUT "/servers/$id/windows-update" @{ source = $src } }
    $setGroup = { param($g, $src) $null = Invoke-PwApi PUT "/groups/$($g.id)/windows-update" @{ source = $src } }
    foreach ($g in $grp.Values) { & $setGroup $g 'inherit' }   # the groups are kept between runs

    # PowerShell Direct with a timeout (Invoke-Direct would wait forever).
    $timed = {
        param([string]$vm, [int]$sec, [scriptblock]$code, [object[]]$arguments = @())
        $job = Invoke-Command -VMName $vm -Credential (Get-VmCred $vm) -ScriptBlock $code -ArgumentList $arguments -AsJob -ErrorAction Stop
        try {
            if (-not (Wait-Job $job -Timeout $sec)) { throw "$vm`: no answer from the command within ${sec}s" }
            Receive-Job $job -ErrorAction Stop
        } finally { Remove-Job $job -Force -ErrorAction SilentlyContinue }
    }
    # The service can refuse to stop for a while after a scan.
    $restartWU = {
        for ($i = 1; $i -le 12; $i++) {
            try { Restart-Service wuauserv -Force -ErrorAction Stop; return } catch { $err = $_; Start-Sleep -Seconds 10 }
        }
        throw $err
    }
    # Points a VM at a WSUS URL by policy. What it had before is saved in the
    # guest once, so a repeated call or run cannot overwrite it.
    $setPolicy = {
        param([string]$vm, [string]$url)
        $null = & $timed $vm 600 {
            param($url)
            $ErrorActionPreference = 'Stop'
            $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
            New-Item -ItemType Directory -Force C:\Lab | Out-Null
            if (-not (Test-Path C:\Lab\wus-source.json)) {
                $had = Test-Path $key
                if ($had) {
                    & reg.exe export 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' C:\Lab\wus-source-policy.reg /y | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw 'could not save the Windows Update policy' }
                }
                @{ HadPolicy = $had } | ConvertTo-Json | Set-Content C:\Lab\wus-source.json
            }
            New-Item -Path "$key\AU" -Force | Out-Null
            Set-ItemProperty $key WUServer $url
            Set-ItemProperty $key WUStatusServer $url
            Set-ItemProperty "$key\AU" UseWUServer 1 -Type DWord
            # Nothing may install behind the test's back.
            Set-ItemProperty "$key\AU" NoAutoUpdate 1 -Type DWord
        } @($url)
        $null = & $timed $vm 600 $restartWU
    }
    # Undoes $setPolicy (and anything added to the policy key since). Does
    # nothing on a VM with nothing saved.
    $restorePolicy = {
        param([string]$vm)
        $restored = & $timed $vm 600 {
            if (-not (Test-Path C:\Lab\wus-source.json)) { return $false }
            $saved = Get-Content C:\Lab\wus-source.json -Raw | ConvertFrom-Json
            $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
            if (Test-Path $key) { Remove-Item $key -Recurse -Force }
            if ($saved.HadPolicy) {
                $ErrorActionPreference = 'Continue'   # reg.exe reports success on stderr
                & reg.exe import C:\Lab\wus-source-policy.reg 2>$null
                if ($LASTEXITCODE -ne 0) { throw 'could not restore the Windows Update policy' }
            }
            Remove-Item C:\Lab\wus-source.json, C:\Lab\wus-source-policy.reg -Force -ErrorAction SilentlyContinue
            $true
        }
        if ($restored) { $null = & $timed $vm 600 $restartWU }
    }
    # What a cut-off run left (the reset above undoes it too, unless -NoReset).
    foreach ($n in 'pw-win2025', 'pw-win2022') {
        if (@(Get-VM -Name $n -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' }).Count) {
            try { & $restorePolicy $n } catch { Write-Warning "cleanup update policy of $n`: $($_.Exception.Message)" }
        }
    }
    if (Get-PwServer -Name 'pw-win2022') { & $setServer (Get-ServerId 'pw-win2022') 'inherit' }

    $scanLog = {
        param($id)
        $j = Start-PwScan $id | Wait-PwJob -TimeoutSec 2400 -AllowFailure
        $line = @(([string]$j.output) -split "`n" | Where-Object { $_ -match 'Windows update source: ' }) | Select-Object -First 1
        [pscustomobject]@{ Job = $j; Line = $line; Updates = @((Invoke-PwApi GET "/servers/$id/updates").items).Count }
    }

    # ---- 1. Every value, and precedence (server > agreeing groups > device)
    $id = Get-ServerId 'pw-win2025'
    $null = Set-PwServer $id @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id; winrm_insecure = $true }
    foreach ($src in 'device', 'windows_update', 'microsoft_update', 'inherit') {
        $null = Test-Step "pw-win2025 source=$src`: scan works and logs the source" {
            & $setServer $id $src
            $r = & $scanLog $id
            Assert-True ($r.Job.status -eq 'succeeded') "scan $($r.Job.status): $($r.Job.error)"
            $want = if ($src -eq 'inherit') { 'device' } else { $src }
            Assert-True ($r.Line -match "Windows update source: $want") "log: '$($r.Line)'"
            "$($r.Line.Trim()); $($r.Updates) updates"
        }
    }
    $null = Test-Step 'precedence: agreeing groups apply' {
        & $setServer $id 'inherit'
        foreach ($g in $grp.Values) { & $setGroup $g 'windows_update' }
        $v = Invoke-PwApi GET "/servers/$id/windows-update"
        Assert-True ($v.effective -eq 'windows_update') "effective $($v.effective) ($($v.effective_reason))"; $v.effective_reason
    }
    $null = Test-Step 'precedence: disagreeing groups fall back to device' {
        & $setGroup $grp['lab-wus-b'] 'microsoft_update'
        $v = Invoke-PwApi GET "/servers/$id/windows-update"
        Assert-True ($v.effective -eq 'device') "effective $($v.effective) ($($v.effective_reason))"; $v.effective_reason
    }
    $null = Test-Step 'precedence: the server setting wins over groups' {
        & $setServer $id 'microsoft_update'
        $v = Invoke-PwApi GET "/servers/$id/windows-update"
        Assert-True ($v.effective -eq 'microsoft_update') "effective $($v.effective)"; $v.effective_reason
    }
    foreach ($g in $grp.Values) { & $setGroup $g 'inherit' }

    # ---- 2. Microsoft Update registration leaves Automatic Updates' default alone
    Reset-LabVM @('pw-win2025')
    $null = Test-Step 'first microsoft_update scan registers Microsoft Update; AU default service unchanged' {
        $before = Invoke-Direct 'pw-win2025' { $sm = New-Object -ComObject Microsoft.Update.ServiceManager; [pscustomobject]@{ MU = @($sm.Services | Where-Object { $_.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d' }).Count; Default = @($sm.Services | Where-Object { $_.IsDefaultAUService })[0].Name } }
        & $setServer $id 'microsoft_update'
        $r = & $scanLog $id
        Assert-True ($r.Job.status -eq 'succeeded') "scan $($r.Job.status): $($r.Job.error)"
        $after = Invoke-Direct 'pw-win2025' { $sm = New-Object -ComObject Microsoft.Update.ServiceManager; [pscustomobject]@{ MU = @($sm.Services | Where-Object { $_.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d' }).Count; Default = @($sm.Services | Where-Object { $_.IsDefaultAUService })[0].Name } }
        Assert-True ($after.MU -ge 1) 'Microsoft Update not registered'
        Assert-True ($after.Default -eq $before.Default) "AU default changed: '$($before.Default)' -> '$($after.Default)'"
        $v = Invoke-PwApi GET "/servers/$id/windows-update"
        "registered before: $($before.MU -ge 1); AU default '$($after.Default)'; card default_service '$($v.detected.default_service)'"
    }

    # ---- 3. The lab's real WSUS, then "no internet locations"
    # The wsus stage (stages\30-wsus.ps1) installs, synchronizes and approves;
    # here WSUS is only read. It synchronizes Server 2022 and Defender only, so
    # its client is pw-win2022.
    $wsus = @{ Url = "http://$($Ip['pw-wsus']):8530"; Why = ''; Approved = @(); Ready = @() }
    try {
        $wsusVm = Get-VM -Name pw-wsus -ErrorAction SilentlyContinue
        if (-not $wsusVm) { $wsus.Why = 'pw-wsus is not built' }
        elseif ($wsusVm.State -ne 'Running') { $wsus.Why = "pw-wsus is not running ($($wsusVm.State))" }
        else {
            $p = & $timed 'pw-wsus' 600 {
                try {
                    $w = Get-WsusServer -ErrorAction Stop
                    $scope = New-Object Microsoft.UpdateServices.Administration.UpdateScope
                    $scope.ApprovedStates = [Microsoft.UpdateServices.Administration.ApprovedStates]'LatestRevisionApproved, HasStaleUpdateApprovals'
                    $u = @($w.GetUpdates($scope) | Where-Object { -not $_.IsDeclined })
                    [pscustomobject]@{
                        Why = ''
                        Approved = @($u | ForEach-Object { $_.Title.Trim() })
                        Ready = @($u | Where-Object { [string]$_.State -eq 'Ready' } | ForEach-Object { $_.Title.Trim() })
                    }
                } catch { [pscustomobject]@{ Why = "WSUS is not set up or does not answer: $($_.Exception.Message)"; Approved = @(); Ready = @() } }
            }
            $wsus.Why = [string]$p.Why
            $wsus.Approved = @($p.Approved)
            $wsus.Ready = @($p.Ready)
            if (-not $wsus.Why -and -not $wsus.Ready.Count) { $wsus.Why = 'WSUS has no approved update with downloaded content' }
        }
    } catch { $wsus.Why = "pw-wsus could not be checked: $($_.Exception.Message -replace '\s+', ' ')" }

    $realWsusClient = $false
    if ($wsus.Why) { Add-Result SKIP 'real WSUS: device sees approved updates only, bypass sources see more' "$($wsus.Why) (the wsus stage sets it up); checking with a dead WSUS URL instead" }
    elseif (-not (Get-VM -Name pw-win2022 -ErrorAction SilentlyContinue)) { Add-Result SKIP 'real WSUS: device sees approved updates only, bypass sources see more' 'pw-win2022 is not built (New-PatchwrightLab.ps1 -VM win2022); checking with a dead WSUS URL instead' }
    else {
        $realWsusClient = $true
        $ctx = @{ Up = $false; Id = $null }
        Reset-LabVM @('pw-win2022')
        try {
            $ok = Test-Step 'pw-win2022 is running and in Patchwright, over WinRM' {
                if ((Get-VM -Name pw-win2022).State -ne 'Running') { Start-VM -Name pw-win2022 }
                $deadline = (Get-Date).AddMinutes(10)
                while ($true) {
                    try { $null = & $timed 'pw-win2022' 60 { $env:COMPUTERNAME }; break }
                    catch { if ((Get-Date) -gt $deadline) { throw }; Start-Sleep -Seconds 10 }
                }
                $ctx.Up = $true
                if (-not (Get-PwServer -Name pw-win2022)) {
                    $null = New-PwServer -Name pw-win2022 -Address $Ip['pw-win2022'] -Transports winrm -CredentialId $script:Cred['lab-windows'].id -WinRMInsecure -Tags lab
                }
                Update-ServerMap
                $ctx.Id = Get-ServerId 'pw-win2022'
                $null = Set-PwServer $ctx.Id @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id; winrm_insecure = $true }
                $true
            }
            if ($ok) {
                $ok = Test-Step "pw-win2022 points at the real WSUS ($($wsus.Url)) by policy" {
                    & $setPolicy 'pw-win2022' $wsus.Url
                    $code = & $timed 'pw-win2022' 300 { param($url) (Invoke-WebRequest "$url/ClientWebService/client.asmx" -UseBasicParsing -TimeoutSec 120).StatusCode } @($wsus.Url)
                    Assert-True ($code -eq 200) "WSUS client web service answered $code"
                    $true
                }
            }
            if ($ok) {
                $null = Test-Step 'real WSUS, source device: the scan offers only approved updates' {
                    & $setServer $ctx.Id 'device'
                    $d = & $scanLog $ctx.Id
                    Assert-True ($d.Job.status -eq 'succeeded') "scan $($d.Job.status): $($d.Job.error)"
                    Assert-True ($d.Line -match 'Windows update source: device') "log: '$($d.Line)'"
                    Assert-True ([string]$d.Job.output -match [regex]::Escape("device update configuration: wsus:$($wsus.Url)")) 'the log does not name the WSUS server'
                    $titles = @((Invoke-PwApi GET "/servers/$($ctx.Id)/updates").items | ForEach-Object { $_.title })
                    $extra = @($titles | Where-Object { $wsus.Approved -notcontains $_ })
                    Assert-True ($extra.Count -eq 0) "offered but not approved: $($extra -join '; ')"
                    $dotnet = @($wsus.Ready | Where-Object { $_ -like '*Cumulative Update for .NET Framework*x64*' })
                    if ($dotnet) { Assert-True (@($titles | Where-Object { $dotnet -contains $_ }).Count) "the approved .NET update is not offered; offered: $($titles -join '; ')" }
                    $v = Invoke-PwApi GET "/servers/$($ctx.Id)/windows-update"
                    Assert-True ($v.detected.wsus_server -eq $wsus.Url -and $v.detected.use_wsus) "card wsus_server '$($v.detected.wsus_server)', use_wsus $($v.detected.use_wsus)"
                    "$($titles.Count) offered, all approved ($($wsus.Approved.Count) approved in WSUS)"
                }
                foreach ($src in 'microsoft_update', 'windows_update') {
                    $null = Test-Step "real WSUS, source $src bypasses it: updates it did not approve are offered" {
                        & $setServer $ctx.Id $src
                        $m = & $scanLog $ctx.Id
                        Assert-True ($m.Job.status -eq 'succeeded') "scan $($m.Job.status): $($m.Job.error)"
                        Assert-True ($m.Line -match "Windows update source: $src") "log: '$($m.Line)'"
                        $titles = @((Invoke-PwApi GET "/servers/$($ctx.Id)/updates").items | ForEach-Object { $_.title })
                        $extra = @($titles | Where-Object { $wsus.Approved -notcontains $_ })
                        Assert-True ($extra.Count -gt 0) "nothing beyond the approved updates among $($titles.Count)"
                        $v = Invoke-PwApi GET "/servers/$($ctx.Id)/windows-update"
                        Assert-True ($v.detected.wsus_server -eq $wsus.Url) 'the machine policy changed'
                        "$($titles.Count) offered, $($extra.Count) not approved in WSUS"
                    }
                }
            }
        } finally {
            if ($ctx.Id) { try { & $setServer $ctx.Id 'inherit' } catch { Write-Warning "update source of pw-win2022: $($_.Exception.Message)" } }
            if ($ctx.Up) { $null = Test-Step 'pw-win2022 has its earlier update policy back' { & $restorePolicy 'pw-win2022'; $true } }
            try { Reset-LabVM @('pw-win2022') } catch { Write-Warning "reset pw-win2022: $($_.Exception.Message)" }
        }
    }

    try {
        if (-not $realWsusClient) {
            $null = Test-Step 'WSUS policy to a dead URL: device scan fails or finds nothing, microsoft_update still works' {
                & $setPolicy 'pw-win2025' 'http://192.0.2.1:8530'
                & $setServer $id 'device'
                $d = & $scanLog $id
                Assert-True ($d.Job.status -ne 'succeeded' -or $d.Updates -eq 0) "device scan $($d.Job.status) with $($d.Updates) updates"
                & $setServer $id 'microsoft_update'
                $m = & $scanLog $id
                Assert-True ($m.Job.status -eq 'succeeded') "microsoft_update scan $($m.Job.status): $($m.Job.error)"
                $v = Invoke-PwApi GET "/servers/$id/windows-update"
                Assert-True ($v.detected.wsus_server -like '*192.0.2.1*') "card wsus_server '$($v.detected.wsus_server)'"
                "device: $($d.Job.status)/$($d.Updates); microsoft_update: $($m.Updates) updates"
            }
        }
        $null = Test-Step 'DoNotConnectToWindowsUpdateInternetLocations: card warns, bypass scan fails clearly' {
            $url = if ($wsus.Why) { 'http://192.0.2.1:8530' } else { $wsus.Url }
            & $setPolicy 'pw-win2025' $url
            $null = & $timed 'pw-win2025' 120 { Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' DoNotConnectToWindowsUpdateInternetLocations 1 -Type DWord }
            $null = & $timed 'pw-win2025' 600 $restartWU
            & $setServer $id 'device'
            $d = & $scanLog $id   # inventory picks up the policy
            # The policy blocks Microsoft's services, not WSUS.
            if (-not $wsus.Why) { Assert-True ($d.Job.status -eq 'succeeded') "device scan through WSUS $($d.Job.status): $($d.Job.error)" }
            & $setServer $id 'windows_update'
            $v = Invoke-PwApi GET "/servers/$id/windows-update"
            Assert-True ($v.detected.no_internet) 'policy not detected'
            Assert-True ($v.warning) 'no warning on the card'
            $w = & $scanLog $id
            Assert-True ($w.Job.status -eq 'failed') "bypass scan $($w.Job.status)"
            "WSUS policy $url; warning: $($v.warning); scan error: $($w.Job.error)"
        }
    } finally {
        $null = Test-Step 'pw-win2025 has its earlier update policy back' { & $restorePolicy 'pw-win2025'; $true }
    }
    Reset-LabVM @('pw-win2025')

    # ---- 4. Installs through the chosen source
    foreach ($src in 'microsoft_update', 'windows_update') {
        if (-not $IncludeWindowsUpdates) { Add-Result SKIP "install with $src" 'slow; add -IncludeWindowsUpdates'; continue }
        $null = Test-Step "install with $src uses that source" {
            & $setServer $id $src
            $j = Install-PwUpdates $id -SecurityOnly | Wait-PwJob -TimeoutSec 7200
            Assert-True ([string]$j.output -match "Windows update source: $src") 'log does not name the source'
            "job $($j.id)"
        }
    }

    # ---- 5. Microsoft Update Catalog import + deploy
    $script:imports = @()
    # Starts an import. An earlier run may have imported the same file already
    # (409): delete that artifact first, or there would be nothing to check.
    $import = { param($updateId, $url)
        $imp = Invoke-PwApi POST /microsoft-catalog/imports @{ update_id = $updateId; file_url = $url } -ExpectStatus 202, 409
        if (-not ($imp.PSObject.Properties['id'] -and $imp.id)) {
            foreach ($o in @(Get-PwItems /microsoft-catalog/imports | Where-Object { $_.update_id -eq $updateId -and $_.artifact_id })) { try { $null = Invoke-PwApi DELETE "/artifacts/$($o.artifact_id)" } catch { } }
            $imp = Invoke-PwApi POST /microsoft-catalog/imports @{ update_id = $updateId; file_url = $url }
        }
        $imp
    }
    $null = Test-Step 'catalog: search KB890830 and import the MSRT .exe' {
        $s = @((Invoke-PwApi GET '/microsoft-catalog/search?q=KB890830').items | Where-Object { $_.title -match 'x64' }) | Select-Object -First 1
        Assert-True $s 'no x64 MSRT row'
        $f = Invoke-PwApi GET "/microsoft-catalog/updates/$($s.id)"
        $file = @($f.files | Where-Object { $_.file_name -like '*.exe' })[0]
        $script:imports += & $import $s.id $file.url
        "$($s.title) -> $($file.file_name)"
    }
    $null = Test-Step 'catalog: import a current .msu for Server 2025' {
        # The catalog lists Server 2025 as "Microsoft server operating system version 24H2".
        # server_id marks each row applies true/false for pw-win2025's scanned
        # build (decision 58); only a row that applies may be picked.
        $w25 = Get-ServerId 'pw-win2025'
        $rows = @((Invoke-PwApi GET "/microsoft-catalog/search?q=Microsoft%20server%20operating%20system%20version%2024H2%20x64&server_id=$w25").items)
        $ok = @($rows | Where-Object { $_.PSObject.Properties['applies'] -and $_.applies -eq $true -and $_.title -notmatch 'Dynamic' })
        Assert-True $ok.Count "no row marked applies: true for pw-win2025 ($($rows.Count) rows; applies values: $((@($rows | ForEach-Object { if ($_.PSObject.Properties['applies']) { $_.applies } else { 'absent' } }) | Select-Object -Unique) -join ','))"
        $s = @($ok | Where-Object { $_.classification -match 'Update|Security' -and $_.size -and $_.title -notmatch 'Cumulative' }) | Select-Object -First 1
        if (-not $s) { $s = $ok | Sort-Object { [double]($_.size -replace '[^\d.]', '') } | Select-Object -First 1 }
        Assert-True $s 'nothing found'
        Assert-True ($s.applies -eq $true) "picked a row that does not apply: $($s.title)"
        $f = Invoke-PwApi GET "/microsoft-catalog/updates/$($s.id)"
        $file = @($f.files | Where-Object { $_.file_name -match '\.(msu|cab)$' })[0]
        $script:imports += & $import $s.id $file.url
        "$($s.title) -> $($file.file_name) ($($s.size))"
    }
    $null = Set-PwServer $id @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id }
    foreach ($imp in @($script:imports | Where-Object { $_.id })) {
        $null = Test-Step "catalog import $($imp.id) finishes (hash verified) and deploys on pw-win2025" {
            $deadline = (Get-Date).AddMinutes(60)
            do { Start-Sleep -Seconds 10; $x = Invoke-PwApi GET "/microsoft-catalog/imports/$($imp.id)" } while (@('queued', 'downloading') -contains $x.status -and (Get-Date) -lt $deadline)
            Assert-True ($x.status -eq 'succeeded') "import $($x.status): $($x.error)"
            $j = Install-PwArtifact $id -ArtifactId $x.artifact_id | Wait-PwJob -TimeoutSec 3600 -AllowFailure
            Assert-True ($j.status -eq 'succeeded') "deploy $($j.status): $($j.error)"
            "$($x.artifact_name) $($x.artifact_version): deployed (job $($j.id))"
        }
    }

    # ---- 6. The same scan over every transport
    $via = @(@{ T = 'ssh'; C = 'lab-ssh-win'; N = 'pw-win2025' }, @{ T = 'winrm'; C = 'lab-windows'; N = 'pw-win2025' }, @{ T = 'rpc'; C = 'lab-windows'; N = 'pw-win2025' })
    if (Get-PwServer -Name 'pw-win2025-kerberos') { $via += @{ T = 'winrm'; C = 'lab-kerberos'; N = 'pw-win2025-kerberos' } }
    foreach ($v in $via) {
        $null = Test-Step "microsoft_update scan over $($v.T) ($($v.C))" {
            $sid = Get-ServerId $v.N
            $null = Set-PwServer $sid @{ transports = @($v.T); credential_id = $script:Cred[$v.C].id; winrm_insecure = $true }
            & $setServer $sid 'microsoft_update'
            $r = & $scanLog $sid
            Assert-True ($r.Job.status -eq 'succeeded' -and $r.Line -match 'microsoft_update') "scan $($r.Job.status) '$($r.Line)' $($r.Job.error)"
            "$($r.Updates) updates"
        }
    }
    $null = Test-Step 'microsoft_update scan through the agent' {
        $a = Install-LabAgent 'pw-win2025' @('winrm') 'lab-windows'
        $null = Set-PwServer $id @{ transports = @('agent') }
        & $setServer $id 'microsoft_update'
        $r = & $scanLog $id
        $null = Set-PwServer $id @{ transports = @('agent', 'winrm') }
        $rm = Remove-PwAgent $a.id -Purge; if ($rm.PSObject.Properties['kind']) { $null = Wait-PwJob $rm.id -TimeoutSec 900 }
        Assert-True ($r.Job.status -eq 'succeeded' -and $r.Line -match 'microsoft_update') "scan $($r.Job.status) '$($r.Line)'"
        "$($r.Updates) updates"
    }
    & $setServer $id 'inherit'
}

# ===========================================================================
Invoke-Stage 'older-windows' 'older Windows Server (2022, 2019, 2012 R2): scan, install, reboot, agent, removal, RPC' {
    # Opt-in VMs (New-PatchwrightLab.ps1 -VM win2022,win2019,win2012r2). Each is
    # a workgroup machine reached with its local .\pwremote account.
    $olds = @('pw-win2022', 'pw-win2019', 'pw-win2016', 'pw-win10', 'pw-win2012r2') | Where-Object {
        $tc = New-Object System.Net.Sockets.TcpClient
        try { $ok = $tc.BeginConnect($Ip[$_], 5986, $null, $null).AsyncWaitHandle.WaitOne(1500) -and $tc.Connected } catch { $ok = $false }
        $tc.Close(); $ok
    }
    if (-not $olds) { Add-Result SKIP 'older Windows Server' 'none of pw-win2022, pw-win2019, pw-win2012r2 is built'; return }
    if (-not $script:Cred.ContainsKey('lab-windows')) { Update-CredMap }
    foreach ($vm in $olds) {
        $legacy = $vm -eq 'pw-win2012r2'
        if (-not (Get-PwServer -Name $vm)) {
            $null = New-PwServer -Name $vm -Address $Ip[$vm] -Transports winrm -CredentialId $script:Cred['lab-windows'].id -WinRMInsecure -Tags lab
            Update-ServerMap
        }
        Reset-LabVM @($vm)
        $id = Get-ServerId $vm

        # Scans over every agentless transport the OS has.
        $null = Test-ScanVia $vm @('winrm') 'lab-windows' 'windows' 'windows'
        if ($legacy -or $vm -eq 'pw-win2016') { Add-Result SKIP "$vm via ssh" 'no built-in OpenSSH Server before Server 2019' }
        else { $null = Test-ScanVia $vm @('ssh') 'lab-ssh-win' 'windows' 'windows' }
        $null = Test-ScanVia $vm @('rpc') 'lab-windows' 'windows' 'windows'
        $null = Set-PwServer $id @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id; winrm_insecure = $true }

        $null = Test-Step "$vm`: install (artifact over WinRM)" {
            $tmp = Join-Path $env:TEMP 'pwlab-artifacts'; New-Item -ItemType Directory -Force $tmp | Out-Null
            $ver = 'old.' + (Get-Date -Format 'yyyyMMddHHmmss')
            $ps = Join-Path $tmp 'lab-old.ps1'
            [IO.File]::WriteAllText($ps, "Set-Content -Path C:\Lab\pw-old.txt -Value '$ver'`r`n")
            $a = Send-PwArtifact -Name lab-old-windows -Version $ver -OSFamily windows -File $ps -InstallCommand 'powershell -NoProfile -ExecutionPolicy Bypass -File {file}'
            $null = Install-PwArtifact $id -ArtifactId $a.id | Wait-PwJob -TimeoutSec 900
            $t = Invoke-Direct $vm { Get-Content C:\Lab\pw-old.txt }
            Assert-True ($t -eq $ver) "file says '$t'"
            "artifact $ver installed"
        }
        if ($IncludeWindowsUpdates) {
            $null = Test-Step "$vm`: Windows security updates install" { $j = Install-PwUpdates $id -SecurityOnly | Wait-PwJob -TimeoutSec 10800; "job $($j.id)" }
        } else { Add-Result SKIP "$vm`: Windows updates install" 'slow; add -IncludeWindowsUpdates' }

        $null = Test-Step "$vm`: reboot and reconnect" {
            $before = Invoke-Direct $vm { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }
            $j = Restart-PwServer $id | Wait-PwJob -TimeoutSec 1800
            $after = Invoke-Direct $vm { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }
            Assert-True ($after -gt $before) "last boot $before -> $after"
            "job $($j.id), booted $after"
        }

        # Windows older than its vendor supports is managed with a warning:
        # Patchwright is developed against supported versions, older ones
        # might work. 2012 R2 is the lab's unsupported one.
        $null = Test-Step "$vm`: the server page says whether this Windows version is supported" {
            $s = Get-PwServer -Id $id
            $note = if ($s.PSObject.Properties['support_notice']) { [string]$s.support_notice } else { '' }
            if ($legacy) { Assert-True ($note -match 'might work') "no unsupported warning: '$note'" }
            else { Assert-True (-not $note) "warned although supported: $note" }
            if ($note) { $note } else { 'supported' }
        }        $agent = $null
        if (-not (Test-Step "$vm`: agent deploys over WinRM and connects" {
            $script:agent = Install-LabAgent $vm @('winrm') 'lab-windows'
            if ($legacy) {
                # Go does not support Windows before Server 2016; the deploy goes ahead and says so.
                $log = [string]$script:LastAgentJob.output
                Assert-True ($log -match 'warning: .*might work') 'deploy log has no unsupported warning'
                Assert-True ($log -match 'older than Windows Server 2016') 'deploy log does not name the agent''s limit'
            }
            "agent $($script:agent.id) $($script:agent.version)"
        })) { continue }
        $agent = $script:agent
        $null = Set-PwServer $id @{ transports = @('agent') }
        $null = Test-Step "$vm`: scan through the agent only" { $r = Start-PwScan $id; if (-not ($r -and $r.PSObject.Properties['id'])) { throw "scan request returned no job: $(($r | ConvertTo-Json -Compress -Depth 3))" }; $j = Wait-PwJob -Id $r.id -TimeoutSec 1500; "job $($j.id)" }
        $null = Test-Step "$vm`: remote graceful removal with purge leaves nothing" {
            $rm = Remove-PwAgent $agent.id -Purge
            if ($rm.PSObject.Properties['kind']) { $null = Wait-PwJob $rm.id -TimeoutSec 900 }
            Start-Sleep -Seconds 10
            $f = Get-AgentFootprint $vm
            Assert-True (-not ($f.Service -or $f.Binary -or $f.Account -or $f.Config -or $f.Process -or $f.Connection)) "left: $($f.Raw)"
            $null = Set-PwServer $id @{ transports = @('winrm') }
            Assert-AgentRemovedInApi $vm $agent
        }
        $null = Set-PwServer $id @{ transports = @('winrm') }
    }
}

# ===========================================================================
Invoke-Stage 'ha-groups' 'HA cluster groups (one node at a time, drain/settle/resume), group dependencies, shared group credentials' {
    # docs/groups.md. Linux VMs only, except the group -> group dependency.
    # What an earlier run left (deleting a group also deletes its reboot rules).
    Remove-LabLeftovers /deployment-plans 'lab-plan-ha'
    foreach ($n in 'lab-ha-probe', 'lab-linux-shared', 'lab-ha', 'lab-g-dc', 'lab-g-members') { Remove-LabLeftovers /groups $n }
    foreach ($n in 'lab-ha-drain', 'lab-ha-resume', 'lab-ha-validate') { Remove-LabLeftovers /validation-scripts $n }
    try { $probe = Invoke-PwApi POST /groups @{ name = 'lab-ha-probe'; ha_cluster = $true; redundancy = 'N+1'; settle_seconds = 30 } } catch { Add-Result SKIP 'HA cluster groups' "not in this Patchwright build: $($_.Exception.Message)"; return }
    if (-not $probe.PSObject.Properties['ha_cluster']) { $null = Invoke-PwApi DELETE "/groups/$($probe.id)"; Add-Result SKIP 'HA cluster groups' 'groups have no ha_cluster field in this build'; return }
    $null = Invoke-PwApi DELETE "/groups/$($probe.id)"
    Reset-LabVM @('pw-ubuntu', 'pw-rocky')
    $ubuntu = Get-ServerId 'pw-ubuntu'; $rocky = Get-ServerId 'pw-rocky'
    Clear-LabRolloutLimits @($ubuntu, $rocky)
    if (-not $script:Cred.ContainsKey('lab-ssh-key')) { Update-CredMap }
    $settle = 60
    $log = '/var/log/pw-lab-ha.log'

    # ---- Shared group credential: servers without their own use the group's.
    $null = Test-Step 'shared group credential: a server without its own credential scans with the group''s' {
        $g = Invoke-PwApi POST /groups @{ name = 'lab-linux-shared'; description = 'lab: shared credential'; server_ids = @($ubuntu, $rocky); default_credential_id = $script:Cred['lab-ssh-key'].id }
        foreach ($id in @($ubuntu, $rocky)) { $null = Set-PwServer $id @{ transports = @('ssh'); credential_id = $null } }
        $s = Get-PwServer -Id $ubuntu
        Assert-True (-not $s.credential_id) "pw-ubuntu still has credential $($s.credential_id)"
        $j = Start-PwScan $ubuntu | Wait-PwJob -TimeoutSec 1200
        "group $($g.id), scan job $($j.id) ok"
    }

    # ---- HA cluster: N+1 over two nodes = one node down at a time.
    # Patchwright runs these as the login user, so they use sudo where needed.
    $mk = { param($n, $body) Invoke-PwApi POST /validation-scripts @{ name = $n; os_family = 'linux'; shell = 'posix'; timeout_sec = 120; script = $body } }
    $drain = & $mk 'lab-ha-drain' "echo `"drain `$(hostname) `$(date +%s)`" | sudo -n sh -c 'cat >> $log'`n"
    $resume = & $mk 'lab-ha-resume' "echo `"resume `$(hostname) `$(date +%s)`" | sudo -n sh -c 'cat >> $log'`n"
    $cval = & $mk 'lab-ha-validate' "echo `"validate `$(hostname) `$(date +%s)`" | sudo -n sh -c 'cat >> $log'`nsystemctl is-system-running --wait >/dev/null 2>&1 || true`n"
    $ha = $null
    if (-not (Test-Step 'HA cluster group lab-ha (N+1, settle 60 s, drain/validate/resume scripts)' {
        $script:ha = Invoke-PwApi POST /groups @{ name = 'lab-ha'; description = 'lab: two-node cluster'; server_ids = @($ubuntu, $rocky)
            ha_cluster = $true; redundancy = 'N+1'; settle_seconds = $settle
            drain_script_id = $drain.id; validation_script_id = $cval.id; resume_script_id = $resume.id }
        Assert-True ($script:ha.ha_cluster) 'ha_cluster not set'
        "group $($script:ha.id), redundancy $($script:ha.redundancy), settle $($script:ha.settle_seconds) s"
    })) { return }
    $ha = $script:ha
    Save-Shots @(@{ Name = '40-groups-list'; Path = '/groups'; Wait = 4 }, @{ Name = '41-group-ha-cluster'; Path = "/groups/$($ha.id)"; Wait = 4 })

    $null = Test-Step 'deployment over the cluster: one node down at a time, drain before, settle, resume after' {
        foreach ($vm in 'pw-ubuntu', 'pw-rocky') { $null = Invoke-LabSsh $Ip[$vm] 'pwremote' "sudo -n sh -c 'rm -f $log'" }
        $plan = Invoke-PwApi POST /deployment-plans @{ name = 'lab-plan-ha'; description = 'lab: rolling reboot of an HA group'
            target_server_ids = @(); target_group_ids = @($ha.id); snapshot = $false; snapshot_required = $false
            install = @{ security_only = $true }; reboot = 'always'; checks = @(@{ kind = 'host_reachable' })
            validations = @(); revert_on_failure = $false; max_parallel = 2; max_failures = 0; health_check_timeout_sec = 900 }
        $d = Invoke-PwApi POST /deployments @{ plan_id = $plan.id }
        Start-Sleep -Seconds 30
        Save-Shots @(@{ Name = '42-deployment-ha-rolling'; Path = "/deployments/$($d.id)"; Wait = 4 })
        $d = Wait-PwDeployment $d.id 5400
        Assert-True ($d.status -eq 'succeeded') "deployment $($d.status): $($d.error)"
        # Per node: boot time (btime) and the script lines.
        $n = @{}
        foreach ($vm in 'pw-ubuntu', 'pw-rocky') {
            $r = Invoke-LabSsh $Ip[$vm] 'pwremote' "sed -n 's/^btime/boot/p' /proc/stat; sudo -n sh -c 'cat $log'"
            $x = @{}
            foreach ($l in ($r.Text -split "`n")) { $p = $l.Trim() -split '\s+'; if ($p.Count -ge 2) { $x[$p[0]] = [long]$p[-1] } }
            Assert-True ($x['drain'] -and $x['boot'] -and $x['resume']) "$vm log incomplete: $($r.Text -replace '\s+', ' ')"
            $n[$vm] = $x
        }
        $first, $second = @('pw-ubuntu', 'pw-rocky') | Sort-Object { $n[$_]['drain'] }
        $a = $n[$first]; $b = $n[$second]
        Assert-True ($a['drain'] -lt $a['boot'] -and $a['boot'] -lt $a['resume']) "$first order drain $($a['drain']) boot $($a['boot']) resume $($a['resume'])"
        Assert-True ($b['drain'] -lt $b['boot'] -and $b['boot'] -lt $b['resume']) "$second order drain $($b['drain']) boot $($b['boot']) resume $($b['resume'])"
        Assert-True ($b['drain'] -ge $a['resume']) "$second drained at $($b['drain']) before $first resumed at $($a['resume']): two nodes down"
        Assert-True (($a['resume'] - $a['boot']) -ge $settle) "$first resumed $($a['resume'] - $a['boot']) s after boot (< settle $settle s)"
        Assert-True (($b['resume'] - $b['boot']) -ge $settle) "$second resumed $($b['resume'] - $b['boot']) s after boot (< settle $settle s)"
        "$first then $second; up $($a['resume'] - $a['boot']) s / $($b['resume'] - $b['boot']) s before resume"
    }

    # ---- Group -> group dependency (DC group before the members group).
    $haveWin = (Get-PwServer -Name 'pw-dc') -and (Get-PwServer -Name 'pw-win2025')
    if (-not $haveWin) { Add-Result SKIP 'group -> group dependency' 'pw-dc / pw-win2025 not in Patchwright' }
    else {
        $null = Test-Step 'group -> group dependency: lab-g-dc before lab-g-members, members inherit it' {
            $mem = @(Get-ServerId 'pw-win2025'); if (Get-PwServer -Name 'pw-win11') { $mem += Get-ServerId 'pw-win11' }
            $gdc = Invoke-PwApi POST /groups @{ name = 'lab-g-dc'; server_ids = @(Get-ServerId 'pw-dc') }
            $gm = Invoke-PwApi POST /groups @{ name = 'lab-g-members'; server_ids = $mem }
            $null = Invoke-PwApi POST /reboot-dependencies @{ before_group_id = $gdc.id; after_group_id = $gm.id }
            $null = Invoke-PwApi POST /reboot-dependencies @{ before_group_id = $gm.id; after_group_id = $gdc.id } -ExpectStatus 409
            $deps = @((Invoke-PwApi GET "/reboot-dependencies?server_id=$($mem[0])").items)
            Assert-True (@($deps | Where-Object { $_.before_group_id -eq $gdc.id -and $_.after_group_id -eq $gm.id }).Count -ge 1) 'pw-win2025 does not see the group rule'
            "rule found for pw-win2025; reverse is a cycle (409)"
        }
        Save-Shots @(@{ Name = '43-dependencies-group-to-group'; Path = '/dependencies?view=groups'; Wait = 6 }, @{ Name = '44-dependencies-servers-with-groups'; Path = '/dependencies?view=servers&all=1'; Wait = 6 })
    }
    foreach ($id in @($ubuntu, $rocky)) { $null = Set-PwServer $id @{ credential_id = $script:Cred['lab-ssh-key'].id } }
}

# ===========================================================================
Invoke-Stage 'win-install-progress' 'per-device install progress on real Windows Update installs, over every transport' {
    # docs/api.md: Job.progress {phase, current, total, item, percent, phase_since, updated_at}.
    # Each pass resets the VM and installs one small update (Defender
    # intelligence / MSRT when offered), polling the job while it runs.
    $combos = @(
        @{ Vm = 'pw-win2025'; Srv = 'pw-win2025'; T = 'ssh'; C = 'lab-ssh-win' },
        @{ Vm = 'pw-win2025'; Srv = 'pw-win2025'; T = 'winrm'; C = 'lab-windows' },
        @{ Vm = 'pw-win2025'; Srv = 'pw-win2025-kerberos'; T = 'winrm'; C = 'lab-kerberos'; Src = 'microsoft_update' },
        @{ Vm = 'pw-win2025'; Srv = 'pw-win2025'; T = 'rpc'; C = 'lab-windows' },
        @{ Vm = 'pw-win2025'; Srv = 'pw-win2025'; T = 'agent'; C = 'lab-windows' },
        @{ Vm = 'pw-win11'; Srv = 'pw-win11'; T = 'winrm'; C = 'lab-windows' },
        @{ Vm = 'pw-win11'; Srv = 'pw-win11'; T = 'agent'; C = 'lab-windows' }
    ) | Where-Object { Get-PwServer -Name $_.Srv }
    if (-not $combos) { Add-Result SKIP 'install progress' 'no Windows servers'; return }
    if (-not $script:Cred.ContainsKey('lab-windows')) { Update-CredMap }
    $shot = $false
    foreach ($c in $combos) {
        $label = "$($c.Srv) via $($c.T)"
        Reset-LabVM @($c.Vm)
        $id = Get-ServerId $c.Srv
        $agent = $null
        $src = if ($c.Src) { $c.Src } else { 'device' }
        $null = Test-Step "$label`: install job (update source $src) reports sane per-device progress" {
            $null = Invoke-PwApi PUT "/servers/$id/windows-update" @{ source = $src }
            if ($c.T -eq 'agent') {
                $script:pAgent = Install-LabAgent $c.Srv @('winrm') $c.C
                $null = Set-PwServer $id @{ transports = @('agent') }
            } else {
                $script:pAgent = $null
                $null = Set-PwServer $id @{ transports = @($c.T); credential_id = $script:Cred[$c.C].id; winrm_insecure = $true }
            }
            $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500
            $ups = @((Invoke-PwApi GET "/servers/$id/updates").items)
            Assert-True $ups.Count 'no updates offered'
            $pick = @($ups | Where-Object { $_.title -match 'Security Intelligence|Defender Antivirus' }) + @($ups | Where-Object { $_.title -match 'Malicious Software Removal' }) + $ups | Select-Object -First 1
            $pkg = if ($pick.kb) { $pick.kb } else { $pick.name }
            $j = Install-PwUpdates $id -Packages $pkg
            $samples = New-Object System.Collections.ArrayList
            $t0 = Get-Date
            do {
                # Every second: a small update can spend only a few seconds counted as 1 of 1.
                Start-Sleep -Seconds 1
                $x = Invoke-PwApi GET "/jobs/$($j.id)"
                if ($x.PSObject.Properties['progress'] -and $x.progress) { [void]$samples.Add($x.progress) }
                if (-not $script:shotDone -and -not $NoScreenshots -and $x.progress -and @('downloading', 'installing') -contains $x.progress.phase) {
                    # In the background: the browser takes longer than a small
                    # update, and the samples must keep coming meanwhile.
                    $script:shotJob = Start-Job -ScriptBlock { param($cap, $url, $pwFile, $dir, $jobId)
                        & $cap -BaseUrl $url -AdminPasswordFile $pwFile -OutDir $dir -Shots @(@{ Name = '50-job-install-progress'; Path = "/jobs/$jobId"; Wait = 3 })
                    } -ArgumentList (Join-Path $PSScriptRoot 'Capture-LabScreenshots.ps1'), $BaseUrl, $AdminPasswordFile, $script:ShotDir, $j.id
                    $script:shotDone = $true
                }
            } while (@('queued', 'running') -contains $x.status -and ((Get-Date) - $t0).TotalMinutes -lt 90)
            if ($script:shotJob) {
                $null = Wait-Job $script:shotJob -Timeout 180
                try { $null = Receive-Job $script:shotJob -ErrorAction Stop } catch { Write-Warning "screenshots: $($_.Exception.Message)" }
                Remove-Job $script:shotJob -Force; $script:shotJob = $null
            }
            if ($script:pAgent) {
                $null = Set-PwServer $id @{ transports = @('agent', 'winrm') }
                $rm = Remove-PwAgent $script:pAgent.id -Purge; if ($rm.PSObject.Properties['kind']) { $null = Wait-PwJob $rm.id -TimeoutSec 900 }
                $null = Set-PwServer $id @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id }
            }
            Assert-True ($x.status -eq 'succeeded') "job $($x.id) $($x.status): $($x.error)"
            Assert-True ($samples.Count -gt 0) "job $($x.id): no progress was ever reported"
            # Monotonic: within one (phase, current) the percent never drops;
            # current never goes down; total never changes; current <= total.
            # Scanning and verifying count no updates, so they have no total.
            $bad = @(); $prev = $null; $sawMid = $false; $phases = @(); $total = 0
            foreach ($s in $samples) {
                if ($phases[-1] -ne $s.phase) { $phases += $s.phase }
                if (-not $s.total) { continue }
                $total = $s.total
                if ($s.current -gt $s.total) { $bad += "current $($s.current) > total $($s.total)" }
                if ($s.PSObject.Properties['percent'] -and $null -ne $s.percent -and $s.percent -gt 0 -and $s.percent -lt 100) { $sawMid = $true }
                if ($prev) {
                    if ($s.total -ne $prev.total) { $bad += "total changed $($prev.total) -> $($s.total)" }
                    if ($s.current -lt $prev.current) { $bad += "current dropped $($prev.current) -> $($s.current)" }
                    if ($s.phase -eq $prev.phase -and $s.current -eq $prev.current -and $null -ne $s.percent -and $null -ne $prev.percent -and $s.percent -lt $prev.percent) { $bad += "$($s.phase) percent dropped $($prev.percent) -> $($s.percent)" }
                }
                $prev = $s
            }
            $dur = ((Get-Date $x.finished_at) - (Get-Date $x.started_at)).TotalSeconds
            Assert-True (-not $bad) ("job $($x.id): " + (($bad | Select-Object -Unique) -join '; '))
            $seen = ($samples | ForEach-Object { if ($_.total) { "$($_.phase) $($_.current)/$($_.total)" } else { $_.phase } }) -join ' > '
            Assert-True ($total -ge 1) "job $($x.id): no sample counted any update ($($samples.Count) samples: $seen)"   # one KB can match several updates
            # The worker logs which path ran: "progress: async download",
            # "progress: async install", or "progress: sync fallback, <Begin*> failed (...)".
            $out = if ($x.PSObject.Properties['output']) { [string]$x.output } else { '' }
            # One KB can match several updates. A very small one (a Defender
            # definition) can finish between two samples; the log then has to show
            # that it was counted.
            Assert-True ($total -ge 1 -or ($dur -lt 90 -and $out -match '\[1/\d+\]')) "job $($x.id): no sample counted any update"
            $ran = @([regex]::Matches($out, 'progress: (async (download|install)|sync fallback, \w+ failed \([^)]*\))') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
            $how = if ($ran) { $ran -join '; ' } else { 'path not logged' }
            $path = if ($sawMid) { "intermediate percent seen; $how" } else { "no intermediate percent; $how" }
            # A small update can go from 0 to 100 between two polls, so only the
            # path is checked, not that a percent in between was seen.
            Assert-True ($ran -match '^async' -and -not ($ran -match '^sync fallback')) "job $($x.id): no live percent: $how"
            "$pkg; $($samples.Count) samples; phases $($phases -join '>'); $($prev.current) of $($prev.total); $path; job $([int]$dur) s"
        }
    }
    if ($IncludeWindowsUpdates -and (Get-PwServer -Name 'pw-win2025')) {
        Reset-LabVM @('pw-win2025')
        $id = Get-ServerId 'pw-win2025'
        $null = Test-Step 'pw-win2025: full security install counts N of M correctly' {
            $null = Set-PwServer $id @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id }
            $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500
            $m = @((Invoke-PwApi GET "/servers/$id/updates").items | Where-Object { $_.security }).Count
            $j = Install-PwUpdates $id -SecurityOnly
            $tot = @(); do { Start-Sleep -Seconds 5; $x = Invoke-PwApi GET "/jobs/$($j.id)"; if ($x.progress -and $x.progress.total) { $tot += $x.progress.total } } while (@('queued', 'running') -contains $x.status)
            Assert-True ($x.status -eq 'succeeded') "job $($x.status): $($x.error)"
            $t = @($tot | Select-Object -Unique)
            Assert-True ($t.Count -eq 1 -and $t[0] -eq $m) "totals seen $($t -join ','), security updates listed $m"
            "$m updates, total reported $($t -join ',')"
        }
    }
}

# ===========================================================================
Invoke-Stage 'patching' 'install updates, reboot, update history' {
    Reset-LabVM @('pw-rocky', 'pw-ubuntu', 'pw-win2025')
    $rocky = Get-ServerId 'pw-rocky'
    $null = Set-PwServer $rocky @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-key'].id }
    $null = Start-PwScan $rocky | Wait-PwJob -TimeoutSec 1200
    $null = Test-Step 'pw-rocky: install security updates' {
        $j = Install-PwUpdates $rocky -SecurityOnly | Wait-PwJob -TimeoutSec 3600
        $r = $j.result
        $n = if ($r -and $r.PSObject.Properties['install'] -and $r.install) { ($r.install | ConvertTo-Json -Compress -Depth 3) } else { 'no details' }
        "job $($j.id): $($n.Substring(0, [Math]::Min(100, $n.Length)))"
    }
    $null = Test-Step 'pw-rocky: reboot comes back with a new boot id' {
        $j = Restart-PwServer $rocky | Wait-PwJob -TimeoutSec 1800
        Assert-True ($j.result.boot_before -ne $j.result.boot_after) 'boot id did not change'
        "downtime $($j.result.downtime)"
    }
    $null = Test-Step 'pw-rocky: update history records the changes' {
        $h = @((Invoke-PwApi GET "/reports/update-history?server_id=$rocky&limit=500").items)
        Assert-True ($h.Count -gt 0) 'no history rows'
        "$($h.Count) rows: " + (($h | Group-Object change | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')
    }
    $ubuntu = Get-ServerId 'pw-ubuntu'
    $null = Set-PwServer $ubuntu @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-key'].id }
    $null = Test-Step 'pw-ubuntu: install one named package update (packages list)' {
        $null = Start-PwScan $ubuntu | Wait-PwJob -TimeoutSec 1200
        $u = @((Invoke-PwApi GET "/servers/$ubuntu/updates").items) | Select-Object -First 1
        if (-not $u) { return 'no updates pending; nothing to install' }
        $j = Install-PwUpdates $ubuntu -Packages $u.name | Wait-PwJob -TimeoutSec 2400
        "installed $($u.name) $($u.new_version) (job $($j.id))"
    }
    $null = Test-Step 'a second mutating job on the same server is refused (409)' {
        $j = Restart-PwServer $ubuntu
        $null = Invoke-PwApi POST "/servers/$ubuntu/install" @{} -ExpectStatus 409
        $null = Wait-PwJob $j.id -TimeoutSec 1800
        $true
    }
    $win = Get-ServerId 'pw-win2025'
    $null = Set-PwServer $win @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id; winrm_insecure = $true }
    if ($IncludeWindowsUpdates) {
        $null = Test-Step 'pw-win2025: install security updates (Windows Update)' {
            $null = Start-PwScan $win | Wait-PwJob -TimeoutSec 1800
            $j = Install-PwUpdates $win -SecurityOnly | Wait-PwJob -TimeoutSec 7200; "job $($j.id)"
        }
    } else {
        Add-Result SKIP 'pw-win2025: Windows Update install' 'slow; add -IncludeWindowsUpdates'
    }
    $null = Test-Step 'pw-win2025: reboot over WinRM comes back with a new boot time' {
        $j = Restart-PwServer $win | Wait-PwJob -TimeoutSec 1800
        Assert-True ($j.result.boot_before -ne $j.result.boot_after) 'boot time did not change'
        "downtime $($j.result.downtime)"
    }
}

# ===========================================================================
Invoke-Stage 'os-snapshots' 'os provider: snapshots taken by the OS itself' {
    Reset-LabVM @('pw-rocky', 'pw-ubuntu', 'pw-win2025')
    $null = Test-Step 'os provider exists (only one may)' { $p = Get-OrCreateOsProvider; "provider $($p.id) '$($p.name)'" }
    foreach ($n in @('pw-ubuntu', 'pw-rocky', 'pw-win2025')) {
        $id = Get-ServerId $n
        if ($n -like 'pw-win*') { $null = Set-PwServer $id @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id } }
        else { $null = Set-PwServer $id @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-key'].id } }
        # Patchwright learns the OS from a scan; run on its own, this stage is the first to scan.
        if (-not (Invoke-PwApi GET "/servers/$id").os_family) { $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500 }
        $null = Test-Step "$n`: capabilities name a best method" {
            $c = Invoke-PwApi GET "/servers/$id/os-snapshot/capabilities"
            Assert-True ($c.best) ("no method: " + ($c.notes -join '; '))
            "best $($c.best.method)"
        }
    }
    # dnf_history on Rocky: snapshot, install a package, revert, package gone.
    $rocky = Get-ServerId 'pw-rocky'
    $snap = $null
    if (Test-Step 'pw-rocky: snapshot is ready' { $script:snap = New-PwSnapshot $rocky -Label 'lab os snapshot'; "method $($script:snap.ref.extra.method)" }) {
        $null = Test-Step 'pw-rocky: install a package after the snapshot (tree)' {
            $r = Invoke-LabSsh $Ip['pw-rocky'] 'pwremote' "sudo -n sh -c 'dnf -y -q install tree && rpm -q tree'"
            Assert-True ($r.Code -eq 0) $r.Text; $r.Text
        }
        $null = Test-Step 'pw-rocky: revert removes it again' {
            $null = Restore-PwSnapshot $script:snap.id
            $r = Invoke-LabSsh $Ip['pw-rocky'] 'pwremote' 'rpm -q tree'
            Assert-True ($r.Code -ne 0) "still installed: $($r.Text)"; $r.Text
        }
        $null = Test-Step 'pw-rocky: delete the snapshot' { $null = Remove-PwSnapshot $script:snap.id; $true }
    }
    $win = Get-ServerId 'pw-win2025'
    $null = Test-Step 'pw-win2025: kb_uninstall snapshot taken and deleted' {
        $s = New-PwSnapshot $win -Label 'lab os snapshot'
        $null = Remove-PwSnapshot $s.id
        "method $($s.ref.extra.method)"
    }
}

# ===========================================================================
Invoke-Stage 'hyperv-snapshots' 'hyperv provider on the nested host pw-hv' {
    if (-not (Get-PwServer -Name 'pw-hv')) { Add-Result SKIP 'Hyper-V provider' 'pw-hv is not in the lab (build with -VM ...,hv)'; return }
    $hv = Get-ServerId 'pw-hv'
    $null = Set-PwServer $hv @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id; winrm_insecure = $true }
    $null = Start-PwScan $hv | Wait-PwJob -TimeoutSec 1200
    # What an earlier run left: the guest (with its snapshot target), then the
    # import source and the provider.
    $old = Get-PwServer -Name 'pw-nested'
    if ($old) {
        foreach ($s in @((Invoke-PwApi GET "/servers/$($old.id)/snapshots").items) | Where-Object { $_.status -eq 'ready' -or $_.status -eq 'reverted' }) {
            try { $null = Remove-PwSnapshot $s.id -TimeoutSec 600 } catch { Write-Warning "snapshot $($s.id): $($_.Exception.Message)" }
        }
        Remove-PwServer -Id $old.id
    }
    Remove-LabLeftovers /import-sources 'lab-hyperv'
    Remove-LabLeftovers /snapshot-providers 'lab-hyperv'
    Update-ServerMap
    $prov = $null
    if (-not (Test-Step 'provider lab-hyperv (host_server_id = pw-hv) passes Test' {
        $script:prov = Invoke-PwApi POST /snapshot-providers @{ name = 'lab-hyperv'; kind = 'hyperv'; retention_hours = 24
            settings = @{ host_server_id = $hv; skip_heartbeat = $true } }
        $t = Invoke-PwApi POST "/snapshot-providers/$($script:prov.id)/test"
        Assert-True $t.ok $t.error; $true
    })) { return }
    $src = $null
    $null = Test-Step 'import source lab-hyperv lists pw-nested and links its snapshot target' {
        $script:src = Invoke-PwApi POST /import-sources @{ name = 'lab-hyperv'; kind = 'hyperv'; provider_id = $script:prov.id; settings = @{ include_powered_off = $true } }
        $run = Invoke-PwApi POST "/import-sources/$($script:src.id)/preview"
        $c = @($run.items | Where-Object { $_.name -eq 'pw-nested' })
        Assert-True ($c.Count -eq 1) ('candidates: ' + (($run.items | ForEach-Object { $_.name }) -join ', '))
        $applied = Invoke-PwApi POST "/import-sources/$($script:src.id)/apply" @{ run_id = $run.id; candidates = @($c[0].key); options = @{ snapshot_targets = $true; tags = @('lab') } }
        Assert-True ($applied.status -eq 'ok' -and -not @($applied.items | Where-Object { $_.status -in 'conflict', 'invalid', 'error' })) "apply status $($applied.status)"
        $true
    }
    Update-ServerMap
    $nid = Get-ServerId 'pw-nested'
    $null = Test-Step 'pw-nested: snapshot target points at lab-hyperv and locates the VM' {
        $t = Invoke-PwApi GET "/servers/$nid/snapshot-target"
        Assert-True ($t.provider_id -eq $script:prov.id) "provider $($t.provider_id)"
        $ref = Invoke-PwApi POST "/servers/$nid/snapshot-target/locate"
        "vm $($ref.name) $($ref.id)"
    }
    # A file on the VM's disk is changed after the snapshot, and the revert
    # must bring the old text back. The VM has no OS, so it is turned off and
    # its disk mounted on pw-hv to reach the file. PowerShell Direct into
    # pw-hv, then Hyper-V cmdlets there. (Hyper-V keeps a VM's Notes out of a
    # revert, so they prove nothing.)
    $hvCred = New-Object System.Management.Automation.PSCredential('pw-hv\Administrator', (ConvertTo-SecureString $LabPassword -AsPlainText -Force))
    # Writes $text to the disk if given; returns what the file says.
    $mark = { param([string]$text) Invoke-Command -VMName pw-hv -Credential $hvCred -ArgumentList $text -ScriptBlock {
        param([string]$text)
        $ErrorActionPreference = 'Stop'
        if ((Get-VM -Name pw-nested).State -ne 'Off') { Stop-VM -Name pw-nested -TurnOff -Force }
        $vhd = (Get-VMHardDiskDrive -VMName pw-nested)[0].Path
        $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
        try {
            if ($disk.PartitionStyle -eq 'RAW') { $null = $disk | Initialize-Disk -PartitionStyle MBR -PassThru | New-Partition -UseMaximumSize | Format-Volume -FileSystem NTFS -Confirm:$false }
            $part = Get-Partition -DiskNumber $disk.Number | Select-Object -First 1
            if (-not ([string]$part.DriveLetter).Trim([char]0, ' ')) { $part | Add-PartitionAccessPath -AssignDriveLetter; $part = Get-Partition -DiskNumber $disk.Number | Select-Object -First 1 }
            $file = "$($part.DriveLetter):\mark.txt"
            if ($text) { [IO.File]::WriteAllText($file, $text) }
            [IO.File]::ReadAllText($file)
        } finally { Dismount-VHD -Path $vhd; Start-VM -Name pw-nested }
    } }
    $canDirect = $true
    try { $null = & $mark 'before snapshot' } catch { $canDirect = $false; $noDirect = $_.Exception.Message }
    $snap = $null
    if (Test-Step 'pw-nested: Hyper-V checkpoint taken' { $script:snap = New-PwSnapshot $nid -Label 'lab hyperv'; "checkpoint $($script:snap.ref.name)" }) {
        if ($canDirect) { $null = & $mark 'after snapshot' }
        $null = Test-Step 'pw-nested: revert restores the VM as it was at the snapshot' {
            $null = Restore-PwSnapshot $script:snap.id
            if (-not $canDirect) { return "reverted (VM contents not checked: $noDirect)" }
            $n = & $mark
            Assert-True ($n -eq 'before snapshot') "the file on its disk says '$n'"; "file on its disk back to '$n'"
        }
        $null = Test-Step 'pw-nested: checkpoint deleted' { $null = Remove-PwSnapshot $script:snap.id; $true }
    }
}

# ===========================================================================
Invoke-Stage 'host-checks' 'built-in capture/validate scripts and the lab''s own host checks, side by side, through real reboots' {
    # Two script sets judge the same reboot: Patchwright's built-ins (from
    # GET /validation-scripts) and the lab's own (host-checks\). After a clean
    # reboot both must pass; after a reboot that loses a service, both must
    # fail and name it. Where they disagree the check says which one.
    $mine = Join-Path $PSScriptRoot 'host-checks'
    $all = @(Get-PwItems /validation-scripts)
    function Get-Builtin([string]$name) {
        $s = @($all | Where-Object { $_.builtin -and $_.name -eq $name })[0]
        if (-not $s) { throw "built-in script '$name' not found" }
        if ($s.PSObject.Properties['script'] -and $s.script) { return [string]$s.script }
        [string](Invoke-PwApi GET "/validation-scripts/$($s.id)").script
    }
    function Get-Mine([string]$file) { [IO.File]::ReadAllText((Join-Path $mine $file)) }
    function Set-Line([string]$text, [string]$pattern, [string]$line) { [regex]::Replace($text, "(?m)^$pattern.*$", $line.Replace('$', '$$')) }

    function Invoke-LinuxScript([string]$ip, [string]$text) {
        $f = Join-Path $env:TEMP ("pw-hc-{0}.sh" -f [guid]::NewGuid().ToString('N'))
        [IO.File]::WriteAllText($f, ($text -replace "`r`n", "`n"))
        try {
            $out = & cmd.exe /c "ssh -F NUL -i `"$KeyPath`" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o LogLevel=ERROR pwremote@$ip `"sh -s`" < `"$f`" 2>&1"
            [pscustomobject]@{ Code = $LASTEXITCODE; Text = (($out | ForEach-Object { [string]$_ }) -join ' ').Trim() }
        } finally { Remove-Item $f -ErrorAction SilentlyContinue }
    }
    function Invoke-WindowsScript([string]$vm, [string]$text) {
        Invoke-Direct $vm {
            param($t)
            $p = Join-Path $env:TEMP ('pw-hc-' + [guid]::NewGuid().ToString('N') + '.ps1')
            [IO.File]::WriteAllText($p, $t, (New-Object Text.UTF8Encoding($true)))
            $o = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $p 2>&1
            $code = $LASTEXITCODE
            Remove-Item $p -ErrorAction SilentlyContinue
            [pscustomobject]@{ Code = $code; Text = (($o | ForEach-Object { [string]$_ }) -join ' ').Trim() }
        } @($text)
    }
    function Restart-LinuxAndWait([string]$ip) {
        $before = (Invoke-LabSsh $ip 'pwremote' 'cat /proc/sys/kernel/random/boot_id').Text
        $null = Invoke-LabSsh $ip 'pwremote' "sudo -n sh -c 'sleep 1; systemctl reboot' >/dev/null 2>&1 &"
        $t0 = Get-Date
        do {
            Start-Sleep -Seconds 10
            $now = (Invoke-LabSsh $ip 'pwremote' 'cat /proc/sys/kernel/random/boot_id').Text
        } while (($now -eq $before -or $now -notmatch '^[0-9a-f-]{36}$') -and ((Get-Date) - $t0).TotalMinutes -lt 10)
        if ($now -eq $before -or $now -notmatch '^[0-9a-f-]{36}$') { throw "$ip did not come back from the reboot" }
    }
    function Restart-WindowsAndWait([string]$vm) {
        $before = Invoke-Direct $vm { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }
        try { $null = Invoke-Direct $vm { Restart-Computer -Force } } catch { }
        $t0 = Get-Date; $now = $before
        do {
            Start-Sleep -Seconds 15
            try { $now = Invoke-Direct $vm { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime } } catch { }
        } while ($now -eq $before -and ((Get-Date) - $t0).TotalMinutes -lt 15)
        if ($now -eq $before) { throw "$vm did not come back from the reboot" }
    }
    # Each validator: name, set ("built-in"/"lab"), text. Returns the line of
    # results and whether every one gave the expected exit code.
    function Test-Validators([string]$target, [object[]]$validators, [bool]$expectPass) {
        $rows = @(); $wrong = @()
        foreach ($v in $validators) {
            $r = if ($target -like 'pw-*') { Invoke-WindowsScript $target $v.Text } else { Invoke-LinuxScript $target $v.Text }
            $ok = if ($expectPass) { $r.Code -eq 0 } else { $r.Code -ne 0 }
            $rows += "$($v.Name)=exit $($r.Code)"
            if (-not $ok) { $wrong += "$($v.Name) ($($v.Set)) exit $($r.Code): $($r.Text.Substring(0, [Math]::Min(200, $r.Text.Length)))" }
        }
        Assert-True ($wrong.Count -eq 0) ($wrong -join ' | ')
        $rows -join ', '
    }

    # ---- Linux ------------------------------------------------------------
    foreach ($vm in @('pw-ubuntu', 'pw-rocky')) {
        $addr = $Ip[$vm]   # not $ip: that is the same variable as $Ip
        if (-not (Get-PwServer -Name $vm)) { Add-Result SKIP "$vm host checks" "$vm is not in the lab"; continue }
        Reset-LabVM @($vm)
        $cron = if ($vm -eq 'pw-rocky') { 'crond' } else { 'cron' }
        $ssh = if ($vm -eq 'pw-rocky') { 'sshd' } else { 'ssh' }
        $bCapture = Get-Builtin 'Built-in: Linux - capture state before reboot'
        $bCaptured = Get-Builtin 'Built-in: Linux - validate against captured state'
        $bExpected = Get-Builtin 'Built-in: Linux - validate expected services and ports'
        $bExpected = Set-Line $bExpected 'SERVICES=' "SERVICES=`"$ssh $cron`""
        $bExpected = Set-Line $bExpected 'TCP_PORTS=' 'TCP_PORTS="22"'
        $mExpect = Set-Line (Get-Mine 'linux-expect.sh') 'REQUIRED_SERVICES=' "REQUIRED_SERVICES=`"$ssh $cron`""
        $mExpect = Set-Line $mExpect 'REQUIRED_PORTS=' 'REQUIRED_PORTS="22"'
        $validators = @(
            @{ Name = 'built-in captured'; Set = 'built-in'; Text = $bCaptured },
            @{ Name = 'built-in expected'; Set = 'built-in'; Text = $bExpected },
            @{ Name = 'lab validate'; Set = 'lab'; Text = (Get-Mine 'linux-validate.sh') },
            @{ Name = 'lab expect'; Set = 'lab'; Text = $mExpect })

        $null = Test-Step "$vm`: capture with both sets, clean reboot, all four validators pass" {
            $c1 = Invoke-LinuxScript $addr $bCapture; Assert-True ($c1.Code -eq 0) "built-in capture exit $($c1.Code): $($c1.Text)"
            $c2 = Invoke-LinuxScript $addr (Get-Mine 'linux-drain.sh'); Assert-True ($c2.Code -eq 0) "lab drain exit $($c2.Code): $($c2.Text)"
            Restart-LinuxAndWait $addr
            Test-Validators $addr $validators $true
        }
        $null = Test-Step "$vm`: $cron running at capture but disabled, reboot: all four validators fail and name it" {
            $null = Invoke-LabSsh $addr 'pwremote' "sudo -n sh -c 'systemctl disable $cron'"
            try {
                $c1 = Invoke-LinuxScript $addr $bCapture; Assert-True ($c1.Code -eq 0) "built-in capture exit $($c1.Code)"
                $c2 = Invoke-LinuxScript $addr (Get-Mine 'linux-drain.sh'); Assert-True ($c2.Code -eq 0) "lab drain exit $($c2.Code)"
                Restart-LinuxAndWait $addr
                # Short waits: the failure is certain, no need to wait 5 minutes each.
                $short = @($validators | ForEach-Object {
                    $t = $_.Text -replace '(?m)^WAIT=\d+', 'WAIT=30' -replace '(?m)^WAIT_SECONDS=\d+', 'WAIT_SECONDS=30'
                    @{ Name = $_.Name; Set = $_.Set; Text = $t } })
                $r = Test-Validators $addr $short $false
                foreach ($v in $short) {
                    $o = Invoke-LinuxScript $addr $v.Text
                    Assert-True ($o.Text -match [regex]::Escape($cron)) "$($v.Name) ($($v.Set)) failed without naming $cron`: $($o.Text)"
                }
                $r
            } finally {
                $null = Invoke-LabSsh $addr 'pwremote' "sudo -n sh -c 'systemctl enable --now $cron'"
            }
        }
    }

    # ---- Windows ----------------------------------------------------------
    foreach ($vm in @('pw-win11', 'pw-win2025')) {
        try { $null = Invoke-Direct $vm { 1 } } catch { Add-Result SKIP "$vm host checks" "$vm does not answer: $($_.Exception.Message)"; continue }
        Reset-LabVM @($vm)
        # Server Core has no print spooler.
        $svc = if ($vm -eq 'pw-win2025') { 'MSDTC' } else { 'Spooler' }
        $bCapture = Get-Builtin 'Built-in: Windows - capture state before reboot'
        $bAfter = Get-Builtin 'Built-in: Windows - validate after reboot'
        $bExpected = Set-Line (Get-Builtin 'Built-in: Windows - validate expected services and ports') '\$Services\s*=' "`$Services = @('$svc', 'WinRM')"
        $bExpected = Set-Line $bExpected '\$TcpPorts\s*=' '$TcpPorts = @(5986)'
        $mExpect = Set-Line (Get-Mine 'windows-expect.ps1') '\$RequiredServices\s*=' "`$RequiredServices = @('$svc', 'WinRM')"
        $mExpect = Set-Line $mExpect '\$RequiredPorts\s*=' '$RequiredPorts = @(5986)'
        $validators = @(
            @{ Name = 'built-in after-reboot'; Set = 'built-in'; Text = $bAfter },
            @{ Name = 'built-in expected'; Set = 'built-in'; Text = $bExpected },
            @{ Name = 'lab validate'; Set = 'lab'; Text = (Get-Mine 'windows-validate.ps1') },
            @{ Name = 'lab expect'; Set = 'lab'; Text = $mExpect })

        $null = Test-Step "$vm`: capture with both sets, clean reboot, all four validators pass" {
            $c1 = Invoke-WindowsScript $vm $bCapture; Assert-True ($c1.Code -eq 0) "built-in capture exit $($c1.Code): $($c1.Text)"
            $c2 = Invoke-WindowsScript $vm (Get-Mine 'windows-drain.ps1'); Assert-True ($c2.Code -eq 0) "lab drain exit $($c2.Code): $($c2.Text)"
            Restart-WindowsAndWait $vm
            Test-Validators $vm $validators $true
        }
        $null = Test-Step "$vm`: $svc running at capture and then set to Manual, reboot: all four validators fail and name it" {
            try {
                $c1 = Invoke-WindowsScript $vm $bCapture; Assert-True ($c1.Code -eq 0) "built-in capture exit $($c1.Code)"
                $c2 = Invoke-WindowsScript $vm (Get-Mine 'windows-drain.ps1'); Assert-True ($c2.Code -eq 0) "lab drain exit $($c2.Code)"
                $null = Invoke-Direct $vm { param($s) Set-Service $s -StartupType Manual } @($svc)
                Restart-WindowsAndWait $vm
                $short = @($validators | ForEach-Object {
                    @{ Name = $_.Name; Set = $_.Set; Text = ($_.Text -replace '(?m)^\$WaitSeconds\s*=\s*\d+', '$WaitSeconds = 45') } })
                $r = Test-Validators $vm $short $false
                foreach ($v in $short) {
                    $o = Invoke-WindowsScript $vm $v.Text
                    Assert-True ($o.Text -match $svc) "$($v.Name) ($($v.Set)) failed without naming ${svc}: $($o.Text)"
                }
                $r
            } finally {
                $null = Invoke-Direct $vm { param($s) Set-Service $s -StartupType Automatic; Start-Service $s } @($svc)
            }
        }
    }
}

# ===========================================================================
Invoke-Stage 'deployments' 'validation scripts, reboot ordering, success and auto-revert' {
    Reset-LabVM @('pw-ubuntu', 'pw-rocky')
    $ubuntu = Get-ServerId 'pw-ubuntu'; $rocky = Get-ServerId 'pw-rocky'
    foreach ($id in @($ubuntu, $rocky)) { $null = Set-PwServer $id @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-key'].id } }
    foreach ($id in @($ubuntu, $rocky)) { $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1200 }
    $null = Get-OrCreateOsProvider
    # Not lab-plan-*: lab-plan-ha belongs to ha-groups. Schedules go with their plan.
    foreach ($n in 'lab-plan-ok', 'lab-plan-revert', 'lab-plan-win') { Remove-LabLeftovers /deployment-plans $n }
    Remove-LabLeftovers /validation-scripts 'lab-val-*'
    Remove-LabServerRebootRules
    Clear-LabRolloutLimits @($ubuntu, $rocky)

    $ok = $null; $bad = $null
    $null = Test-Step 'validation scripts are versioned (PUT makes version 2)' {
        $script:ok = Invoke-PwApi POST /validation-scripts @{ name = 'lab-val-ok'; os_family = 'linux'; shell = 'posix'; timeout_sec = 60; script = "test -s /etc/os-release`n" }
        $v2 = Invoke-PwApi PUT "/validation-scripts/$($script:ok.id)" @{ name = 'lab-val-ok'; os_family = 'linux'; shell = 'posix'; timeout_sec = 60; script = "test -s /etc/os-release && echo validated`n" }
        $full = Invoke-PwApi GET "/validation-scripts/$($script:ok.id)"
        Assert-True ($v2.version -eq 2 -and @($full.versions).Count -eq 2) "version $($v2.version), $(@($full.versions).Count) versions"
        $true
    }
    $null = Test-Step 'failing validation script created' {
        $script:bad = Invoke-PwApi POST /validation-scripts @{ name = 'lab-val-fail'; os_family = 'linux'; shell = 'posix'; timeout_sec = 60; script = "echo 'deliberate failure'`nexit 1`n" }
        $true
    }
    $null = Test-Step 'reboot dependency pw-ubuntu -> pw-rocky; the reverse is a cycle (409)' {
        $null = Invoke-PwApi POST /reboot-dependencies @{ before_server_id = $ubuntu; after_server_id = $rocky }
        $null = Invoke-PwApi POST /reboot-dependencies @{ before_server_id = $rocky; after_server_id = $ubuntu } -ExpectStatus 409
        $true
    }
    # A fuller graph for the Dependencies page: the DC reboots before its
    # members, the members before the Hyper-V host (where they exist).
    foreach ($pair in @(@('pw-dc', 'pw-win2025'), @('pw-dc', 'pw-win11'), @('pw-win2025', 'pw-hv'), @('pw-rocky', 'pw-hv'))) {
        if ((Get-PwServer -Name $pair[0]) -and (Get-PwServer -Name $pair[1])) {
            try { $null = Invoke-PwApi POST /reboot-dependencies @{ before_server_id = (Get-ServerId $pair[0]); after_server_id = (Get-ServerId $pair[1]) } } catch { }
        }
    }
    Save-Shots @(@{ Name = '10-dependencies-servers'; Path = '/dependencies?view=servers&all=1'; Wait = 6 },
        @{ Name = '11-dependencies-selected-rocky'; Path = "/dependencies?view=servers&all=1&server=$rocky"; Wait = 6 },
        @{ Name = '12-dependencies-groups'; Path = '/dependencies?view=groups'; Wait = 6 },
        @{ Name = '13-dependencies-no-boxes'; Path = '/dependencies?view=servers&boxes=0'; Wait = 6 },
        @{ Name = '14-server-ubuntu-updates'; Path = "/servers/$ubuntu"; Wait = 4 })
    $plan = $null
    if (Test-Step 'plan lab-plan-ok saved' {
        $script:plan = Invoke-PwApi POST /deployment-plans @{
            name = 'lab-plan-ok'; description = 'lab: security updates, snapshot, reboot in order, validate'
            target_server_ids = @($ubuntu, $rocky); target_group_ids = @()
            snapshot = $true; snapshot_required = $false; install = @{ security_only = $true }; reboot = 'always'
            # A service both have: SSH is ssh on Ubuntu and sshd on Rocky.
            checks = @(@{ kind = 'host_reachable' }, @{ kind = 'tcp_port'; arg = '22' }, @{ kind = 'service_running'; arg = 'systemd-logind' })
            validations = @(@{ script_id = $script:ok.id; version = 0 })
            revert_on_failure = $true; max_parallel = 2; max_failures = 0; health_check_timeout_sec = 900 }
        $true
    }) {
        $null = Test-Step 'deployment lab-plan-ok succeeds, reboots in two waves (ubuntu before rocky)' {
            $d = Invoke-PwApi POST /deployments @{ plan_id = $script:plan.id }
            # Mid-flight pictures: one early (snapshots), one once a server is past install.
            Start-Sleep -Seconds 20
            Save-Shots @(@{ Name = '20-deployment-running-early'; Path = "/deployments/$($d.id)"; Wait = 4 })
            $t0 = Get-Date
            do { Start-Sleep -Seconds 10; $x = Invoke-PwApi GET "/deployments/$($d.id)" } while ($x.status -eq 'running' -and -not (@($x.servers | Where-Object { @('rebooting', 'checking', 'validating') -contains $_.stage }).Count) -and ((Get-Date) - $t0).TotalMinutes -lt 30)
            Save-Shots @(@{ Name = '21-deployment-running-reboot-waves'; Path = "/deployments/$($d.id)"; Wait = 4 }, @{ Name = '22-dependencies-during-deployment'; Path = '/dependencies?view=servers&all=1'; Wait = 6 })
            $d = Wait-PwDeployment $d.id
            Save-Shots @(@{ Name = '23-deployment-succeeded'; Path = "/deployments/$($d.id)"; Wait = 4 }, @{ Name = '24-deployments-list'; Path = '/deployments'; Wait = 4 })
            $stages = ($d.servers | ForEach-Object { "$($_.server_id)=$($_.stage)/w$($_.wave)" }) -join ' '
            Assert-True ($d.status -eq 'succeeded') "status $($d.status) $($d.error) [$stages]"
            $wu = @($d.servers | Where-Object { $_.server_id -eq $ubuntu })[0].wave
            $wr = @($d.servers | Where-Object { $_.server_id -eq $rocky })[0].wave
            Assert-True ($wu -lt $wr) "waves ubuntu $wu, rocky $wr"
            Assert-True (@($d.servers | Where-Object { -not $_.rebooted }).Count -eq 0) 'a server was not rebooted'
            $stages
        }
        $null = Test-Step 'schedule on lab-plan-ok gets a next_run_at, can be disabled and deleted' {
            $new = @{ plan_id = $script:plan.id; name = 'lab-schedule'; cron = '0 3 1 1 *'; tz = 'America/Los_Angeles'; enabled = $true
                maintenance_window = @{ weekdays = @(); start = '01:00'; end = '05:00'; tz = 'America/Los_Angeles' } }
            $s = Invoke-PwApi POST /schedules $new
            Assert-True ($s.next_run_at) 'no next_run_at'
            $s2 = Invoke-PwApi PATCH "/schedules/$($s.id)" @{ enabled = $false }
            $null = Invoke-PwApi DELETE "/schedules/$($s.id)"
            # Made again to look at, disabled so that it never starts a deployment.
            $new.enabled = $false
            $null = Invoke-PwApi POST /schedules $new
            "next run $($s.next_run_at)"
        }
    }
    Reset-LabVM @('pw-ubuntu')
    $null = Test-Step 'deployment with a failing validation reverts the snapshot and fails' {
        # pw-ubuntu has no disk-level snapshot method, so a revert reinstalls
        # the old package versions. Ubuntu drops superseded security updates
        # from its archive, so only an update from a version that is still
        # there can be undone: patch is at the version Ubuntu released with.
        $pkg = 'patch'
        # A newer cloud image already has the security update: go back to the
        # release version so that there is an update to install.
        $down = Invoke-LabSsh $Ip['pw-ubuntu'] 'pwremote' ('sudo -n sh -c ''apt-get -q update >/dev/null; v=$(apt-cache madison patch | grep noble/main | head -n1 | cut -d\| -f2 | tr -d [:blank:]); DEBIAN_FRONTEND=noninteractive apt-get install -y -q --allow-downgrades patch=$v''')
        Assert-True ($down.Code -eq 0) "could not put patch back to its release version: $($down.Text)"
        $before = (Invoke-LabSsh $Ip['pw-ubuntu'] 'pwremote' "dpkg-query -W $pkg").Text
        $null = Start-PwScan $ubuntu | Wait-PwJob -TimeoutSec 1200
        Assert-True (@((Invoke-PwApi GET "/servers/$ubuntu/updates").items | Where-Object { $_.name -eq $pkg }).Count) "no update offered for $pkg ($before)"
        $p = Invoke-PwApi POST /deployment-plans @{
            name = 'lab-plan-revert'; target_server_ids = @($ubuntu); target_group_ids = @()
            snapshot = $true; snapshot_required = $true; install = @{ packages = @($pkg) }; reboot = 'never'
            checks = @(); validations = @(@{ script_id = $script:bad.id; version = 0 })
            revert_on_failure = $true; max_parallel = 1; max_failures = 0; health_check_timeout_sec = 900 }
        $script:revertPlan = $p.id
        $d = Invoke-PwApi POST /deployments @{ plan_id = $p.id }
        $d = Wait-PwDeployment $d.id
        Save-Shots @(@{ Name = '30-deployment-failed-reverted'; Path = "/deployments/$($d.id)"; Wait = 4 })
        $sv = @($d.servers)[0]
        Assert-True ($d.status -eq 'failed') "deployment $($d.status)"
        Assert-True ($sv.stage -eq 'failed' -and $sv.reverted) "stage $($sv.stage), reverted $($sv.reverted), error $($sv.error)"
        Assert-True ($sv.output -match 'deliberate failure') 'validation output not captured'
        $job = Invoke-PwApi GET "/jobs/$($sv.install_job_id)"
        Assert-True (@($job.result.install.installed | Where-Object { $_.name -eq $pkg }).Count) "$pkg was not updated, so there was nothing to revert"
        $after = (Invoke-LabSsh $Ip['pw-ubuntu'] 'pwremote' "dpkg-query -W $pkg").Text
        Assert-True ($after -eq $before) "$pkg is '$after' after the revert, was '$before'"
        "reverted to $($after -replace '\s+', ' '); validation output captured"
    }
    $null = Test-Step 'updates that cannot be undone need the second step before anything is installed' {
        # Ask for all updates, then use one that Ubuntu's archive no longer
        # has the old version of.
        $null = Invoke-PwApi PATCH "/deployment-plans/$($script:revertPlan)" @{ install = @{ packages = @(); security_only = $false }; validations = @(@{ script_id = $script:ok.id; version = 0 }) }
        $c = Invoke-PwApi POST "/deployment-plans/$($script:revertPlan)/undo-check" @{}
        Assert-True (@($c.problems).Count -eq 1 -and @($c.problems[0].packages).Count -ge 1) "undo-check: $($c | ConvertTo-Json -Depth 5 -Compress)"
        Save-Shots @(@{ Name = '31-deployment-undo-step'; Path = '/deployments'; Wait = 4
            Js = "(async () => { [...document.querySelectorAll('tr')].find(r => r.textContent.includes('lab-plan-revert')).querySelector('.btn-primary').click(); await new Promise(r => setTimeout(r, 500)); document.querySelector('.modal .btn-primary').click(); for (let i = 0; i < 120 && !document.querySelector('.modal input[type=checkbox]'); i++) await new Promise(r => setTimeout(r, 1000)) })()" })
        $pkg = @($c.problems[0].packages)[0]
        $null = Invoke-PwApi PATCH "/deployment-plans/$($script:revertPlan)" @{ install = @{ packages = @($pkg) } }
        $before = (Invoke-LabSsh $Ip['pw-ubuntu'] 'pwremote' "dpkg-query -W $pkg").Text
        $d = Wait-PwDeployment (Invoke-PwApi POST /deployments @{ plan_id = $script:revertPlan }).id
        $sv = @($d.servers)[0]
        Assert-True ($d.status -eq 'failed' -and -not $sv.install_job_id -and $sv.error -match 'cannot be undone') "without acceptance: $($d.status), install job '$($sv.install_job_id)', $($sv.error)"
        Assert-True ((Invoke-LabSsh $Ip['pw-ubuntu'] 'pwremote' "dpkg-query -W $pkg").Text -eq $before) "$pkg changed although the deployment was refused"
        $d = Wait-PwDeployment (Invoke-PwApi POST /deployments @{ plan_id = $script:revertPlan; accept_no_snapshot = @($ubuntu) }).id
        $sv = @($d.servers)[0]
        Assert-True ($d.status -eq 'succeeded' -and -not $sv.snapshot_id -and $sv.snapshot_note -match 'accepted by') "accepted: $($d.status) $($d.error) $($sv.error), note '$($sv.snapshot_note)'"
        "$($pkg): refused, then installed once accepted"
    }
    $null = Test-Step 'deployments report counts the reverted server' {
        $r = @((Invoke-PwApi GET '/reports/deployments?limit=10').items)
        Assert-True (@($r | Where-Object { $_.reverted -ge 1 }).Count -ge 1) 'no run with reverted >= 1'
        "$($r.Count) runs"
    }
    if ($IncludeWindowsUpdates) {
        Reset-LabVM @('pw-win2025')
        $win = Get-ServerId 'pw-win2025'
        $null = Set-PwServer $win @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id }
        $null = Test-Step 'Windows deployment with a PowerShell validation succeeds' {
            $v = Invoke-PwApi POST /validation-scripts @{ name = 'lab-val-win'; os_family = 'windows'; shell = 'powershell'; timeout_sec = 120
                script = "if ((Get-Service WinRM).Status -ne 'Running') { exit 1 }`n" }
            $p = Invoke-PwApi POST /deployment-plans @{ name = 'lab-plan-win'; target_server_ids = @($win); target_group_ids = @()
                snapshot = $true; snapshot_required = $false; install = @{ security_only = $true }; reboot = 'if_required'
                checks = @(@{ kind = 'service_running'; arg = 'WinRM' }); validations = @(@{ script_id = $v.id; version = 0 })
                revert_on_failure = $false; max_parallel = 1; max_failures = 0; health_check_timeout_sec = 1800 }
            $d = Wait-PwDeployment (Invoke-PwApi POST /deployments @{ plan_id = $p.id }).id 10800
            Assert-True ($d.status -eq 'succeeded') "status $($d.status) $($d.error)"; $true
        }
    } else {
        Add-Result SKIP 'Windows deployment' 'slow; add -IncludeWindowsUpdates'
    }
}

# ===========================================================================
Invoke-Stage 'artifacts' 'upload and deploy a Linux and a Windows artifact' {
    $tmp = Join-Path $env:TEMP 'pwlab-artifacts'
    New-Item -ItemType Directory -Force $tmp | Out-Null
    $ver = Get-Date -Format 'yyyyMMdd.HHmmss'
    $sh = Join-Path $tmp 'lab-hello.sh'
    [IO.File]::WriteAllText($sh, "#!/bin/sh`necho 'lab artifact $ver' > /tmp/pw-lab-artifact.txt`n")
    $ps = Join-Path $tmp 'lab-hello.ps1'
    [IO.File]::WriteAllText($ps, "Set-Content -Path C:\Lab\pw-artifact.txt -Value 'lab artifact $ver'`r`n")
    $ubuntu = Get-ServerId 'pw-ubuntu'; $win = Get-ServerId 'pw-win2025'
    $null = Set-PwServer $ubuntu @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-key'].id }
    $null = Set-PwServer $win @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id }

    $null = Test-Step 'Linux sh artifact: upload, deploy, file written' {
        $a = Send-PwArtifact -Name lab-hello-linux -Version $ver -OSFamily linux -File $sh -InstallCommand 'sh {file}'
        $null = Install-PwArtifact $ubuntu -ArtifactId $a.id | Wait-PwJob -TimeoutSec 600
        $r = Invoke-LabSsh $Ip['pw-ubuntu'] 'pwremote' 'cat /tmp/pw-lab-artifact.txt'
        Assert-True ($r.Text -match [regex]::Escape($ver)) "file says: $($r.Text)"; "sha256 $($a.sha256.Substring(0, 12))..."
    }
    $null = Test-Step 'the same name+version cannot be uploaded twice (409)' {
        try { $null = Send-PwArtifact -Name lab-hello-linux -Version $ver -OSFamily linux -File $sh -InstallCommand 'sh {file}'; return $false } catch { Assert-True ($_.Exception.Message -match '409') $_.Exception.Message; $true }
    }
    $null = Test-Step 'a Linux artifact is refused for a Windows server' {
        $a = @((Get-PwItems /artifacts) | Where-Object { $_.name -eq 'lab-hello-linux' })[0]
        $id = @($a.versions)[0].id
        $null = Invoke-PwApi POST "/servers/$win/deploy-artifact" @{ artifact_id = $id } -ExpectStatus 400; $true
    }
    $null = Test-Step 'Windows ps1 artifact: upload, deploy, file written' {
        $a = Send-PwArtifact -Name lab-hello-windows -Version $ver -OSFamily windows -File $ps -InstallCommand 'powershell -NoProfile -ExecutionPolicy Bypass -File {file}'
        $null = Install-PwArtifact $win -ArtifactId $a.id | Wait-PwJob -TimeoutSec 600
        $r = Invoke-LabSsh $Ip['pw-win2025'] 'pwremote' 'type C:\Lab\pw-artifact.txt'
        Assert-True ($r.Text -match [regex]::Escape($ver)) "file says: $($r.Text)"; $true
    }
    $null = Test-Step 'server artifact history lists the deployment' {
        $h = @((Invoke-PwApi GET "/servers/$ubuntu/artifacts").items); Assert-True ($h.Count -ge 1) 'empty'; "$($h.Count) entries"
    }
}

# ===========================================================================
Invoke-Stage 'apps' 'third-party application check' {
    $null = Test-Step 'the app catalog has built-in apps' { $a = @((Invoke-PwApi GET /apps).items); Assert-True ($a.Count -gt 0) 'empty'; "$($a.Count) apps" }
    foreach ($n in @('pw-ubuntu', 'pw-win2025')) {
        $id = Get-ServerId $n
        $null = Test-Step "$n`: app-check job succeeds and the app list answers" {
            $j = Invoke-PwApi POST "/servers/$id/app-check" | Wait-PwJob -TimeoutSec 900
            $l = @((Invoke-PwApi GET "/servers/$id/apps").items)
            "$($l.Count) apps detected"
        }
    }
}

# ===========================================================================
Invoke-Stage 'rbac' 'group-scoped users see and do only what their group allows' {
    $ubuntu = Get-ServerId 'pw-ubuntu'; $rocky = Get-ServerId 'pw-rocky'
    foreach ($u in (Get-PwItems /users) | Where-Object { $_.username -eq 'lab-viewer' -or $_.username -eq 'lab-operator' }) { $null = Invoke-PwApi DELETE "/users/$($u.id)" }
    Remove-LabLeftovers /groups 'lab-ubuntu-only'
    $g = Invoke-PwApi POST /groups @{ name = 'lab-ubuntu-only'; description = 'lab RBAC test'; server_ids = @($ubuntu) }
    $pw = 'Lab-' + [Guid]::NewGuid().ToString('N').Substring(0, 16) + '!a1'
    $null = Invoke-PwApi POST /users @{ username = 'lab-viewer'; display_name = 'Lab viewer'; email = 'lab-viewer@pwlab.test'; password = $pw; roles = @()
        group_roles = @(@{ role = 'viewer'; group_id = $g.id }) }
    $null = Invoke-PwApi POST /users @{ username = 'lab-operator'; display_name = 'Lab operator'; email = 'lab-operator@pwlab.test'; password = $pw; roles = @()
        group_roles = @(@{ role = 'operator'; group_id = $g.id }) }
    $v = Connect-Patchwright -BaseUrl $BaseUrl -Username lab-viewer -Password $pw -NotDefault
    $o = Connect-Patchwright -BaseUrl $BaseUrl -Username lab-operator -Password $pw -NotDefault
    $null = Test-Step 'viewer lists only the servers in its group' {
        $l = @(Get-PwItems /servers -Session $v)
        Assert-True ($l.Count -eq 1 -and $l[0].id -eq $ubuntu) ('sees: ' + (($l | ForEach-Object { $_.name }) -join ', ')); $true
    }
    $null = Test-Step 'viewer gets 404 for a server outside its group' { $null = Invoke-PwApi GET "/servers/$rocky" -ExpectStatus 404 -Session $v; $true }
    $null = Test-Step 'viewer gets 403 when it tries to scan its own server' { $null = Invoke-PwApi POST "/servers/$ubuntu/scan" -ExpectStatus 403 -Session $v; $true }
    $null = Test-Step 'viewer gets 403 on credentials (global admin only)' { $null = Invoke-PwApi GET /credentials -ExpectStatus 403 -Session $v; $true }
    $null = Test-Step 'operator may scan its server' { $j = Invoke-PwApi POST "/servers/$ubuntu/scan" -Session $o; $null = Wait-PwJob $j.id -TimeoutSec 900; $true }
    $null = Test-Step 'operator gets 404 scanning a server outside its group' { $null = Invoke-PwApi POST "/servers/$rocky/scan" -ExpectStatus 404 -Session $o; $true }
    $null = Test-Step 'operator gets 403 adding a server (global admin only)' {
        $null = Invoke-PwApi POST /servers @{ name = 'lab-nope'; address = '192.0.2.1'; transports = @('ssh') } -ExpectStatus 403 -Session $o; $true
    }
    $null = Test-Step 'request without the CSRF header is refused' {
        # Same cookies, but none of the session's default headers: a WebRequestSession
        # replays the X-Requested-With header given at login on every request.
        $bare = New-Object Microsoft.PowerShell.Commands.WebRequestSession; $bare.Cookies = $o.Web.Cookies
        try { $null = Invoke-WebRequest "$BaseUrl/api/v1/servers/$ubuntu/scan" -Method POST -WebSession $bare -UseBasicParsing; $false }
        catch { $c = [int]$_.Exception.Response.StatusCode; Assert-True ($c -eq 403 -or $c -eq 400) "HTTP $c"; "HTTP $c" }
    }
}

# ===========================================================================
Invoke-Stage 'ad-import' 'Active Directory import (LDAPS) from pw-dc' {
    if (-not (Get-PwServer -Name 'pw-dc')) { Add-Result SKIP 'AD import' 'pw-dc is not in the lab'; return }
    Remove-LabLeftovers /import-sources 'lab-ad'
    $null = Test-Step 'AD source previews the domain computers' {
        $src = Invoke-PwApi POST /import-sources @{ name = 'lab-ad'; kind = 'ad'; credential_id = $script:Cred['lab-ldap'].id
            settings = @{ url = "ldaps://pw-dc.$DomainName"; base_dn = 'DC=' + ($DomainName -replace '\.', ',DC='); insecure = $true; ou_tags = $true } }
        $run = Invoke-PwApi POST "/import-sources/$($src.id)/preview"
        $names = @($run.items | ForEach-Object { $_.name })
        Assert-True ($names -contains 'pw-dc' -and $names -contains 'pw-win2025') ('found: ' + ($names -join ', '))
        ($run.items | ForEach-Object { "$($_.name)=$($_.status)" }) -join ' '
    }
}

# ===========================================================================
Invoke-Stage 'linux-distros' 'one VM per other supported Linux distro (scale profile): scan, patch, reboot, RHEL subscription check' {
    # Built with: New-PatchwrightLab.ps1 -VM debian11,...,rhel10. Only the VMs
    # that exist and answer on SSH are tested.
    $distros = @(
        @{ Vm = 'pw-debian11'; Octet = 41; Id = 'debian'; Driver = 'apt' }
        @{ Vm = 'pw-debian12'; Octet = 42; Id = 'debian'; Driver = 'apt' }
        @{ Vm = 'pw-debian13'; Octet = 43; Id = 'debian'; Driver = 'apt' }
        @{ Vm = 'pw-ubuntu2204'; Octet = 44; Id = 'ubuntu'; Driver = 'apt' }
        @{ Vm = 'pw-alma8'; Octet = 45; Id = 'almalinux'; Driver = 'dnf' }
        @{ Vm = 'pw-alma9'; Octet = 46; Id = 'almalinux'; Driver = 'dnf' }
        @{ Vm = 'pw-alma10'; Octet = 63; Id = 'almalinux'; Driver = 'dnf' }
        @{ Vm = 'pw-rocky8'; Octet = 47; Id = 'rocky'; Driver = 'dnf' }
        @{ Vm = 'pw-centos7'; Octet = 48; Id = 'centos'; Driver = 'yum' }
        @{ Vm = 'pw-stream9'; Octet = 49; Id = 'centos'; Driver = 'dnf' }
        @{ Vm = 'pw-stream10'; Octet = 61; Id = 'centos'; Driver = 'dnf' }
        @{ Vm = 'pw-fedora44'; Octet = 50; Id = 'fedora'; Driver = 'dnf' }
        @{ Vm = 'pw-fedora45'; Octet = 51; Id = 'fedora'; Driver = 'dnf' }
        @{ Vm = 'pw-leap156'; Octet = 52; Id = 'opensuse-leap'; Driver = 'zypper' }
        @{ Vm = 'pw-leap160'; Octet = 62; Id = 'opensuse-leap'; Driver = 'zypper' }
        @{ Vm = 'pw-ol8'; Octet = 53; Id = 'ol'; Driver = 'dnf' }
        @{ Vm = 'pw-ol9'; Octet = 54; Id = 'ol'; Driver = 'dnf' }
        @{ Vm = 'pw-ol10'; Octet = 55; Id = 'ol'; Driver = 'dnf' }
        @{ Vm = 'pw-al2023'; Octet = 56; Id = 'amzn'; Driver = 'dnf' }
        @{ Vm = 'pw-al2027'; Octet = 64; Id = 'amzn'; Driver = 'dnf' }
        @{ Vm = 'pw-al2'; Octet = 57; Id = 'amzn'; Driver = 'yum' }
        @{ Vm = 'pw-rhel8'; Octet = 58; Id = 'rhel'; Driver = 'dnf' }
        @{ Vm = 'pw-rhel9'; Octet = 59; Id = 'rhel'; Driver = 'dnf' }
        @{ Vm = 'pw-rhel10'; Octet = 60; Id = 'rhel'; Driver = 'dnf' }
    )
    # To retest only some of them, put their names (al2027,debian12) in this
    # file; it is used once.
    $only = Join-Path $LabRoot 'distros-only.txt'
    if (Test-Path $only) {
        $want = @((Get-Content $only -Raw) -split '[,\s]+' | Where-Object { $_ })
        Remove-Item $only
        $distros = @($distros | Where-Object { $want -contains ($_.Vm -replace '^pw-', '') })
        Write-Host "  .... only $($want -join ', ') (distros-only.txt)"
    }
    if (-not $script:Cred.ContainsKey('lab-ssh-key')) { Update-CredMap }
    $tested = 0
    foreach ($d in $distros) {
        $vm = $d.Vm
        $addr = "$SubnetPrefix.$($d.Octet)"   # not $ip: that is the same variable as $Ip
        $tc = New-Object System.Net.Sockets.TcpClient
        try { $up = $tc.BeginConnect($addr, 22, $null, $null).AsyncWaitHandle.WaitOne(1500) -and $tc.Connected } catch { $up = $false }
        $tc.Close()
        if (-not $up) { Add-Result SKIP "$vm" 'not built or not answering on SSH'; continue }
        $tested++
        $Ip[$vm] = $addr
        if (-not (Get-PwServer -Name $vm)) {
            $null = New-PwServer -Name $vm -Address $addr -Transports ssh -CredentialId $script:Cred['lab-ssh-key'].id -Tags lab
            Update-ServerMap
        }
        Reset-LabVM @($vm)
        if (-not (Test-ScanVia $vm @('ssh') 'lab-ssh-key' 'linux' $d.Driver $d.Id)) { continue }
        $id = Get-ServerId $vm
        $before = @((Invoke-PwApi GET "/servers/$id/updates").items).Count

        if ($d.Id -eq 'rhel') {
            $null = Test-Step "$vm`: scan logs RHEL subscription OK" {
                $j = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500
                $log = (Invoke-PwApi GET "/jobs/$($j.id)").output
                Assert-True ($log -match 'RHEL subscription OK') 'no "RHEL subscription OK" line in the scan log'
                [regex]::Match($log, 'RHEL subscription OK[^\r\n]*').Value
            }
            # Hide the registration instead of unregistering: unregistering
            # deletes it at Red Hat, and the lab-baseline checkpoint holds it.
            $null = Test-Step "$vm`: scan fails with not-registered when the registration is gone" {
                $hide = Invoke-LabSsh $addr 'pwremote' "sudo -n sh -c 'mkdir -p /root/pw-sub && mv /etc/pki/consumer /etc/pki/entitlement /etc/yum.repos.d/redhat.repo /root/pw-sub/'"
                Assert-True ($hide.Code -eq 0) "could not hide the registration: $($hide.Text)"
                try {
                    $j = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500 -AllowFailure
                    Assert-True ($j.status -eq 'failed' -and $j.error -match 'not-registered') "job $($j.id) $($j.status): $($j.error)"
                    "job $($j.id): $($j.error)"
                } finally {
                    $null = Invoke-LabSsh $addr 'pwremote' "sudo -n sh -c 'rm -rf /etc/pki/consumer /etc/pki/entitlement /etc/yum.repos.d/redhat.repo; mv /root/pw-sub/consumer /root/pw-sub/entitlement /etc/pki/; mv /root/pw-sub/redhat.repo /etc/yum.repos.d/'"
                }
            }
        }

        if (-not $before) { Add-Result SKIP "$vm`: install updates" 'nothing pending' }
        else {
            $null = Test-Step "$vm`: install updates" {
                $j = Install-PwUpdates $id | Wait-PwJob -TimeoutSec 3600
                "job $($j.id), $before were pending"
            }
        }
        $null = Test-Step "$vm`: reboot and reconnect" {
            $b0 = (Invoke-LabSsh $addr 'pwremote' 'grep btime /proc/stat').Text
            $j = Restart-PwServer $id | Wait-PwJob -TimeoutSec 1800
            $b1 = (Invoke-LabSsh $addr 'pwremote' 'grep btime /proc/stat').Text
            Assert-True ($b1 -and $b0 -ne $b1) "boot time did not change: '$b0' -> '$b1'"
            "job $($j.id)"
        }
        $null = Test-Step "$vm`: fewer updates pending after the reboot" {
            $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500
            $after = @((Invoke-PwApi GET "/servers/$id/updates").items).Count
            Assert-True ($after -eq 0 -or $after -lt $before) "$before pending before, $after after"
            "$before before, $after after"
        }
    }
    if (-not $tested) { Add-Result SKIP 'other Linux distros' 'no scale-profile VM is built' }
}
# ===========================================================================
# The al2023 VM is built from the newest image, so it cannot be installed at
# an old release. The releasever variable file makes it behave like one that
# was launched earlier and is still locked there.
function Set-LabReleasever([string]$addr, [string]$release) {
    $r = Invoke-LabSsh $addr 'pwremote' "sudo -n sh -c 'echo $release > /etc/dnf/vars/releasever && dnf clean expire-cache -q'"
    Assert-True ($r.Code -eq 0) "could not lock the release: $($r.Text)"
}

function Invoke-LabPlanRun([hashtable]$plan) {
    $p = Invoke-PwApi POST /deployment-plans $plan
    $d = Invoke-PwApi POST /deployments @{ plan_id = $p.id }
    Wait-PwDeployment $d.id
}

Invoke-Stage 'release-lock' 'Amazon Linux 2023 held on a release: notice, move to newest, baseline release pin and its blocks' {
    $vm = 'pw-al2023'; $addr = "$SubnetPrefix.56"
    if (-not (Get-PwServer -Name $vm)) { Add-Result SKIP 'release lock' 'pw-al2023 is not in Patchwright (run linux-distros first)'; return }
    $Ip[$vm] = $addr
    $old = '2023.5.20240624'; $pin = '2023.6.20241010'
    Reset-LabVM @($vm)
    $id = Get-ServerId $vm
    $scan = { Start-PwScan $id | Wait-PwJob -TimeoutSec 1500 | Out-Null; Get-PwServer -Id $id }

    $null = Test-Step "$vm`: a locked server shows the notice and the newer release" {
        Set-LabReleasever $addr $old
        $s = & $scan
        Assert-True ($s.release_target -and $s.release_notice) "notice '$($s.release_notice)', target '$($s.release_target)'"
        "$($s.release_notice)"
    }
    $new = {
        param($name, $release)
        $bl = Invoke-PwApi POST /baselines @{ name = $name; os_family = 'linux'; kind = 'standard'; entries = @(@{ name = '@release'; version = $release }) }
        $a = Invoke-PwApi PUT "/baselines/$($bl.id)/assignments" @{ server_id = $id }
        @{ Baseline = $bl.id; Assignment = $a.id }
    }
    $run = {
        param($name)
        Invoke-LabPlanRun @{ name = $name; target_server_ids = @($id); target_group_ids = @(); snapshot = $false; snapshot_required = $false
            apply_baselines = $true; install = @{}; reboot = 'never'; max_parallel = 1 }
    }
    Remove-LabLeftovers /deployment-plans 'lab-pin-*'
    Remove-LabLeftovers /baselines 'lab-pin*'
    $null = Test-Step "$vm`: a pin newer than the newest release is blocked" {
        $x = & $new 'lab-pin-future' '2023.99.20990101'; $script:pinned = $x
        $d = & $run 'lab-pin-future-plan'
        $err = @($d.servers)[0].error
        Assert-True ($d.status -eq 'failed' -and $err -match 'newer than the newest') "$($d.status): $err"
        $err
    }
    if ($script:pinned) { $null = Invoke-PwApi DELETE "/baselines/$($script:pinned.Baseline)" }
    $null = & $new 'lab-pin' $pin
    $null = Test-Step "$vm`: two baselines with different pins are blocked" {
        $other = & $new 'lab-pin-other' '2023.6.20241001'
        try {
            $d = & $run 'lab-pin-conflict-plan'
            $err = @($d.servers)[0].error
            Assert-True ($d.status -eq 'failed' -and $err -match 'different release') "$($d.status): $err"
            $err
        } finally { $null = Invoke-PwApi DELETE "/baselines/$($other.Baseline)" }
    }
    $null = Test-Step "$vm`: the plan moves the server to the pinned release $pin" {
        $d = & $run 'lab-pin-plan'
        Assert-True ($d.status -eq 'succeeded') "$($d.status): $(@($d.servers)[0].error)"
        $rec = (Invoke-PwApi GET "/deployments/$($d.id)/baselines" | ConvertTo-Json -Depth 8 -Compress)
        Assert-True ($rec -match [regex]::Escape($pin)) "the run's baseline record does not name $pin"
        "deployment $($d.id)"
    }
    $null = Test-Step "$vm`: 'Move to' installs the newest release" {
        Set-LabReleasever $addr $old
        $s = & $scan
        $j = Invoke-PwApi POST "/servers/$id/install" @{ new_release = $true } | Wait-PwJob -TimeoutSec 3600
        "job $($j.id) to $($s.release_target)"
    }
}

# ===========================================================================
Invoke-Stage 'catch-up' 'install until caught up: reboots as needed until nothing is pending' {
    $targets = @(@{ Vm = 'pw-ubuntu'; Transport = 'ssh'; Cred = 'lab-ssh-key' })
    if ($IncludeWindowsUpdates) { $targets += @{ Vm = 'pw-win2019'; Transport = 'winrm'; Cred = 'lab-windows' } }
    Update-CredMap
    foreach ($x in $targets) {
        $vm = $x.Vm
        if (-not (Get-PwServer -Name $vm)) { Add-Result SKIP "$vm`: catch up" 'not in Patchwright'; continue }
        Reset-LabVM @($vm)
        $id = Get-ServerId $vm
        $null = Set-PwServer $id @{ transports = @($x.Transport); credential_id = $script:Cred[$x.Cred].id; winrm_insecure = $true }
        $null = Test-Step "$vm`: install until caught up leaves nothing pending" {
            Start-PwScan $id | Wait-PwJob -TimeoutSec 2400 | Out-Null
            $before = @((Invoke-PwApi GET "/servers/$id/updates").items).Count
            $j = Invoke-PwApi POST "/servers/$id/install" @{ until_caught_up = $true } | Wait-PwJob -TimeoutSec 14400
            $after = @((Invoke-PwApi GET "/servers/$id/updates").items).Count
            Assert-True ($j.status -eq 'succeeded' -and $after -eq 0) "job $($j.id) $($j.status), $before before, $after after"
            "job $($j.id), $before before"
        }
    }
}

# ===========================================================================
Invoke-Stage 'baselines' 'baselines: staging, install from the patch cache, automatic publishing, package manager locks' {
    Update-CredMap
    foreach ($x in @(@{ Vm = 'pw-ubuntu'; Transport = 'ssh'; Cred = 'lab-ssh-key'; Family = 'linux' },
            @{ Vm = 'pw-win2019'; Transport = 'winrm'; Cred = 'lab-windows'; Family = 'windows' })) {
        $vm = $x.Vm
        if ($x.Family -eq 'windows' -and -not $IncludeWindowsUpdates) { Add-Result SKIP "$vm`: baselines" 'Windows updates are not included'; continue }
        if (-not (Get-PwServer -Name $vm)) { Add-Result SKIP "$vm`: baselines" 'not in Patchwright'; continue }
        Reset-LabVM @($vm)
        $id = Get-ServerId $vm
        $null = Set-PwServer $id @{ transports = @($x.Transport); credential_id = $script:Cred[$x.Cred].id; winrm_insecure = $true }
        Start-PwScan $id | Wait-PwJob -TimeoutSec 2400 | Out-Null
        Remove-LabLeftovers /deployment-plans "lab-bl-plan-$vm"
        Remove-LabLeftovers /baselines "lab-std-$vm"
        Remove-LabLeftovers /groups "lab-bl-$vm"
        # The hold of a run that was cut off, and HA clusters other stages left.
        foreach ($h in @((Invoke-PwApi GET "/servers/$id/holds").items) | Where-Object { $_.reason -eq 'lab' }) { try { $null = Invoke-PwApi DELETE "/holds/$($h.id)" } catch { } }
        Clear-LabRolloutLimits @($id)
        $group = Invoke-PwApi POST /groups @{ name = "lab-bl-$vm"; server_ids = @($id) }
        $updates = @((Invoke-PwApi GET "/servers/$id/updates").items)
        if ($updates.Count -lt 1) { Add-Result SKIP "$vm`: baselines" 'nothing pending'; continue }
        # Two updates are enough; the whole list takes hours on Windows.
        $pick = @($updates | Select-Object -First 2)
        $entries = @($pick | ForEach-Object { @{ name = $(if ($_.kb) { $_.kb } else { $_.name }); version = $(if ($_.new_version) { $_.new_version } else { $_.kb }) } })   # a Windows update has no version: its KB stands for it
        $null = Test-Step "$vm`: standard baseline from two pending updates" {
            $script:bl = Invoke-PwApi POST /baselines @{ name = "lab-std-$vm"; os_family = $x.Family; kind = 'standard'; cache_mode = $(if ($x.Family -eq 'linux') { 'cache_only' } else { 'repo_first' }); entries = $entries }
            $null = Invoke-PwApi PUT "/baselines/$($script:bl.id)/assignments" @{ group_id = $group.id }
            "baseline $($script:bl.id)"
        }
        $made = $script:bl.id
        $null = Test-Step "$vm`: staging downloads every entry" {
            $null = Invoke-PwApi POST "/baselines/$made/stage" @{}
            $until = (Get-Date).AddMinutes(60)
            do {
                Start-Sleep -Seconds 20
                $row = @((Invoke-PwApi GET "/baselines/$made/staging").items | Where-Object { $_.server_id -eq $id })[0]
            } until (($row -and $row.total -gt 0 -and $row.done -ge $row.total) -or (Get-Date) -gt $until)
            Assert-True ($row -and $row.done -ge $row.total) "staged $($row.done) of $($row.total): $($row.failures)"
            "$($row.done) of $($row.total)"
        }
        if ($x.Family -eq 'linux') {
            $null = Test-Step "$vm`: the patch cache holds the files" {
                $c = Invoke-PwApi GET /patch-cache
                Assert-True ($c.files -gt 0) "cache has $($c.files) files"
                "$($c.files) files"
            }
        }
        $null = Test-Step "$vm`: publishing is turned on for the group" {
            $null = Invoke-PwApi PATCH "/baselines/$made" @{ auto_publish = @{ source_group_id = $group.id; require_approval = $false } }
            $true
        }
        $null = Test-Step "$vm`: the plan installs exactly the baseline and publishes a revision" {
            $rev0 = (Invoke-PwApi GET "/baselines/$made").latest_rev
            $d = Invoke-LabPlanRun @{ name = "lab-bl-plan-$vm"; target_server_ids = @(); target_group_ids = @($group.id); snapshot = $false; snapshot_required = $false
                apply_baselines = $true; install = @{}; reboot = 'if_required'; max_parallel = 1; health_check_timeout_sec = 3600 }
            Assert-True ($d.status -eq 'succeeded') "$($d.status): $(@($d.servers)[0].error)"
            $rev1 = (Invoke-PwApi GET "/baselines/$made").latest_rev
            Assert-True ($rev1 -gt $rev0) "revision stayed $rev0"
            "deployment $($d.id), revision $rev1"
        }
        $null = Test-Step "$vm`: a native hold is locked in the package manager and released" {
            $name = if ($x.Family -eq 'windows') { @((Invoke-PwApi GET "/servers/$id/updates").items | Where-Object { $_.kb })[0].kb } else { 'bash' }
            Assert-True $name 'no update with a KB left to hide'
            $hold = Invoke-PwApi POST "/servers/$id/holds" @{ name = $name; reason = 'lab'; native = $true }
            $locks = { Start-Sleep -Seconds 60; @((Invoke-PwApi GET "/servers/$id/native-locks").applied).Count }
            $set = & $locks
            $null = Invoke-PwApi DELETE "/holds/$($hold.id)"
            $left = & $locks
            Assert-True ($set -ge 1 -and $left -eq 0) "locks after hold: $set, after release: $left"
            "locked $name, then released"
        }
    }
}

# ===========================================================================
Invoke-Stage 'reboot-callback' 'opt-in reboot callback: reports, removes itself, and polling still works when it is blocked' {
    Update-CredMap
    $count = 'ls /etc/systemd/system/patchwright-callback-* /usr/local/lib/patchwright/patchwright-callback-* 2>/dev/null | wc -l'
    foreach ($x in @(@{ Vm = 'pw-ubuntu'; Transport = 'ssh'; Cred = 'lab-ssh-key' }, @{ Vm = 'pw-win2012r2'; Transport = 'winrm'; Cred = 'lab-windows' })) {
        $vm = $x.Vm; $linux = $x.Transport -eq 'ssh'
        if (-not (Get-PwServer -Name $vm)) { Add-Result SKIP "$vm`: reboot callback" 'not in Patchwright'; continue }
        Reset-LabVM @($vm)
        $id = Get-ServerId $vm
        $null = Set-PwServer $id @{ transports = @($x.Transport); credential_id = $script:Cred[$x.Cred].id; winrm_insecure = $true }
        $leftover = {
            if ($linux) { return [int](Invoke-LabSsh $Ip[$vm] 'pwremote' "sudo -n sh -c '$count'").Text }
            Invoke-Direct $vm {
                @(Get-ChildItem "$env:ProgramData\Patchwright\callback-*" -ErrorAction SilentlyContinue).Count +
                @(& schtasks.exe /Query /FO CSV /NH | Select-String 'PatchwrightCallback').Count
            }
        }
        $reboot = { Restart-PwServer $id | Wait-PwJob -TimeoutSec 4200 }
        $null = Test-Step "$vm`: callback turned on" {
            $r = Invoke-PwApi PUT "/servers/$id/reboot-callback" @{ mode = 'on' }
            Assert-True ($r.effective) "not effective (available: $($r.available))"
            $true
        }
        # These VMs answer within half a minute of a restart, long before the
        # callback reports (Linux waits for a minute of uptime, Windows for
        # three), so plain polling would always win. Make this one restart
        # look like a slow server: for a few minutes after the boot it does not
        # answer the laptop over SSH or WinRM, then the run-once task removes itself.
        $slowBoot = {
            if ($linux) {
                $sh = "#!/bin/sh`niptables -I INPUT -p tcp --dport 22 -s $SubnetPrefix.1 -j REJECT`nsleep 150`niptables -D INPUT -p tcp --dport 22 -s $SubnetPrefix.1 -j REJECT`nsystemctl disable pwlab-slow-boot.service`nrm -f /etc/systemd/system/pwlab-slow-boot.service /usr/local/sbin/pwlab-slow-boot.sh`n"
                $unit = "[Unit]`nDescription=Patchwright lab: refuse SSH from the laptop for a while after boot`nAfter=network.target`n[Service]`nType=simple`nExecStart=/usr/local/sbin/pwlab-slow-boot.sh`n[Install]`nWantedBy=multi-user.target`n"
                $b64 = { param($s) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)) }
                $cmd = "echo $(& $b64 $sh) | base64 -d > /usr/local/sbin/pwlab-slow-boot.sh && chmod 0755 /usr/local/sbin/pwlab-slow-boot.sh && echo $(& $b64 $unit) | base64 -d > /etc/systemd/system/pwlab-slow-boot.service && systemctl daemon-reload && systemctl enable pwlab-slow-boot.service 2>&1 && echo ok"
                $r = Invoke-LabSsh $Ip[$vm] 'pwremote' "sudo -n sh -c '$cmd'"
                Assert-True ($r.Text -match 'ok') "slow-boot task not installed: $($r.Text)"
            } else {
                # WinRM starts before any startup task could block it, so
                # instead it does not start on its own at the next boot: the
                # task starts it after five minutes and restores Automatic.
                Invoke-Direct $vm {
                    $ps = "Start-Sleep 300; sc.exe config WinRM start= auto; Start-Service WinRM; schtasks /Delete /TN pwlab-slow-boot /F; Remove-Item -LiteralPath `$MyInvocation.MyCommand.Path"
                    $f = "$env:ProgramData\pwlab-slow-boot.ps1"; Set-Content -Path $f -Value $ps -Encoding ascii
                    $null = & schtasks.exe /Create /TN pwlab-slow-boot /SC ONSTART /RU SYSTEM /RL HIGHEST /F /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $f"
                    if ($LASTEXITCODE) { throw "schtasks exit $LASTEXITCODE" }
                    $null = & sc.exe config WinRM start= demand
                    if ($LASTEXITCODE) { throw "sc config exit $LASTEXITCODE" }
                }
            }
        }
        $null = Test-Step "$vm`: on a slow restart, the reboot ends on the callback's report" {
            & $slowBoot
            $j = & $reboot
            Assert-True ($j.result.signal -eq 'callback') "signal '$($j.result.signal)'"
            $log = if ($j.PSObject.Properties['output']) { [string]$j.output } else { [string](Invoke-PwApi GET "/jobs/$($j.id)").output }
            Assert-True ($log -match 'callback reports the server is back') 'job log does not name the callback'
            "job $($j.id), downtime $($j.result.downtime)"
        }
        $null = Test-Step "$vm`: the callback removed itself" { $n = & $leftover; Assert-True ($n -eq 0) "$n files, units or tasks left"; $true }
        # Block only the report: the server can no longer reach Patchwright's
        # web port, while SSH and WinRM into it still work.
        $block = { param($on)
            if ($linux) {
                $verb = if ($on) { '-I' } else { '-D' }
                $null = Invoke-LabSsh $Ip[$vm] 'pwremote' "sudo -n sh -c 'iptables $verb OUTPUT -p tcp --dport 18444 -j REJECT'"
            } else {
                Invoke-Direct $vm { param($on)
                    if ($on) { $null = & netsh.exe advfirewall firewall add rule name=pwlab-block-callback dir=out action=block protocol=TCP remoteport=18444 }
                    else { $null = & netsh.exe advfirewall firewall delete rule name=pwlab-block-callback }
                } @($on)
            }
        }
        try {
            & $block $true
            $null = Test-Step "$vm`: with the callback blocked the reboot still succeeds by polling" {
                $j = & $reboot
                Assert-True ($j.status -eq 'succeeded' -and $j.result.signal -ne 'callback') "$($j.status), signal '$($j.result.signal)'"
                "job $($j.id)"
            }
        } finally {
            & $block $false
            $null = Invoke-PwApi PUT "/servers/$id/reboot-callback" @{ mode = 'default' }
        }
    }
}

# ===========================================================================
# The bigger setup: one file per stage, each with its own Invoke-Stage.
foreach ($f in (Get-ChildItem (Join-Path $PSScriptRoot 'stages') -Filter *.ps1 -ErrorAction SilentlyContinue | Sort-Object Name)) { . $f.FullName }

# ===========================================================================
Invoke-Stage 'reports' 'every report in JSON and CSV' {
    $reports = @('software', 'software/summary', 'update-history', 'available-updates', 'jobs', 'jobs/summary', 'deployments',
        'user-activity', 'user-activity/summary', 'compliance')
    foreach ($r in $reports) {
        $null = Test-Step "/reports/$r (JSON)" { $x = Invoke-PwApi GET "/reports/$r`?limit=50"; "$(@($x.items).Count) rows" }
        $null = Test-Step "/reports/$r (CSV)" {
            $t = Invoke-PwApi GET "/reports/$r`?format=csv" -Raw
            $first = ($t -split "`n")[0]
            Assert-True ($first -match ',') "first line: $first"; "$(($t -split "`n").Count - 1) lines"
        }
    }
    $null = Test-Step 'compliance has rules and a summary' {
        $c = Invoke-PwApi GET '/reports/compliance?max_scan_age_hours=24'
        Assert-True ($c.summary -and $c.rules) 'missing'; "$($c.summary.compliant)/$($c.summary.servers) compliant"
    }
}

# ===========================================================================
Invoke-Stage 'audit' 'audit log records who did what' {
    $null = Test-Step 'audit log has server, credential and job entries' {
        $a = @((Invoke-PwApi GET '/audit?limit=500').items)
        $actions = $a | ForEach-Object { $_.action } | Sort-Object -Unique
        foreach ($want in @('credential.create', 'server.create')) { Assert-True ($actions -contains $want) "no $want" }
        Assert-True (@($actions | Where-Object { $_ -like 'job.*' }).Count -gt 0) 'no job.* entries'
        "$($actions.Count) distinct actions"
    }
    $null = Test-Step 'user-activity report filters by actor' {
        $r = @((Invoke-PwApi GET '/reports/user-activity?actor=admin&limit=50').items)
        Assert-True ($r.Count -gt 0 -and @($r | Where-Object { $_.actor -ne 'admin' }).Count -eq 0) 'wrong rows'; "$($r.Count) rows"
    }
}

# ===========================================================================
# Summary
# ===========================================================================
Write-Host ''
Write-Host '=== Summary' -ForegroundColor Cyan
# The main pages as the run leaves them. Only after a whole run: a few stages
# do not change these pages enough to be worth minutes of screenshots.
if ($Stage.Count -ge 10) { Save-Shots @(@{ Name = '90-servers'; Path = '/servers' }, @{ Name = '91-agents'; Path = '/agents' }, @{ Name = '92-jobs'; Path = '/jobs' }, @{ Name = '93-reports'; Path = '/reports' }, @{ Name = '94-audit'; Path = '/audit' }, @{ Name = '95-dependencies-final'; Path = '/dependencies?view=servers&all=1'; Wait = 6 }) }

$Results | Group-Object Stage | ForEach-Object {
    $p = @($_.Group | Where-Object Status -eq 'PASS').Count
    $f = @($_.Group | Where-Object Status -eq 'FAIL').Count
    $s = @($_.Group | Where-Object Status -eq 'SKIP').Count
    $color = if ($f) { 'Red' } elseif ($s) { 'Yellow' } else { 'Green' }
    Write-Host ("  {0,-17} {1,3} pass {2,3} fail {3,3} skip" -f $_.Name, $p, $f, $s) -ForegroundColor $color
}
$dir = Join-Path $LabRoot 'test-results'
New-Item -ItemType Directory -Force $dir | Out-Null
Save-RunResults
$file = $script:RunFile
Write-Host "  Results: $file"
$failed = @($Results | Where-Object Status -eq 'FAIL').Count
if ($failed) { Write-Host "  $failed check(s) FAILED" -ForegroundColor Red; exit 1 }
if ($script:Paused) { Write-Host '  Not finished: the run was paused before its last stage.' -ForegroundColor Yellow; exit 2 }
Write-Host '  No failures.' -ForegroundColor Green
exit 0   # else the caller sees the exit code of whatever program ran last
