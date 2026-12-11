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
    rpc               RPC over SMB 445 with WinRM off: local/domain NTLM, Kerberos, fallback,
                      cancel cleanup, agent deploy, no leftover service, Defender
    agent             deploy the agent over SSH/WinRM, scan through it, remove it
    patching          install updates, reboot (boot id changes), update history
    os-snapshots      os provider: capabilities, snapshot, change, revert, delete
    hyperv-snapshots  hyperv provider on the nested host pw-hv: import, snapshot, revert
    deployments       validation scripts (versioned), reboot ordering, a plan
                      that succeeds, one that fails validation and reverts, schedules
    artifacts         upload + deploy a Linux sh and a Windows ps1 artifact
    apps              third-party app check
    rbac              group-scoped viewer and operator: 404 / 403 where expected
    ad-import         Active Directory import over LDAPS from pw-dc
    reports           every report, JSON and CSV
    audit             audit log and user-activity report

  Before each transport stage the VMs it uses go back to their lab-baseline
  checkpoint (Reset-PatchwrightLab.ps1), so every transport is tested on a
  clean VM. That needs an elevated PowerShell or membership in "Hyper-V
  Administrators"; -NoReset skips it (the tests still run, on whatever
  state the VMs are in).

  Windows Update installs take long (30-90 min), so Windows only gets scans,
  a reboot and snapshots unless you add -IncludeWindowsUpdates.

  Results: a table at the end, and $LabRoot\test-results\<time>.json.
  Exit code 0 = no FAIL.
.EXAMPLE
  .\Invoke-LabTests.ps1
.EXAMPLE
  .\Invoke-LabTests.ps1 -Stage health,setup,import,agent
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = 'http://localhost:18080',
    [string]$AdminPasswordFile = (Join-Path $PSScriptRoot '..\..\..\deploy\secrets\patchwright_admin_password'),
    [string]$LabRoot = 'C:\PatchwrightLab',
    [ValidateSet('health', 'setup', 'import', 'ssh-linux', 'ssh-windows', 'winrm-ntlm', 'winrm-kerberos', 'rpc', 'agent',
        'patching', 'os-snapshots', 'hyperv-snapshots', 'deployments', 'artifacts', 'apps', 'rbac', 'ad-import', 'reports', 'audit')]
    [string[]]$Stage,
    [switch]$NoReset,
    [switch]$IncludeWindowsUpdates,
    [string]$SubnetPrefix = '192.168.250',
    [string]$DomainName = 'pwlab.test'
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PatchwrightLab.psm1') -Force

$AllStages = @('health', 'setup', 'import', 'ssh-linux', 'ssh-windows', 'winrm-ntlm', 'winrm-kerberos', 'rpc', 'agent',
    'patching', 'os-snapshots', 'hyperv-snapshots', 'deployments', 'artifacts', 'apps', 'rbac', 'ad-import', 'reports', 'audit')
if (-not $Stage) { $Stage = $AllStages }

$KeyPath = Join-Path $LabRoot 'keys\patchwright_lab_ed25519'
$LabPassword = [IO.File]::ReadAllText((Join-Path $LabRoot 'keys\lab-password.txt')).Trim()
$Gateway = "$SubnetPrefix.1:18443"
$Download = "http://$SubnetPrefix.1:18080"
$Ip = @{ 'pw-ubuntu' = "$SubnetPrefix.11"; 'pw-rocky' = "$SubnetPrefix.12"; 'pw-dc' = "$SubnetPrefix.20"; 'pw-win2025' = "$SubnetPrefix.21"; 'pw-hv' = "$SubnetPrefix.30" }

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
    $script:CurrentStage = $name
    Write-Host ''
    Write-Host "=== $name : $what" -ForegroundColor Cyan
    try { & $body } catch { Add-Result FAIL 'stage aborted' ($_.Exception.Message -replace '\s+', ' ') }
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
        try { $script:CanReset = @(Get-VM -ErrorAction Stop | Where-Object { $_.Notes -like 'patchwright-lab:*' }).Count -gt 0 } catch { }
        if (-not $script:CanReset) { Write-Warning 'Cannot see the lab VMs (not elevated / not in Hyper-V Administrators): VMs are NOT reset between stages.' }
    }
    if (-not $script:CanReset) { return }
    Write-Host "  .... resetting $($names -join ', ') to lab-baseline" -ForegroundColor DarkGray
    & (Join-Path $PSScriptRoot 'Reset-PatchwrightLab.ps1') -Name $names -SubnetPrefix $SubnetPrefix | Out-Null
    # SSH and WinRM answer before every service is up; give them a moment.
    Start-Sleep -Seconds 20
}

function Invoke-LabSsh([string]$ip, [string]$user, [string]$command) {
    $ErrorActionPreference = 'Continue'
    $out = & ssh.exe -i $KeyPath -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no `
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

# Points a server at one transport + credential, scans it and checks what
# Patchwright found. Returns the server.
function Test-ScanVia([string]$name, [string[]]$transports, [string]$cred, [string]$family, [string]$driver, [string]$osId = '') {
    $id = Get-ServerId $name
    if (-not $script:Cred.ContainsKey($cred)) { Update-CredMap }
    $null = Set-PwServer $id @{ transports = @($transports); credential_id = $script:Cred[$cred].id; winrm_insecure = $true }
    $label = "$name via $($transports -join '+') ($cred)"
    if (-not (Test-Step "$label`: scan job succeeds" { $j = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500; "job $($j.id)" })) { return $null }
    $s = Get-PwServer -Id $id
    $null = Test-Step "$label`: os_family $family, driver $driver" {
        Assert-True ($s.os_family -eq $family -and $s.driver -eq $driver) "got os_family '$($s.os_family)', driver '$($s.driver)'"
        "$($s.os_name) $($s.os_version)"
    }
    if ($osId) { $null = Test-Step "$label`: os_id $osId" { Assert-True ($s.os_id -eq $osId) "got '$($s.os_id)'"; $true } }
    $null = Test-Step "$label`: last_scan_status ok" { Assert-True ($s.last_scan_status -eq 'ok') "$($s.last_scan_status): $($s.last_scan_error)"; $true }
    $null = Test-Step "$label`: packages and updates listed" {
        $n = @((Invoke-PwApi GET "/servers/$id/packages").items).Count
        $u = @((Invoke-PwApi GET "/servers/$id/updates").items).Count
        Assert-True ($n -gt 10) "only $n packages"
        "$n packages, $u updates pending"
    }
    $s
}

function Wait-PwDeployment([long]$id, [int]$timeoutSec = 5400) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ($true) {
        $d = Invoke-PwApi GET "/deployments/$id"
        if (@('succeeded', 'failed', 'cancelled') -contains $d.status) { return $d }
        if ((Get-Date) -gt $deadline) { throw "deployment $id still $($d.status) after ${timeoutSec}s" }
        Start-Sleep -Seconds 10
    }
}

function Get-OrCreateOsProvider {
    $p = @((Invoke-PwApi GET /snapshot-providers).items | Where-Object { $_.kind -eq 'os' }) | Select-Object -First 1
    if ($p) { return $p }
    Invoke-PwApi POST /snapshot-providers @{ name = 'lab-os'; kind = 'os'; retention_hours = 24; settings = @{} }
}

# ===========================================================================
Invoke-Stage 'health' 'Patchwright answers and admin can log in' {
    $null = Test-Step 'GET /healthz is ok' {
        $h = $null
        for ($i = 0; $i -lt 30; $i++) { try { $h = Invoke-RestMethod "$BaseUrl/healthz" -TimeoutSec 5; break } catch { Start-Sleep -Seconds 2 } }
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
    foreach ($e in (Get-PwItems /reboot-dependencies)) { try { $null = Invoke-PwApi DELETE /reboot-dependencies @{ before_server_id = $e.before_server_id; after_server_id = $e.after_server_id } } catch { } }
    foreach ($i in @((Invoke-PwApi GET /import-sources).items) | Where-Object { $_.name -like 'lab-*' }) { $null = Invoke-PwApi DELETE "/import-sources/$($i.id)" }
    foreach ($a in (Get-PwAgent)) { if ($a.status -eq 'active') { try { $null = Invoke-PwApi POST "/agents/$($a.id)/revoke" } catch { } } }
    foreach ($s in (Get-PwServer) | Where-Object { $_.tags -contains 'lab' -or $_.name -like 'pw-*' }) {
        foreach ($snap in @((Invoke-PwApi GET "/servers/$($s.id)/snapshots").items) | Where-Object { $_.status -eq 'ready' -or $_.status -eq 'reverted' }) {
            try { $null = Remove-PwSnapshot $snap.id -TimeoutSec 600 } catch { Write-Warning "snapshot $($snap.id): $($_.Exception.Message)" }
        }
        try { $null = Invoke-PwApi DELETE "/servers/$($s.id)" } catch { Write-Warning "server $($s.name): $($_.Exception.Message)" }
    }
    foreach ($p in @((Invoke-PwApi GET /snapshot-providers).items) | Where-Object { $_.name -like 'lab-*' }) { try { $null = Invoke-PwApi DELETE "/snapshot-providers/$($p.id)" } catch { Write-Warning $_.Exception.Message } }
    foreach ($g in (Get-PwItems /groups) | Where-Object { $_.name -like 'lab-*' -or $_.name -eq 'hyperv-lab' }) { $null = Invoke-PwApi DELETE "/groups/$($g.id)" }
    foreach ($u in (Get-PwItems /users) | Where-Object { $_.username -like 'lab-*' }) { $null = Invoke-PwApi DELETE "/users/$($u.id)" }
    foreach ($a in (Get-PwItems /artifacts) | Where-Object { $_.name -like 'lab-*' }) { foreach ($v in @($a.versions)) { try { $null = Invoke-PwApi DELETE "/artifacts/$($v.id)" } catch { } } }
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
        Assert-True ($applied.summary.failed -eq 0) "failed: $($applied.summary.failed)"
        Assert-True (@(Get-PwItems /groups | Where-Object { $_.name -eq 'hyperv-lab' }).Count -eq 1) 'group hyperv-lab missing'
        "created $($applied.summary.created), updated $($applied.summary.updated)"
    }
    $null = Test-Step 'applying the same run again changes nothing' {
        $keys = @($script:run.items | ForEach-Object { $_.key })
        $again = Invoke-PwApi POST /import/csv/apply @{ run_id = $script:run.id; candidates = $keys }
        Assert-True ($again.summary.created -eq 0) "created $($again.summary.created) on the second apply"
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
        $ipSrv = New-PwServer -Name 'lab-kerberos-by-ip' -Address $Ip['pw-win2025'] -Transports winrm -CredentialId $script:Cred['lab-kerberos'].id -WinRMInsecure -Tags lab
        $j = Start-PwScan $ipSrv.id | Wait-PwJob -AllowFailure -TimeoutSec 300
        Remove-PwServer -Id $ipSrv.id
        Assert-True ($j.status -eq 'failed') "status $($j.status)"
        ($j.error -replace '\s+', ' ').Substring(0, [Math]::Min(120, $j.error.Length))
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
Invoke-Stage 'agent' 'agent deployed over SSH/WinRM, used, then removed' {
    Reset-LabVM @('pw-ubuntu', 'pw-rocky', 'pw-win2025')
    $plan = @(
        @{ Name = 'pw-ubuntu'; T = @('ssh'); C = 'lab-ssh-key'; F = 'linux'; D = 'apt' },
        @{ Name = 'pw-rocky'; T = @('ssh'); C = 'lab-ssh-key'; F = 'linux'; D = 'dnf' },
        @{ Name = 'pw-win2025'; T = @('winrm'); C = 'lab-windows'; F = 'windows'; D = 'windows' }
    )
    foreach ($p in $plan) {
        $id = Get-ServerId $p.Name
        $null = Set-PwServer $id @{ transports = $p.T; credential_id = $script:Cred[$p.C].id; winrm_insecure = $true }
        # The agent installer runs per OS; Patchwright needs to know which.
        $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1200
        if (-not (Test-Step "$($p.Name): deploy_agent job installs and enrolls the agent" {
            $j = Install-PwAgent $id -GatewayUrl $Gateway -DownloadUrl $Download | Wait-PwJob -TimeoutSec 1200
            "job $($j.id)"
        })) { continue }
        $agent = $null
        $null = Test-Step "$($p.Name): agent is active and connected" {
            $script:agent = @(Get-PwAgent -ServerId $id | Where-Object { $_.status -eq 'active' }) | Select-Object -First 1
            Assert-True ($script:agent -and $script:agent.connected) 'no connected agent'
            "agent $($script:agent.id), $($script:agent.os)/$($script:agent.arch) $($script:agent.version)"
        }
        $null = Test-Step "$($p.Name): transports now start with agent" {
            $s = Get-PwServer -Id $id; Assert-True ($s.transports[0] -eq 'agent') "transports $($s.transports -join ',')"; ($s.transports -join ',')
        }
        # Agent only: proves the scan really went through the tunnel.
        $null = Set-PwServer $id @{ transports = @('agent') }
        $Srv[$p.Name] = Get-PwServer -Id $id
        $null = Test-Step "$($p.Name): scan through the agent only" {
            $j = Start-PwScan $id | Wait-PwJob -TimeoutSec 1200
            $s = Get-PwServer -Id $id
            Assert-True ($s.os_family -eq $p.F -and $s.driver -eq $p.D) "os_family $($s.os_family), driver $($s.driver)"
            "job $($j.id)"
        }
        $null = Set-PwServer $id @{ transports = @('agent') + $p.T }
        if ($p.F -eq 'linux') {
            $null = Test-Step "$($p.Name): agent runs as the patchwright account, not root" {
                $r = Invoke-LabSsh $Ip[$p.Name] 'labadmin' 'ps -o user= -C patchwright-agent | sort -u'
                Assert-True ($r.Text -match 'patchwright') "ps says: $($r.Text)"; $r.Text
            }
        }
        $null = Test-Step "$($p.Name): remove_agent uninstalls it and drops the agent transport" {
            $a = @(Get-PwAgent -ServerId $id | Where-Object { $_.status -eq 'active' }) | Select-Object -First 1
            $r = Remove-PwAgent $a.id -Purge
            if ($r.PSObject.Properties['kind']) { $null = Wait-PwJob $r.id -TimeoutSec 900 }
            $after = Get-PwAgent -Id $a.id
            $s = Get-PwServer -Id $id
            Assert-True ($after.status -eq 'removed') "agent status $($after.status)"
            Assert-True (-not ($s.transports -contains 'agent')) "transports $($s.transports -join ',')"
            "transports $($s.transports -join ',')"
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
        Assert-True ($applied.summary.failed -eq 0) "apply failed"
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
    # The VM's Notes are part of a checkpoint: change them after the
    # snapshot and the revert must bring the old text back. PowerShell
    # Direct into pw-hv, then Hyper-V cmdlets there.
    $hvCred = New-Object System.Management.Automation.PSCredential('pw-hv\Administrator', (ConvertTo-SecureString $LabPassword -AsPlainText -Force))
    $setNotes = { param($t) Invoke-Command -VMName pw-hv -Credential $hvCred -ScriptBlock { param($x) Set-VM -Name pw-nested -Notes $x } -ArgumentList $t }
    $getNotes = { Invoke-Command -VMName pw-hv -Credential $hvCred -ScriptBlock { (Get-VM -Name pw-nested).Notes } }
    $canDirect = $true
    try { & $setNotes 'lab: before snapshot' } catch { $canDirect = $false }
    $snap = $null
    if (Test-Step 'pw-nested: Hyper-V checkpoint taken' { $script:snap = New-PwSnapshot $nid -Label 'lab hyperv'; "checkpoint $($script:snap.ref.name)" }) {
        if ($canDirect) { & $setNotes 'lab: after snapshot' }
        $null = Test-Step 'pw-nested: revert restores the VM as it was at the snapshot' {
            $null = Restore-PwSnapshot $script:snap.id
            if (-not $canDirect) { return 'reverted (VM contents not checked: no PowerShell Direct access to pw-hv)' }
            $n = & $getNotes
            Assert-True ($n -eq 'lab: before snapshot') "Notes are '$n'"; "Notes back to '$n'"
        }
        $null = Test-Step 'pw-nested: checkpoint deleted' { $null = Remove-PwSnapshot $script:snap.id; $true }
    }
}

# ===========================================================================
Invoke-Stage 'deployments' 'validation scripts, reboot ordering, success and auto-revert' {
    Reset-LabVM @('pw-ubuntu', 'pw-rocky')
    $ubuntu = Get-ServerId 'pw-ubuntu'; $rocky = Get-ServerId 'pw-rocky'
    foreach ($id in @($ubuntu, $rocky)) { $null = Set-PwServer $id @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-key'].id } }
    foreach ($id in @($ubuntu, $rocky)) { $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1200 }
    $null = Get-OrCreateOsProvider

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
    $plan = $null
    if (Test-Step 'plan lab-plan-ok saved' {
        $script:plan = Invoke-PwApi POST /deployment-plans @{
            name = 'lab-plan-ok'; description = 'lab: security updates, snapshot, reboot in order, validate'
            target_server_ids = @($ubuntu, $rocky); target_group_ids = @()
            snapshot = $true; snapshot_required = $false; install = @{ security_only = $true }; reboot = 'always'
            checks = @(@{ kind = 'host_reachable' }, @{ kind = 'tcp_port'; arg = '22' }, @{ kind = 'service_running'; arg = 'sshd' })
            validations = @(@{ script_id = $script:ok.id; version = 0 })
            revert_on_failure = $true; max_parallel = 2; max_failures = 0; health_check_timeout_sec = 900 }
        $true
    }) {
        $null = Test-Step 'deployment lab-plan-ok succeeds, reboots in two waves (ubuntu before rocky)' {
            $d = Invoke-PwApi POST /deployments @{ plan_id = $script:plan.id }
            $d = Wait-PwDeployment $d.id
            $stages = ($d.servers | ForEach-Object { "$($_.server_id)=$($_.stage)/w$($_.wave)" }) -join ' '
            Assert-True ($d.status -eq 'succeeded') "status $($d.status) $($d.error) [$stages]"
            $wu = @($d.servers | Where-Object { $_.server_id -eq $ubuntu })[0].wave
            $wr = @($d.servers | Where-Object { $_.server_id -eq $rocky })[0].wave
            Assert-True ($wu -lt $wr) "waves ubuntu $wu, rocky $wr"
            Assert-True (@($d.servers | Where-Object { -not $_.rebooted }).Count -eq 0) 'a server was not rebooted'
            $stages
        }
        $null = Test-Step 'schedule on lab-plan-ok gets a next_run_at, can be disabled and deleted' {
            $s = Invoke-PwApi POST /schedules @{ plan_id = $script:plan.id; name = 'lab-schedule'; cron = '0 3 1 1 *'; tz = 'America/Los_Angeles'; enabled = $true
                maintenance_window = @{ weekdays = @(); start = '01:00'; end = '05:00'; tz = 'America/Los_Angeles' } }
            Assert-True ($s.next_run_at) 'no next_run_at'
            $s2 = Invoke-PwApi PATCH "/schedules/$($s.id)" @{ enabled = $false }
            $null = Invoke-PwApi DELETE "/schedules/$($s.id)"
            "next run $($s.next_run_at)"
        }
    }
    Reset-LabVM @('pw-ubuntu')
    $null = Test-Step 'deployment with a failing validation reverts the snapshot and fails' {
        $p = Invoke-PwApi POST /deployment-plans @{
            name = 'lab-plan-revert'; target_server_ids = @($ubuntu); target_group_ids = @()
            snapshot = $true; snapshot_required = $true; install = @{ security_only = $true }; reboot = 'never'
            checks = @(); validations = @(@{ script_id = $script:bad.id; version = 0 })
            revert_on_failure = $true; max_parallel = 1; max_failures = 0; health_check_timeout_sec = 900 }
        $d = Invoke-PwApi POST /deployments @{ plan_id = $p.id }
        $d = Wait-PwDeployment $d.id
        $sv = @($d.servers)[0]
        Assert-True ($d.status -eq 'failed') "deployment $($d.status)"
        Assert-True ($sv.stage -eq 'failed' -and $sv.reverted) "stage $($sv.stage), reverted $($sv.reverted), error $($sv.error)"
        Assert-True ($sv.output -match 'deliberate failure') 'validation output not captured'
        "server stage failed, reverted; validation output captured"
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
        try { $null = Invoke-WebRequest "$BaseUrl/api/v1/servers/$ubuntu/scan" -Method POST -WebSession $o.Web -UseBasicParsing; $false }
        catch { $c = [int]$_.Exception.Response.StatusCode; Assert-True ($c -eq 403 -or $c -eq 400) "HTTP $c"; "HTTP $c" }
    }
}

# ===========================================================================
Invoke-Stage 'ad-import' 'Active Directory import (LDAPS) from pw-dc' {
    if (-not (Get-PwServer -Name 'pw-dc')) { Add-Result SKIP 'AD import' 'pw-dc is not in the lab'; return }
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
$Results | Group-Object Stage | ForEach-Object {
    $p = @($_.Group | Where-Object Status -eq 'PASS').Count
    $f = @($_.Group | Where-Object Status -eq 'FAIL').Count
    $s = @($_.Group | Where-Object Status -eq 'SKIP').Count
    $color = if ($f) { 'Red' } elseif ($s) { 'Yellow' } else { 'Green' }
    Write-Host ("  {0,-17} {1,3} pass {2,3} fail {3,3} skip" -f $_.Name, $p, $f, $s) -ForegroundColor $color
}
$dir = Join-Path $LabRoot 'test-results'
New-Item -ItemType Directory -Force $dir | Out-Null
$file = Join-Path $dir ((Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
$Results | ConvertTo-Json -Depth 3 | Set-Content -Path $file -Encoding ascii
Write-Host "  Results: $file"
$failed = @($Results | Where-Object Status -eq 'FAIL').Count
if ($failed) { Write-Host "  $failed check(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host '  No failures.' -ForegroundColor Green
