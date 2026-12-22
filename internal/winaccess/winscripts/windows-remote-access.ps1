<#
.SYNOPSIS
    Check, and optionally set up, remote management of this Windows machine:
    WinRM and/or OpenSSH Server, with Patchwright's SSH certificate authority.

.DESCRIPTION
    Patchwright's "Windows remote access" tool (docs/clients/windows-remote-access.md).

    Check mode (the default) changes nothing: it reports whether the WinRM
    service and listener, the OpenSSH Server service, the firewall and the
    trusted SSH CA keys are in place.

    Configure mode makes the missing changes:
      -WinRM      enable the WinRM service and an HTTP listener (5985) and
                  open the firewall. Switch to HTTPS afterwards with the
                  WinRM HTTPS tool (winrm-https.ps1).
      -OpenSSH    install OpenSSH Server (the Windows capability where it
                  exists, otherwise the Win32-OpenSSH MSI from -MsiUrl,
                  which needs -MsiSha256), start it, set it to start
                  automatically and open TCP 22.
      -CaKeysFile make sshd trust the Patchwright SSH CA public keys in this
                  file (TrustedUserCAKeys), so Patchwright signs in with a
                  short-lived certificate. Use -RemoveCa to undo that.

    Runs on Windows PowerShell 4.0 (Server 2012 R2) through 5.1, servers and
    client editions. Run it elevated.

.EXAMPLE
    .\windows-remote-access.ps1
    Check only.

.EXAMPLE
    .\windows-remote-access.ps1 -Mode Configure -OpenSSH -OpenFirewall -CaKeysFile .\ca.pub
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('Check', 'Configure')]
    [string]$Mode = 'Check',
    [switch]$WinRM,
    [switch]$OpenSSH,
    [switch]$OpenFirewall,
    [string[]]$FirewallRemoteAddress = @(),
    # File with the CA public keys (one per line, as served by Patchwright).
    [string]$CaKeysFile = '',
    [switch]$RemoveCa,
    # Make PowerShell the default shell of OpenSSH sessions.
    [switch]$PowerShellShell,
    [string]$MsiUrl = '',
    [string]$MsiSha256 = '',
    [switch]$Json,
    [string]$ParamsFile = '',
    [string]$OutFile = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:ToolVersion = '1'
$script:WhatIfMode = $false
$script:Actions = @()
$script:CaKeys = ''
$script:BeginMark = '# BEGIN patchwright-ssh-ca'
$script:EndMark = '# END patchwright-ssh-ca'

function Invoke-PWNative {
    param([string]$FilePath, [string[]]$ArgumentList)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& $FilePath $ArgumentList 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    New-Object PSObject -Property @{ ExitCode = $code; Output = ($lines -join "`n") }
}

function Add-PWAction {
    param([string]$Action, [string]$Status, [string]$Detail)
    $script:Actions += @{ action = $Action; status = $Status; detail = $Detail }
}

# Run a change, or only record it when previewing. Failures are recorded and
# do not stop the other changes.
function Invoke-PWChange {
    param([string]$Action, [string]$Detail, [scriptblock]$Do)
    if ($script:WhatIfMode) { Add-PWAction $Action 'whatif' $Detail; return $true }
    try {
        & $Do
        Add-PWAction $Action 'done' $Detail
        return $true
    } catch {
        Add-PWAction $Action 'failed' ($Detail + ': ' + $_.Exception.Message)
        return $false
    }
}

function Find-PWSshd {
    $svc = Get-WmiObject -Class Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
    if ($svc -and $svc.PathName) {
        $p = [string]$svc.PathName
        if ($p.StartsWith('"')) { $p = $p.Substring(1, $p.IndexOf('"', 1) - 1) } else { $p = ($p -split ' ')[0] }
        if (Test-Path -LiteralPath $p) { return $p }
    }
    foreach ($c in @((Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'), (Join-Path $env:ProgramFiles 'OpenSSH\sshd.exe'))) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    return ''
}

function Get-PWSshDir { return (Join-Path $env:ProgramData 'ssh') }
function Get-PWCaFile { return (Join-Path (Get-PWSshDir) 'patchwright_ca.pub') }
function Get-PWSshdConfig { return (Join-Path (Get-PWSshDir) 'sshd_config') }
function ConvertTo-PWSshPath { param([string]$p) return ($p -replace '\\', '/') }

function Get-PWWinRMListeners {
    $out = @()
    $r = Invoke-PWNative 'winrm.cmd' @('enumerate', 'winrm/config/listener')
    if ($r.ExitCode -ne 0) { return $out }
    $cur = $null
    foreach ($line in ($r.Output -split "`n")) {
        $l = $line.Trim()
        if ($l -like 'Listener*') { if ($cur) { $out += $cur }; $cur = @{ transport = ''; port = 0 } }
        elseif ($cur -and $l -match '^Transport\s*=\s*(\S+)') { $cur.transport = $Matches[1] }
        elseif ($cur -and $l -match '^Port\s*=\s*(\d+)') { $cur.port = [int]$Matches[1] }
    }
    if ($cur) { $out += $cur }
    return $out
}

function Test-PWFirewallPort {
    param([int]$Port)
    try {
        foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop)) {
            $f = $r | Get-NetFirewallPortFilter
            if ($f.Protocol -eq 'TCP' -and (@($f.LocalPort) -contains [string]$Port)) { return $true }
        }
        return $false
    } catch { return $false }
}

function Get-PWSshFacts {
    $f = @{ installed = $false; running = $false; start_type = ''; sshd_path = ''; ca_configured = $false; ca_file_present = $false; ca_keys = 0; ca_matches = $false; default_shell = ''; port = 22; firewall = $false; version = '' }
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if (-not $svc) { return $f }
    $f.installed = $true
    $f.running = ($svc.Status -eq 'Running')
    $w = Get-WmiObject -Class Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
    if ($w) { $f.start_type = [string]$w.StartMode }
    $f.sshd_path = Find-PWSshd
    $cfg = Get-PWSshdConfig
    if (Test-Path -LiteralPath $cfg) {
        $text = [IO.File]::ReadAllText($cfg)
        if ($text.Contains($script:BeginMark)) { $f.ca_configured = $true }
        if ($text -match '(?im)^\s*Port\s+(\d+)') { $f.port = [int]$Matches[1] }
    }
    $ca = Get-PWCaFile
    if (Test-Path -LiteralPath $ca) {
        $f.ca_file_present = $true
        $have = @([IO.File]::ReadAllLines($ca) | Where-Object { $_.Trim() -ne '' -and -not $_.StartsWith('#') })
        $f.ca_keys = $have.Count
        if ($script:CaKeys -ne '') {
            $want = @($script:CaKeys -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' -and -not $_.StartsWith('#') })
            $f.ca_matches = ((@($want | Sort-Object) -join "`n") -eq (@($have | ForEach-Object { $_.Trim() } | Sort-Object) -join "`n"))
        }
    }
    $k = Get-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -ErrorAction SilentlyContinue
    if ($k -and $k.DefaultShell) { $f.default_shell = [string]$k.DefaultShell }
    $f.firewall = Test-PWFirewallPort $f.port
    return $f
}

function Get-PWWinRMFacts {
    $f = @{ installed = $true; running = $false; start_type = ''; listeners = @(); http = $false; https = $false; firewall = $false }
    $svc = Get-Service -Name WinRM -ErrorAction SilentlyContinue
    if (-not $svc) { $f.installed = $false; return $f }
    $f.running = ($svc.Status -eq 'Running')
    $w = Get-WmiObject -Class Win32_Service -Filter "Name='WinRM'" -ErrorAction SilentlyContinue
    if ($w) { $f.start_type = [string]$w.StartMode }
    if ($f.running) {
        $f.listeners = @(Get-PWWinRMListeners)
        foreach ($l in $f.listeners) {
            if ($l.transport -eq 'HTTP') { $f.http = $true }
            if ($l.transport -eq 'HTTPS') { $f.https = $true }
        }
    }
    $f.firewall = ((Test-PWFirewallPort 5985) -or (Test-PWFirewallPort 5986))
    return $f
}

function Get-PWFacts {
    $os = Get-WmiObject -Class Win32_OperatingSystem
    $cs = Get-WmiObject -Class Win32_ComputerSystem
    $caps = $false
    if (Get-Command Add-WindowsCapability -ErrorAction SilentlyContinue) { $caps = $true }
    return @{
        computer = @{ name = $env:COMPUTERNAME; domain = [string]$cs.Domain; part_of_domain = [bool]$cs.PartOfDomain; os = [string]$os.Caption; version = [string]$os.Version; product_type = [int]$os.ProductType; ps_version = [string]$PSVersionTable.PSVersion; capability_install = $caps }
        winrm = Get-PWWinRMFacts
        ssh = Get-PWSshFacts
    }
}

function New-PWFinding {
    param([string]$Id, [string]$Area, [string]$Status, [string]$Message, [string]$Fix = '', [bool]$Fixable = $false)
    return @{ id = $Id; area = $Area; status = $Status; message = $Message; fix = $Fix; fixable = $Fixable }
}

function Get-PWFindings {
    param($Facts)
    $out = @()
    $w = $Facts.winrm
    if ($w.running -and $w.start_type -eq 'Auto') { $out += New-PWFinding 'winrm.service' 'winrm' 'ok' 'The WinRM service is running and starts automatically.' }
    elseif ($w.running) { $out += New-PWFinding 'winrm.service' 'winrm' 'warn' ('The WinRM service is running but its start type is ' + $w.start_type + '.') 'Configure with WinRM selected sets it to Automatic.' $true }
    else { $out += New-PWFinding 'winrm.service' 'winrm' 'info' 'The WinRM service is not running.' 'Configure with WinRM selected enables it.' $true }
    if ($w.https) { $out += New-PWFinding 'winrm.listener' 'winrm' 'ok' 'A WinRM HTTPS listener exists.' }
    elseif ($w.http) { $out += New-PWFinding 'winrm.listener' 'winrm' 'ok' 'A WinRM HTTP listener exists (port 5985). Switch to HTTPS with the WinRM HTTPS tool.' }
    else { $out += New-PWFinding 'winrm.listener' 'winrm' 'info' 'No WinRM listener.' 'Configure with WinRM selected creates one.' $true }
    if ($w.firewall) { $out += New-PWFinding 'winrm.firewall' 'winrm' 'ok' 'Windows Firewall allows inbound WinRM.' }
    else { $out += New-PWFinding 'winrm.firewall' 'winrm' 'info' 'No enabled inbound firewall rule for 5985 or 5986.' 'Configure with WinRM and Open firewall selected adds one.' $true }

    $s = $Facts.ssh
    if (-not $s.installed) {
        $how = 'Configure with OpenSSH selected installs it.'
        if (-not $Facts.computer.capability_install) { $how = 'This Windows has no OpenSSH Windows capability: Configure installs the Win32-OpenSSH MSI from the URL you give (with its SHA-256).' }
        $out += New-PWFinding 'ssh.installed' 'ssh' 'info' 'OpenSSH Server is not installed.' $how $true
        return $out
    }
    $out += New-PWFinding 'ssh.installed' 'ssh' 'ok' ('OpenSSH Server is installed (' + $s.sshd_path + ').')
    if ($s.running -and $s.start_type -eq 'Auto') { $out += New-PWFinding 'ssh.service' 'ssh' 'ok' 'sshd is running and starts automatically.' }
    else { $out += New-PWFinding 'ssh.service' 'ssh' 'warn' ('sshd running: ' + $s.running + ', start type: ' + $s.start_type + '.') 'Configure starts it and sets it to Automatic.' $true }
    if ($s.firewall) { $out += New-PWFinding 'ssh.firewall' 'ssh' 'ok' ('Windows Firewall allows inbound TCP ' + $s.port + '.') }
    else { $out += New-PWFinding 'ssh.firewall' 'ssh' 'warn' ('No enabled inbound firewall rule for TCP ' + $s.port + '.') 'Configure with Open firewall selected adds one.' $true }
    if ($s.ca_configured -and $s.ca_file_present) {
        if ($script:CaKeys -eq '' -or $s.ca_matches) { $out += New-PWFinding 'ssh.ca' 'ssh' 'ok' ('sshd trusts ' + $s.ca_keys + ' Patchwright CA key(s).') }
        else { $out += New-PWFinding 'ssh.ca' 'ssh' 'warn' 'sshd trusts a different set of CA keys than Patchwright has now.' 'Configure with the CA selected refreshes them.' $true }
    } else {
        $out += New-PWFinding 'ssh.ca' 'ssh' 'info' 'sshd does not trust the Patchwright SSH CA, so certificate sign-in will not work.' 'Configure with the CA selected adds it.' $true
    }
    return $out
}

function Get-PWSummary {
    param($Findings)
    $c = @{ ok = 0; warn = 0; fail = 0; info = 0 }
    foreach ($f in $Findings) { $c[$f.status]++ }
    return @{ ok = $c.ok; warn = $c.warn; fail = $c.fail; info = $c.info; healthy = ($c.fail -eq 0) }
}

function Set-PWServiceAuto {
    param([string]$Name)
    Set-Service -Name $Name -StartupType Automatic
    $svc = Get-Service -Name $Name
    if ($svc.Status -ne 'Running') { Start-Service -Name $Name }
}

function New-PWFirewallRule {
    param([string]$Name, [int]$Port)
    $p = @{ DisplayName = $Name; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = $Port; Profile = 'Any' }
    $remote = @($FirewallRemoteAddress | Where-Object { $_ -and $_.Trim() -ne '' })
    if ($remote.Count -gt 0) { $p.RemoteAddress = $remote }
    $null = New-NetFirewallRule @p
}

function Invoke-PWConfigureWinRM {
    param($Facts)
    $w = $Facts.winrm
    if (-not $w.installed) { Add-PWAction 'winrm.enable' 'failed' 'The WinRM service does not exist on this machine.'; return }
    if (-not ($w.running -and $w.start_type -eq 'Auto' -and ($w.http -or $w.https))) {
        $null = Invoke-PWChange 'winrm.enable' 'Enable WinRM (service, HTTP listener on 5985)' {
            $null = Invoke-PWNative 'winrm.cmd' @('quickconfig', '-quiet', '-force')
            Set-PWServiceAuto 'WinRM'
            if (@(Get-PWWinRMListeners).Count -eq 0) { throw 'winrm quickconfig did not create a listener (Group Policy may control WinRM)' }
        }
    } else { Add-PWAction 'winrm.enable' 'unchanged' 'WinRM is already enabled.' }
    if ($OpenFirewall -and -not $w.firewall) {
        $null = Invoke-PWChange 'winrm.firewall' 'Allow inbound TCP 5985' { New-PWFirewallRule 'Patchwright WinRM (HTTP-In)' 5985 }
    }
}

function Install-PWOpenSSH {
    if (Get-Command Add-WindowsCapability -ErrorAction SilentlyContinue) {
        $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cap) {
            if ($cap.State -ne 'Installed') { $null = Add-WindowsCapability -Online -Name $cap.Name }
            if (Get-Service -Name sshd -ErrorAction SilentlyContinue) { return 'Windows capability ' + $cap.Name }
        }
    }
    if ($MsiUrl -eq '') { throw 'The Windows capability is not available here (offline, or an older Windows) and no MSI URL was given.' }
    if ($MsiSha256 -notmatch '^[0-9a-fA-F]{64}$') { throw 'An MSI URL needs its SHA-256 (64 hex characters).' }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch { }
    $msi = Join-Path ([IO.Path]::GetTempPath()) ('OpenSSH-' + [Guid]::NewGuid().ToString('N') + '.msi')
    try {
        (New-Object Net.WebClient).DownloadFile($MsiUrl, $msi)
        $sha = New-Object Security.Cryptography.SHA256Managed
        $fs = [IO.File]::OpenRead($msi)
        try { $have = ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '') } finally { $fs.Close() }
        if ($have -ne $MsiSha256.ToUpperInvariant()) { throw ('MSI checksum mismatch: got ' + $have) }
        $r = Invoke-PWNative 'msiexec.exe' @('/i', $msi, '/qn', '/norestart')
        if ($r.ExitCode -ne 0 -and $r.ExitCode -ne 3010) { throw ('msiexec failed with ' + $r.ExitCode + ': ' + $r.Output) }
    } finally {
        Remove-Item -LiteralPath $msi -Force -ErrorAction SilentlyContinue
    }
    if (-not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) { throw 'The MSI installed but no sshd service appeared.' }
    return ('MSI from ' + $MsiUrl)
}

function Set-PWPrivateAcl {
    param([string]$Path)
    $r = Invoke-PWNative 'icacls.exe' @($Path, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F')
    if ($r.ExitCode -ne 0) { throw ('icacls failed: ' + $r.Output) }
}

function Set-PWSshdCa {
    # sshd_config must exist: the first start of sshd creates it.
    $cfg = Get-PWSshdConfig
    if (-not (Test-Path -LiteralPath $cfg)) {
        $default = Join-Path (Split-Path -Parent (Find-PWSshd)) 'sshd_config_default'
        if (Test-Path -LiteralPath $default) { Copy-Item -LiteralPath $default -Destination $cfg } else { throw 'sshd_config does not exist yet' }
    }
    $ca = Get-PWCaFile
    $enc = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($ca, ($script:CaKeys.Trim() + "`n"), $enc)
    Set-PWPrivateAcl $ca
    $original = [IO.File]::ReadAllText($cfg)
    $block = $script:BeginMark + "`r`nTrustedUserCAKeys " + (ConvertTo-PWSshPath $ca) + "`r`n" + $script:EndMark + "`r`n"
    $text = Remove-PWBlock $original
    # Global options must come before the first Match block.
    [IO.File]::WriteAllText($cfg, ($block + $text), $enc)
    Test-PWSshdConfigOrRestore $cfg $original
}

function Remove-PWBlock {
    param([string]$Text)
    $pattern = '(?s)' + [regex]::Escape($script:BeginMark) + '.*?' + [regex]::Escape($script:EndMark) + '\r?\n?'
    return [regex]::Replace($Text, $pattern, '')
}

function Test-PWSshdConfigOrRestore {
    param([string]$Cfg, [string]$Original)
    $sshd = Find-PWSshd
    if ($sshd -ne '') {
        $r = Invoke-PWNative $sshd @('-t', '-f', $Cfg)
        if ($r.ExitCode -ne 0) {
            [IO.File]::WriteAllText($Cfg, $Original, (New-Object System.Text.UTF8Encoding($false)))
            throw ('sshd rejected the new configuration, which was reverted: ' + $r.Output)
        }
    }
    Restart-Service -Name sshd -Force
}

function Remove-PWSshdCa {
    $cfg = Get-PWSshdConfig
    $enc = New-Object System.Text.UTF8Encoding($false)
    if (Test-Path -LiteralPath $cfg) {
        $original = [IO.File]::ReadAllText($cfg)
        [IO.File]::WriteAllText($cfg, (Remove-PWBlock $original), $enc)
        Test-PWSshdConfigOrRestore $cfg $original
    }
    Remove-Item -LiteralPath (Get-PWCaFile) -Force -ErrorAction SilentlyContinue
}

function Invoke-PWConfigureSsh {
    param($Facts)
    $s = $Facts.ssh
    if (-not $s.installed) {
        $ok = Invoke-PWChange 'ssh.install' 'Install OpenSSH Server' { $script:InstallSource = Install-PWOpenSSH }
        if (-not $ok) { return }
        if ($script:WhatIfMode) { $s = @{ installed = $true; running = $false; start_type = ''; port = 22; firewall = $false; default_shell = ''; ca_configured = $false; ca_file_present = $false; ca_matches = $false } }
        else { $s = Get-PWSshFacts }
    } else { Add-PWAction 'ssh.install' 'unchanged' 'OpenSSH Server is already installed.' }
    if (-not ($s.running -and $s.start_type -eq 'Auto')) {
        $null = Invoke-PWChange 'ssh.service' 'Start sshd and set it to start automatically' { Set-PWServiceAuto 'sshd' }
    } else { Add-PWAction 'ssh.service' 'unchanged' 'sshd already runs and starts automatically.' }
    if ($OpenFirewall -and -not $s.firewall) {
        $null = Invoke-PWChange 'ssh.firewall' ('Allow inbound TCP ' + $s.port) { New-PWFirewallRule 'Patchwright OpenSSH Server (sshd)' $s.port }
    }
    if ($PowerShellShell) {
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        if ($s.default_shell -ne $ps) {
            $null = Invoke-PWChange 'ssh.shell' 'Set PowerShell as the default OpenSSH shell' {
                if (-not (Test-Path 'HKLM:\SOFTWARE\OpenSSH')) { $null = New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force }
                $null = New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value $ps -PropertyType String -Force
            }
        }
    }
    if ($RemoveCa) {
        $null = Invoke-PWChange 'ssh.ca' 'Stop trusting the Patchwright SSH CA' { Remove-PWSshdCa }
    } elseif ($script:CaKeys.Trim() -ne '') {
        if ($s.ca_configured -and $s.ca_file_present -and $s.ca_matches) { Add-PWAction 'ssh.ca' 'unchanged' 'sshd already trusts these CA keys.' }
        else { $null = Invoke-PWChange 'ssh.ca' 'Trust the Patchwright SSH CA (TrustedUserCAKeys)' { Set-PWSshdCa } }
    }
}

function Resolve-PWLocalPath {
    param([string]$Path)
    if ($Path -eq '' -or [IO.Path]::IsPathRooted($Path)) { return $Path }
    return (Join-Path $PSScriptRoot $Path)
}

function Read-PWParamsFile {
    $p = ConvertFrom-Json ([IO.File]::ReadAllText((Resolve-PWLocalPath $ParamsFile)))
    if ($p.mode) { $script:Mode = [string]$p.mode }
    if ($p.winrm) { $script:WinRM = [switch]$true }
    if ($p.openssh) { $script:OpenSSH = [switch]$true }
    if ($p.open_firewall) { $script:OpenFirewall = [switch]$true }
    if ($p.firewall_remote_address) { $script:FirewallRemoteAddress = @($p.firewall_remote_address) }
    if ($p.ca_keys) { $script:CaKeys = [string]$p.ca_keys }
    if ($p.remove_ca) { $script:RemoveCa = [switch]$true }
    if ($p.powershell_shell) { $script:PowerShellShell = [switch]$true }
    if ($p.msi_url) { $script:MsiUrl = [string]$p.msi_url }
    if ($p.msi_sha256) { $script:MsiSha256 = [string]$p.msi_sha256 }
    if ($p.what_if) { $script:WhatIfMode = $true }
    if ($p.out_file) { $script:OutFile = [string]$p.out_file }
}

function Write-PWHuman {
    param($Report)
    $c = $Report.computer
    Write-Host ('Windows remote access for ' + $c.name + ' (' + $c.os + ', PowerShell ' + $c.ps_version + ')')
    foreach ($a in $Report.actions) { Write-Host ('  [' + $a.status.ToUpperInvariant() + '] ' + $a.action + ': ' + $a.detail) }
    $colors = @{ ok = 'Green'; warn = 'Yellow'; fail = 'Red'; info = 'Gray' }
    foreach ($x in $Report.findings) {
        Write-Host ('[' + $x.status.ToUpperInvariant().PadRight(4) + '] ' + $x.id + ': ' + $x.message) -ForegroundColor $colors[$x.status]
        if ($x.fix -and $x.status -ne 'ok') { Write-Host ('         Fix: ' + $x.fix) }
    }
}

function Invoke-PWMain {
    if ($WhatIfPreference) { $script:WhatIfMode = $true }
    $report = @{ tool = 'patchwright-windows-remote-access'; tool_version = $script:ToolVersion; mode = $Mode; what_if = $false; error = '' }
    try {
        if ($ParamsFile -ne '') { $script:Json = [switch]$true; Read-PWParamsFile }
        if ($CaKeysFile -ne '') { $script:CaKeys = [IO.File]::ReadAllText((Resolve-PWLocalPath $CaKeysFile)) }
        $report.mode = $Mode
        $report.what_if = [bool]$script:WhatIfMode
        $facts = Get-PWFacts
        $findings = Get-PWFindings $facts
        if ($Mode -eq 'Configure') {
            if ($WinRM) { Invoke-PWConfigureWinRM $facts }
            if ($OpenSSH -or $script:CaKeys.Trim() -ne '' -or $RemoveCa -or $PowerShellShell) { Invoke-PWConfigureSsh $facts }
            if (-not $script:WhatIfMode -and @($script:Actions | Where-Object { $_.status -eq 'done' }).Count -gt 0) {
                $facts = Get-PWFacts
                $findings = Get-PWFindings $facts
            }
        }
        $report.computer = $facts.computer
        $report.facts = $facts
        $report.findings = $findings
        $report.summary = Get-PWSummary $findings
    } catch {
        $report.error = $_.Exception.Message
    }
    $report.actions = $script:Actions
    $json = ConvertTo-Json -InputObject $report -Depth 8 -Compress
    if ($OutFile -ne '') {
        $target = Resolve-PWLocalPath $OutFile
        [IO.File]::WriteAllText($target + '.tmp', $json, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath ($target + '.tmp') -Destination $target -Force
    }
    if ($Json) { Write-Output $json }
    elseif ($report.error -ne '') { Write-Error $report.error }
    else { Write-PWHuman $report }
}

if ($MyInvocation.InvocationName -ne '.') { Invoke-PWMain }
