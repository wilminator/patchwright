<#
.SYNOPSIS
    Check, and optionally fix, WinRM over HTTPS on this machine, and report
    which settings Group Policy controls.

.DESCRIPTION
    Patchwright's WinRM HTTPS setup and check tool
    (docs/clients/winrm-https.md).

    Check mode (the default) changes nothing. It collects the WinRM
    service state, listeners, service and authentication settings, the
    certificates in the computer's Personal store, the http.sys TLS
    binding, Windows Firewall rules and profiles, certificate
    autoenrollment and the WinRM/WinRS policies, then prints one finding
    per check: OK, WARN, FAIL or INFO, where the value came from (gpo,
    local or default) and how to fix it.

    Configure mode makes the smallest set of local changes that gives a
    working HTTPS listener: start the service, pick (or with
    -CreateSelfSigned create) a certificate, create or re-point the HTTPS
    listener, and with -OpenFirewall add a firewall rule. Anything Group
    Policy owns is reported and left alone: a local change would either be
    ignored or be undone at the next policy refresh.

    Rebind mode is what the optional renewal task runs every day: if the
    HTTPS listener's certificate is missing, expired or expires within 30
    days and a newer matching certificate exists (autoenrollment renewed
    it), point the listener at the newer one.

    Runs on Windows PowerShell 4.0 (Server 2012 R2) through 5.1, servers
    and client editions. Run it elevated.

.EXAMPLE
    .\winrm-https.ps1
    Check only, human-readable report.

.EXAMPLE
    .\winrm-https.ps1 -Mode Configure -OpenFirewall -FirewallRemoteAddress 10.0.5.0/24 -WhatIf
    Show what Configure would change, without changing anything.

.EXAMPLE
    .\winrm-https.ps1 -Mode Configure -CreateSelfSigned -OpenFirewall
    Lab machine without a CA: create a self-signed certificate and listener.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('Check', 'Configure', 'Rebind')]
    [string]$Mode = 'Check',
    # Listener port. 5986 is the WinRM HTTPS default.
    [int]$Port = 5986,
    # Names clients use to reach this machine (Patchwright's "address").
    # The certificate must match them. Default: this computer's FQDN.
    [string[]]$Hostname = @(),
    # Use this certificate (LocalMachine\My) instead of choosing one.
    [string]$Thumbprint = '',
    # Configure: create a self-signed certificate when no usable one exists.
    [switch]$CreateSelfSigned,
    # Configure: add an inbound firewall rule for the port if none allows it.
    [switch]$OpenFirewall,
    # Configure: limit that rule to these remote addresses (e.g. the
    # Patchwright workers' subnet). Empty means any address.
    [string[]]$FirewallRemoteAddress = @(),
    # Configure: turn off Basic authentication and unencrypted traffic
    # (local settings only). Off by default because some tools rely on them.
    [switch]$HardenAuth,
    # Configure: register a daily SYSTEM task that runs -Mode Rebind, so the
    # listener follows autoenrollment renewals.
    [switch]$InstallRenewalTask,
    # Configure: remove that task again.
    [switch]$RemoveRenewalTask,
    # Print JSON instead of the human-readable report.
    [switch]$Json,
    # Read the parameters above from a JSON file (Patchwright uses this).
    # A relative path is relative to this script's folder.
    [string]$ParamsFile = '',
    # Also write the JSON report to this file. Relative as above.
    [string]$OutFile = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$script:ToolVersion = '1'
$script:ServerAuthOid = '1.3.6.1.5.5.7.3.1'
$script:ExpiryWarnDays = 30
$script:FirewallRuleName = 'Patchwright-WinRM-HTTPS-In'
$script:RenewalTaskName = '\Patchwright\WinRM HTTPS certificate rebind'
$script:PersistentDir = 'C:\ProgramData\Patchwright\winrm-https'
$script:WhatIfMode = $false

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

function New-PWFinding {
    param(
        [string]$Id, [string]$Area, [string]$Status, [string]$Message,
        [string]$Source = '', [string]$Fix = '', [bool]$Fixable = $false
    )
    @{ id = $Id; area = $Area; status = $Status; source = $Source; message = $Message; fix = $Fix; fixable = $Fixable }
}

function Get-PWProp {
    # Read a property from a hashtable or an object (facts loaded from JSON
    # in tests are PSCustomObjects); $null when missing.
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function ConvertTo-PWIso {
    param($Date)
    if ($null -eq $Date) { return '' }
    return ([datetime]$Date).ToUniversalTime().ToString('o')
}

function Test-PWIsIP {
    param([string]$Name)
    $ip = $null
    return [System.Net.IPAddress]::TryParse($Name, [ref]$ip)
}

function Test-PWNameMatch {
    # True when certificate name $Pattern covers host $Name. A wildcard
    # covers exactly one left-most label, as TLS clients (Go included) do.
    param([string]$Pattern, [string]$Name)
    $p = $Pattern.Trim().TrimEnd('.').ToLowerInvariant()
    $n = $Name.Trim().TrimEnd('.').ToLowerInvariant()
    if ($p -eq '' -or $n -eq '') { return $false }
    if ($p -eq $n) { return $true }
    if ($p.StartsWith('*.')) {
        $suffix = $p.Substring(1)
        if ($n.EndsWith($suffix)) {
            $label = $n.Substring(0, $n.Length - $suffix.Length)
            return ($label -ne '' -and -not $label.Contains('.'))
        }
    }
    return $false
}

function Test-PWCertCovers {
    # Does the certificate's subject alternative name cover every name?
    # Only the SAN counts: Go (and so Patchwright) ignores the CN.
    param($Cert, [string[]]$Names)
    $dns = @(Get-PWProp $Cert 'dnsNames')
    foreach ($n in $Names) {
        $hit = $false
        foreach ($d in $dns) { if (Test-PWNameMatch $d $n) { $hit = $true; break } }
        if (-not $hit) { return $false }
    }
    return $true
}

function Test-PWPortMatch {
    # Firewall LocalPort entries are '5986', '5985-5986', 'Any', 'RPC', ...
    param([string[]]$Ports, [int]$Port)
    foreach ($p in $Ports) {
        if ($p -eq "$Port") { return $true }
        if ($p -match '^(\d+)-(\d+)$') {
            if ($Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) { return $true }
        }
    }
    return $false
}

function Get-PWCertProblems {
    # Why a certificate cannot serve WinRM HTTPS for $Names ('' = usable).
    param($Cert, [string[]]$Names, [datetime]$Now)
    $problems = @()
    if (-not (Get-PWProp $Cert 'hasPrivateKey')) { $problems += 'no private key' }
    if (-not (Get-PWProp $Cert 'serverAuth')) { $problems += 'no Server Authentication EKU' }
    $nb = Get-PWProp $Cert 'notBefore'
    $na = Get-PWProp $Cert 'notAfter'
    if ($na -and ([datetime]$na) -lt $Now) { $problems += ('expired ' + ([datetime]$na).ToString('yyyy-MM-dd')) }
    if ($nb -and ([datetime]$nb) -gt $Now) { $problems += 'not valid yet' }
    if (-not (Test-PWCertCovers $Cert $Names)) {
        $problems += ('subject alternative names (' + ((@(Get-PWProp $Cert 'dnsNames')) -join ', ') + ') do not cover ' + ($Names -join ', '))
    }
    return $problems
}

function Select-PWCertificate {
    # The best usable certificate for $Names: CA-issued before self-signed,
    # then the one that stays valid longest. $null when none qualifies.
    param($Certs, [string[]]$Names, [datetime]$Now)
    $ok = @()
    foreach ($c in @($Certs)) {
        if ((Get-PWCertProblems $c $Names $Now).Count -eq 0) { $ok += $c }
    }
    if ($ok.Count -eq 0) { return $null }
    $sorted = @($ok | Sort-Object -Property @{ Expression = { [bool](Get-PWProp $_ 'selfSigned') } }, @{ Expression = { [datetime](Get-PWProp $_ 'notAfter') }; Descending = $true })
    return $sorted[0]
}

# ---------------------------------------------------------------------------
# Collect facts (Windows only; read-only)
# ---------------------------------------------------------------------------

function Get-PWRegistryValues {
    # All values of a registry key as a hashtable (empty when missing).
    param([string]$Path)
    $out = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $out }
    $item = Get-Item -LiteralPath $Path
    foreach ($name in $item.GetValueNames()) {
        if ($name -eq '') { continue }
        $out[$name] = $item.GetValue($name)
    }
    return $out
}

function Get-PWWsmanValue {
    param([string]$Path)
    try {
        $i = Get-Item -LiteralPath $Path -ErrorAction Stop
        return @{ value = [string]$i.Value; source = [string]$i.SourceOfValue }
    } catch {
        return $null
    }
}

function Get-PWListeners {
    $list = @()
    $items = @(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop)
    foreach ($l in $items) {
        $props = @{}
        $gpo = $false
        foreach ($c in @(Get-ChildItem -LiteralPath $l.PSPath)) {
            $props[$c.Name] = [string]$c.Value
            if ([string]$c.SourceOfValue -eq 'GPO') { $gpo = $true }
        }
        $source = ''
        foreach ($k in @($l.Keys)) {
            if ($k -match '^Source=(.+)$') { $source = $Matches[1] }
        }
        if ($gpo -and $source -eq '') { $source = 'GPO' }
        $list += @{
            name        = [string]$l.Name
            address     = [string]$props['Address']
            transport   = [string]$props['Transport']
            port        = [int]$props['Port']
            hostname    = [string]$props['Hostname']
            enabled     = ([string]$props['Enabled'] -eq 'true')
            thumbprint  = ([string]$props['CertificateThumbprint']).Replace(' ', '').ToUpperInvariant()
            source      = $source
            listeningOn = [string]$props['ListeningOn']
        }
    }
    return , $list
}

function Get-PWListenersFromRegistry {
    # Fallback when the WSMan: drive is unavailable (service stopped):
    # WinRM keeps locally created listeners under this key.
    $list = @()
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener'
    if (-not (Test-Path -LiteralPath $root)) { return , $list }
    foreach ($k in @(Get-ChildItem -LiteralPath $root)) {
        $parts = $k.PSChildName.Split('+')
        $v = Get-PWRegistryValues $k.PSPath
        $port = 0
        if ($v.ContainsKey('Port')) { $port = [int]$v['Port'] }
        $transport = ''
        if ($parts.Count -gt 1) { $transport = $parts[1].ToUpperInvariant() }
        if ($port -eq 0) { if ($transport -eq 'HTTPS') { $port = 5986 } else { $port = 5985 } }
        $tp = ''
        if ($v.ContainsKey('certThumbprint')) { $tp = ([string]$v['certThumbprint']).Replace(' ', '').ToUpperInvariant() }
        $hn = ''
        if ($v.ContainsKey('hostname')) { $hn = [string]$v['hostname'] }
        $en = $true
        if ($v.ContainsKey('enabled')) { $en = ([int]$v['enabled'] -ne 0) }
        $list += @{
            name = $k.PSChildName; address = $parts[0]; transport = $transport; port = $port
            hostname = $hn; enabled = $en; thumbprint = $tp; source = 'registry'; listeningOn = ''
        }
    }
    return , $list
}

function Get-PWCertificates {
    $list = @()
    foreach ($c in @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My')) {
        $dns = @()
        if ($c.PSObject.Properties['DnsNameList'] -and $c.DnsNameList) {
            foreach ($d in @($c.DnsNameList)) { $dns += [string]$d.Unicode }
        }
        if ($dns.Count -eq 0) {
            $san = $c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
            if ($san) {
                foreach ($part in ($san.Format($false) -split ',\s*')) {
                    if ($part -match '^DNS[^=]*=(.+)$') { $dns += $Matches[1].Trim() }
                }
            }
        }
        $ekuExt = $c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }
        $ekus = @()
        if ($ekuExt) {
            foreach ($o in $ekuExt.EnhancedKeyUsages) { $ekus += [string]$o.Value }
        }
        $template = ''
        foreach ($oid in @('1.3.6.1.4.1.311.21.7', '1.3.6.1.4.1.311.20.2')) {
            $t = $c.Extensions | Where-Object { $_.Oid.Value -eq $oid }
            if ($t) { $template = ($t.Format($false) -split ',')[0]; break }
        }
        $chainOk = $false
        $chainStatus = ''
        try {
            $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
            $chainOk = $chain.Build($c)
            $chainStatus = (@($chain.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join '; ')
        } catch {
            $chainStatus = $_.Exception.Message
        }
        $list += @{
            thumbprint    = $c.Thumbprint.ToUpperInvariant()
            subject       = $c.Subject
            commonName    = $c.GetNameInfo('SimpleName', $false)
            issuer        = $c.Issuer
            dnsNames      = $dns
            notBefore     = (ConvertTo-PWIso $c.NotBefore)
            notAfter      = (ConvertTo-PWIso $c.NotAfter)
            hasPrivateKey = [bool]$c.HasPrivateKey
            serverAuth    = (($ekus.Count -eq 0) -or ($ekus -contains $script:ServerAuthOid))
            selfSigned    = ($c.Subject -eq $c.Issuer)
            template      = $template
            chainOk       = [bool]$chainOk
            chainStatus   = $chainStatus
        }
    }
    return , $list
}

function Get-PWSslBindings {
    # http.sys TLS bindings for the port. netsh's labels are localized, so
    # only the thumbprint (40 hex characters) is taken from its output.
    param([int]$Port)
    $out = @()
    foreach ($ipport in @("0.0.0.0:$Port", "[::]:$Port")) {
        $lines = @(& netsh.exe http show sslcert "ipport=$ipport" 2>&1 | ForEach-Object { [string]$_ })
        $tp = ''
        foreach ($line in $lines) {
            if ($line -match ':\s*([0-9a-fA-F]{40})\s*$') { $tp = $Matches[1].ToUpperInvariant(); break }
        }
        if ($tp -ne '') { $out += @{ ipport = $ipport; thumbprint = $tp } }
    }
    return , $out
}

function Get-PWFirewall {
    param([int]$Port)
    $fw = @{ available = $false; profiles = @(); rules = @(); activeProfiles = @(); error = '' }
    try {
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            $fw.profiles += @{
                name            = [string]$p.Name
                enabled         = ([string]$p.Enabled -eq 'True')
                defaultInbound  = [string]$p.DefaultInboundAction
                allowLocalRules = ([string]$p.AllowLocalFirewallRules -ne 'False')
            }
        }
        $fw.available = $true
        $gpProfiles = @{}
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore RSOP -ErrorAction SilentlyContinue)) {
            $gpProfiles[[string]$p.Name] = $p
        }
        foreach ($p in $fw.profiles) {
            $g = $gpProfiles[$p.name]
            $p.gpoAllowLocalRules = ''
            $p.gpoEnabled = ''
            if ($g) {
                $p.gpoAllowLocalRules = [string]$g.AllowLocalFirewallRules
                $p.gpoEnabled = [string]$g.Enabled
            }
        }
        foreach ($cp in @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)) {
            $cat = [string]$cp.NetworkCategory
            if ($cat -eq 'DomainAuthenticated') { $cat = 'Domain' }
            if ($fw.activeProfiles -notcontains $cat) { $fw.activeProfiles += $cat }
        }
        $filters = @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {
            ([string]$_.Protocol -eq 'TCP' -or [string]$_.Protocol -eq '6') -and (Test-PWPortMatch @($_.LocalPort) $Port)
        })
        foreach ($f in $filters) {
            $r = Get-NetFirewallRule -AssociatedNetFirewallPortFilter $f -ErrorAction SilentlyContinue
            if (-not $r) { continue }
            if ([string]$r.Direction -ne 'Inbound') { continue }
            $remote = @()
            try {
                $af = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r -ErrorAction Stop
                $remote = @($af.RemoteAddress | ForEach-Object { [string]$_ })
            } catch { $remote = @('?') }
            $fw.rules += @{
                name          = [string]$r.Name
                displayName   = [string]$r.DisplayName
                enabled       = ([string]$r.Enabled -eq 'True')
                action        = [string]$r.Action
                profiles      = [string]$r.Profile
                remoteAddress = $remote
                sourceType    = [string]$r.PolicyStoreSourceType
                source        = [string]$r.PolicyStoreSource
                localPorts    = @($f.LocalPort | ForEach-Object { [string]$_ })
            }
        }
    } catch {
        $fw.error = $_.Exception.Message
    }
    return $fw
}

function Get-PWFacts {
    param([int]$Port, [string[]]$Hostname)
    $facts = @{ port = $Port; collectedAt = (ConvertTo-PWIso (Get-Date)); errors = @() }

    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $fqdn = [string]$cs.DNSHostName
    if ($cs.PartOfDomain -and $cs.Domain) { $fqdn = $fqdn + '.' + $cs.Domain }
    $facts.computer = @{
        name         = [string]$cs.DNSHostName
        fqdn         = $fqdn.ToLowerInvariant()
        domain       = [string]$cs.Domain
        partOfDomain = [bool]$cs.PartOfDomain
        os           = [string]$os.Caption
        version      = [string]$os.Version
        productType  = [int]$os.ProductType
        psVersion    = $PSVersionTable.PSVersion.ToString()
    }
    # IP addresses are reported (certificates rarely carry them) but not
    # used to choose a certificate; the FQDN stands in for them.
    $names = @()
    $ipNames = @()
    foreach ($h in $Hostname) {
        if (-not $h -or $h.Trim() -eq '') { continue }
        $h = $h.Trim().ToLowerInvariant()
        if (Test-PWIsIP $h) { $ipNames += $h } else { $names += $h }
    }
    if ($names.Count -eq 0) { $names = @($facts.computer.fqdn) }
    $facts.names = $names
    $facts.ipNames = $ipNames

    $svc = Get-WmiObject -Class Win32_Service -Filter "Name='WinRM'" -ErrorAction SilentlyContinue
    if ($svc) {
        $facts.service = @{ status = [string]$svc.State; startMode = [string]$svc.StartMode }
    } else {
        $facts.service = @{ status = 'Missing'; startMode = '' }
    }

    $policyRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM'
    $facts.policy = @{
        service = (Get-PWRegistryValues "$policyRoot\Service")
        winrs   = (Get-PWRegistryValues "$policyRoot\Service\WinRS")
        client  = (Get-PWRegistryValues "$policyRoot\Client")
    }

    $facts.listeners = @()
    $facts.listenerSource = 'wsman'
    $facts.config = @{}
    try {
        $facts.listeners = Get-PWListeners
        foreach ($pair in @(
                @('allowUnencrypted', 'WSMan:\localhost\Service\AllowUnencrypted'),
                @('basic', 'WSMan:\localhost\Service\Auth\Basic'),
                @('kerberos', 'WSMan:\localhost\Service\Auth\Kerberos'),
                @('negotiate', 'WSMan:\localhost\Service\Auth\Negotiate'),
                @('certificate', 'WSMan:\localhost\Service\Auth\Certificate'),
                @('credSSP', 'WSMan:\localhost\Service\Auth\CredSSP'),
                @('cbtHardeningLevel', 'WSMan:\localhost\Service\Auth\CbtHardeningLevel'),
                @('ipv4Filter', 'WSMan:\localhost\Service\IPv4Filter'),
                @('ipv6Filter', 'WSMan:\localhost\Service\IPv6Filter'),
                @('trustedHosts', 'WSMan:\localhost\Client\TrustedHosts'))) {
            $v = Get-PWWsmanValue $pair[1]
            if ($v) { $facts.config[$pair[0]] = $v }
        }
    } catch {
        $facts.errors += ('WSMan: drive: ' + $_.Exception.Message)
        $facts.listeners = Get-PWListenersFromRegistry
        $facts.listenerSource = 'registry'
    }

    $facts.certificates = Get-PWCertificates
    $facts.sslBindings = Get-PWSslBindings $Port
    $listening = $false
    try {
        $listening = [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop)
    } catch { $listening = $false }
    $facts.listening = $listening
    $facts.firewall = Get-PWFirewall $Port

    $ae = Get-PWRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment'
    $facts.autoEnrollment = @{ aePolicy = $null }
    if ($ae.ContainsKey('AEPolicy')) { $facts.autoEnrollment.aePolicy = [int]$ae['AEPolicy'] }

    $uac = Get-PWRegistryValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $facts.localAccountTokenFilterPolicy = $null
    if ($uac.ContainsKey('LocalAccountTokenFilterPolicy')) { $facts.localAccountTokenFilterPolicy = [int]$uac['LocalAccountTokenFilterPolicy'] }

    $facts.renewalTask = $false
    # schtasks writes "ERROR: ... cannot find ..." to stderr when the task (or
    # the \Patchwright folder) does not exist. With 2>&1 and the script's
    # ErrorActionPreference Stop, Windows PowerShell 5.1 turns that stderr line
    # into a terminating error, so the query runs with Continue: a missing
    # task is an answer, not a failure.
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $q = & schtasks.exe /Query /TN $script:RenewalTaskName 2>&1; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $eap }
    if ($code -eq 0) { $facts.renewalTask = $true }
    return $facts
}

# ---------------------------------------------------------------------------
# Evaluate facts into findings (pure: no system calls, tested on Linux)
# ---------------------------------------------------------------------------

function Get-PWSettingSource {
    # gpo when the policy key holds the value, else what WSMan says.
    param($Facts, [string]$PolicyName, [string]$ConfigName)
    $pol = Get-PWProp (Get-PWProp $Facts 'policy') 'service'
    if ($null -ne (Get-PWProp $pol $PolicyName)) { return 'gpo' }
    $cfg = Get-PWProp (Get-PWProp $Facts 'config') $ConfigName
    if ($cfg -and (Get-PWProp $cfg 'source') -eq 'GPO') { return 'gpo' }
    return 'local'
}

function Get-PWConfigBool {
    param($Facts, [string]$Name, [bool]$Default)
    $cfg = Get-PWProp (Get-PWProp $Facts 'config') $Name
    if ($null -eq $cfg) { return $Default }
    return ([string](Get-PWProp $cfg 'value') -eq 'true')
}

function Get-PWHttpsListeners {
    param($Facts)
    $out = @()
    foreach ($l in @(Get-PWProp $Facts 'listeners')) {
        if ($null -ne $l -and [string](Get-PWProp $l 'transport') -eq 'HTTPS') { $out += $l }
    }
    return $out
}

function Find-PWCert {
    param($Facts, [string]$Thumbprint)
    foreach ($c in @(Get-PWProp $Facts 'certificates')) {
        if ($null -ne $c -and [string](Get-PWProp $c 'thumbprint') -eq $Thumbprint) { return $c }
    }
    return $null
}

function Get-PWFindings {
    param($Facts, [datetime]$Now = (Get-Date))
    $f = @()
    $port = [int](Get-PWProp $Facts 'port')
    $names = @(Get-PWProp $Facts 'names')
    $policy = Get-PWProp $Facts 'policy'
    $svcPol = Get-PWProp $policy 'service'
    $winrsPol = Get-PWProp $policy 'winrs'
    $isGpoListenerConfig = ($null -ne (Get-PWProp $svcPol 'AllowAutoConfig'))

    foreach ($e in @(Get-PWProp $Facts 'errors')) {
        if ($e) { $f += New-PWFinding 'collect.error' 'tool' 'warn' ('Could not read everything: ' + $e) }
    }

    # --- names ---
    foreach ($n in @(Get-PWProp $Facts 'ipNames')) {
        if ($n) {
            $f += New-PWFinding 'names.ip' 'certificate' 'warn' ("Clients reach this machine by IP address ($n). Certificates carry DNS names, so certificate verification fails; certificates were checked against " + ($names -join ', ') + ' instead.') '' 'Use the FQDN as the server address in Patchwright.'
        }
    }

    # --- service ---
    $svc = Get-PWProp $Facts 'service'
    $status = [string](Get-PWProp $svc 'status')
    $start = [string](Get-PWProp $svc 'startMode')
    if ($status -eq 'Running' -and $start -eq 'Auto') {
        $f += New-PWFinding 'service' 'service' 'ok' 'The WinRM service is running and starts automatically.'
    } elseif ($status -eq 'Missing') {
        $f += New-PWFinding 'service' 'service' 'fail' 'The WinRM service does not exist on this machine.'
    } else {
        $f += New-PWFinding 'service' 'service' 'fail' ("The WinRM service is $status (start mode $start).") 'local' 'Configure sets it to Automatic and starts it. If a GPO (System Services) disables it, change the GPO.' $true
    }

    # --- WinRS (remote shell) ---
    $shell = Get-PWProp $winrsPol 'AllowRemoteShellAccess'
    if ($null -ne $shell -and [int]$shell -eq 0) {
        $f += New-PWFinding 'winrs.shell' 'policy' 'fail' 'Group Policy disables remote shell access (Windows Remote Shell > Allow Remote Shell Access). Patchwright runs commands through a remote shell, so WinRM cannot be used.' 'gpo' 'Enable "Allow Remote Shell Access" in the GPO, or use SSH or the agent for this machine.'
    } else {
        $src = 'default'
        if ($null -ne $shell) { $src = 'gpo' }
        $f += New-PWFinding 'winrs.shell' 'policy' 'ok' 'Remote shell access is allowed.' $src
    }

    # --- listener ---
    $https = @(Get-PWHttpsListeners $Facts)
    $onPort = @($https | Where-Object { [int](Get-PWProp $_ 'port') -eq $port })
    $listener = $null
    if ($onPort.Count -gt 0) { $listener = $onPort[0] }
    if ($null -eq $listener) {
        if ($https.Count -gt 0) {
            $other = ($https | ForEach-Object { [string](Get-PWProp $_ 'port') }) -join ', '
            $f += New-PWFinding 'listener.https' 'listener' 'fail' ("No HTTPS listener on port $port (HTTPS listener(s) on port $other).") 'local' "Configure moves the local HTTPS listener to port $port, or set the server's port in Patchwright to match." $true
        } else {
            $msg = 'There is no HTTPS listener.'
            if ($isGpoListenerConfig) { $msg += ' Group Policy "Allow remote server management through WinRM" is set, but it only creates HTTP listeners (or the legacy compatibility listener on 443), never one on 5986.' }
            $f += New-PWFinding 'listener.https' 'listener' 'fail' $msg 'local' 'Configure creates one (a local listener coexists with GPO listeners). At scale, run this script from a startup script or scheduled task GPO.' $true
        }
    } else {
        $lsrc = [string](Get-PWProp $listener 'source')
        $srcName = 'local'
        if ($lsrc -eq 'GPO') { $srcName = 'gpo' } elseif ($lsrc -eq 'Compatibility') { $srcName = 'compatibility' }
        if (-not (Get-PWProp $listener 'enabled')) {
            $f += New-PWFinding 'listener.https' 'listener' 'fail' ("The HTTPS listener on port $port is disabled.") $srcName 'Enable it (Set-Item WSMan:\localhost\Listener\<name>\Enabled true).' ($srcName -eq 'local')
        } else {
            $f += New-PWFinding 'listener.https' 'listener' 'ok' ("HTTPS listener on port $port, address " + (Get-PWProp $listener 'address') + ', hostname ' + (Get-PWProp $listener 'hostname') + '.') $srcName
        }
    }
    foreach ($l in @(Get-PWProp $Facts 'listeners')) {
        if ($null -ne $l -and [string](Get-PWProp $l 'transport') -eq 'HTTP') {
            $f += New-PWFinding 'listener.http' 'listener' 'info' ('An HTTP listener exists on port ' + (Get-PWProp $l 'port') + '. Leave it if Server Manager or other tools use it; Patchwright does not need it once HTTPS works.') ([string](Get-PWProp $l 'source')).ToLowerInvariant()
            break
        }
    }
    foreach ($pair in @(@('IPv4Filter', 'ipv4Filter'), @('IPv6Filter', 'ipv6Filter'))) {
        $cfg = Get-PWProp (Get-PWProp $Facts 'config') $pair[1]
        $val = [string](Get-PWProp $cfg 'value')
        $src = Get-PWSettingSource $Facts $pair[0] $pair[1]
        if ($null -ne $cfg -and $val.Trim() -eq '') {
            $f += New-PWFinding ('listener.' + $pair[1]) 'listener' 'warn' ($pair[0] + ' is empty, so listeners accept no ' + $pair[0].Substring(0, 4) + ' connections.') $src 'Set the filter to * or to the address ranges Patchwright uses (in the GPO when the source is gpo).'
        } elseif ($src -eq 'gpo') {
            $f += New-PWFinding ('listener.' + $pair[1]) 'listener' 'info' ($pair[0] + " is set by Group Policy to '$val'. Make sure it includes the address clients connect to.") 'gpo'
        }
    }

    # --- certificate ---
    $now = $Now
    if ($null -ne $listener) {
        $tp = [string](Get-PWProp $listener 'thumbprint')
        $cert = $null
        if ($tp -eq '') {
            # GPO/auto listeners carry no thumbprint: WinRM picks a
            # certificate whose CN matches the listener hostname.
            $cert = Select-PWCertificate (Get-PWProp $Facts 'certificates') $names $now
            if ($cert) {
                $f += New-PWFinding 'cert.bound' 'certificate' 'info' ('The listener names no certificate thumbprint; WinRM selects one by host name. The matching certificate is ' + (Get-PWProp $cert 'thumbprint') + '.') ''
            } else {
                $f += New-PWFinding 'cert.bound' 'certificate' 'fail' 'The listener names no certificate thumbprint and no usable certificate matches this machine''s name.' '' 'Enroll a certificate (see the docs) or let Configure create a self-signed one.' $true
            }
        } else {
            $cert = Find-PWCert $Facts $tp
            if ($null -eq $cert) {
                $f += New-PWFinding 'cert.bound' 'certificate' 'fail' "The listener's certificate $tp is not in LocalMachine\My (deleted or replaced on renewal)." '' 'Configure (or the renewal task) points the listener at a current certificate.' $true
            }
        }
        if ($null -ne $cert) {
            $problems = @(Get-PWCertProblems $cert $names $now)
            $label = [string](Get-PWProp $cert 'thumbprint') + ' (' + [string](Get-PWProp $cert 'subject') + ')'
            if ($problems.Count -gt 0) {
                $f += New-PWFinding 'cert.valid' 'certificate' 'fail' ("The listener's certificate $label is not usable: " + ($problems -join '; ') + '.') '' 'Configure picks a usable certificate if one exists.' $true
            } else {
                $f += New-PWFinding 'cert.valid' 'certificate' 'ok' ("The listener's certificate $label is valid for " + ($names -join ', ') + ' until ' + ([datetime](Get-PWProp $cert 'notAfter')).ToString('yyyy-MM-dd') + '.')
            }
            $na = Get-PWProp $cert 'notAfter'
            if ($na -and ([datetime]$na) -gt $now -and ([datetime]$na) -lt $now.AddDays($script:ExpiryWarnDays)) {
                $f += New-PWFinding 'cert.expiry' 'certificate' 'warn' ('The certificate expires on ' + ([datetime]$na).ToString('yyyy-MM-dd') + '.') '' 'Renew it; with autoenrollment, the renewal task (or Configure) moves the listener to the new certificate.' $true
            }
            if (Get-PWProp $cert 'selfSigned') {
                $f += New-PWFinding 'cert.trust' 'certificate' 'warn' 'The certificate is self-signed. Clients cannot verify it, so Patchwright must use "Skip TLS verification" (lab only) for this server.' '' 'Use a certificate from your CA (autoenrollment) in production.'
            } elseif (-not (Get-PWProp $cert 'chainOk')) {
                $f += New-PWFinding 'cert.trust' 'certificate' 'warn' ('This machine cannot build a trusted chain for the certificate: ' + (Get-PWProp $cert 'chainStatus')) '' 'Install the issuing CA certificates; Patchwright also needs the root CA (see the docs).'
            }
            $best = Select-PWCertificate (Get-PWProp $Facts 'certificates') $names $now
            if ($tp -ne '' -and $best -and [string](Get-PWProp $best 'thumbprint') -ne $tp -and -not (Get-PWProp $best 'selfSigned') -and ([datetime](Get-PWProp $best 'notAfter')) -gt ([datetime](Get-PWProp $cert 'notAfter'))) {
                $f += New-PWFinding 'cert.newer' 'certificate' 'warn' ('A newer matching certificate ' + (Get-PWProp $best 'thumbprint') + ' exists (valid until ' + ([datetime](Get-PWProp $best 'notAfter')).ToString('yyyy-MM-dd') + '). The listener keeps the old thumbprint until it is re-pointed.') '' 'Configure re-points the listener; the renewal task does it automatically.' $true
            }
            # http.sys binding
            $bindings = @(Get-PWProp $Facts 'sslBindings')
            $want = [string](Get-PWProp $cert 'thumbprint')
            $bound = @($bindings | Where-Object { $null -ne $_ -and [string](Get-PWProp $_ 'thumbprint') -eq $want })
            if ($bindings.Count -gt 0 -and $bound.Count -eq 0) {
                $f += New-PWFinding 'http.binding' 'listener' 'warn' ("http.sys serves a different certificate on port $port than the listener names (" + (($bindings | ForEach-Object { Get-PWProp $_ 'thumbprint' }) -join ', ') + '). Another program may own the binding.') '' "Check: netsh http show sslcert ipport=0.0.0.0:$port"
            }
        }
    } else {
        $best = Select-PWCertificate (Get-PWProp $Facts 'certificates') $names $now
        if ($best) {
            $f += New-PWFinding 'cert.candidate' 'certificate' 'ok' ('Usable certificate for a new listener: ' + (Get-PWProp $best 'thumbprint') + ' (' + (Get-PWProp $best 'subject') + ', valid until ' + ([datetime](Get-PWProp $best 'notAfter')).ToString('yyyy-MM-dd') + ').')
        } else {
            $f += New-PWFinding 'cert.candidate' 'certificate' 'fail' ('No certificate in LocalMachine\My is usable for ' + ($names -join ', ') + ' (needs a private key, the Server Authentication EKU, a current validity period and the name in the subject alternative name).') '' 'Enroll one from your CA, or let Configure create a self-signed certificate (lab).' $true
        }
    }

    # Certificates whose CN matches but whose SAN does not: Windows
    # clients accept them, Go (Patchwright) does not.
    foreach ($c in @(Get-PWProp $Facts 'certificates')) {
        if ($null -eq $c) { continue }
        $cn = [string](Get-PWProp $c 'commonName')
        $cnHit = $false
        foreach ($n in $names) { if (Test-PWNameMatch $cn $n) { $cnHit = $true } }
        if ($cnHit -and -not (Test-PWCertCovers $c $names)) {
            $f += New-PWFinding 'cert.cn_only' 'certificate' 'info' ('Certificate ' + (Get-PWProp $c 'thumbprint') + " has $cn only in its subject (CN), not in the subject alternative name. Patchwright, like browsers, ignores the CN, so it cannot use this certificate.") '' 'Issue certificates from a template that puts the DNS name into the SAN (see the docs).'
        }
    }

    # --- listening socket ---
    if ($null -ne $listener) {
        if (Get-PWProp $Facts 'listening') {
            $f += New-PWFinding 'port.listening' 'listener' 'ok' "TCP port $port is listening."
        } else {
            $f += New-PWFinding 'port.listening' 'listener' 'warn' "Nothing is listening on TCP port $port, although a listener is configured (WinRM stopped, or the certificate could not be loaded)." '' 'Check the WinRM service and the System event log (source HttpEvent / WinRM).'
        }
    }

    # --- authentication and encryption ---
    $neg = Get-PWConfigBool $Facts 'negotiate' $true
    $negSrc = Get-PWSettingSource $Facts 'AllowNegotiate' 'negotiate'
    if ($neg) {
        $f += New-PWFinding 'auth.negotiate' 'auth' 'ok' 'Negotiate (NTLM) authentication is enabled.' $negSrc
    } else {
        $f += New-PWFinding 'auth.negotiate' 'auth' 'fail' 'Negotiate authentication is disabled, so Patchwright''s NTLM credentials (winrm_password) cannot log on.' $negSrc 'Enable it, or use a winrm_kerberos credential.' ($negSrc -eq 'local')
    }
    $kerb = Get-PWConfigBool $Facts 'kerberos' $true
    $kerbSrc = Get-PWSettingSource $Facts 'AllowKerberos' 'kerberos'
    if (-not $kerb) {
        $f += New-PWFinding 'auth.kerberos' 'auth' 'warn' 'Kerberos authentication is disabled; winrm_kerberos credentials will fail.' $kerbSrc
    } else {
        $f += New-PWFinding 'auth.kerberos' 'auth' 'ok' 'Kerberos authentication is enabled.' $kerbSrc
    }
    $basic = Get-PWConfigBool $Facts 'basic' $false
    $basicSrc = Get-PWSettingSource $Facts 'AllowBasic' 'basic'
    if ($basic) {
        $f += New-PWFinding 'auth.basic' 'auth' 'warn' 'Basic authentication is enabled. Patchwright does not use it; it sends passwords that only TLS protects.' $basicSrc 'Disable it unless another tool needs it (Configure with "harden authentication").' ($basicSrc -eq 'local')
    }
    $unenc = Get-PWConfigBool $Facts 'allowUnencrypted' $false
    $unencSrc = Get-PWSettingSource $Facts 'AllowUnencryptedTraffic' 'allowUnencrypted'
    if ($unenc) {
        $f += New-PWFinding 'auth.unencrypted' 'auth' 'warn' 'AllowUnencrypted is true: the service accepts unencrypted messages over HTTP.' $unencSrc 'Set it to false unless another tool needs it (Configure with "harden authentication").' ($unencSrc -eq 'local')
    } else {
        $f += New-PWFinding 'auth.unencrypted' 'auth' 'ok' 'Unencrypted traffic is refused.' $unencSrc
    }
    $cbtCfg = Get-PWProp (Get-PWProp $Facts 'config') 'cbtHardeningLevel'
    $cbt = [string](Get-PWProp $cbtCfg 'value')
    if ($cbt -eq 'Strict') {
        $f += New-PWFinding 'auth.cbt' 'auth' 'warn' 'Channel binding token hardening is Strict. Clients that do not send channel binding tokens with NTLM over HTTPS (Patchwright''s NTLM client may not) are refused.' (Get-PWSettingSource $Facts 'CbtHardeningLevel' 'cbtHardeningLevel') 'If Patchwright gets 401 errors, use a winrm_kerberos credential or set the level to Relaxed.'
    }
    $tok = Get-PWProp $Facts 'localAccountTokenFilterPolicy'
    if ($null -eq $tok -or [int]$tok -ne 1) {
        $f += New-PWFinding 'auth.localaccounts' 'auth' 'info' 'UAC remote restrictions are on: local accounts other than the built-in Administrator get a non-admin token remotely. Domain accounts are not affected.' 'default'
    }

    # --- firewall ---
    $fw = Get-PWProp $Facts 'firewall'
    if (-not (Get-PWProp $fw 'available')) {
        $f += New-PWFinding 'firewall' 'firewall' 'info' ('Windows Firewall state could not be read: ' + (Get-PWProp $fw 'error') + ' A third-party firewall must allow TCP ' + $port + '.')
    } else {
        $active = @(Get-PWProp $fw 'activeProfiles')
        $profiles = @(Get-PWProp $fw 'profiles')
        $enabledActive = @($profiles | Where-Object { (Get-PWProp $_ 'enabled') -and ($active -contains (Get-PWProp $_ 'name')) })
        $rules = @(Get-PWProp $fw 'rules' | Where-Object { $null -ne $_ -and (Get-PWProp $_ 'enabled') })
        $blocks = @($rules | Where-Object { [string](Get-PWProp $_ 'action') -eq 'Block' })
        $allows = @($rules | Where-Object { [string](Get-PWProp $_ 'action') -eq 'Allow' })
        foreach ($b in $blocks) {
            $bsrc = 'local'
            if ([string](Get-PWProp $b 'sourceType') -eq 'GroupPolicy') { $bsrc = 'gpo' }
            $f += New-PWFinding 'firewall.block' 'firewall' 'fail' ("Firewall rule '" + (Get-PWProp $b 'displayName') + "' blocks TCP $port (block rules win over allow rules).") $bsrc 'Remove or narrow the block rule.'
        }
        if ($enabledActive.Count -eq 0) {
            $f += New-PWFinding 'firewall.allow' 'firewall' 'ok' 'Windows Firewall is off for the active network profile(s).'
        } else {
            # A rule covers a profile when its Profile is Any or names it.
            $uncovered = @()
            foreach ($p in $enabledActive) {
                $pname = [string](Get-PWProp $p 'name')
                $usable = @($allows | Where-Object {
                    $rp = [string](Get-PWProp $_ 'profiles')
                    ($rp -eq 'Any' -or $rp -match $pname) -and (([string](Get-PWProp $_ 'sourceType') -eq 'GroupPolicy') -or (Get-PWProp $p 'allowLocalRules'))
                })
                if ($usable.Count -eq 0) { $uncovered += $p }
            }
            if ($uncovered.Count -eq 0 -and $blocks.Count -gt 0) {
                # The block finding above already explains the failure.
            } elseif ($uncovered.Count -eq 0) {
                $desc = ($allows | ForEach-Object {
                    $s = [string](Get-PWProp $_ 'displayName')
                    if ([string](Get-PWProp $_ 'sourceType') -eq 'GroupPolicy') { $s += ' [GPO]' }
                    $s + ' from ' + ((@(Get-PWProp $_ 'remoteAddress')) -join ',')
                }) -join '; '
                $src = 'local'
                if (@($allows | Where-Object { [string](Get-PWProp $_ 'sourceType') -eq 'GroupPolicy' }).Count -gt 0) { $src = 'gpo' }
                $f += New-PWFinding 'firewall.allow' 'firewall' 'ok' ("Inbound TCP $port is allowed: $desc. Make sure the remote addresses include Patchwright's workers.") $src
            } else {
                $names2 = ($uncovered | ForEach-Object { Get-PWProp $_ 'name' }) -join ', '
                $gpoOnly = @($uncovered | Where-Object { -not (Get-PWProp $_ 'allowLocalRules') })
                if ($gpoOnly.Count -gt 0) {
                    $f += New-PWFinding 'firewall.allow' 'firewall' 'fail' ("No rule allows inbound TCP $port for the $names2 profile, and Group Policy ignores local firewall rules (Apply local firewall rules: No). A local rule would have no effect.") 'gpo' "Add an inbound TCP $port allow rule to the firewall GPO."
                } else {
                    $f += New-PWFinding 'firewall.allow' 'firewall' 'fail' ("No enabled rule allows inbound TCP $port for the active $names2 profile.") 'local' 'Configure with "open firewall" adds a rule.' $true
                }
            }
        }
    }

    # --- autoenrollment and renewal ---
    $ae = Get-PWProp (Get-PWProp $Facts 'autoEnrollment') 'aePolicy'
    $partOfDomain = [bool](Get-PWProp (Get-PWProp $Facts 'computer') 'partOfDomain')
    $boundCert = $null
    if ($null -ne $listener -and [string](Get-PWProp $listener 'thumbprint') -ne '') { $boundCert = Find-PWCert $Facts ([string](Get-PWProp $listener 'thumbprint')) }
    if ($null -ne $ae) {
        $aeInt = [int]$ae
        if (($aeInt -band 0x8000) -ne 0) {
            $f += New-PWFinding 'autoenroll' 'certificate' 'warn' 'Group Policy disables certificate autoenrollment; certificates must be renewed by hand.' 'gpo'
        } elseif (($aeInt -band 0x1) -ne 0 -and ($aeInt -band 0x2) -ne 0) {
            $f += New-PWFinding 'autoenroll' 'certificate' 'ok' 'Group Policy enables certificate autoenrollment with renewal.' 'gpo'
        } else {
            $f += New-PWFinding 'autoenroll' 'certificate' 'info' ("Autoenrollment policy is set (AEPolicy=$aeInt) without automatic renewal of expired certificates.") 'gpo'
        }
    } elseif ($partOfDomain) {
        $f += New-PWFinding 'autoenroll' 'certificate' 'info' 'Certificate autoenrollment is not configured by Group Policy (Certificate Services Client - Auto-Enrollment). Without it, certificates are not renewed automatically.' 'default'
    }
    if ($null -ne $boundCert -and -not (Get-PWProp $boundCert 'selfSigned')) {
        if (Get-PWProp $Facts 'renewalTask') {
            $f += New-PWFinding 'renewal.task' 'certificate' 'ok' 'The renewal task re-points the listener after certificate renewals.' 'local'
        } else {
            $f += New-PWFinding 'renewal.task' 'certificate' 'warn' 'The listener is bound to a certificate thumbprint. A renewed certificate gets a new thumbprint and the listener keeps serving the old one until it expires.' 'local' 'Configure with "install renewal task" adds a daily task that re-points it.' $true
        }
    }
    $th = Get-PWProp (Get-PWProp $Facts 'config') 'trustedHosts'
    $clientPol = Get-PWProp $policy 'client'
    if ($null -ne (Get-PWProp $clientPol 'TrustedHostsList') -or ($th -and [string](Get-PWProp $th 'value') -ne '')) {
        $tsrc = 'local'
        if ($null -ne (Get-PWProp $clientPol 'TrustedHostsList')) { $tsrc = 'gpo' }
        $f += New-PWFinding 'client.trustedhosts' 'policy' 'info' ('TrustedHosts is set (' + [string](Get-PWProp $th 'value') + '). It only matters when this machine is the WinRM client; Patchwright does not need it.') $tsrc
    }
    return , $f
}

function Get-PWSummary {
    param($Findings)
    $s = @{ ok = 0; warn = 0; fail = 0; info = 0 }
    foreach ($x in @($Findings)) { $s[[string](Get-PWProp $x 'status')] += 1 }
    $s.healthy = ($s.fail -eq 0)
    return $s
}

# ---------------------------------------------------------------------------
# Configure (changes the machine; every change goes through ShouldProcess)
# ---------------------------------------------------------------------------

function Add-PWAction {
    param([string]$Action, [string]$Status, [string]$Detail)
    $script:Actions += @{ action = $Action; status = $Status; detail = $Detail }
}

function Test-PWShouldProcess {
    # ShouldProcess that also honours what_if from a params file (the
    # -WhatIf switch alone does not cover that path). Returns $false in
    # what-if mode, in which case the caller records a "whatif" action.
    param([object[]]$Arguments)
    if ($script:WhatIfMode) { return $false }
    return $PSCmdlet.ShouldProcess([string]$Arguments[0], [string]$Arguments[1])
}

function Set-PWListenerCert {
    # Re-point a local HTTPS listener at another certificate (and port).
    param($Listener, $Cert, [int]$Port)
    $sel = @{ Address = [string](Get-PWProp $Listener 'address'); Transport = 'HTTPS' }
    $values = @{ CertificateThumbprint = [string](Get-PWProp $Cert 'thumbprint'); Hostname = (Get-PWListenerHostname $Cert) }
    if ([int](Get-PWProp $Listener 'port') -ne $Port) { $values.Port = $Port }
    $detail = 'certificate ' + $values.CertificateThumbprint + ', hostname ' + $values.Hostname + ", port $Port"
    if ((Test-PWShouldProcess @('HTTPS listener ' + $sel.Address, "Set $detail"))) {
        Set-WSManInstance -ResourceURI 'winrm/config/Listener' -SelectorSet $sel -ValueSet $values | Out-Null
        Add-PWAction 'listener.update' 'done' $detail
    } else {
        Add-PWAction 'listener.update' 'whatif' $detail
    }
}

function Get-PWListenerHostname {
    # WinRM requires the listener Hostname to match the certificate CN.
    param($Cert)
    $cn = [string](Get-PWProp $Cert 'commonName')
    if ($cn -ne '' -and -not $cn.Contains(' ')) { return $cn }
    $dns = @(Get-PWProp $Cert 'dnsNames')
    if ($dns.Count -gt 0) { return [string]$dns[0] }
    return $cn
}

function Invoke-PWConfigure {
    param($Facts, $Findings)
    $port = [int]$Facts.port
    $names = @($Facts.names)
    $now = Get-Date

    # 0. Blockers Group Policy owns: report, do not fight them.
    foreach ($x in @($Findings)) {
        if ($x.status -eq 'fail' -and $x.source -eq 'gpo' -and -not ($OpenFirewall -and $x.id -like 'firewall.*')) {
            Add-PWAction ('blocked.' + $x.id) 'blocked' ('Group Policy owns this setting: ' + $x.message)
        }
    }

    # 1. Service.
    if ($Facts.service.status -ne 'Running' -or $Facts.service.startMode -ne 'Auto') {
        if ((Test-PWShouldProcess @('WinRM service', 'Set startup type Automatic and start'))) {
            Set-Service -Name WinRM -StartupType Automatic
            Start-Service -Name WinRM
            Add-PWAction 'service.start' 'done' 'WinRM set to Automatic and started'
        } else {
            Add-PWAction 'service.start' 'whatif' 'WinRM would be set to Automatic and started'
        }
    }

    # 2. Certificate.
    $cert = $null
    if ($Thumbprint -ne '') {
        $tp = $Thumbprint.Replace(' ', '').ToUpperInvariant()
        $cert = Find-PWCert $Facts $tp
        if ($null -eq $cert) { throw "Certificate $tp is not in Cert:\LocalMachine\My." }
        $problems = @(Get-PWCertProblems $cert $names $now)
        if ($problems.Count -gt 0) { throw ("Certificate $tp cannot be used: " + ($problems -join '; ')) }
        Add-PWAction 'cert.select' 'chosen' "Using the requested certificate $tp"
    } else {
        $cert = Select-PWCertificate $Facts.certificates $names $now
        if ($cert) {
            Add-PWAction 'cert.select' 'chosen' ('Selected certificate ' + $cert.thumbprint + ' (' + $cert.subject + ', valid until ' + ([datetime]$cert.notAfter).ToString('yyyy-MM-dd') + ')')
        } elseif ($CreateSelfSigned) {
            if ((Test-PWShouldProcess @('Cert:\LocalMachine\My', 'Create self-signed certificate for ' + ($names -join ', ')))) {
                # 2012 R2's New-SelfSignedCertificate only knows -DnsName and
                # -CertStoreLocation; its certificates include Server
                # Authentication and are valid for one year.
                $c = New-SelfSignedCertificate -DnsName $names -CertStoreLocation 'Cert:\LocalMachine\My'
                $Facts.certificates = Get-PWCertificates
                $cert = Find-PWCert $Facts $c.Thumbprint.ToUpperInvariant()
                Add-PWAction 'cert.create' 'done' ('Created self-signed certificate ' + $c.Thumbprint + ' for ' + ($names -join ', '))
            } else {
                Add-PWAction 'cert.create' 'whatif' ('A self-signed certificate would be created for ' + ($names -join ', '))
                $cert = @{ thumbprint = '(new self-signed)'; commonName = $names[0]; dnsNames = $names; notAfter = (ConvertTo-PWIso $now.AddYears(1)); selfSigned = $true }
            }
        } else {
            Add-PWAction 'cert.select' 'failed' ('No usable certificate for ' + ($names -join ', ') + '. Enroll one, pass -Thumbprint, or use -CreateSelfSigned for a lab.')
        }
    }

    # 3. Listener.
    if ($null -ne $cert) {
        $https = @(Get-PWHttpsListeners $Facts)
        $gpo = @($https | Where-Object { $_.source -eq 'GPO' -or $_.source -eq 'Compatibility' })
        $local = @($https | Where-Object { $_.source -ne 'GPO' -and $_.source -ne 'Compatibility' })
        if ($gpo.Count -gt 0 -and @($gpo | Where-Object { $_.port -eq $port }).Count -gt 0) {
            Add-PWAction 'listener' 'blocked' "The HTTPS listener on port $port comes from Group Policy; it is left as is."
        } elseif ($local.Count -gt 0) {
            $l = $local[0]
            $same = ($l.thumbprint -eq $cert.thumbprint -and [int]$l.port -eq $port)
            if ($same -and $l.enabled) {
                Add-PWAction 'listener' 'unchanged' ('The HTTPS listener already uses ' + $cert.thumbprint + " on port $port")
            } else {
                Set-PWListenerCert $l $cert $port
                if (-not $l.enabled) {
                    if ((Test-PWShouldProcess @('HTTPS listener', 'Enable'))) {
                        Set-WSManInstance -ResourceURI 'winrm/config/Listener' -SelectorSet @{ Address = $l.address; Transport = 'HTTPS' } -ValueSet @{ Enabled = 'true' } | Out-Null
                        Add-PWAction 'listener.enable' 'done' 'Enabled the HTTPS listener'
                    } else {
                        Add-PWAction 'listener.enable' 'whatif' 'The HTTPS listener would be enabled'
                    }
                }
            }
        } else {
            $hn = Get-PWListenerHostname $cert
            $detail = "Address *, port $port, hostname $hn, certificate " + $cert.thumbprint
            if ((Test-PWShouldProcess @('WinRM', "Create HTTPS listener ($detail)"))) {
                New-WSManInstance -ResourceURI 'winrm/config/Listener' -SelectorSet @{ Address = '*'; Transport = 'HTTPS' } -ValueSet @{ Hostname = $hn; CertificateThumbprint = $cert.thumbprint; Port = $port } | Out-Null
                Add-PWAction 'listener.create' 'done' $detail
            } else {
                Add-PWAction 'listener.create' 'whatif' $detail
            }
        }
    }

    # 4. Authentication hardening (local values only).
    if ($HardenAuth) {
        foreach ($s in @(@('AllowUnencryptedTraffic', 'allowUnencrypted', 'WSMan:\localhost\Service\AllowUnencrypted'), @('AllowBasic', 'basic', 'WSMan:\localhost\Service\Auth\Basic'))) {
            if ((Get-PWSettingSource $Facts $s[0] $s[1]) -eq 'gpo') {
                Add-PWAction ('auth.' + $s[1]) 'blocked' ($s[2] + ' is set by Group Policy')
            } elseif (Get-PWConfigBool $Facts $s[1] $false) {
                if ((Test-PWShouldProcess @($s[2], 'Set false'))) {
                    Set-Item -LiteralPath $s[2] -Value $false -Force
                    Add-PWAction ('auth.' + $s[1]) 'done' ($s[2] + ' set to false')
                } else {
                    Add-PWAction ('auth.' + $s[1]) 'whatif' ($s[2] + ' would be set to false')
                }
            }
        }
    }

    # 5. Firewall.
    if ($OpenFirewall) {
        $fwFinding = @($Findings | Where-Object { $_.id -eq 'firewall.allow' })
        $ours = $null
        try { $ours = Get-NetFirewallRule -Name $script:FirewallRuleName -ErrorAction Stop } catch { $ours = $null }
        $remote = @($FirewallRemoteAddress | Where-Object { $_ -and $_.Trim() -ne '' })
        if ($remote.Count -eq 0) { $remote = @('Any') }
        $blockRules = @($Findings | Where-Object { $_.id -eq 'firewall.block' })
        if ($blockRules.Count -gt 0) {
            Add-PWAction 'firewall' 'blocked' ('A block rule wins over any allow rule: ' + (($blockRules | ForEach-Object { $_.message }) -join ' '))
        } elseif ($fwFinding.Count -gt 0 -and $fwFinding[0].status -eq 'fail' -and $fwFinding[0].source -eq 'gpo') {
            Add-PWAction 'firewall' 'blocked' 'Group Policy ignores local firewall rules; add the rule to the firewall GPO.'
        } elseif ($ours) {
            if ((Test-PWShouldProcess @($script:FirewallRuleName, 'Update: TCP ' + $port + ' from ' + ($remote -join ',')))) {
                Set-NetFirewallRule -Name $script:FirewallRuleName -Enabled True -Action Allow -LocalPort $port -RemoteAddress $remote | Out-Null
                Add-PWAction 'firewall' 'done' ('Updated rule ' + $script:FirewallRuleName + ": TCP $port from " + ($remote -join ','))
            } else {
                Add-PWAction 'firewall' 'whatif' ('Rule ' + $script:FirewallRuleName + " would allow TCP $port from " + ($remote -join ','))
            }
        } elseif ($fwFinding.Count -gt 0 -and $fwFinding[0].status -eq 'ok' -and $remote[0] -eq 'Any') {
            Add-PWAction 'firewall' 'unchanged' $fwFinding[0].message
        } else {
            if ((Test-PWShouldProcess @('Windows Firewall', 'Add rule ' + $script:FirewallRuleName + ": TCP $port from " + ($remote -join ',')))) {
                New-NetFirewallRule -Name $script:FirewallRuleName -DisplayName 'Windows Remote Management (HTTPS-In, Patchwright)' -Group 'Patchwright' -Direction Inbound -Protocol TCP -LocalPort $port -RemoteAddress $remote -Action Allow -Profile Any | Out-Null
                Add-PWAction 'firewall' 'done' ('Added rule ' + $script:FirewallRuleName + ": TCP $port from " + ($remote -join ','))
            } else {
                Add-PWAction 'firewall' 'whatif' ('Rule ' + $script:FirewallRuleName + " would allow TCP $port from " + ($remote -join ','))
            }
        }
    }

    # 6. Renewal task.
    if ($InstallRenewalTask) { Install-PWRenewalTask $port $names }
    if ($RemoveRenewalTask) {
        if ((Test-PWShouldProcess @($script:RenewalTaskName, 'Delete scheduled task'))) {
            # Continue, not Stop: deleting a task that is already gone is fine (see the query above).
            $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try { $null = & schtasks.exe /Delete /F /TN $script:RenewalTaskName 2>&1 } finally { $ErrorActionPreference = $eap }
            Add-PWAction 'renewal.remove' 'done' ('Removed ' + $script:RenewalTaskName)
        } else {
            Add-PWAction 'renewal.remove' 'whatif' ('Would remove ' + $script:RenewalTaskName)
        }
    }
}

function Install-PWRenewalTask {
    param([int]$Port, [string[]]$Names)
    $dir = $script:PersistentDir
    $dest = $dir + '\winrm-https.ps1'
    $cfg = $dir + '\rebind.json'
    if (-not (Test-PWShouldProcess @($script:RenewalTaskName, "Copy this script to $dest and run -Mode Rebind daily as SYSTEM"))) {
        Add-PWAction 'renewal.install' 'whatif' ("A daily SYSTEM task would run $dest -Mode Rebind")
        return
    }
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # The task runs as SYSTEM: only SYSTEM and Administrators may change
    # what it runs (by SID, so any display language works).
    $null = & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /C /Q 2>&1
    $self = $PSCommandPath
    if (-not $self -or -not (Test-Path -LiteralPath $self)) { throw 'Cannot find this script on disk to install the renewal task.' }
    if ((Resolve-Path -LiteralPath $self).Path -ne $dest) { Copy-Item -LiteralPath $self -Destination $dest -Force }
    $params = @{ mode = 'Rebind'; port = $Port; hostname = $Names; out_file = 'rebind-last.json' }
    [IO.File]::WriteAllText($cfg, (ConvertTo-Json -InputObject $params -Compress))
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $tr = $ps + ' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $dest + '" -ParamsFile rebind.json'
    $r = & schtasks.exe /Create /F /TN $script:RenewalTaskName /RU SYSTEM /RL HIGHEST /SC DAILY /ST 03:17 /TR $tr 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('schtasks /Create failed: ' + ($r -join ' ')) }
    Add-PWAction 'renewal.install' 'done' ("Daily 03:17 task runs $dest -Mode Rebind as SYSTEM")
}

function Invoke-PWRebind {
    # Renewal task: move the local HTTPS listener to the newest matching
    # certificate when the bound one is gone, expired or expiring soon.
    param($Facts)
    $now = Get-Date
    $port = [int]$Facts.port
    $l = @(Get-PWHttpsListeners $Facts | Where-Object { $_.port -eq $port -and $_.source -ne 'GPO' -and $_.source -ne 'Compatibility' })
    if ($l.Count -eq 0) { Add-PWAction 'rebind' 'skipped' "No local HTTPS listener on port $port"; return }
    $l = $l[0]
    $cur = Find-PWCert $Facts $l.thumbprint
    $needs = ($null -eq $cur)
    if (-not $needs) {
        $needs = ((Get-PWCertProblems $cur @($Facts.names) $now).Count -gt 0) -or (([datetime]$cur.notAfter) -lt $now.AddDays($script:ExpiryWarnDays))
    }
    if (-not $needs) { Add-PWAction 'rebind' 'unchanged' ('Certificate ' + $l.thumbprint + ' is current'); return }
    $best = Select-PWCertificate $Facts.certificates @($Facts.names) $now
    if ($null -eq $best -or $best.thumbprint -eq $l.thumbprint) { Add-PWAction 'rebind' 'skipped' 'No newer usable certificate'; return }
    if ($cur -and ([datetime]$best.notAfter) -le ([datetime]$cur.notAfter)) { Add-PWAction 'rebind' 'skipped' 'No newer usable certificate'; return }
    Set-PWListenerCert $l $best $port
}

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

function Write-PWHuman {
    param($Report)
    $c = $Report.computer
    Write-Host ('WinRM HTTPS check for ' + $c.fqdn + ' (' + $c.os + ', PowerShell ' + $c.ps_version + ')')
    Write-Host ('Names checked: ' + ($Report.names -join ', ') + "   Port: " + $Report.port)
    if ($Report.actions.Count -gt 0) {
        Write-Host ''
        Write-Host 'Actions:'
        foreach ($a in $Report.actions) { Write-Host ('  [' + $a.status.ToUpperInvariant() + '] ' + $a.action + ': ' + $a.detail) }
    }
    Write-Host ''
    $colors = @{ ok = 'Green'; warn = 'Yellow'; fail = 'Red'; info = 'Gray' }
    foreach ($x in $Report.findings) {
        $src = ''
        if ($x.source) { $src = ' (' + $x.source + ')' }
        Write-Host ('[' + $x.status.ToUpperInvariant().PadRight(4) + '] ' + $x.id + $src + ': ' + $x.message) -ForegroundColor $colors[$x.status]
        if ($x.fix -and $x.status -ne 'ok') { Write-Host ('         Fix: ' + $x.fix) }
    }
    $s = $Report.summary
    Write-Host ''
    Write-Host ("Summary: $($s.ok) ok, $($s.warn) warnings, $($s.fail) failures. " + $(if ($s.healthy) { 'WinRM HTTPS looks usable.' } else { 'WinRM HTTPS is not usable yet.' }))
}

function Resolve-PWLocalPath {
    param([string]$Path)
    if ($Path -eq '' -or [IO.Path]::IsPathRooted($Path)) { return $Path }
    return (Join-Path $PSScriptRoot $Path)
}

function Read-PWParamsFile {
    $p = ConvertFrom-Json ([IO.File]::ReadAllText((Resolve-PWLocalPath $ParamsFile)))
    if ($p.mode) { $script:Mode = [string]$p.mode }
    if ($p.port) { $script:Port = [int]$p.port }
    if ($p.hostname) { $script:Hostname = @($p.hostname) }
    if ($p.thumbprint) { $script:Thumbprint = [string]$p.thumbprint }
    if ($p.create_self_signed) { $script:CreateSelfSigned = [switch]$true }
    if ($p.open_firewall) { $script:OpenFirewall = [switch]$true }
    if ($p.firewall_remote_address) { $script:FirewallRemoteAddress = @($p.firewall_remote_address) }
    if ($p.harden_auth) { $script:HardenAuth = [switch]$true }
    if ($p.install_renewal_task) { $script:InstallRenewalTask = [switch]$true }
    if ($p.remove_renewal_task) { $script:RemoveRenewalTask = [switch]$true }
    if ($p.what_if) { $script:WhatIfMode = $true }
    if ($p.out_file) { $script:OutFile = [string]$p.out_file }
}

function Invoke-PWMain {
    $script:Actions = @()
    if ($WhatIfPreference) { $script:WhatIfMode = $true }
    $report = @{ tool = 'patchwright-winrm-https'; tool_version = $script:ToolVersion; mode = $Mode; what_if = $false; error = '' }
    try {
        if ($ParamsFile -ne '') {
            $script:Json = [switch]$true
            Read-PWParamsFile
        }
        $report.mode = $Mode
        $report.what_if = [bool]$script:WhatIfMode
        if ($Mode -notin @('Check', 'Configure', 'Rebind')) { throw "Unknown mode '$Mode'." }
        $facts = Get-PWFacts $Port $Hostname
        $findings = Get-PWFindings $facts
        if ($Mode -ne 'Check') {
            $report.before = $findings
            if ($Mode -eq 'Configure') { Invoke-PWConfigure $facts $findings } else { Invoke-PWRebind $facts }
            if (-not $script:WhatIfMode -and @($script:Actions | Where-Object { $_.status -eq 'done' }).Count -gt 0) {
                $facts = Get-PWFacts $Port $Hostname
                $findings = Get-PWFindings $facts
            }
        }
        $c = $facts.computer
        $report.computer = @{ name = $c.name; fqdn = $c.fqdn; domain = $c.domain; part_of_domain = $c.partOfDomain; os = $c.os; version = $c.version; product_type = $c.productType; ps_version = $c.psVersion }
        $report.names = $facts.names
        $report.port = $Port
        $report.facts = $facts
        $report.findings = $findings
        $report.summary = Get-PWSummary $findings
    } catch {
        $report.error = $_.Exception.Message
    }
    $report.actions = $script:Actions
    $json = ConvertTo-Json -InputObject $report -Depth 8 -Compress
    if ($OutFile -ne '') {
        # Write to a temporary name first: a poller must never read half a file.
        $target = Resolve-PWLocalPath $OutFile
        [IO.File]::WriteAllText($target + '.tmp', $json, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath ($target + '.tmp') -Destination $target -Force
    }
    if ($Json) {
        Write-Output $json
    } elseif ($report.error -ne '') {
        Write-Error $report.error
    } else {
        Write-PWHuman $report
    }
}

# Dot-sourcing (". .\winrm-https.ps1") only loads the functions; the tests
# use that to check Get-PWFindings with recorded facts.
if ($MyInvocation.InvocationName -ne '.') { Invoke-PWMain }
