<#
.SYNOPSIS
  Takes and removes one real snapshot on your hypervisor or cloud, through a
  running Patchwright, to check that its snapshot provider works for you.
.DESCRIPTION
  One settings file per provider kind in -SettingsDir (templates\ has a
  documented example of each): vmware.txt, nutanix.txt, aws.txt, azure.txt,
  hyperv.txt, kvm.txt, truenas.txt. A kind without a file is skipped.

  For each file the kit, through Patchwright's REST API:
    1. removes what an earlier, cut-off run of the kit left,
    2. creates a snapshot provider and a server record named pwkit-<kind>
       (no credential, never connected to) and tests the provider,
    3. links the server to the one VM named in the file and locates it,
    4. takes a snapshot, checks it, reverts to it only with REVERT=yes,
    5. deletes exactly that snapshot, then its server record and provider.

  Where it can, it also asks the hypervisor or cloud itself, without going
  through Patchwright, whether the snapshot is there and later gone.

  It never touches another VM or a snapshot it did not take. Names starting
  with "pwkit-" are reserved for it. Run one copy at a time against one
  Patchwright. Needs a Patchwright admin account. Guest (server) credentials
  are not needed.

  Works in Windows PowerShell 5.1 and PowerShell 7. Exit code 0 = no FAIL.
.EXAMPLE
  .\Test-HypervisorSnapshots.ps1 -Url https://patchwright.example.com
.EXAMPLE
  .\Test-HypervisorSnapshots.ps1 -Url https://localhost:8444 -PasswordFile C:\secrets\pw-admin.txt -SettingsDir C:\secrets\hypervisors -Provider vmware
.EXAMPLE
  .\Test-HypervisorSnapshots.ps1 -CleanupOnly
#>
[CmdletBinding()]
param(
    [string]$Url = 'https://localhost:8444',
    [string]$Username = 'admin',
    # The Patchwright password: a file, a SecureString, or (neither) a prompt.
    [string]$PasswordFile = '',
    [securestring]$Password,
    # Default: <home>\.patchwright-kit\hypervisors. Keep it outside any repository.
    [string]$SettingsDir = '',
    [ValidateSet('vmware', 'nutanix', 'aws', 'azure', 'hyperv', 'kvm', 'truenas')]
    [string[]]$Provider,
    # Patchwright uses a self-signed certificate.
    [switch]$SkipCertificateCheck,
    # Longest wait for one snapshot, revert or delete.
    [int]$TimeoutMinutes = 30,
    # Only remove what earlier runs left; take no snapshot.
    [switch]$CleanupOnly,
    # Return the result rows instead of setting an exit code.
    [switch]$PassThru,
    # For callers such as the lab: settings in memory instead of files
    # (@{ hyperv = @{ VM_NAME = '...' } }), and extra checks. Each script block
    # gets one hashtable: Kind, Settings, Snapshot (the API record).
    [hashtable]$ProviderSettings,
    # Returns 'present', 'absent' or 'unavailable: <reason>'.
    [scriptblock]$DirectCheck,
    [scriptblock]$AfterSnapshot,
    [scriptblock]$AfterRevert
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$AllKinds = @('vmware', 'nutanix', 'aws', 'azure', 'hyperv', 'kvm', 'truenas')
$KitTag = 'pwkit-kit'
$KitLabel = 'pwkit test'

# Keys each settings file may hold, besides VM_NAME, VM_ID and REVERT.
$Keys = @{
    vmware  = 'ENDPOINT USERNAME PASSWORD DATACENTER INSECURE QUIESCE CHECK_ENDPOINT'
    nutanix = 'ENDPOINT USERNAME PASSWORD INSECURE QUIESCE CHECK_ENDPOINT'
    aws     = 'REGION ACCESS_KEY_ID SECRET_ACCESS_KEY SESSION_TOKEN ENDPOINT SKIP_DATA_VOLUMES DELETE_REPLACED_VOLUMES'
    azure   = 'SUBSCRIPTION_ID TENANT_ID CLIENT_ID CLIENT_SECRET RESOURCE_GROUP SNAPSHOT_RESOURCE_GROUP DELETE_REPLACED_DISKS'
    hyperv  = 'HOST_SERVER ADDRESS PORT USE_HTTP INSECURE USERNAME PASSWORD CHECKPOINT_TYPE SKIP_HEARTBEAT CHECK_ADDRESS CHECK_USERNAME CHECK_PASSWORD'
    kvm     = 'HOST_SERVER ADDRESS PORT HOST_KEY_FINGERPRINT USERNAME PASSWORD PRIVATE_KEY_FILE PASSPHRASE SUDO URI'
    truenas = 'ADDRESS USERNAME API_KEY INSECURE SUSPEND_VM'
}
$SecretKeys = 'PASSWORD', 'SECRET_ACCESS_KEY', 'SESSION_TOKEN', 'CLIENT_SECRET', 'API_KEY', 'PASSPHRASE', 'CHECK_PASSWORD'

# ---------------------------------------------------------------------------
# Results. Every message goes through Hide-Secret before it is shown.
# ---------------------------------------------------------------------------
$Results = New-Object System.Collections.ArrayList
$Secrets = New-Object System.Collections.ArrayList

function Hide-Secret([string]$text) {
    foreach ($s in $Secrets) { if ($s) { $text = $text.Replace($s, '********') } }
    ($text -replace '\s+', ' ').Trim()
}
function Add-Row([string]$kind, [string]$status, [string]$check, [string]$detail = '') {
    $detail = Hide-Secret $detail
    [void]$Results.Add([pscustomobject]@{ Provider = $kind; Check = $check; Status = $status; Detail = $detail })
    $color = @{ PASS = 'Green'; FAIL = 'Red'; WARN = 'Yellow'; SKIP = 'Yellow' }[$status]
    $line = '  {0,-4} {1}' -f $status, $check
    if ($detail) { $line += "  ($detail)" }
    Write-Host $line -ForegroundColor $color
}
# Runs $block as one check; returns $true when it passed. A string it returns
# is shown as detail.
function Test-Step([string]$kind, [string]$check, [scriptblock]$block) {
    try {
        $r = & $block
        Add-Row $kind PASS $check ([string]($r | Select-Object -Last 1))
        return $true
    } catch {
        Add-Row $kind FAIL $check $_.Exception.Message
        return $false
    }
}

# ---------------------------------------------------------------------------
# HTTPS. Certificate checks are skipped only for the hosts named here.
# ---------------------------------------------------------------------------
$IsDesktop = $PSVersionTable.PSVersion.Major -lt 6
if ($IsDesktop -and -not ('PatchwrightKitTls' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class PatchwrightKitTls {
    public static readonly HashSet<string> Hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    static RemoteCertificateValidationCallback previous;
    static bool on;
    public static void Enable() {
        if (on) return;
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        previous = ServicePointManager.ServerCertificateValidationCallback;
        ServicePointManager.ServerCertificateValidationCallback = Check;
        on = true;
    }
    public static void Disable() {
        if (!on) return;
        ServicePointManager.ServerCertificateValidationCallback = previous;
        Hosts.Clear();
        on = false;
    }
    static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        var request = sender as HttpWebRequest;
        if (request != null && Hosts.Contains(request.RequestUri.Authority)) return true;
        if (previous != null) return previous(sender, cert, chain, errors);
        return errors == SslPolicyErrors.None;
    }
}
"@
}

# One web request; returns @{ Status; Text }. Throws only when nothing answers.
function Send-Web([string]$uri, [string]$method, $session, [hashtable]$headers = @{}, $body = $null, [string]$contentType = 'application/json', [bool]$insecure = $false) {
    $p = @{ Uri = $uri; Method = $method; UseBasicParsing = $true; TimeoutSec = 180; Headers = $headers }
    if ($session) { $p.WebSession = $session }
    if ($null -ne $body) { $p.Body = [Text.Encoding]::UTF8.GetBytes([string]$body); $p.ContentType = $contentType }
    if ($insecure) {
        if ($IsDesktop) { [void][PatchwrightKitTls]::Hosts.Add(([uri]$uri).Authority) } else { $p.SkipCertificateCheck = $true }
    }
    try {
        $r = Invoke-WebRequest @p
        $text = if ($r.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($r.Content) } else { [string]$r.Content }
        return @{ Status = [int]$r.StatusCode; Text = $text }
    } catch {
        $resp = $null
        if ($_.Exception.PSObject.Properties['Response']) { $resp = $_.Exception.Response }
        if (-not $resp) { throw "$method $(([uri]$uri).Authority): $($_.Exception.Message)" }
        $text = ''
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $text = $_.ErrorDetails.Message }
        elseif ($IsDesktop) { try { $sr = New-Object IO.StreamReader($resp.GetResponseStream()); $text = $sr.ReadToEnd() } catch { } }
        return @{ Status = [int]$resp.StatusCode; Text = $text }
    }
}

$script:Web = New-Object Microsoft.PowerShell.Commands.WebRequestSession

# Calls /api/v1<path> and returns the parsed JSON.
function Invoke-Api([string]$method, [string]$path, $body = $null) {
    $headers = @{}
    if ($method -ne 'GET') { $headers['X-Requested-With'] = 'patchwright' }
    $json = if ($null -ne $body) { ConvertTo-Json $body -Depth 10 -Compress } else { $null }
    $r = Send-Web ($Url.TrimEnd('/') + '/api/v1' + $path) $method $script:Web $headers $json 'application/json' ([bool]$SkipCertificateCheck)
    if ($r.Status -lt 200 -or $r.Status -ge 300) {
        $msg = $r.Text
        try { $e = $r.Text | ConvertFrom-Json; $msg = "$($e.error.code): $($e.error.message)" } catch { }
        throw "$method $path -> HTTP $($r.Status) $msg"
    }
    if (-not $r.Text) { return $null }
    $parsed = $r.Text | ConvertFrom-Json
    return $parsed
}
function Get-Items([string]$path) {
    $r = Invoke-Api GET $path
    @($r.items | Where-Object { $null -ne $_ })
}

# Waits until a snapshot record is no longer creating / reverting / deleting.
function Wait-Settled([long]$id, [int]$minutes) {
    $deadline = (Get-Date).AddMinutes($minutes)
    while ($true) {
        $s = Invoke-Api GET "/snapshots/$id"
        if (@('creating', 'reverting', 'deleting') -notcontains $s.status) { return $s }
        if ((Get-Date) -gt $deadline) { throw "snapshot $id is still $($s.status) after $minutes minutes" }
        Start-Sleep -Seconds 5
    }
}
# A failed revert or delete goes back to the old status with error set.
function Assert-Status($snap, [string]$want) {
    if ($snap.status -ne $want -or $snap.error) { throw "snapshot $($snap.id) is $($snap.status): $($snap.error)" }
}
function Get-SnapshotName($snap) {
    if ($snap.ref -and $snap.ref.PSObject.Properties['name']) { $snap.ref.name } else { "record $($snap.id)" }
}

# ---------------------------------------------------------------------------
# Settings files
# ---------------------------------------------------------------------------
function Read-SettingsFile([string]$path) {
    $kv = @{}
    $n = 0
    foreach ($line in [IO.File]::ReadAllLines($path)) {
        $n++
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $i = $t.IndexOf('=')
        if ($i -lt 1) { throw "line $n is not KEY=value" }   # the line may hold a secret: never echo it
        $kv[$t.Substring(0, $i).Trim().ToUpperInvariant()] = $t.Substring($i + 1).Trim()
    }
    $kv
}
function Get-Val($s, [string]$key) { if ($s.ContainsKey($key)) { [string]$s[$key] } else { '' } }
function Get-Flag($s, [string]$key) {
    switch ((Get-Val $s $key).ToLowerInvariant()) {
        '' { $false } 'no' { $false } 'false' { $false } 'yes' { $true } 'true' { $true }
        default { throw "$key must be yes or no" }
    }
}
function Get-Required($s, [string]$key) {
    $v = Get-Val $s $key
    if (-not $v) { throw "$key is missing" }
    $v
}
function Assert-Settings([string]$kind, $s) {
    $known = @('VM_NAME', 'VM_ID', 'REVERT') + ($Keys[$kind] -split ' ')
    $bad = @($s.Keys | Where-Object { $known -notcontains $_ })
    if ($bad.Count) { throw "unknown keys: $($bad -join ', ')" }
    $left = @($s.Keys | Where-Object { [string]$s[$_] -like '*CHANGE_ME*' })
    if ($left.Count) { throw "still a placeholder: $($left -join ', ')" }
    if (-not (Get-Val $s 'VM_NAME') -and -not (Get-Val $s 'VM_ID')) { throw 'name the disposable VM with VM_NAME (or VM_ID)' }
    $null = Get-Flag $s 'REVERT'
}

function Resolve-HostServer([string]$name) {
    $hit = @(Get-Items "/servers?q=$([uri]::EscapeDataString($name))" | Where-Object { $_.name -eq $name })
    if ($hit.Count -ne 1) { throw "HOST_SERVER: Patchwright has $($hit.Count) servers named '$name'" }
    [long]$hit[0].id
}

# The provider's settings and secret JSON (docs/snapshots.md).
function Get-ProviderBody([string]$kind, $s) {
    $set = @{}; $sec = @{}
    function Copy-Text($to, [string]$key, [string]$json) { if (Get-Val $s $key) { $to[$json] = Get-Val $s $key } }
    function Copy-Flag([string]$key, [string]$json) { if (Get-Flag $s $key) { $set[$json] = $true } }
    switch ($kind) {
        { $_ -eq 'vmware' -or $_ -eq 'nutanix' } {
            $set.endpoint = Get-Required $s 'ENDPOINT'
            $sec.username = Get-Required $s 'USERNAME'; $sec.password = Get-Required $s 'PASSWORD'
            Copy-Text $set 'DATACENTER' 'datacenter'
            Copy-Flag 'INSECURE' 'insecure'; Copy-Flag 'QUIESCE' 'quiesce'
        }
        'aws' {
            $set.region = Get-Required $s 'REGION'
            Copy-Text $set 'ENDPOINT' 'endpoint'
            Copy-Flag 'SKIP_DATA_VOLUMES' 'skip_data_volumes'; Copy-Flag 'DELETE_REPLACED_VOLUMES' 'delete_replaced_volumes'
            Copy-Text $sec 'ACCESS_KEY_ID' 'access_key_id'; Copy-Text $sec 'SECRET_ACCESS_KEY' 'secret_access_key'; Copy-Text $sec 'SESSION_TOKEN' 'session_token'
        }
        'azure' {
            $set.subscription_id = Get-Required $s 'SUBSCRIPTION_ID'
            Copy-Text $set 'SNAPSHOT_RESOURCE_GROUP' 'snapshot_resource_group'
            Copy-Flag 'DELETE_REPLACED_DISKS' 'delete_replaced_disks'
            Copy-Text $sec 'TENANT_ID' 'tenant_id'; Copy-Text $sec 'CLIENT_ID' 'client_id'; Copy-Text $sec 'CLIENT_SECRET' 'client_secret'
        }
        { $_ -eq 'hyperv' -or $_ -eq 'kvm' } {
            if (Get-Val $s 'HOST_SERVER') { $set.host_server_id = Resolve-HostServer (Get-Val $s 'HOST_SERVER') }
            else {
                $set.address = Get-Required $s 'ADDRESS'
                if (Get-Val $s 'PORT') { $set.port = [int](Get-Val $s 'PORT') }
                $sec.username = Get-Required $s 'USERNAME'
                Copy-Text $sec 'PASSWORD' 'password'
            }
            if ($kind -eq 'hyperv') {
                Copy-Flag 'USE_HTTP' 'use_http'; Copy-Flag 'INSECURE' 'insecure'; Copy-Flag 'SKIP_HEARTBEAT' 'skip_heartbeat'
                Copy-Text $set 'CHECKPOINT_TYPE' 'checkpoint_type'
            } else {
                Copy-Text $set 'HOST_KEY_FINGERPRINT' 'host_key_fingerprint'; Copy-Text $set 'URI' 'uri'; Copy-Flag 'SUDO' 'sudo'
                if (Get-Val $s 'PRIVATE_KEY_FILE') { $sec.private_key = [IO.File]::ReadAllText((Get-Val $s 'PRIVATE_KEY_FILE')) }
                Copy-Text $sec 'PASSPHRASE' 'passphrase'
            }
        }
        'truenas' {
            $set.address = Get-Required $s 'ADDRESS'; $set.username = Get-Required $s 'USERNAME'
            $sec.api_key = Get-Required $s 'API_KEY'
            Copy-Flag 'INSECURE' 'insecure'; Copy-Flag 'SUSPEND_VM' 'suspend_vm'
        }
    }
    $body = @{ name = (Get-ProviderName $kind); kind = $kind; settings = $set; retention_hours = 24 }
    if ($sec.Count) { $body.secret = $sec }
    $body
}
function Get-ProviderName([string]$kind) { "pwkit-$kind (hypervisor test kit)" }

# ---------------------------------------------------------------------------
# Asking the hypervisor or cloud itself, not Patchwright. Each returns
# 'present', 'absent' or 'unavailable: <why>'.
# ---------------------------------------------------------------------------
function Get-BaseUri($s, [string]$defaultPort = '') {
    $e = Get-Val $s 'CHECK_ENDPOINT'
    if (-not $e) { $e = Get-Val $s 'ENDPOINT' }
    if ($e -notlike '*://*') { $e = "https://$e" }
    $u = [UriBuilder]$e
    if ($defaultPort -and $e -notmatch '://[^/]+:\d+') { $u.Port = [int]$defaultPort }
    $u.Uri
}

function Test-VMwareSnapshot($s, $snap) {
    $base = Get-BaseUri $s
    $uri = if ($base.AbsolutePath -eq '/') { $base.AbsoluteUri.TrimEnd('/') + '/sdk' } else { $base.AbsoluteUri }
    $insecure = Get-Flag $s 'INSECURE'
    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    function Send-Soap([string]$inner) {
        $xml = '<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><e:Body>' + $inner + '</e:Body></e:Envelope>'
        $r = Send-Web $uri 'POST' $session @{ SOAPAction = '"urn:vim25/6.7"' } $xml 'text/xml; charset=utf-8' $insecure
        if ($r.Status -ne 200) {
            $why = "HTTP $($r.Status)"
            try { $why = ([xml]$r.Text).SelectSingleNode("//*[local-name()='faultstring']").InnerText } catch { }
            throw $why
        }
        [xml]$r.Text
    }
    function Get-XmlText($doc, [string]$name) { $doc.SelectSingleNode("//*[local-name()='$name']").InnerText }
    $esc = { param($v) [Security.SecurityElement]::Escape([string]$v) }
    $content = Send-Soap '<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>'
    $sm = Get-XmlText $content 'sessionManager'
    $pc = Get-XmlText $content 'propertyCollector'
    $null = Send-Soap "<Login xmlns=`"urn:vim25`"><_this type=`"SessionManager`">$sm</_this><userName>$(& $esc (Get-Val $s 'USERNAME'))</userName><password>$(& $esc (Get-Val $s 'PASSWORD'))</password></Login>"
    try {
        $r = Send-Soap "<RetrievePropertiesEx xmlns=`"urn:vim25`"><_this type=`"PropertyCollector`">$pc</_this><specSet><propSet><type>VirtualMachine</type><pathSet>snapshot</pathSet></propSet><objectSet><obj type=`"VirtualMachine`">$(& $esc $snap.ref.vm.id)</obj></objectSet></specSet><options/></RetrievePropertiesEx>"
        if (-not $r.SelectSingleNode("//*[local-name()='returnval']")) { throw 'the VM was not returned' }
        $hit = @($r.SelectNodes("//*[local-name()='snapshot' and @type='VirtualMachineSnapshot']") | Where-Object { $_.InnerText -eq $snap.ref.id })
        if ($hit.Count) { 'present' } else { 'absent' }
    } finally {
        try { $null = Send-Soap "<Logout xmlns=`"urn:vim25`"><_this type=`"SessionManager`">$sm</_this></Logout>" } catch { }
    }
}

function Test-NutanixSnapshot($s, $snap) {
    $base = Get-BaseUri $s '9440'
    $auth = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$(Get-Val $s 'USERNAME'):$(Get-Val $s 'PASSWORD')"))
    $uri = "$($base.AbsoluteUri.TrimEnd('/'))/api/dataprotection/v4.0/config/recovery-points/$([uri]::EscapeDataString($snap.ref.id))"
    $r = Send-Web $uri 'GET' $null @{ Authorization = "Basic $auth" } $null '' (Get-Flag $s 'INSECURE')
    if ($r.Status -eq 200) { 'present' } elseif ($r.Status -eq 404) { 'absent' } else { "unavailable: HTTP $($r.Status)" }
}

function Get-DiskSnapshotIds($snap) {
    if (-not $snap.ref.PSObject.Properties['disks']) { return @() }
    @($snap.ref.disks | ForEach-Object { $_.snapshot_id })
}

function Test-AzureSnapshot($s, $snap) {
    if (-not (Get-Val $s 'CLIENT_SECRET')) { return "unavailable: no service principal in the settings file (Patchwright used its own identity)" }
    $form = "grant_type=client_credentials&client_id=$([uri]::EscapeDataString((Get-Val $s 'CLIENT_ID')))&client_secret=$([uri]::EscapeDataString((Get-Val $s 'CLIENT_SECRET')))&scope=$([uri]::EscapeDataString('https://management.azure.com/.default'))"
    $t = Send-Web "https://login.microsoftonline.com/$([uri]::EscapeDataString((Get-Val $s 'TENANT_ID')))/oauth2/v2.0/token" 'POST' $null @{} $form 'application/x-www-form-urlencoded'
    if ($t.Status -ne 200) { return "unavailable: token request HTTP $($t.Status)" }
    $token = ($t.Text | ConvertFrom-Json).access_token
    $found = 0; $ids = @(Get-DiskSnapshotIds $snap)
    if (-not $ids.Count) { return 'unavailable: the record lists no disk snapshots' }
    foreach ($id in $ids) {
        $r = Send-Web "https://management.azure.com$($id)?api-version=2023-04-02" 'GET' $null @{ Authorization = "Bearer $token" }
        if ($r.Status -eq 200) { $found++ } elseif ($r.Status -ne 404) { return "unavailable: HTTP $($r.Status)" }
    }
    if ($found -eq $ids.Count) { 'present' } elseif ($found -eq 0) { 'absent' } else { "unavailable: $found of $($ids.Count) disk snapshots exist" }
}

# Uses the AWS CLI, with the file's keys only: another account's credentials
# would report "absent" for a snapshot that exists.
function Test-AwsSnapshot($s, $snap) {
    if (-not (Get-Val $s 'SECRET_ACCESS_KEY')) { return 'unavailable: no access key in the settings file (Patchwright used its own role)' }
    if (-not (Get-Command aws -ErrorAction SilentlyContinue)) { return 'unavailable: the AWS CLI is not installed' }
    $ids = @(Get-DiskSnapshotIds $snap)
    if (-not $ids.Count) { return 'unavailable: the record lists no disk snapshots' }
    $names = 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'
    $old = @{}
    foreach ($n in $names) { $old[$n] = [Environment]::GetEnvironmentVariable($n) }
    try {
        $env:AWS_ACCESS_KEY_ID = Get-Val $s 'ACCESS_KEY_ID'
        $env:AWS_SECRET_ACCESS_KEY = Get-Val $s 'SECRET_ACCESS_KEY'
        $env:AWS_SESSION_TOKEN = Get-Val $s 'SESSION_TOKEN'
        $found = 0
        foreach ($id in $ids) {
            $cli = @('ec2', 'describe-snapshots', '--snapshot-ids', $id, '--region', (Get-Val $s 'REGION'), '--output', 'json')
            if (Get-Val $s 'ENDPOINT') { $cli += @('--endpoint-url', (Get-Val $s 'ENDPOINT')) }
            $ErrorActionPreference = 'Continue'
            $out = (& aws @cli 2>&1 | ForEach-Object { [string]$_ }) -join ' '
            $code = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            if ($code -eq 0) { $found++ } elseif ($out -notmatch 'InvalidSnapshot\.NotFound') { return "unavailable: aws: $out" }
        }
        if ($found -eq $ids.Count) { 'present' } elseif ($found -eq 0) { 'absent' } else { "unavailable: $found of $($ids.Count) EBS snapshots exist" }
    } finally {
        foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n, $old[$n]) }
    }
}

function Test-HyperVSnapshot($s, $snap) {
    $address = Get-Val $s 'CHECK_ADDRESS'; if (-not $address) { $address = Get-Val $s 'ADDRESS' }
    $user = Get-Val $s 'CHECK_USERNAME'; if (-not $user) { $user = Get-Val $s 'USERNAME' }
    $pass = Get-Val $s 'CHECK_PASSWORD'; if (-not $pass) { $pass = Get-Val $s 'PASSWORD' }
    if (-not $address -or -not $user -or -not $pass) { return 'unavailable: set CHECK_ADDRESS, CHECK_USERNAME and CHECK_PASSWORD to let the kit ask the host' }
    $p = @{ ComputerName = $address; Credential = (New-Object Management.Automation.PSCredential($user, (ConvertTo-SecureString $pass -AsPlainText -Force))) }
    if (-not (Get-Flag $s 'USE_HTTP')) { $p.UseSSL = $true }
    if (Get-Flag $s 'INSECURE') { $p.SessionOption = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck }
    if (Get-Val $s 'PORT') { $p.Port = [int](Get-Val $s 'PORT') }
    $n = Invoke-Command @p -ArgumentList $snap.ref.vm.id, $snap.ref.id -ScriptBlock {
        param($vm, $id)
        $ErrorActionPreference = 'Stop'
        @(Get-VM -Id $vm | Get-VMSnapshot | Where-Object { "$($_.Id)" -eq $id }).Count
    }
    if ($n) { 'present' } else { 'absent' }
}

function Get-DirectState([string]$kind, $s, $snap) {
    try {
        if ($DirectCheck) { return [string](Invoke-Hook $DirectCheck $kind $s $snap | Select-Object -Last 1) }
        switch ($kind) {
            'vmware' { Test-VMwareSnapshot $s $snap }
            'nutanix' { Test-NutanixSnapshot $s $snap }
            'aws' { Test-AwsSnapshot $s $snap }
            'azure' { Test-AzureSnapshot $s $snap }
            'hyperv' { Test-HyperVSnapshot $s $snap }
            default { "unavailable: the kit has no direct check for $kind" }
        }
    } catch { "unavailable: $($_.Exception.Message)" }
}

function Invoke-Hook([scriptblock]$hook, [string]$kind, $s, $snap) {
    Set-StrictMode -Off
    & $hook @{ Kind = $kind; Settings = $s; Snapshot = $snap }
}

# Waits a while for a deletion to show: clouds are eventually consistent.
function Add-DirectRow([string]$kind, $s, $snap, [string]$want) {
    $check = if ($want -eq 'present') { "the snapshot exists, asked directly (not through Patchwright)" } else { 'the snapshot is gone, asked directly (not through Patchwright)' }
    for ($i = 0; ; $i++) {
        $state = Get-DirectState $kind $s $snap
        if ($state -eq $want -or $state -like 'unavailable*' -or $i -ge 12) { break }
        Start-Sleep -Seconds 5
    }
    if ($state -eq $want) { Add-Row $kind PASS $check }
    elseif ($state -like 'unavailable*') { Add-Row $kind WARN $check "not checked, only Patchwright says so. $state" }
    else { Add-Row $kind FAIL $check "it is $state" }
}

# ---------------------------------------------------------------------------
# The kit's own objects in Patchwright
# ---------------------------------------------------------------------------
# Deletes the kit's snapshots, then its server record and provider. Anything
# it did not create, or cannot delete, stays, and this throws.
function Remove-KitObjects([string]$kind) {
    $prov = @(Get-Items '/snapshot-providers' | Where-Object { $_.name -eq (Get-ProviderName $kind) -and $_.kind -eq $kind }) | Select-Object -First 1
    $srv = @(Get-Items "/servers?q=pwkit-$kind" | Where-Object { $_.name -eq "pwkit-$kind" })
    if ($srv.Count -gt 1 -or ($srv.Count -eq 1 -and @($srv[0].tags) -notcontains $KitTag)) {
        throw "a server named pwkit-$kind that the kit did not create is in the way; rename or delete it"
    }
    $removed = @()
    if ($srv.Count) {
        $keep = @()
        foreach ($snap in @(Get-Items "/servers/$($srv[0].id)/snapshots" | Where-Object { $_.status -ne 'deleted' })) {
            if (-not $prov -or $snap.provider_id -ne $prov.id -or $snap.label -notlike 'pwkit*') { $keep += "snapshot record $($snap.id) '$($snap.label)' is not the kit's"; continue }
            try {
                $now = Wait-Settled $snap.id 5
                if ($now.status -ne 'deleted') {
                    $null = Invoke-Api DELETE "/snapshots/$($snap.id)"
                    Assert-Status (Wait-Settled $snap.id $TimeoutMinutes) 'deleted'
                    $removed += "snapshot $(Get-SnapshotName $now)"
                }
            } catch { $keep += "snapshot '$(Get-SnapshotName $snap)' (record $($snap.id)) could not be deleted: $($_.Exception.Message)" }
        }
        if ($keep.Count) { throw (($keep -join '; ') + "; pwkit-$kind and its provider are kept so that it can be deleted later (-CleanupOnly)") }
        $null = Invoke-Api DELETE "/servers/$($srv[0].id)"
        $removed += "server pwkit-$kind"
    }
    if ($prov) {
        $null = Invoke-Api DELETE "/snapshot-providers/$($prov.id)"
        $removed += 'provider'
    }
    if ($removed.Count) { "removed $($removed -join ', ')" } else { 'nothing to remove' }
}

function Test-Provider([string]$kind, $s) {
    if (-not (Test-Step $kind 'settings are complete' { Assert-Settings $kind $s; "VM '$(Get-Val $s 'VM_NAME')$(Get-Val $s 'VM_ID')'" })) { return }
    if (-not (Test-Step $kind 'nothing is left of an earlier run' { Remove-KitObjects $kind })) { return }
    $ctx = @{}
    try {
        if (-not (Test-Step $kind 'Patchwright accepts the provider settings' {
            $p = Invoke-Api POST '/snapshot-providers' (Get-ProviderBody $kind $s)
            $ctx.provider = $p.id; "provider $($p.id)"
        })) { return }
        if (-not (Test-Step $kind 'provider connection test' {
            $t = Invoke-Api POST "/snapshot-providers/$($ctx.provider)/test"
            if (-not $t.ok) { throw $t.error }
        })) { return }
        if (-not (Test-Step $kind 'the named VM is found' {
            # Transport "agent" with no agent: Patchwright never connects to it.
            $srv = Invoke-Api POST '/servers' @{ name = "pwkit-$kind"; transports = @('agent'); tags = @($KitTag) }
            $ctx.server = $srv.id
            $target = @{ provider_id = $ctx.provider; vm_id = (Get-Val $s 'VM_ID'); vm_name = (Get-Val $s 'VM_NAME'); resource_group = (Get-Val $s 'RESOURCE_GROUP') }
            $null = Invoke-Api PUT "/servers/$($srv.id)/snapshot-target" $target
            $ref = Invoke-Api POST "/servers/$($srv.id)/snapshot-target/locate"
            $name = if ($ref.PSObject.Properties['name']) { [string]$ref.name } else { '' }
            # VM_ID wins in the lookup, so check it is the VM that was meant.
            if ((Get-Val $s 'VM_NAME') -and $name -ne (Get-Val $s 'VM_NAME')) { throw "found VM '$name' ($($ref.id)), not '$(Get-Val $s 'VM_NAME')'" }
            $ctx.vm = $ref.id; "'$name' $($ref.id)"
        })) { return }
        if (-not (Test-Step $kind 'snapshot taken' {
            $r = Invoke-Api POST "/servers/$($ctx.server)/snapshots" @{ label = $KitLabel }
            $snap = Wait-Settled $r.id $TimeoutMinutes
            Assert-Status $snap 'ready'
            if (-not $snap.ref -or $snap.ref.vm.id -ne $ctx.vm) { throw 'the record does not point at the located VM' }
            if (-not $snap.ref.id -and -not @(Get-DiskSnapshotIds $snap).Count) { throw 'the record has no provider snapshot id' }
            $ctx.snap = $snap; "$(Get-SnapshotName $snap), id $($snap.ref.id)"
        })) { return }
        $null = Test-Step $kind 'Patchwright lists exactly this snapshot for the server' {
            $all = @(Get-Items "/servers/$($ctx.server)/snapshots")
            if ($all.Count -ne 1 -or $all[0].id -ne $ctx.snap.id) { throw "$($all.Count) records" }
        }
        Add-DirectRow $kind $s $ctx.snap 'present'
        if ($AfterSnapshot) { $null = Test-Step $kind 'extra check after the snapshot' { Invoke-Hook $AfterSnapshot $kind $s $ctx.snap } }
        if (Get-Flag $s 'REVERT') {
            if (Test-Step $kind 'revert to the snapshot' {
                $null = Invoke-Api POST "/snapshots/$($ctx.snap.id)/revert"
                Assert-Status (Wait-Settled $ctx.snap.id $TimeoutMinutes) 'reverted'
            }) {
                if ($AfterRevert) { $null = Test-Step $kind 'extra check after the revert' { Invoke-Hook $AfterRevert $kind $s $ctx.snap } }
            }
        } else {
            Add-Row $kind SKIP 'revert to the snapshot' 'off; REVERT=yes turns it on'
        }
        if (Test-Step $kind 'snapshot deleted' {
            $null = Invoke-Api DELETE "/snapshots/$($ctx.snap.id)"
            Assert-Status (Wait-Settled $ctx.snap.id $TimeoutMinutes) 'deleted'
        }) { Add-DirectRow $kind $s $ctx.snap 'absent' }
    } finally {
        # Also after a failure part way: a snapshot still there is deleted.
        $null = Test-Step $kind "the kit's objects are removed from Patchwright" { Remove-KitObjects $kind }
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if (-not $SettingsDir) { $SettingsDir = Join-Path $HOME '.patchwright-kit\hypervisors' }
$kinds = if ($Provider) { $Provider } elseif ($ProviderSettings) { @($AllKinds | Where-Object { $ProviderSettings.ContainsKey($_) }) } else { $AllKinds }
try {
    if ($IsDesktop) { [PatchwrightKitTls]::Enable() }
    if ($PasswordFile) { $plain = [IO.File]::ReadAllText((Resolve-Path $PasswordFile).Path).Trim() }
    else {
        if (-not $Password) { $Password = Read-Host "Patchwright password for $Username" -AsSecureString }
        $plain = (New-Object Management.Automation.PSCredential('x', $Password)).GetNetworkCredential().Password
    }
    [void]$Secrets.Add($plain)
    if (-not (Test-Step 'patchwright' "log in to $Url as $Username" { $null = Invoke-Api POST '/auth/login' @{ username = $Username; password = $plain } })) {
        $kinds = @()
    }
    foreach ($kind in $kinds) {
        Write-Host ''
        Write-Host "=== $kind" -ForegroundColor Cyan
        try {
            if ($CleanupOnly) { $null = Test-Step $kind 'leftovers removed' { Remove-KitObjects $kind }; continue }
            if ($ProviderSettings) {
                if (-not $ProviderSettings.ContainsKey($kind)) { Add-Row $kind SKIP 'snapshot test' 'no settings'; continue }
                $s = $ProviderSettings[$kind]
            } else {
                $file = Join-Path $SettingsDir "$kind.txt"
                if (-not (Test-Path $file)) { Add-Row $kind SKIP 'snapshot test' "no $file"; continue }
                $s = Read-SettingsFile $file
            }
            foreach ($k in $SecretKeys) { if (Get-Val $s $k) { [void]$Secrets.Add((Get-Val $s $k)) } }
            Test-Provider $kind $s
        } catch {
            Add-Row $kind FAIL 'snapshot test' $_.Exception.Message
        }
    }
} finally {
    try { $null = Invoke-Api POST '/auth/logout' } catch { }
    if ($IsDesktop) { [PatchwrightKitTls]::Disable() }
}

if ($PassThru) { return $Results.ToArray() }
$failed = @($Results | Where-Object { $_.Status -eq 'FAIL' }).Count
Write-Host ''
Write-Host ('{0} pass, {1} fail, {2} warn, {3} skip' -f @($Results | Where-Object { $_.Status -eq 'PASS' }).Count, $failed,
    @($Results | Where-Object { $_.Status -eq 'WARN' }).Count, @($Results | Where-Object { $_.Status -eq 'SKIP' }).Count)
if ($failed) { exit 1 }
exit 0
