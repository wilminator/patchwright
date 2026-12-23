# PatchwrightLab.psm1 - PowerShell commands for driving Patchwright's REST API
# (docs/api.md), for the Hyper-V lab and for poking at Patchwright by hand.
#
#   Import-Module .\test\lab\hyperv\PatchwrightLab.psm1
#   Connect-Patchwright -PasswordFile .\deploy\secrets\patchwright_admin_password
#   $s = Get-PwServer -Name pw-ubuntu
#   Start-PwScan $s.id | Wait-PwJob
#
# Agentless management: a server's transports (ssh, winrm) and credential
# decide how Patchwright reaches it. Agent management: Install-PwAgent has
# Patchwright install its agent over SSH/WinRM, after which jobs go through
# the agent's tunnel. Every job (scan, install, reboot, deploy_agent, ...)
# is asynchronous: the API answers 202 with a job, Wait-PwJob polls it.
#
# Works in Windows PowerShell 5.1 and PowerShell 7. Keep it pure ASCII.

Set-StrictMode -Version 2

$script:Default = $null   # the session Connect-Patchwright made last

# Patchwright serves HTTPS only, and a lab uses its self-signed certificate.
# Windows PowerShell 5.1 has no -SkipCertificateCheck, so accept such a
# certificate for this machine and the lab subnet only; every other host is
# still verified. Compiled, because a script block cannot run on the threads
# .NET calls this from.
if (-not ('PatchwrightLabTls' -as [type])) {
    Add-Type -TypeDefinition @"
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class PatchwrightLabTls {
    public static void Enable() {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        ServicePointManager.ServerCertificateValidationCallback = Check;
    }
    static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (errors == SslPolicyErrors.None) return true;
        var request = sender as HttpWebRequest;
        if (request == null) return false;
        var host = request.RequestUri.Host;
        return host == "localhost" || host == "127.0.0.1" || host.StartsWith("192.168.250.");
    }
}
"@
}
if ($PSVersionTable.PSVersion.Major -lt 6) { [PatchwrightLabTls]::Enable() }

# ---------------------------------------------------------------------------
# Session and the one function that talks HTTP
# ---------------------------------------------------------------------------
function Connect-Patchwright {
    <#
    .SYNOPSIS
      Logs in and returns a session (also kept as the default for every
      other command). Patchwright uses a session cookie (pw_session).
    #>
    [CmdletBinding()]
    param(
        [string]$BaseUrl = 'https://localhost:8444',
        [string]$Username = 'admin',
        [string]$Password,
        [string]$PasswordFile,
        [switch]$NotDefault
    )
    if ($PasswordFile) { $Password = [IO.File]::ReadAllText((Resolve-Path $PasswordFile)).Trim() }
    if (-not $Password) { throw 'Give -Password or -PasswordFile.' }
    $s = [pscustomobject]@{
        BaseUrl = $BaseUrl.TrimEnd('/')
        Web     = New-Object Microsoft.PowerShell.Commands.WebRequestSession
        User    = $null
    }
    $s.User = Invoke-PwApi -Session $s POST /auth/login @{ username = $Username; password = $Password }
    if (-not $NotDefault) { $script:Default = $s }
    $s
}

function Invoke-PwApi {
    <#
    .SYNOPSIS
      Calls /api/v1<Path>. Returns the parsed JSON (or the text, for CSV).
      Throws on any status not in -ExpectStatus (default: any 2xx), with
      Patchwright's error message.
    .EXAMPLE
      Invoke-PwApi GET /servers
      Invoke-PwApi POST /servers @{ name = 'web1'; address = '10.0.0.5'; transports = @('ssh') }
      Invoke-PwApi GET /servers/999 -ExpectStatus 404
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$Method = 'GET',
        [Parameter(Position = 1, Mandatory = $true)][string]$Path,
        [Parameter(Position = 2)]$Body,
        [string]$ContentType = 'application/json',
        [int[]]$ExpectStatus,
        [switch]$Raw,
        $Session = $script:Default
    )
    if (-not $Session) { throw 'Not connected: run Connect-Patchwright first.' }
    $uri = if ($Path -like 'http*') { $Path } elseif ($Path -like '/healthz*' -or $Path -like '/agent/*') { $Session.BaseUrl + $Path } else { $Session.BaseUrl + '/api/v1' + $Path }
    $p = @{ Uri = $uri; Method = $Method; WebSession = $Session.Web; UseBasicParsing = $true; TimeoutSec = 120 }
    # Cheap CSRF guard: every state-changing request carries this header.
    if ($Method -ne 'GET') { $p.Headers = @{ 'X-Requested-With' = 'patchwright' } }
    if ($null -ne $Body) {
        if ($Body -is [string] -or $Body -is [byte[]]) { $p.Body = $Body } else { $p.Body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Body -Depth 20 -Compress)) }
        $p.ContentType = $ContentType
    }
    $status = 0; $text = ''
    try {
        $r = Invoke-WebRequest @p -ErrorAction Stop
        $status = [int]$r.StatusCode
        $text = if ($r.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($r.Content) } else { [string]$r.Content }
    } catch {
        $resp = $null
        if ($_.Exception.PSObject.Properties['Response']) { $resp = $_.Exception.Response }
        if (-not $resp) { throw "$Method $Path`: $($_.Exception.Message)" }
        $status = [int]$resp.StatusCode
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            $text = $_.ErrorDetails.Message
        } else {
            try { $sr = New-Object IO.StreamReader($resp.GetResponseStream()); $text = $sr.ReadToEnd() } catch { $text = '' }
        }
    }
    $ok = if ($ExpectStatus) { $ExpectStatus -contains $status } else { $status -ge 200 -and $status -lt 300 }
    if (-not $ok) {
        $msg = $text
        try { $e = $text | ConvertFrom-Json; if ($e.error) { $msg = "$($e.error.code): $($e.error.message)" } } catch { }
        throw "$Method $Path -> HTTP $status $msg"
    }
    if ($Raw -or -not $text) { return $text }
    # Parse first, return after the try: "return" inside it runs the rest of
    # the caller's pipeline there, so this catch would swallow an error from
    # e.g. "Start-PwScan 1 | Wait-PwJob" and send the raw text down instead.
    try { $parsed = $text | ConvertFrom-Json } catch { return $text }
    return $parsed
}

# Lists come back as {"items": [...]}. This unwraps them (and follows
# next_cursor for paged lists).
function Get-PwItems([string]$Path, $Session = $script:Default) {
    $out = New-Object System.Collections.ArrayList
    $next = $Path
    while ($next) {
        $r = Invoke-PwApi GET $next -Session $Session
        if ($r.items) { [void]$out.AddRange(@($r.items)) }
        $cur = if ($r.PSObject.Properties['next_cursor']) { $r.next_cursor } else { $null }
        if ($cur) { $sep = if ($Path -like '*`?*') { '&' } else { '?' }; $next = "$Path${sep}cursor=$([Uri]::EscapeDataString($cur))" } else { $next = $null }
    }
    # Unrolled on purpose: wrap calls in @() to always get an array.
    return $out.ToArray()
}

# ---------------------------------------------------------------------------
# Credentials and servers (agentless management)
# ---------------------------------------------------------------------------
function New-PwCredential {
    <#
    .SYNOPSIS
      Creates a credential, or returns the existing one with that name.
      -Kind is the lab's shorthand for an account: ssh_key (-PrivateKeyFile),
      ssh_password, winrm_password (NTLM), winrm_kerberos (user@dns.domain).
      A name with a domain is a directory account, '.\user' a local Windows
      account, a bare name a local Linux account. Secrets are write-only.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('ssh_key', 'ssh_password', 'winrm_password', 'winrm_kerberos')][string]$Kind,
        [Parameter(Mandatory = $true)][string]$Username,
        [string]$Password,
        [string]$PrivateKeyFile,
        [switch]$Sudo,
        $Session = $script:Default
    )
    $have = Get-PwItems /credentials -Session $Session | Where-Object { $_.name -eq $Name }
    if ($have) { return $have }
    $secret = if ($Kind -eq 'ssh_key') { @{ private_key = [IO.File]::ReadAllText($PrivateKeyFile); passphrase = '' } } else { @{ password = $Password } }
    $domain = ($Username -match '@') -or (($Username -match '\\') -and ($Username -notlike '.\*'))
    $type = if ($domain) { 'directory' } elseif ($Kind -eq 'winrm_password') { 'windows_local' } else { 'linux_local' }
    $body = @{ name = $Name; account_type = $type; username = $Username; sudo = [bool]$Sudo; secret = $secret
               ssh_auth = $(if ($Kind -eq 'ssh_key') { 'key' } else { 'password' })
               windows_auth = $(if ($Kind -eq 'winrm_kerberos') { 'kerberos' } else { 'ntlm' }) }
    Invoke-PwApi POST /credentials $body -Session $Session
}

function Get-PwServer {
    param([string]$Name, [long]$Id, $Session = $script:Default)
    if ($Id) { return Invoke-PwApi GET "/servers/$Id" -Session $Session }
    $all = Get-PwItems /servers -Session $Session
    if ($Name) { $all | Where-Object { $_.name -eq $Name } } else { $all }
}

function New-PwServer {
    <#
    .SYNOPSIS
      Adds a server. -Transports is the order Patchwright tries: ssh, winrm,
      agent. WinRM is HTTPS (5986); -WinRMInsecure accepts the lab's
      self-signed certificates.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Address,
        [Parameter(Mandatory = $true)][string[]]$Transports,
        [long]$CredentialId,
        [int]$Port = 0,
        [switch]$WinRMInsecure,
        [string[]]$Tags = @(),
        $Session = $script:Default
    )
    $b = @{ name = $Name; address = $Address; port = $Port; transports = @($Transports); winrm_https = $true; winrm_insecure = [bool]$WinRMInsecure; tags = @($Tags) }
    if ($CredentialId) { $b.credential_id = $CredentialId }
    Invoke-PwApi POST /servers $b -Session $Session
}

function Set-PwServer {
    <# .SYNOPSIS Changes fields of a server, e.g. -Fields @{ transports = @('winrm'); credential_id = 3 } #>
    param([Parameter(Mandatory = $true)][long]$Id, [Parameter(Mandatory = $true)][hashtable]$Fields, $Session = $script:Default)
    Invoke-PwApi PATCH "/servers/$Id" $Fields -Session $Session
}

function Remove-PwServer {
    param([Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)][long]$Id, $Session = $script:Default)
    process { $null = Invoke-PwApi DELETE "/servers/$Id" -Session $Session }
}

# ---------------------------------------------------------------------------
# Jobs: scan, install, reboot
# ---------------------------------------------------------------------------
function Start-PwScan {
    <# .SYNOPSIS Inventories packages and pending updates. Returns the job. #>
    param([Parameter(Mandatory = $true, Position = 0)][long]$ServerId, $Session = $script:Default)
    Invoke-PwApi POST "/servers/$ServerId/scan" -Session $Session
}

function Install-PwUpdates {
    <# .SYNOPSIS Installs updates (all, -SecurityOnly, or -Packages). Never reboots: see Restart-PwServer. #>
    param([Parameter(Mandatory = $true, Position = 0)][long]$ServerId, [switch]$SecurityOnly, [string[]]$Packages, $Session = $script:Default)
    $b = @{}
    if ($SecurityOnly) { $b.security_only = $true }
    if ($Packages) { $b.packages = @($Packages) }
    Invoke-PwApi POST "/servers/$ServerId/install" $b -Session $Session
}

function Restart-PwServer {
    <# .SYNOPSIS Reboots and waits for it to come back (result: boot_before, boot_after, downtime). #>
    param([Parameter(Mandatory = $true, Position = 0)][long]$ServerId, $Session = $script:Default)
    Invoke-PwApi POST "/servers/$ServerId/reboot" -Session $Session
}

function Wait-PwJob {
    <#
    .SYNOPSIS
      Polls a job until it finishes. Returns it with its output; throws if it
      failed or was cancelled (unless -AllowFailure).
    #>
    param(
        # A job (from Start-PwScan etc.) piped in, or -Id. A response without an
        # id fails with the response itself, not a pipeline binding error.
        [Parameter(ValueFromPipeline = $true)]$InputObject,
        [Alias('JobId')][long]$Id,
        [int]$TimeoutSec = 900,
        [switch]$AllowFailure,
        $Session = $script:Default
    )
    process {
        if ($MyInvocation.ExpectingInput) {
            if (-not ($InputObject -and $InputObject.PSObject.Properties['id'])) {
                throw "expected a job, got: $(if ($null -eq $InputObject) { 'nothing' } else { $InputObject | ConvertTo-Json -Compress -Depth 4 })"
            }
            $Id = $InputObject.id
        } elseif ($null -ne $InputObject -and -not $Id) {
            $Id = if ($InputObject.PSObject.Properties['id']) { $InputObject.id } else { [long]$InputObject }
        }
        if (-not $Id) { throw 'Wait-PwJob: no job id' }
        $deadline = (Get-Date).AddSeconds($TimeoutSec)
        while ($true) {
            $j = Invoke-PwApi GET "/jobs/$Id" -Session $Session
            if ($j.status -eq 'succeeded') { return $j }
            if (@('incomplete', 'failed', 'cancelled') -contains $j.status) {
                if ($AllowFailure) { return $j }
                $tail = if ($j.PSObject.Properties['output'] -and $j.output) { ($j.output -split "`n" | Select-Object -Last 15) -join "`n" } else { '' }
                $err = if ($j.PSObject.Properties['error']) { $j.error } else { '' }
                throw "job $Id ($($j.kind)) $($j.status): $err`n$tail"
            }
            if ((Get-Date) -gt $deadline) { throw "job $Id ($($j.kind)) still $($j.status) after ${TimeoutSec}s" }
            Start-Sleep -Seconds 5
        }
    }
}

# ---------------------------------------------------------------------------
# Agent management
# ---------------------------------------------------------------------------
function Install-PwAgent {
    <#
    .SYNOPSIS
      Has Patchwright install its agent on a server over SSH/WinRM (the
      deploy_agent job). Afterwards the server's transports start with
      "agent". -GatewayUrl / -DownloadUrl override the server's defaults.
    #>
    param(
        [Parameter(Mandatory = $true, Position = 0)][long]$ServerId,
        [string]$GatewayUrl,
        [string]$DownloadUrl,
        [ValidateSet('', 'service', 'root', 'system')][string]$RunAs = '',
        [ValidateSet('', 'full', 'restricted')][string]$SudoMode = '',
        # Windows: run the service as this group managed service account, e.g. 'CORP\pwagent$'.
        [string]$Gmsa = '',
        # Windows: a gMSA profile Patchwright manages (docs/gmsa.md); the job adds the host to its group.
        [long]$GmsaId = 0,
        [int]$WaitMinutes = 5,
        $Session = $script:Default
    )
    $b = @{ wait_minutes = $WaitMinutes }
    if ($GatewayUrl) { $b.gateway_url = $GatewayUrl }
    if ($DownloadUrl) { $b.download_url = $DownloadUrl }
    if ($RunAs) { $b.run_as = $RunAs }
    if ($SudoMode) { $b.sudo_mode = $SudoMode }
    if ($Gmsa) { $b.gmsa = $Gmsa }
    if ($GmsaId) { $b.gmsa_id = $GmsaId }
    Invoke-PwApi POST "/servers/$ServerId/deploy-agent" $b -Session $Session
}

function Get-PwAgent {
    param([long]$ServerId, [string]$Id, [switch]$IncludeRemoved, $Session = $script:Default)
    if ($Id) { return Invoke-PwApi GET "/agents/$Id" -Session $Session }
    $q = @()
    if ($ServerId) { $q += "server_id=$ServerId" }
    if ($IncludeRemoved) { $q += 'include_removed=true' }
    $path = '/agents' + $(if ($q) { '?' + ($q -join '&') } else { '' })
    Get-PwItems $path -Session $Session
}

function Remove-PwAgent {
    <#
    .SYNOPSIS
      Uninstalls an agent (the remove_agent job): through its own tunnel,
      else over SSH/WinRM; then revokes it. -Mode force only revokes.
    #>
    param(
        [Parameter(Mandatory = $true, Position = 0)][string]$AgentId,
        [ValidateSet('graceful', 'force')][string]$Mode = 'graceful',
        [switch]$Purge,
        [switch]$KeepAccount,
        $Session = $script:Default
    )
    Invoke-PwApi POST "/agents/$AgentId/remove" @{ mode = $Mode; purge = [bool]$Purge; keep_account = [bool]$KeepAccount } -Session $Session
}

# ---------------------------------------------------------------------------
# Snapshots
# ---------------------------------------------------------------------------
function New-PwSnapshot {
    <# .SYNOPSIS Snapshots a server through its target (hypervisor/cloud) or the os provider. Waits for "ready". #>
    param([Parameter(Mandatory = $true, Position = 0)][long]$ServerId, [string]$Label = 'manual', [int]$TimeoutSec = 900, $Session = $script:Default)
    $r = Invoke-PwApi POST "/servers/$ServerId/snapshots" @{ label = $Label } -Session $Session
    Wait-PwSnapshot $r.id -Status ready -TimeoutSec $TimeoutSec -Session $Session
}

function Wait-PwSnapshot {
    param([Parameter(Mandatory = $true, Position = 0)][long]$Id, [string]$Status = 'ready', [int]$TimeoutSec = 900, $Session = $script:Default)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ($true) {
        $s = Invoke-PwApi GET "/snapshots/$Id" -Session $Session
        if ($s.status -eq $Status) { return $s }
        if ($s.status -eq 'failed') { throw "snapshot $Id failed: $($s.error)" }
        # A failed revert/delete goes back to the previous status with error set.
        if ($s.error -and $s.status -ne 'creating' -and $s.status -ne 'reverting' -and $s.status -ne 'deleting') { throw "snapshot $Id is $($s.status): $($s.error)" }
        if ((Get-Date) -gt $deadline) { throw "snapshot $Id still $($s.status) after ${TimeoutSec}s" }
        Start-Sleep -Seconds 5
    }
}

function Restore-PwSnapshot {
    <# .SYNOPSIS Reverts the server to the snapshot and waits for "reverted". #>
    param([Parameter(Mandatory = $true, Position = 0)][long]$Id, [int]$TimeoutSec = 1800, $Session = $script:Default)
    $null = Invoke-PwApi POST "/snapshots/$Id/revert" -Session $Session
    Wait-PwSnapshot $Id -Status reverted -TimeoutSec $TimeoutSec -Session $Session
}

function Remove-PwSnapshot {
    param([Parameter(Mandatory = $true, Position = 0)][long]$Id, [int]$TimeoutSec = 900, $Session = $script:Default)
    $null = Invoke-PwApi DELETE "/snapshots/$Id" -Session $Session
    Wait-PwSnapshot $Id -Status deleted -TimeoutSec $TimeoutSec -Session $Session
}

# ---------------------------------------------------------------------------
# Imports, artifacts
# ---------------------------------------------------------------------------
function Import-PwCsv {
    <#
    .SYNOPSIS
      Previews a CSV import; with -Apply also applies every new/update
      candidate. Returns the run.
    #>
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$Apply, [hashtable]$Options = @{}, $Session = $script:Default)
    $text = [IO.File]::ReadAllText((Resolve-Path $Path))
    $run = Invoke-PwApi POST /import/csv/preview ([Text.Encoding]::UTF8.GetBytes($text)) -ContentType 'text/csv' -Session $Session
    if (-not $Apply) { return $run }
    $keys = @($run.items | Where-Object { $_.status -eq 'new' -or $_.status -eq 'update' -or $_.status -eq 'unchanged' } | ForEach-Object { $_.key })
    Invoke-PwApi POST /import/csv/apply @{ run_id = $run.id; candidates = $keys; options = $Options } -Session $Session
}

function Send-PwArtifact {
    <#
    .SYNOPSIS
      Uploads a file as an artifact (multipart/form-data, built by hand
      because Windows PowerShell 5.1 has no -Form). {file} in -InstallCommand
      is replaced by the file's path on the server.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Version,
        [Parameter(Mandatory = $true)][ValidateSet('linux', 'windows')][string]$OSFamily,
        [Parameter(Mandatory = $true)][string]$File,
        [Parameter(Mandatory = $true)][string]$InstallCommand,
        [string]$Notes = '',
        $Session = $script:Default
    )
    $boundary = '----pwlab' + [Guid]::NewGuid().ToString('N')
    $ms = New-Object IO.MemoryStream
    $enc = New-Object Text.UTF8Encoding $false
    $w = { param([string]$s) $b = $enc.GetBytes($s); $ms.Write($b, 0, $b.Length) }
    # Text fields first: the server checks name+version before storing the file.
    foreach ($kv in @(@('name', $Name), @('version', $Version), @('os_family', $OSFamily), @('install_command', $InstallCommand), @('notes', $Notes))) {
        & $w "--$boundary`r`nContent-Disposition: form-data; name=`"$($kv[0])`"`r`n`r`n$($kv[1])`r`n"
    }
    $fn = [IO.Path]::GetFileName($File)
    & $w "--$boundary`r`nContent-Disposition: form-data; name=`"file`"; filename=`"$fn`"`r`nContent-Type: application/octet-stream`r`n`r`n"
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path $File))
    $ms.Write($bytes, 0, $bytes.Length)
    & $w "`r`n--$boundary--`r`n"
    Invoke-PwApi POST /artifacts $ms.ToArray() -ContentType "multipart/form-data; boundary=$boundary" -Session $Session
}

function Install-PwArtifact {
    <# .SYNOPSIS Deploys an uploaded artifact to a server (deploy_artifact job). #>
    param([Parameter(Mandatory = $true, Position = 0)][long]$ServerId, [Parameter(Mandatory = $true)][long]$ArtifactId, $Session = $script:Default)
    Invoke-PwApi POST "/servers/$ServerId/deploy-artifact" @{ artifact_id = $ArtifactId } -Session $Session
}

Export-ModuleMember -Function Connect-Patchwright, Invoke-PwApi, Get-PwItems, New-PwCredential, Get-PwServer, New-PwServer,
    Set-PwServer, Remove-PwServer, Start-PwScan, Install-PwUpdates, Restart-PwServer, Wait-PwJob, Install-PwAgent,
    Get-PwAgent, Remove-PwAgent, New-PwSnapshot, Wait-PwSnapshot, Restore-PwSnapshot, Remove-PwSnapshot, Import-PwCsv,
    Send-PwArtifact, Install-PwArtifact
