# lib.ps1 - helpers shared by setup.ps1, rotate-keys.ps1, backup.ps1 and
# restore.ps1, the PowerShell versions of the bash scripts next to them. It
# is dot-sourced, not run:  . (Join-Path $PSScriptRoot 'lib.ps1')
#
# Works on Windows PowerShell 5.1 and PowerShell 7+, with Docker Desktop
# (WSL2 backend) on Windows, or Docker Engine when PowerShell 7 runs on
# Linux. Needs the Compose v2 plugin (`docker compose`).
#
# Keep this file pure ASCII: Windows PowerShell 5.1 reads a UTF-8 file
# without a byte order mark as the ANSI code page.

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# RepoRoot is the repository checkout, whatever directory we are run from.
# $PSScriptRoot is this file's directory (scripts\) even when dot-sourced.
$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:DeployDir = Join-Path $script:RepoRoot 'deploy'
$script:SecretsDir = Join-Path $script:DeployDir 'secrets'
$script:EnvFile = Join-Path $script:DeployDir '.env'

# The Docker secrets the stack expects. Each is a file in deploy\secrets\
# with the same name; compose mounts it at /run/secrets/<name>.
$script:SecretNames = @(
    'patchwright_master_key'           # current master key (wraps every data key)
    'patchwright_master_key_previous'  # old master key during rotation; usually empty
    'patchwright_cookie_key'           # signs short-lived SSO login cookies
    'patchwright_admin_password'       # first admin's password (user "admin")
    'patchwright_db_password'          # Postgres password for role "patchwright"
)

# $IsWindows only exists in PowerShell 6+, and strict mode rejects unknown
# variables, so ask .NET instead.
$script:PwOnWindows = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT

# Secret files must be written byte for byte: no byte order mark and no
# trailing newline (CRLF or LF). A BOM or a CR would become part of the key
# or password that the containers read.
$script:PwUtf8NoBom = New-Object System.Text.UTF8Encoding($false)

# Dry run. Every script has [CmdletBinding(SupportsShouldProcess)], so
# -WhatIf sets $WhatIfPreference in the script; the script then sets this
# flag and every change goes through a helper that checks it.
$script:PwDryRun = $false

function Write-PwInfo([string]$Message) {
    Write-Host '==> ' -ForegroundColor Green -NoNewline
    Write-Host $Message
}

function Write-PwWarn([string]$Message) {
    Write-Host 'WARNING: ' -ForegroundColor Yellow -NoNewline
    Write-Host $Message
}

# Stop-Pw prints an error and ends the script with exit code 1 (like `die`
# in lib.sh). `exit` inside a function ends the whole script.
function Stop-Pw([string]$Message) {
    Write-Host 'ERROR: ' -ForegroundColor Red -NoNewline
    Write-Host $Message
    exit 1
}

function Write-PwDryRun([string]$Message) {
    Write-Host "[dry-run] $Message"
}

# Get-PwUtcStamp returns e.g. 20261211T093000Z (same format as backup dirs
# made by the bash scripts).
function Get-PwUtcStamp {
    return (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
}

# Invoke-PwQuiet runs a native program with stderr discarded and returns
# its stdout lines; $LASTEXITCODE holds its exit code afterwards. Windows
# PowerShell 5.1 turns redirected stderr lines into errors, which
# $ErrorActionPreference='Stop' would make fatal, so it is relaxed here
# (only inside this function).
function Invoke-PwQuiet([string]$Exe, [string[]]$Arguments) {
    # Possible in a -WhatIf run, which skips the Docker check.
    if (-not (Test-PwCommand $Exe)) { $global:LASTEXITCODE = 127; return $null }
    $ErrorActionPreference = 'Continue'
    $out = & $Exe @Arguments 2>$null
    return $out
}

# Get-PwComposeArgs returns the arguments that point `docker compose` at
# deploy/compose.yaml and deploy/.env from any working directory.
# PW_COMPOSE_FILES (space separated, relative to the repo root) adds
# override files, as in lib.sh.
function Get-PwComposeArgs {
    $a = New-Object System.Collections.Generic.List[string]
    $a.Add('compose')
    $a.Add('-f')
    $a.Add((Join-Path $script:DeployDir 'compose.yaml'))
    # A production install (install-production.ps1) adds TLS mounts and log
    # rotation here; leaving it out would silently drop them on restart.
    $prod = Join-Path $script:DeployDir 'compose.production.yaml'
    if (Test-Path -LiteralPath $prod -PathType Leaf) {
        $a.Add('-f')
        $a.Add($prod)
    }
    # Single sign-on (configure-sso.ps1) is on once its secret exists.
    $sso = Join-Path $script:SecretsDir 'patchwright_oidc_client_secret'
    if ((Test-Path -LiteralPath $sso -PathType Leaf) -and (Get-Item -LiteralPath $sso).Length -gt 0) {
        $a.Add('-f')
        $a.Add((Join-Path $script:DeployDir 'compose.sso.yaml'))
    }
    if ($env:PW_COMPOSE_FILES) {
        foreach ($f in ($env:PW_COMPOSE_FILES -split '\s+')) {
            if ($f) {
                $a.Add('-f')
                $a.Add((Join-Path $script:RepoRoot $f))
            }
        }
    }
    if (Test-Path -LiteralPath $script:EnvFile -PathType Leaf) {
        $a.Add('--env-file')
        $a.Add($script:EnvFile)
    }
    return $a.ToArray()
}

# Invoke-PwCompose runs `docker compose ARGS...` with stderr discarded and
# returns its stdout. It ignores dry runs, so use it only for read-only or
# clean-up commands (ps, logs, rm of a temp file). The caller checks
# $LASTEXITCODE.
function Invoke-PwCompose([string[]]$Arguments) {
    $base = Get-PwComposeArgs
    return Invoke-PwQuiet 'docker' ($base + $Arguments)
}

# Invoke-PwNative runs a native program and shows its stdout and stderr on
# the console as plain text; $LASTEXITCODE holds its exit code afterwards.
# docker compose writes progress to stderr. When Windows PowerShell 5.1
# runs without a console (Task Scheduler, CI, output redirected), it turns
# every stderr line into an error record, which $ErrorActionPreference =
# 'Stop' would make fatal. So stderr is merged (2>&1) and printed as text
# here, with the preference relaxed inside this function only; success or
# failure is decided by the exit code alone.
function Invoke-PwNative([string]$Exe, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    & $Exe @Arguments 2>&1 | ForEach-Object { [string]$_ } | Out-Host
}

# Invoke-PwComposeChange runs a compose command that changes something. In
# a dry run it only prints it. Output goes to the console, never into the
# caller's return value. Ends the script if the command fails, like
# `set -e` in bash, unless -AllowFailure; then it returns $true/$false.
function Invoke-PwComposeChange([string[]]$Arguments, [switch]$AllowFailure) {
    if ($script:PwDryRun) {
        Write-PwDryRun ('docker compose ' + ($Arguments -join ' '))
        return $true
    }
    $base = Get-PwComposeArgs
    Invoke-PwNative 'docker' ($base + $Arguments)
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        if ($AllowFailure) { return $false }
        Stop-Pw ("'docker compose " + ($Arguments -join ' ') + "' failed (exit code $code)")
    }
    return $true
}

# Invoke-PwDocker runs a plain `docker ARGS...` that changes something
# (docker run, docker cp); dry run and failure handling as above.
function Invoke-PwDocker([string[]]$Arguments, [string]$FailMessage) {
    if ($script:PwDryRun) {
        Write-PwDryRun ('docker ' + ($Arguments -join ' '))
        return
    }
    Invoke-PwNative 'docker' $Arguments
    if ($LASTEXITCODE -ne 0) {
        if (-not $FailMessage) { $FailMessage = "'docker " + ($Arguments -join ' ') + "' failed" }
        Stop-Pw $FailMessage
    }
}

# Get-PwContainerId returns the container id of a compose service, or ''.
# -All includes stopped containers (`ps -a`).
function Get-PwContainerId([string]$Service, [switch]$All) {
    $a = @('ps')
    if ($All) { $a += '-a' }
    $a += @('-q', $Service)
    $out = Invoke-PwCompose $a
    if ($LASTEXITCODE -ne 0 -or $null -eq $out) { return '' }
    $id = (@($out) | Where-Object { $_ } | Select-Object -First 1)
    if ($null -eq $id) { return '' }
    return ([string]$id).Trim()
}

# Test-PwCommand: is a program on PATH?
function Test-PwCommand([string]$Name) {
    return [bool](Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue)
}

# Assert-PwDocker makes sure Docker and the Compose v2 plugin are usable.
function Assert-PwDocker {
    # A dry run changes nothing, so it does not need Docker at all.
    if ($script:PwDryRun) { return }
    if (-not (Test-PwCommand 'docker')) {
        Stop-Pw "'docker' is not installed. Install Docker Desktop (Windows, WSL2 backend) or Docker Engine (Linux)."
    }
    $null = Invoke-PwQuiet 'docker' @('compose', 'version')
    if ($LASTEXITCODE -ne 0) {
        Stop-Pw "'docker compose' (Compose v2) is not available. Docker Desktop includes it; the old 'docker-compose' v1 is not supported."
    }
    $null = Invoke-PwQuiet 'docker' @('info')
    if ($LASTEXITCODE -ne 0) {
        Stop-Pw 'Cannot talk to the Docker daemon. Is Docker Desktop running (whale icon in the tray says "running")?'
    }
}

# New-PwRandomBytes returns N bytes from the operating system's
# cryptographic random number generator.
function New-PwRandomBytes([int]$Count) {
    $bytes = New-Object byte[] $Count
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return , $bytes
}

# New-PwKey returns a new random 32-byte key, base64 encoded (44
# characters), the same format as `openssl rand -base64 32`.
function New-PwKey {
    return [System.Convert]::ToBase64String((New-PwRandomBytes 32))
}

# New-PwPassword returns a random 32-character password of letters and
# digits (about 190 bits), so it never needs quoting in SQL, URLs or YAML.
# Bytes >= 248 are skipped so every one of the 62 symbols is equally likely.
function New-PwPassword {
    $chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    $sb = New-Object System.Text.StringBuilder
    while ($sb.Length -lt 32) {
        foreach ($b in (New-PwRandomBytes 64)) {
            if ($b -lt 248 -and $sb.Length -lt 32) {
                [void]$sb.Append($chars[$b % 62])
            }
        }
    }
    return $sb.ToString()
}

# Set-PwPrivateAcl restricts a file or directory to the current user,
# SYSTEM and Administrators (inheritance from the parent removed). On a
# directory the entries are inherited by everything created inside it.
# Outside Windows it uses chmod, like lib.sh (0700 directory, 0600 file).
function Set-PwPrivateAcl([string]$Path, [switch]$Container) {
    if ($script:PwDryRun) {
        Write-PwDryRun "restrict access to $Path (current user, SYSTEM, Administrators)"
        return
    }
    if (-not $script:PwOnWindows) {
        $mode = '0600'
        if ($Container) { $mode = '0700' }
        & chmod $mode $Path
        if ($LASTEXITCODE -ne 0) { Stop-Pw "chmod $mode $Path failed" }
        return
    }
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $inh = ''
    if ($Container) { $inh = '(OI)(CI)' }
    # SIDs instead of names so this works on every Windows display language:
    # S-1-5-18 = SYSTEM, S-1-5-32-544 = BUILTIN\Administrators.
    $ErrorActionPreference = 'Continue'   # see Invoke-PwNative
    $out = & icacls $Path '/inheritance:r' '/grant:r' "*${me}:${inh}F" "*S-1-5-18:${inh}F" "*S-1-5-32-544:${inh}F" 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host ($out -join "`n")
        Stop-Pw "icacls could not restrict access to $Path"
    }
}

# Initialize-PwSecretsDir creates deploy\secrets with private permissions.
function Initialize-PwSecretsDir {
    if ($script:PwDryRun) {
        Write-PwDryRun "create $($script:SecretsDir)"
    }
    elseif (-not (Test-Path -LiteralPath $script:SecretsDir -PathType Container)) {
        New-Item -ItemType Directory -Path $script:SecretsDir -Force | Out-Null
    }
    Set-PwPrivateAcl $script:SecretsDir -Container
}

# Write-PwSecret NAME VALUE writes deploy\secrets\NAME without a BOM and
# without a trailing newline. It writes a temporary file next to it first
# and then replaces the old file, so a crash never leaves half a secret.
function Write-PwSecret([string]$Name, [string]$Value) {
    $dest = Join-Path $script:SecretsDir $Name
    $Value = $Value.TrimEnd("`r", "`n")
    if ($script:PwDryRun) {
        Write-PwDryRun ("write {0} ({1} bytes)" -f $dest, $Value.Length)
        return
    }
    $tmp = Join-Path $script:SecretsDir (".$Name." + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
    [System.IO.File]::WriteAllBytes($tmp, $script:PwUtf8NoBom.GetBytes($Value))
    if (-not $script:PwOnWindows) {
        # Same reasoning as lib.sh: the containers run as other uids.
        $mode = '0644'
        if ($env:PW_SECRET_MODE) { $mode = $env:PW_SECRET_MODE }
        & chmod $mode $tmp
    }
    if (-not (Test-Path -LiteralPath $dest -PathType Leaf)) {
        [System.IO.File]::Move($tmp, $dest)
        return
    }
    try {
        [System.IO.File]::Replace($tmp, $dest, $null)
    }
    catch {
        # Replace can be refused while another program holds the file open
        # (an editor, a virus scanner). Overwrite in place instead.
        [System.IO.File]::WriteAllBytes($dest, [System.IO.File]::ReadAllBytes($tmp))
        Remove-Item -LiteralPath $tmp -Force
    }
}

# Read-PwSecret NAME returns the content of deploy\secrets\NAME without
# trailing newlines (like "$(cat file)" in bash).
function Read-PwSecret([string]$Name) {
    $f = Join-Path $script:SecretsDir $Name
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {
        Stop-Pw "missing secret file $f (run scripts\setup.ps1 first)"
    }
    $text = $script:PwUtf8NoBom.GetString([System.IO.File]::ReadAllBytes($f))
    return $text.TrimEnd("`r", "`n")
}

# Get-PwSecretFingerprint NAME returns the first 12 hex digits of the
# SHA-256 of the secret file's bytes, exactly what backup.sh records as
# master_key_sha256_12 (`sha256sum | cut -c1-12`). It identifies a key
# without revealing it, and matches between the bash and PowerShell scripts.
function Get-PwSecretFingerprint([string]$Name) {
    $f = Join-Path $script:SecretsDir $Name
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {
        Stop-Pw "missing secret file $f (run scripts\setup.ps1 first)"
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.IO.File]::ReadAllBytes($f)) } finally { $sha.Dispose() }
    $hex = -join ($hash | ForEach-Object { $_.ToString('x2') })
    return $hex.Substring(0, 12)
}

# Backup-PwSecretFiles NAME... copies secret files into
# deploy\secrets\backup\<timestamp>\ (private) and returns that directory.
# Old keys must be kept until every backup made with them is either
# restored-and-rotated or destroyed.
function Backup-PwSecretFiles([string[]]$Names) {
    $dir = Join-Path (Join-Path $script:SecretsDir 'backup') (Get-PwUtcStamp)
    if ($script:PwDryRun) {
        Write-PwDryRun ("back up {0} to {1}" -f ($Names -join ' '), $dir)
        return $dir
    }
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    if (-not $script:PwOnWindows) {
        & chmod 0700 (Join-Path $script:SecretsDir 'backup') $dir
    }
    # On Windows the directory inherits the private ACL of deploy\secrets.
    foreach ($n in $Names) {
        $src = Join-Path $script:SecretsDir $n
        if (Test-Path -LiteralPath $src -PathType Leaf) {
            $dst = Join-Path $dir $n
            Copy-Item -LiteralPath $src -Destination $dst -Force
            if (-not $script:PwOnWindows) { & chmod 0600 $dst }
        }
    }
    return $dir
}

# Restart-PwApp recreates the patchwright container so it re-reads its
# secret files. --force-recreate is needed because compose cannot see that
# a secret's *content* changed; --no-deps leaves Postgres running.
function Restart-PwApp {
    $null = Invoke-PwComposeChange @('up', '-d', '--no-deps', '--force-recreate', 'patchwright')
}

# Wait-PwHealthy waits up to N seconds (default 120) for the app
# container's health status to become "healthy" (or "running" when the
# image defines no healthcheck).
function Wait-PwHealthy([int]$Timeout = 120) {
    if ($script:PwDryRun) {
        Write-PwDryRun 'wait for patchwright to be healthy'
        return
    }
    $waited = 0
    while ($waited -lt $Timeout) {
        $id = Get-PwContainerId 'patchwright'
        if ($id) {
            $state = Invoke-PwQuiet 'docker' @('inspect', '-f', '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}', $id)
            if ($LASTEXITCODE -eq 0 -and $null -ne $state) {
                $s = ([string](@($state)[0])).Trim()
                if ($s -eq 'healthy' -or $s -eq 'running') { return }
            }
        }
        Start-Sleep -Seconds 3
        $waited += 3
    }
    Invoke-PwCompose @('logs', '--tail', '50', 'patchwright') | Out-Host
    Stop-Pw "patchwright did not become healthy within ${Timeout}s (logs above)"
}

# Invoke-PwApp runs a patchwright subcommand in a one-off container of the
# app service (same image, same secrets, same network), like `pw` in
# lib.sh. Returns $true on success, $false on failure.
function Invoke-PwApp([string[]]$Arguments) {
    return Invoke-PwComposeChange (@('run', '--rm', '--no-deps', '-T', 'patchwright') + $Arguments) -AllowFailure
}

# Split-PwLinuxPath splits a container path such as
# /var/lib/patchwright/artifacts into parent and leaf. Split-Path would
# turn the slashes into backslashes on Windows.
function Split-PwLinuxPath([string]$Path) {
    $p = $Path.TrimEnd('/')
    $i = $p.LastIndexOf('/')
    if ($i -le 0) { return @('/', $p.TrimStart('/')) }
    return @($p.Substring(0, $i), $p.Substring($i + 1))
}

# Confirm-PwAction asks a yes/no question; an answer not starting with y cancels.
function Confirm-PwAction([string]$Question) {
    $answer = Read-Host "$Question [y/N]"
    if ($answer -notmatch '^[yY]') { Stop-Pw 'cancelled' }
}

# Resolve-PwPath turns a relative path into an absolute one (relative to
# the current directory), whether or not it exists yet. Docker bind mounts
# need absolute paths.
function Resolve-PwPath([string]$Path) {
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}
