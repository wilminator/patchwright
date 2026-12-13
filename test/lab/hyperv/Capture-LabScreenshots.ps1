<#
.SYNOPSIS
  Screenshots of the Patchwright web UI, logged in, without Node or
  Playwright: drives the Microsoft Edge that ships with Windows, headless,
  through its DevTools protocol (CDP) from Windows PowerShell 5.1.
.DESCRIPTION
  Logs in through the API (Connect-Patchwright, password from the secrets
  file), hands the session cookie to a throw-away headless Edge profile,
  then for each shot opens the page, waits, optionally runs a bit of
  JavaScript (to click something), and saves a PNG at 2x scale.

  -Shots is a list of hashtables:
    @{ Name = 'deps-servers'; Path = '/dependencies?view=servers'; Wait = 4; Js = '' }
  Without -Shots it takes the main pages (servers, agents, jobs, reports,
  deployments, dependencies).

  Invoke-LabTests.ps1 calls this during the deployments stage; it can also
  be run by hand against any Patchwright.
.EXAMPLE
  .\Capture-LabScreenshots.ps1 -OutDir C:\PatchwrightLab\screenshots\manual
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = 'https://localhost:18444',
    [string]$AdminPasswordFile = '',   # default: deploy\secrets\patchwright_admin_password in this checkout
    [string]$OutDir = (Join-Path 'C:\PatchwrightLab\screenshots' (Get-Date -Format 'yyyyMMdd-HHmmss')),
    [hashtable[]]$Shots,
    [int]$Width = 1600,
    [int]$Height = 1000,
    [double]$Scale = 2,
    [int]$Port = 9333
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended
# ($PSScriptRoot is empty in parameter defaults under Windows PowerShell -File.)
if (-not $AdminPasswordFile) { $AdminPasswordFile = Join-Path $PSScriptRoot '..\..\..\deploy\secrets\patchwright_admin_password' }
# No -Force: reloading the module would drop the caller's Patchwright session
# (Invoke-LabTests.ps1 takes screenshots in the middle of a stage).
if (-not (Get-Command Connect-Patchwright -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'PatchwrightLab.psm1') }

if (-not $Shots) {
    $Shots = @(
        @{ Name = 'servers'; Path = '/servers' },
        @{ Name = 'agents'; Path = '/agents' },
        @{ Name = 'jobs'; Path = '/jobs' },
        @{ Name = 'deployments'; Path = '/deployments' },
        @{ Name = 'dependencies-servers'; Path = '/dependencies?view=servers' },
        @{ Name = 'dependencies-groups'; Path = '/dependencies?view=groups' },
        @{ Name = 'reports'; Path = '/reports' }
    )
}

$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { throw 'Microsoft Edge not found.' }

function Mark([string]$n) { try { Add-Content C:\PatchwrightLab\screenshot-timing.txt "$(Get-Date -Format HH:mm:ss.f) $n" } catch { } }
Mark 'start'
$session = Connect-Patchwright -BaseUrl $BaseUrl -PasswordFile $AdminPasswordFile -NotDefault
$cookie = $session.Web.Cookies.GetCookies($session.BaseUrl) | Where-Object { $_.Name -eq 'pw_session' } | Select-Object -First 1
if (-not $cookie) { throw 'login gave no pw_session cookie' }
$uri = [Uri]$session.BaseUrl

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Mark 'logged in'
$profileDir = Join-Path $env:TEMP ('pw-edge-' + [guid]::NewGuid().ToString('N'))
$proc = Start-Process -FilePath $edge -PassThru -WindowStyle Hidden -ArgumentList @(
    '--headless=new', '--disable-gpu', '--ignore-certificate-errors', "--remote-debugging-port=$Port", "--user-data-dir=$profileDir",
    '--no-first-run', '--no-default-browser-check', '--disable-extensions', "--window-size=$Width,$Height", 'about:blank')

$ws = $null
try {
    $target = $null
    for ($i = 0; $i -lt 40 -and -not $target; $i++) {
        Start-Sleep -Milliseconds 500
        # 5.1 returns a JSON array as ONE object: unroll it before filtering.
        try { $target = (Invoke-RestMethod "http://127.0.0.1:$Port/json" -TimeoutSec 2) | ForEach-Object { $_ } | Where-Object { $_.type -eq 'page' } | Select-Object -First 1 } catch { }
    }
    if (-not $target) { throw 'headless Edge did not open its DevTools port' }

    Mark 'edge up'
    $ws = New-Object System.Net.WebSockets.ClientWebSocket
    $ws.Options.KeepAliveInterval = [TimeSpan]::FromSeconds(20)
    $ws.ConnectAsync([Uri]$target.webSocketDebuggerUrl, [Threading.CancellationToken]::None).Wait()
    $script:cdpId = 0

    function Send-Cdp([string]$method, [hashtable]$params = @{}) {
        $script:cdpId++
        $id = $script:cdpId
        $json = @{ id = $id; method = $method; params = $params } | ConvertTo-Json -Depth 10 -Compress
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $ws.SendAsync((New-Object ArraySegment[byte] (, $bytes)), 'Text', $true, [Threading.CancellationToken]::None).Wait()
        $buf = New-Object byte[] 1048576
        while ($true) {
            $ms = New-Object IO.MemoryStream
            do {
                # Headless Edge can stop answering (a screenshot of a busy page); an
                # unbounded wait here once stopped a whole test run.
                $receive = $ws.ReceiveAsync((New-Object ArraySegment[byte] (, $buf)), [Threading.CancellationToken]::None)
                if (-not $receive.Wait(180000)) { throw "CDP $method`: no answer from Edge in 180 seconds" }
                $r = $receive.Result
                $ms.Write($buf, 0, $r.Count)
            } while (-not $r.EndOfMessage)
            $msg = [Text.Encoding]::UTF8.GetString($ms.ToArray()) | ConvertFrom-Json
            if ($msg.id -eq $id) {
                if ($msg.error) { throw "CDP $method`: $($msg.error.message)" }
                return $msg.result
            }
        }
    }

    $null = Send-Cdp 'Network.enable'
    $null = Send-Cdp 'Network.setCookie' @{ name = 'pw_session'; value = $cookie.Value; domain = $uri.Host; path = '/'; httpOnly = $true; secure = ($uri.Scheme -eq 'https') }
    $null = Send-Cdp 'Emulation.setDeviceMetricsOverride' @{ width = $Width; height = $Height; deviceScaleFactor = $Scale; mobile = $false }

    foreach ($s in $Shots) {
        $file = Join-Path $OutDir ($s.Name + '.png')
        try {
            $null = Send-Cdp 'Page.navigate' @{ url = $session.BaseUrl + $s.Path }
            $wait = if ($s.Wait) { [int]$s.Wait } else { 4 }
            Start-Sleep -Seconds $wait
            if ($s.Js) {
                $null = Send-Cdp 'Runtime.evaluate' @{ expression = $s.Js; awaitPromise = $true }
                Start-Sleep -Seconds 2
            }
            Mark 'loaded'
            $png = Send-Cdp 'Page.captureScreenshot' @{ format = 'png' }
            [IO.File]::WriteAllBytes($file, [Convert]::FromBase64String($png.data))
            Mark 'shot'
            Write-Host "  shot $file"
        } catch {
            Write-Warning "screenshot $($s.Name): $($_.Exception.Message)"
        }
    }
} finally {
    if ($ws) { try { $ws.Dispose() } catch { } }
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
    Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*$profileDir*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    Mark 'edge stopped'
    Remove-Item $profileDir -Recurse -Force -ErrorAction SilentlyContinue
    Mark 'done'
}
$OutDir
