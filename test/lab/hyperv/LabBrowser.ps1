# LabBrowser.ps1 - a real browser session for the stages that need one: the
# Microsoft Edge that ships with Windows, headless, driven through its
# DevTools protocol (CDP), as Capture-LabScreenshots.ps1 does. Dot-sourced
# inside a stage. Keep it pure ASCII.
#
# Each caller gives its own debugging port, different from the screenshot
# default (9333), so a stage and a screenshot run can go side by side.
# Passwords travel only in the script sent to the page; nothing here prints
# that script.

function Get-LabEdgePath {
    @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
}

# Starts a browser with an empty profile. Stop it with Stop-LabBrowser.
function Start-LabBrowser([int]$Port) {
    $edge = Get-LabEdgePath
    if (-not $edge) { throw 'Microsoft Edge not found' }
    try { $null = Invoke-RestMethod "http://127.0.0.1:$Port/json/version" -TimeoutSec 2; $busy = $true } catch { $busy = $false }
    if ($busy) { throw "something already listens on debugging port $Port (a browser a killed run left?)" }
    $b = @{ Profile = (Join-Path $env:TEMP ('pw-edge-' + [guid]::NewGuid().ToString('N'))); Process = $null; Socket = $null; Id = 0 }
    $b.Process = Start-Process -FilePath $edge -PassThru -WindowStyle Hidden -ArgumentList @(
        '--headless=new', '--disable-gpu', '--ignore-certificate-errors', "--remote-debugging-port=$Port", "--user-data-dir=$($b.Profile)",
        '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--window-size=1600,1000', 'about:blank')
    try {
        $target = $null
        for ($i = 0; $i -lt 40 -and -not $target; $i++) {
            Start-Sleep -Milliseconds 500
            # 5.1 returns a JSON array as ONE object: unroll it before filtering.
            try { $target = (Invoke-RestMethod "http://127.0.0.1:$Port/json" -TimeoutSec 2) | ForEach-Object { $_ } | Where-Object { $_.type -eq 'page' } | Select-Object -First 1 } catch { }
        }
        if (-not $target) { throw 'headless Edge did not open its DevTools port' }
        $b.Socket = New-Object System.Net.WebSockets.ClientWebSocket
        $b.Socket.Options.KeepAliveInterval = [TimeSpan]::FromSeconds(20)
        $b.Socket.ConnectAsync([Uri]$target.webSocketDebuggerUrl, [Threading.CancellationToken]::None).Wait()
    } catch {
        Stop-LabBrowser $b
        throw
    }
    $b
}

function Stop-LabBrowser($b) {
    if (-not $b) { return }
    if ($b.Socket) { try { $b.Socket.Dispose() } catch { } }
    if ($b.Process -and -not $b.Process.HasExited) { Stop-Process -Id $b.Process.Id -Force -ErrorAction SilentlyContinue }
    # Only the processes of this throw-away profile.
    Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*$($b.Profile)*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    Remove-Item $b.Profile -Recurse -Force -ErrorAction SilentlyContinue
}

function Send-LabCdp($b, [string]$method, [hashtable]$params = @{}) {
    $b.Id++
    $id = $b.Id
    $bytes = [Text.Encoding]::UTF8.GetBytes((@{ id = $id; method = $method; params = $params } | ConvertTo-Json -Depth 10 -Compress))
    $b.Socket.SendAsync((New-Object ArraySegment[byte] (, $bytes)), 'Text', $true, [Threading.CancellationToken]::None).Wait()
    $buf = New-Object byte[] 1048576
    while ($true) {
        $ms = New-Object IO.MemoryStream
        do {
            $receive = $b.Socket.ReceiveAsync((New-Object ArraySegment[byte] (, $buf)), [Threading.CancellationToken]::None)
            if (-not $receive.Wait(60000)) { throw "CDP $method`: no answer from Edge in 60 seconds" }
            $r = $receive.Result
            $ms.Write($buf, 0, $r.Count)
        } while (-not $r.EndOfMessage)
        $msg = [Text.Encoding]::UTF8.GetString($ms.ToArray()) | ConvertFrom-Json
        if ($msg.PSObject.Properties['id'] -and $msg.id -eq $id) {
            if ($msg.PSObject.Properties['error']) { throw "CDP $method`: $($msg.error.message)" }
            return $msg.result
        }
    }
}

# The value of a JavaScript expression in the page (a promise is awaited).
function Invoke-LabPage($b, [string]$js) {
    $r = Send-LabCdp $b 'Runtime.evaluate' @{ expression = $js; awaitPromise = $true; returnByValue = $true }
    if ($r.PSObject.Properties['exceptionDetails']) { throw "script in the page failed: $($r.exceptionDetails.text)" }
    if ($r.result.PSObject.Properties['value']) { $r.result.value }
}

# Waits until the expression is true. While a page is being replaced an
# evaluation can fail: that only means "not yet".
function Wait-LabPage($b, [string]$js, [string]$what, [int]$timeoutSec = 30) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    do {
        try { if (Invoke-LabPage $b $js) { return } } catch { }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    $at = try { Invoke-LabPage $b 'location.pathname' } catch { '?' }
    throw "the page never showed: $what (at $at)"
}

function Open-LabPage($b, [string]$url) {
    $null = Send-LabCdp $b 'Page.navigate' @{ url = $url }
    Start-Sleep -Seconds 1
    Wait-LabPage $b "document.readyState === 'complete'" "$url loaded"
}

# Signs in through the sign-in page, as a person does.
function Connect-LabPage($b, [string]$baseUrl, [string]$user, [string]$password) {
    Open-LabPage $b "$($baseUrl.TrimEnd('/'))/login"
    Wait-LabPage $b "!!document.querySelector('input[type=password]')" 'the sign-in form'
    $u = ConvertTo-Json -InputObject $user -Compress
    $p = ConvertTo-Json -InputObject $password -Compress
    # React only sees a value set through the element's own setter.
    $null = Invoke-LabPage $b @"
(() => {
  const set = (el, v) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); };
  set(document.querySelector('input[autocomplete=username]'), $u);
  set(document.querySelector('input[type=password]'), $p);
  document.querySelector('form').requestSubmit();
  return true;
})()
"@
    Wait-LabPage $b "location.pathname === '/servers'" "signed in as $user"
}

# The session cookie the browser holds, to be replayed outside it. '' = none.
function Get-LabPageSessionCookie($b, [string]$baseUrl) {
    $r = Send-LabCdp $b 'Network.getCookies' @{ urls = @($baseUrl) }
    $c = @($r.cookies | Where-Object { $_.name -eq 'pw_session' }) | Select-Object -First 1
    if ($c) { $c.value } else { '' }
}
