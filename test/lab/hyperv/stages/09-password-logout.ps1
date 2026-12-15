# Stage 'password-logout': a password change ends every login of that user
# (docs/security-review.md finding 6): browser sessions, the session of a real
# (headless) browser and command-line tokens. API keys are not logins and keep
# working. Dot-sourced by Invoke-LabTests.ps1; uses its helpers. Keep it pure
# ASCII.
#
# Only the throw-away user lab-pwchange has its password changed, never the
# lab admin. No password, cookie or token is printed.

Invoke-Stage 'password-logout' 'a password change signs the user out everywhere (API, browser, command line)' {
    . (Join-Path $PSScriptRoot '..\LabBrowser.ps1')
    $port = 9334   # this stage's browser; 9333 is the screenshots'
    $user = 'lab-pwchange'
    $old = 'Lab-' + [Guid]::NewGuid().ToString('N').Substring(0, 20) + '!a1'
    $new = 'Lab-' + [Guid]::NewGuid().ToString('N').Substring(0, 20) + '!b2'
    $base = $BaseUrl.TrimEnd('/')
    # Test-Step blocks cannot assign to our variables.
    $st = @{ id = 0; cookies = @{}; access = ''; refresh = ''; key = ''; browser = $null }

    # The status code alone: a body can hold tokens, and must not reach a log.
    function Get-PwdStatus([string]$method, [string]$path, [string]$cookie = '', [string]$bearer = '', [hashtable]$body) {
        $web = New-Object Microsoft.PowerShell.Commands.WebRequestSession
        if ($cookie) { $web.Cookies.Add([Uri]$base, (New-Object System.Net.Cookie('pw_session', $cookie))) }
        $p = @{ Uri = "$base/api/v1$path"; Method = $method; WebSession = $web; UseBasicParsing = $true; TimeoutSec = 30; Headers = @{} }
        if ($bearer) { $p.Headers['Authorization'] = "Bearer $bearer" }
        if ($method -ne 'GET') { $p.Headers['X-Requested-With'] = 'patchwright' }
        if ($body) { $p.Body = (ConvertTo-Json $body -Compress); $p.ContentType = 'application/json' }
        try { [int](Invoke-WebRequest @p -ErrorAction Stop).StatusCode }
        catch {
            if (-not ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response)) { throw "$method $path`: $($_.Exception.Message)" }
            [int]$_.Exception.Response.StatusCode
        }
    }
    function Get-PwdCookie($session) {
        "$(($session.Web.Cookies.GetCookies([Uri]$base) | Where-Object { $_.Name -eq 'pw_session' } | Select-Object -First 1).Value)"
    }
    # Every login and the key answer 200.
    function Assert-PwdAllWork([string]$when) {
        foreach ($k in @($st.cookies.Keys)) { $c = Get-PwdStatus GET /auth/me -cookie $st.cookies[$k]; Assert-True ($c -eq 200) "$when`: $k answers $c" }
        $c = Get-PwdStatus GET /auth/me -bearer $st.access
        Assert-True ($c -eq 200) "$when`: the command-line token answers $c"
    }
    function Remove-PwdObjects {
        foreach ($u in (Get-PwItems /users) | Where-Object { $_.username -eq $user }) { $null = Invoke-PwApi DELETE "/users/$($u.id)" }
        Remove-LabLeftovers /service-accounts 'lab-pwchange*'
    }

    Remove-PwdObjects
    try {
        if (-not (Test-Step "a throw-away user $user with two API sessions, a command-line login and, apart from it, an API key" {
            $st.id = (Invoke-PwApi POST /users @{ username = $user; display_name = 'Lab password change'; email = "$user@pwlab.test"; password = $old; roles = @('viewer') }).id
            $a = Connect-Patchwright -BaseUrl $base -Username $user -Password $old -NotDefault
            $st.cookies['API session 1'] = Get-PwdCookie $a
            $st.cookies['API session 2'] = Get-PwdCookie (Connect-Patchwright -BaseUrl $base -Username $user -Password $old -NotDefault)
            # The command-line login as pwctl does it: ask for a code, approve it
            # signed in as the user, collect the tokens.
            $anon = [pscustomobject]@{ BaseUrl = $base; Web = (New-Object Microsoft.PowerShell.Commands.WebRequestSession) }
            $code = Invoke-PwApi POST /auth/device/code @{ client_name = 'lab password-logout' } -Session $anon
            $null = Invoke-PwApi POST /auth/device/approve @{ user_code = $code.user_code; approve = $true } -Session $a
            $t = Invoke-PwApi POST /auth/device/token @{ device_code = $code.device_code } -Session $anon
            $st.access = $t.access_token
            $st.refresh = $t.refresh_token
            $sa = Invoke-PwApi POST /service-accounts @{ name = 'lab-pwchange-key'; description = 'lab password-logout'; roles = @('viewer') }
            $st.key = (Invoke-PwApi POST "/service-accounts/$($sa.id)/keys" @{ name = 'lab'; scopes = @('servers:read'); expiry_days = 1 }).key
            Assert-True ($st.cookies['API session 1'] -and $st.cookies['API session 2'] -and $st.access -and $st.refresh -and $st.key) 'a login or the key is missing'
            $true
        })) { return }

        if (-not (Get-LabEdgePath)) { Add-Result SKIP 'password change in the browser' 'Microsoft Edge is not here' }
        elseif (-not (Test-Step "browser: $user signs in on the sign-in page and uses the app" {
            $st.browser = Start-LabBrowser $port
            Connect-LabPage $st.browser $base $user $old
            $c = Get-LabPageSessionCookie $st.browser $base
            Assert-True $c 'the browser holds no session cookie'
            $st.cookies['the browser session'] = $c
            Invoke-LabPage $st.browser "document.querySelector('a[href=`"/jobs`"]').click()" | Out-Null
            Start-Sleep -Seconds 3
            Assert-True ((Invoke-LabPage $st.browser 'location.pathname') -eq '/jobs') 'the jobs page sent the user away although signed in'
            $true
        })) { return }

        if (-not (Test-Step 'before the change every login answers, and so does the API key' {
            Assert-PwdAllWork 'before'
            $c = Get-PwdStatus GET /servers -bearer $st.key
            Assert-True ($c -eq 200) "the API key answers $c"
            "$($st.cookies.Count) sessions, 1 command-line login, 1 API key"
        })) { return }
        $null = Test-Step 'control: another change to the user, and a refused password, sign nobody out' {
            $null = Invoke-PwApi PATCH "/users/$($st.id)" @{ display_name = 'Lab password change 2' }
            $null = Invoke-PwApi PATCH "/users/$($st.id)" @{ password = 'too-short' } -ExpectStatus 400
            Assert-PwdAllWork 'after them'
            $true
        }

        if (-not (Test-Step 'the administrator changes the password' { $null = Invoke-PwApi PATCH "/users/$($st.id)" @{ password = $new }; $true })) { return }

        if ($st.browser) {
            $null = Test-Step 'browser: the next click in the app lands on the sign-in page' {
                Assert-True ((Invoke-LabPage $st.browser "(() => { const a = document.querySelector('a[href=`"/deployments`"]'); if (a) a.click(); return !!a || location.pathname === '/login'; })()")) 'no Deployments link and not on the sign-in page'
                Wait-LabPage $st.browser "location.pathname === '/login' && !!document.querySelector('input[type=password]')" 'the sign-in page'
                $true
            }
            $null = Test-Step 'browser: a reload of a page does too, and the API answers the browser 401' {
                Open-LabPage $st.browser "$base/servers"
                Wait-LabPage $st.browser "location.pathname === '/login' && !!document.querySelector('input[type=password]')" 'the sign-in page'
                $c = Invoke-LabPage $st.browser "fetch('/api/v1/auth/me').then(r => r.status)"
                Assert-True ($c -eq 401) "GET /auth/me answers $c"
                $true
            }
        }
        $null = Test-Step "every old session cookie is refused (401), the browser's included, for reads and writes" {
            foreach ($k in @($st.cookies.Keys)) {
                $c = Get-PwdStatus GET /auth/me -cookie $st.cookies[$k]
                Assert-True ($c -eq 401) "$k still answers $c"
                $c = Get-PwdStatus POST /auth/logout -cookie $st.cookies[$k]
                Assert-True ($c -eq 401) "$k`: POST /auth/logout answers $c"
            }
            ($st.cookies.Keys | Sort-Object) -join ', '
        }
        $null = Test-Step 'the command-line login is over: access and refresh token refused' {
            $c = Get-PwdStatus GET /auth/me -bearer $st.access
            Assert-True ($c -eq 401) "the access token answers $c"
            $c = Get-PwdStatus POST /auth/token/refresh -body @{ refresh_token = $st.refresh }
            Assert-True ($c -eq 401) "the refresh token answers $c"
            $true
        }
        $null = Test-Step "the API key and the administrator's own session still work" {
            $c = Get-PwdStatus GET /servers -bearer $st.key
            Assert-True ($c -eq 200) "the API key answers $c"
            $null = Invoke-PwApi GET /auth/me
            $true
        }
        $null = Test-Step 'the old password is refused, the new one signs in' {
            $c = Get-PwdStatus POST /auth/login -body @{ username = $user; password = $old }
            Assert-True ($c -eq 401) "the old password answers $c"
            $null = Connect-Patchwright -BaseUrl $base -Username $user -Password $new -NotDefault
            if ($st.browser) { Connect-LabPage $st.browser $base $user $new }
            $true
        }
    } finally {
        Stop-LabBrowser $st.browser
        $null = Test-Step 'password-logout cleanup (user, service account)' { Remove-PwdObjects; $true }
    }
}
