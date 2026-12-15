# Stage 'group-admin': what an admin of one group may and may not change on a
# server in that group (docs/security-review.md finding 1): where Patchwright
# connects, how, and with which credential need the global admin role. Checked
# through the API and in a real browser session. Dot-sourced by
# Invoke-LabTests.ps1; uses its helpers. Keep it pure ASCII.
#
# It works on a server record of its own (lab-ga-web, pointing at pw-ubuntu),
# so the records other stages use are never edited.

Invoke-Stage 'group-admin' 'a group admin cannot redirect a server or change its credential, and keeps the rest' {
    . (Join-Path $PSScriptRoot '..\LabBrowser.ps1')
    $port = 9335   # this stage's browser; 9333 is the screenshots', 9334 password-logout's
    $st = @{ cred = $null; other = $null; mine = $null; hidden = $null; group = $null; ga = $null; browser = $null }   # Test-Step blocks cannot assign to our variables
    $pass = 'Lab-' + [Guid]::NewGuid().ToString('N').Substring(0, 20) + '!a1'

    # What decides where a credential goes, as one string.
    function Get-GaConnection($s) {
        "address=$($s.address) port=$($s.port) transports=$($s.transports -join ',') credential=$($s.credential_id) winrm_https=$($s.winrm_https) winrm_insecure=$($s.winrm_insecure)"
    }
    # 403 with the given words. An error body, never a job or a server.
    function Assert-GaForbidden([string]$method, [string]$path, $body, [string]$say) {
        $r = Invoke-PwApi $method $path $body -ExpectStatus 403 -Session $st.ga
        Assert-True ($r.error.code -eq 'forbidden' -and $r.error.message -match $say) "403, but: $($r.error.code): $($r.error.message)"
    }
    function Remove-GaObjects {
        foreach ($u in (Get-PwItems /users) | Where-Object { $_.username -eq 'lab-ga-admin' }) { $null = Invoke-PwApi DELETE "/users/$($u.id)" }
        Remove-LabLeftovers /groups 'lab-ga'
        foreach ($s in (Get-PwServer) | Where-Object { $_.name -like 'lab-ga-*' }) { try { Remove-PwServer -Id $s.id } catch { Write-Warning "server $($s.name): $($_.Exception.Message)" } }
        Remove-LabLeftovers /credentials 'lab-ga-other'
    }

    Remove-GaObjects
    Reset-LabVM @('pw-ubuntu')
    try {
        if (-not (Test-Step 'a group, its admin, a server in it and one outside it' {
            $st.cred = New-PwCredential -Name lab-ssh-key -Kind ssh_key -Username pwremote -PrivateKeyFile $KeyPath -Sudo
            $st.other = New-PwCredential -Name lab-ga-other -Kind ssh_password -Username nobody -Password ([Guid]::NewGuid().ToString('N'))
            $st.mine = New-PwServer -Name lab-ga-web -Address $Ip['pw-ubuntu'] -Transports @('ssh') -CredentialId $st.cred.id -Tags @('lab')
            $st.hidden = New-PwServer -Name lab-ga-hidden -Address '192.0.2.10' -Transports @('ssh') -Tags @('lab')
            $st.group = Invoke-PwApi POST /groups @{ name = 'lab-ga'; description = 'lab group admin test'; server_ids = @($st.mine.id) }
            $null = Invoke-PwApi POST /users @{ username = 'lab-ga-admin'; display_name = 'Lab group admin'; email = 'lab-ga-admin@pwlab.test'; password = $pass; roles = @()
                group_roles = @(@{ role = 'admin'; group_id = $st.group.id }) }
            $st.ga = Connect-Patchwright -BaseUrl $BaseUrl -Username lab-ga-admin -Password $pass -NotDefault
            $true
        })) { return }
        $sid = $st.mine.id

        $null = Test-Step 'control: the global admin can change the address' {
            $null = Set-PwServer $sid @{ address = '192.0.2.11' }
            Assert-True ((Get-PwServer -Id $sid).address -eq '192.0.2.11') 'not changed'
            $null = Set-PwServer $sid @{ address = $Ip['pw-ubuntu'] }
            $true
        }

        $cases = @(
            @{ What = 'the address'; Body = @{ address = '192.0.2.66' } },
            @{ What = 'the port'; Body = @{ port = 2222 } },
            @{ What = 'the transport'; Body = @{ transports = @('winrm') } },
            @{ What = 'an added transport'; Body = @{ transports = @('ssh', 'agent') } },
            @{ What = 'the credential'; Body = @{ credential_id = $st.other.id } },
            @{ What = 'the credential (removed)'; Body = @{ credential_id = $null } },
            @{ What = 'WinRM over HTTPS'; Body = @{ winrm_https = $false } },
            @{ What = 'the certificate check'; Body = @{ winrm_insecure = $true } },
            @{ What = 'the address along with an allowed field'; Body = @{ address = '192.0.2.66'; name = 'lab-ga-renamed' } },
            @{ What = 'the address along with a host key pin'; Body = @{ address = '192.0.2.66'; host_key_fingerprint = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' } })
        foreach ($c in $cases) {
            $null = Test-Step "group admin gets 403 editing $($c.What), and nothing changes" {
                $before = Get-PwServer -Id $sid
                Assert-GaForbidden PATCH "/servers/$sid" $c.Body 'global admin'
                $after = Get-PwServer -Id $sid
                Assert-True ((Get-GaConnection $after) -eq (Get-GaConnection $before)) "changed: $(Get-GaConnection $after)"
                Assert-True ($after.name -eq $before.name -and "$($after.host_key_fingerprint)" -eq "$($before.host_key_fingerprint)") "name $($after.name), host key $($after.host_key_fingerprint)"
                $true
            }
        }

        $null = Test-Step 'group admin may rename and tag the server' {
            $null = Set-PwServer $sid @{ name = 'lab-ga-web2'; tags = @('lab', 'ga-was-here') } -Session $st.ga
            $s = Get-PwServer -Id $sid
            Assert-True ($s.name -eq 'lab-ga-web2' -and $s.tags -contains 'ga-was-here') "name $($s.name), tags $($s.tags -join ',')"
            $null = Set-PwServer $sid @{ name = 'lab-ga-web'; tags = @('lab') } -Session $st.ga
            $true
        }
        $null = Test-Step 'group admin may save the whole form with the connection fields unchanged' {
            $s = Get-PwServer -Id $sid
            $null = Set-PwServer $sid @{ name = $s.name; address = $s.address; port = $s.port; transports = @($s.transports); credential_id = $s.credential_id
                winrm_https = $s.winrm_https; winrm_insecure = $s.winrm_insecure; tags = @($s.tags) } -Session $st.ga
            $true
        }
        $null = Test-Step 'group admin may scan the server' {
            $j = Start-PwScan $sid -Session $st.ga
            $j = Wait-PwJob -Id $j.id -TimeoutSec 900 -Session $st.ga
            "job $($j.id)"
        }
        $null = Test-Step 'group admin may reset and pin the SSH host key' {
            $pin = (Get-PwServer -Id $sid).host_key_fingerprint
            Assert-True ($pin -like 'SHA256:*') 'the scan pinned no host key'
            $null = Invoke-PwApi DELETE "/servers/$sid/host-key" -Session $st.ga
            Assert-True (-not (Get-PwServer -Id $sid).host_key_fingerprint) 'the pin is still there'
            $null = Set-PwServer $sid @{ host_key_fingerprint = $pin } -Session $st.ga
            Assert-True ((Get-PwServer -Id $sid).host_key_fingerprint -eq $pin) 'the pin was not set'
            $true
        }
        $null = Test-Step 'group admin: 404 outside the group, 403 on credentials and on adding servers' {
            $null = Invoke-PwApi PATCH "/servers/$($st.hidden.id)" @{ name = 'lab-ga-mine-now' } -ExpectStatus 404 -Session $st.ga
            $null = Invoke-PwApi GET /credentials -ExpectStatus 403 -Session $st.ga
            $null = Invoke-PwApi POST /servers @{ name = 'lab-ga-new'; address = '192.0.2.12'; transports = @('ssh') } -ExpectStatus 403 -Session $st.ga
            $true
        }
        $null = Test-Step 'group admin cannot deploy an agent from a download URL of their own' {
            $r = Invoke-PwApi POST "/servers/$sid/deploy-agent" @{ download_url = 'https://192.0.2.66' } -ExpectStatus 202, 403 -Session $st.ga
            if ($r.PSObject.Properties['id']) {
                try { $null = Invoke-PwApi POST "/jobs/$($r.id)/cancel" } catch { }
                throw "accepted: job $($r.id) would install a program from that URL as root"
            }
            Assert-True ($r.error.message -match 'global admin') $r.error.message
            $true
        }

        # ---- the same person in a real browser
        if (-not (Get-LabEdgePath)) { Add-Result SKIP 'group admin in the browser' 'Microsoft Edge is not here'; return }
        try {
            if (-not (Test-Step 'browser: the group admin signs in' { $st.browser = Start-LabBrowser $port; Connect-LabPage $st.browser $BaseUrl 'lab-ga-admin' $pass; $true })) { return }
            $browser = $st.browser
            $null = Test-Step 'browser: the server page offers no way to edit the connection' {
                Open-LabPage $browser "$($BaseUrl.TrimEnd('/'))/servers/$sid"
                Wait-LabPage $browser "document.querySelector('main').innerText.includes('lab-ga-web')" 'the server page'
                Assert-True (-not (Invoke-LabPage $browser "!!document.querySelector('a[href=`"/servers/$sid/edit`"]')")) 'there is an Edit link'
                Open-LabPage $browser "$($BaseUrl.TrimEnd('/'))/servers/$sid/edit"
                Wait-LabPage $browser "document.querySelector('main').innerText.includes('Only admins can add or edit servers')" 'the refusal on the edit page'
                Assert-True (-not (Invoke-LabPage $browser "!!document.querySelector('main input, main select')")) 'the edit page has form fields'
                'the edit page says only admins can edit servers'
            }
            $null = Test-Step 'browser: a change of address from the signed-in page gets 403 with the reason' {
                $got = Invoke-LabPage $browser "fetch('/api/v1/servers/$sid', { method: 'PATCH', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'patchwright' }, body: JSON.stringify({ address: '192.0.2.66' }) }).then(async r => r.status + ' ' + await r.text())"
                Assert-True ($got -match '^403 ' -and $got -match 'global admin') "got: $got"
                Assert-True ((Get-PwServer -Id $sid).address -eq $Ip['pw-ubuntu']) 'the address changed'
                $true
            }
        } finally {
            Stop-LabBrowser $st.browser
        }
    } finally {
        $null = Test-Step 'group-admin cleanup (user, group, servers, credential)' { Remove-GaObjects; Update-ServerMap; Update-CredMap; $true }
    }
}
