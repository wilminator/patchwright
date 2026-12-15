# Stage 'script-settings': typed script settings, Test on host and Pick from
# host (docs/builtin-scripts.md; decisions 132 and 133) on real hosts, through
# the API: pw-win2025 over WinRM and SSH (PowerShell), pw-ubuntu over SSH (sh).
# Dot-sourced by Invoke-LabTests.ps1; uses its helpers. Keep it pure ASCII:
# every non-ASCII test value is built from character codes.
#
# What it proves:
#   - every setting type (services, ports, number, text, bool) arrives in the
#     script exactly. The script prints what it got as base64 of UTF-8, so no
#     console code page can hide a change.
#   - hostile values never run. Each tries to create a file in a "canary"
#     directory on the host, which is then looked at without Patchwright. A
#     control script shows the run account can write there.
#   - values the types refuse are refused (HTTP 400).
#   - Pick from host lists what the host really runs, and what was picked
#     passes the built-in validation in Test on host.
#   - the lab's passwords appear in no output, audit entry or server log.
# There is no "secret" setting type: values are shown in job output, the API
# and the audit log, so nothing here tests hiding a setting.

Invoke-Stage 'script-settings' 'typed script settings, Test on host and Pick from host on real Windows and Linux' {
    $win = 'pw-win2025'
    $lin = 'pw-ubuntu'
    $winCanary = 'C:\pwset-canary'
    $linCanary = '/tmp/pwset-canary'
    $st = @{ texts = (New-Object System.Collections.ArrayList); win = $null; lin = $null; control = $null; hs = $null }   # Test-Step blocks cannot assign to our variables

    # ---- the API
    function New-SetScript([string]$name, [string]$family, [string]$role, [string[]]$lines) {
        $shell = if ($family -eq 'windows') { 'powershell' } else { 'posix' }
        Invoke-PwApi POST /validation-scripts @{ name = $name; os_family = $family; shell = $shell; role = $role; timeout_sec = 180; script = (($lines -join "`n") + "`n") }
    }
    function Invoke-SetTest([long]$scriptId, [long]$serverId, [hashtable]$params) {
        $r = Invoke-PwApi POST "/validation-scripts/$scriptId/test" @{ server_id = $serverId; params = $params }
        [void]$st.texts.Add("$($r.output)")
        if ($r.PSObject.Properties['error']) { [void]$st.texts.Add("$($r.error)") }
        $r
    }
    # "pwv <name> <type> <count> <base64,...>" lines of a test run, by name.
    function Get-SetSeen($r) {
        $why = if ($r.PSObject.Properties['error']) { $r.error } else { '' }
        Assert-True ($r.ran -and $r.passed) "ran=$($r.ran) passed=$($r.passed) $why $($r.output)"
        $seen = @{}
        foreach ($line in ("$($r.output)" -split "`n")) {
            if ($line.Trim() -notmatch '^pwv (\S+) (\S+) (\d+) ?(\S*)$') { continue }
            $n = $Matches[1]; $type = $Matches[2]; $count = [int]$Matches[3]; $data = $Matches[4]
            $values = @()
            if ($count) { $values = @($data.Split(',') | ForEach-Object { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) }) }
            $seen[$n] = [pscustomobject]@{ Type = $type; Values = $values }
        }
        $seen
    }
    function Get-SetCodes([string]$s) { (@($s.ToCharArray() | Select-Object -First 80 | ForEach-Object { '{0:x4}' -f [int]$_ }) -join ' ') }
    function Assert-Seen($seen, [string]$name, [string]$type, [string[]]$want) {
        Assert-True $seen.ContainsKey($name) "the script printed nothing for $name"
        $got = $seen[$name]
        Assert-True ($got.Type -eq $type) "$name is a $($got.Type), not a $type"
        $have = @($got.Values)
        Assert-True ($have.Count -eq @($want).Count) "$name has $($have.Count) items, not $(@($want).Count)"
        for ($i = 0; $i -lt $have.Count; $i++) {
            Assert-True ($have[$i] -ceq $want[$i]) "$name item $i arrived changed: length $($have[$i].Length) [$(Get-SetCodes $have[$i])], sent length $($want[$i].Length) [$(Get-SetCodes $want[$i])]"
        }
    }

    # ---- the hosts, looked at without Patchwright
    function Reset-SetCanary {
        $null = Invoke-Direct $win { param($d) Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d | Out-Null; & icacls.exe $d /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null } @($winCanary)
        $r = Invoke-LabSsh $Ip[$lin] 'labadmin' "rm -rf $linCanary && mkdir -m 777 $linCanary"
        Assert-True ($r.Code -eq 0) "canary on $lin`: $($r.Text)"
    }
    function Get-SetCanary([string]$vm) {
        if (Test-IsLinuxVM $vm) {
            $r = Invoke-LabSsh $Ip[$vm] 'labadmin' "test -d $linCanary && ls -A $linCanary"
            Assert-True ($r.Code -eq 0) "cannot list the canary on $vm`: $($r.Text)"
            return @($r.Text -split "`n" | Where-Object { $_.Trim() })
        }
        @(Invoke-Direct $vm { param($d) Get-ChildItem -Force -LiteralPath $d -ErrorAction Stop | ForEach-Object { $_.Name } } @($winCanary))
    }
    function Test-SetCanaryEmpty([string]$vm, [string]$when) {
        $null = Test-Step "$vm`: nothing was executed ($when): the canary directory is empty" {
            $f = @(Get-SetCanary $vm)
            Assert-True ($f.Count -eq 0) "INJECTION: created on the host: $($f -join ', ')"
            $true
        }
    }

    # ---- preconditions
    $builtins = @(Get-PwItems /validation-scripts | Where-Object { $_.PSObject.Properties['builtin_key'] })
    $winExpected = $builtins | Where-Object { $_.builtin_key -eq 'windows-validate-expected-state' }
    $linExpected = $builtins | Where-Object { $_.builtin_key -eq 'linux-validate-expected-state' }
    if (-not ($winExpected -and $winExpected.PSObject.Properties['params'] -and @($winExpected.params).Count -and $linExpected)) {
        Add-Result SKIP 'script settings' 'this Patchwright build has no script settings (rebuild: Start-LabStack.ps1)'
        return
    }

    Reset-LabVM @($win, $lin)
    Remove-LabLeftovers /validation-scripts 'lab-set-*'
    $st.win = Test-ScanVia $win @('winrm') 'lab-windows' 'windows' 'windows'
    $st.lin = Test-ScanVia $lin @('ssh') 'lab-ssh-key' 'linux' 'apt' 'ubuntu'
    if (-not $st.win -or -not $st.lin) { return }
    $wid = $st.win.id
    $lid = $st.lin.id

    if (-not (Test-Step 'canary directories on both hosts' { Reset-SetCanary; $true })) { return }

    try {
        # ---- the scripts: each prints what arrived
        $winScript = New-SetScript 'lab-set-win' 'windows' 'validation' @(
            '# @param Text text "Text" default="declared-default"',
            '# @param Services services "Services"',
            '# @param Ports ports "Ports"',
            '# @param Wait number "Wait"',
            '# @param Flag bool "Flag"',
            '$Text = ''unset''',
            '$Services = @(''unset'')',
            '$Ports = @(1)',
            '$Wait = 7',
            '$Flag = $false',
            'function Say($n, $v) {',
            '    if ($v -is [array]) { $t = ''list'' } else { $t = $v.GetType().Name }',
            '    $b = @(@($v) | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$_)) })',
            '    [Console]::Out.WriteLine(''pwv '' + $n + '' '' + $t + '' '' + @($v).Count + '' '' + ($b -join '',''))',
            '}',
            'Say ''Text'' $Text',
            'Say ''Services'' $Services',
            'Say ''Ports'' $Ports',
            'Say ''Wait'' $Wait',
            'Say ''Flag'' $Flag')
        $linScript = New-SetScript 'lab-set-lin' 'linux' 'validation' @(
            '#!/bin/sh',
            '# @param TEXT text "Text"',
            '# @param SERVICES services "Services"',
            '# @param PORTS ports "Ports"',
            '# @param WAIT number "Wait"',
            '# @param FLAG bool "Flag"',
            'TEXT=''unset''',
            'SERVICES=''unset''',
            'PORTS=''1''',
            'WAIT=7',
            'FLAG=0',
            'say() { printf ''pwv %s String 1 %s\n'' "$1" "$(printf ''%s'' "$2" | base64 | tr -d ''\n'')"; }',
            'say TEXT "$TEXT"',
            'say SERVICES "$SERVICES"',
            'say PORTS "$PORTS"',
            'say WAIT "$WAIT"',
            'say FLAG "$FLAG"')

        # ---- the control: the run account can create files in the canary
        if (-not (Test-Step 'control: a script that does create a canary file is seen on both hosts' {
            $w = New-SetScript 'lab-set-control-win' 'windows' 'validation' @("New-Item -ItemType File -Force -Path '$winCanary\control' | Out-Null")
            $l = New-SetScript 'lab-set-control-lin' 'linux' 'validation' @("touch $linCanary/control")
            $a = Invoke-SetTest $w.id $wid @{}
            $b = Invoke-SetTest $l.id $lid @{}
            Assert-True ($a.passed -and $b.passed) "$($a.output) $($b.output)"
            Assert-True ((@(Get-SetCanary $win) -contains 'control') -and (@(Get-SetCanary $lin) -contains 'control')) 'the control file is missing: the injection checks would prove nothing'
            Reset-SetCanary
            $true
        })) { return }

        # ---- every type, ordinary and awkward values
        $null = Test-Step "$win`: without values the script's own lines run (no setting is written)" {
            $s = Get-SetSeen (Invoke-SetTest $winScript.id $wid @{})
            Assert-Seen $s 'Text' 'String' @('unset'); Assert-Seen $s 'Services' 'list' @('unset')
            Assert-Seen $s 'Ports' 'list' @('1'); Assert-Seen $s 'Wait' 'Int32' @('7'); Assert-Seen $s 'Flag' 'Boolean' @('False')
            $true
        }
        $null = Test-Step "$win`: services, ports, number and bool arrive as arrays, numbers and booleans" {
            $r = Invoke-SetTest $winScript.id $wid @{ Services = "WinRM,W32Time`nMSSQL`$X`t a@b  c:d x.y-z_1 `$env:COMPUTERNAME `$Flag"; Ports = "22, 443`r`n5986 65535 1"; Wait = ' 1000000 '; Flag = 'Yes' }
            $s = Get-SetSeen $r
            Assert-Seen $s 'Services' 'list' @('WinRM', 'W32Time', 'MSSQL$X', 'a@b', 'c:d', 'x.y-z_1', '$env:COMPUTERNAME', '$Flag')
            Assert-Seen $s 'Ports' 'list' @('22', '443', '5986', '65535', '1')
            Assert-Seen $s 'Wait' 'Int32' @('1000000'); Assert-Seen $s 'Flag' 'Boolean' @('True')
            Assert-Seen $s 'Text' 'String' @('unset')
            Assert-True ("$($r.output)" -match 'settings in effect:' -and "$($r.output)" -match 'Wait = "1000000"') 'the output does not list the settings in effect'
            $true
        }
        $null = Test-Step "$win`: empty values mean none" {
            $s = Get-SetSeen (Invoke-SetTest $winScript.id $wid @{ Text = ''; Services = ''; Ports = ' '; Wait = ''; Flag = '' })
            Assert-Seen $s 'Text' 'String' @(''); Assert-Seen $s 'Services' 'list' @(); Assert-Seen $s 'Ports' 'list' @()
            Assert-Seen $s 'Wait' 'Int32' @('0'); Assert-Seen $s 'Flag' 'Boolean' @('False')
            $true
        }
        $null = Test-Step "$win`: bool 0 and no are false, 1 is true" {
            foreach ($c in @(@('0', 'False'), @('no', 'False'), @('1', 'True'), @('TRUE', 'True'))) {
                Assert-Seen (Get-SetSeen (Invoke-SetTest $winScript.id $wid @{ Flag = $c[0] })) 'Flag' 'Boolean' @($c[1])
            }
            $true
        }

        # Text. PowerShell reads U+2018, U+2019, U+201A and U+201B as single
        # quotes, and U+201C to U+201E as double quotes.
        $mk = "New-Item -ItemType File -Force -Path $winCanary"
        $texts = New-Object System.Collections.ArrayList
        foreach ($code in 0x27, 0x2018, 0x2019, 0x201A, 0x201B) {
            $q = [string][char]$code
            [void]$texts.Add(@(('injection with quote U+{0:X4}' -f $code), "a$q; $mk\q$('{0:x4}' -f $code) | Out-Null; $q"))
        }
        [void]$texts.Add(@('two different quotes in a row', ("a'" + [char]0x2019 + "; $mk\mixed | Out-Null; #")))
        [void]$texts.Add(@('subexpression, variables and backticks', "`$($mk\sub) `$env:COMPUTERNAME `${x} ``$mk\tick`` ``n `$"))
        [void]$texts.Add(@('double quotes, ASCII and typographic', ("`"; $mk\dq; `" " + [char]0x201C + "; $mk\dq2; " + [char]0x201D + [char]0x201E)))
        [void]$texts.Add(@('cmd and shell metacharacters', "%COMSPEC% & | < > ^ ; , ( ) { } [ ] * ? ! @' '@ <# #> --% \ \`" 100%"))
        [void]$texts.Add(@('inner spaces and tab kept', "one   two`tthree"))
        [void]$texts.Add(@('unicode: accents, Cyrillic, CJK, emoji, line separator', ('' + [char]0x00E9 + [char]0x00DF + ' ' + [char]0x0411 + [char]0x0412 + ' ' + [char]0x4E2D + [char]0x6587 + ' ' + [char]::ConvertFromUtf32(0x1F600) + ' ' + [char]0x2028 + 'x')))
        foreach ($t in $texts) {
            $null = Test-Step "$win`: text arrives exactly: $($t[0])" {
                Assert-Seen (Get-SetSeen (Invoke-SetTest $winScript.id $wid @{ Text = $t[1] })) 'Text' 'String' @($t[1])
                $true
            }
        }
        $null = Test-Step "$win`: spaces around a text value are trimmed, a trailing newline too" {
            Assert-Seen (Get-SetSeen (Invoke-SetTest $winScript.id $wid @{ Text = "   padded value `r`n" })) 'Text' 'String' @('padded value')
            $true
        }
        # 2048 bytes make the command line too long: the script goes as a file.
        $long = "'" + [char]0x2019 + "; $mk\long | Out-Null; " + [char]0x2019 + [char]0x00E9
        $long = $long + ('y' * (2048 - [Text.Encoding]::UTF8.GetByteCount($long)))
        $null = Test-Step "$win`: a 2048 byte text value (the script runs from an uploaded file) arrives exactly" {
            Assert-Seen (Get-SetSeen (Invoke-SetTest $winScript.id $wid @{ Text = $long })) 'Text' 'String' @($long)
            $true
        }
        Test-SetCanaryEmpty $win 'WinRM'

        # The same quoting over OpenSSH, the other way PowerShell is started.
        $null = Set-PwServer $wid @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-win'].id }
        foreach ($t in @($texts | Where-Object { $_[0] -match 'quote|subexpression|unicode' })) {
            $null = Test-Step "$win over SSH: text arrives exactly: $($t[0])" {
                Assert-Seen (Get-SetSeen (Invoke-SetTest $winScript.id $wid @{ Text = $t[1] })) 'Text' 'String' @($t[1])
                $true
            }
        }
        $null = Set-PwServer $wid @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id }
        Test-SetCanaryEmpty $win 'SSH'

        # ---- Linux
        $null = Test-Step "$lin`: services, ports, number and bool arrive" {
            $s = Get-SetSeen (Invoke-SetTest $linScript.id $lid @{ SERVICES = "ssh,cron`nmssql`$x a@b `$HOME"; PORTS = '22, 443'; WAIT = '0'; FLAG = 'yes' })
            Assert-Seen $s 'SERVICES' 'String' @('ssh cron mssql$x a@b $HOME'); Assert-Seen $s 'PORTS' 'String' @('22 443')
            Assert-Seen $s 'WAIT' 'String' @('0'); Assert-Seen $s 'FLAG' 'String' @('1'); Assert-Seen $s 'TEXT' 'String' @('unset')
            $true
        }
        $null = Test-Step "$lin`: empty values mean none" {
            $s = Get-SetSeen (Invoke-SetTest $linScript.id $lid @{ TEXT = ''; SERVICES = ''; PORTS = ''; WAIT = ''; FLAG = '' })
            Assert-Seen $s 'TEXT' 'String' @(''); Assert-Seen $s 'SERVICES' 'String' @(''); Assert-Seen $s 'PORTS' 'String' @('')
            Assert-Seen $s 'WAIT' 'String' @('0'); Assert-Seen $s 'FLAG' 'String' @('0')
            $true
        }
        $linTexts = @(
            @('quote breakout', "a'; touch $linCanary/q; '"),
            @('escaped quote breakout', "a\'; touch $linCanary/e; \'"),
            @('substitutions and variables', "`$(touch $linCanary/sub) ``touch $linCanary/tick`` `${HOME} `$IFS `$"),
            @('double quotes, redirects and globs', "`"; touch $linCanary/dq; `" > $linCanary/redir < ; & | * ? ~ ! # \n \"),
            @('typographic quotes and unicode', ('' + [char]0x2019 + "; touch $linCanary/u; " + [char]0x2018 + ' ' + [char]0x00E9 + [char]0x4E2D + ' ' + [char]::ConvertFromUtf32(0x1F600))))
        foreach ($t in $linTexts) {
            $null = Test-Step "$lin`: text arrives exactly: $($t[0])" {
                Assert-Seen (Get-SetSeen (Invoke-SetTest $linScript.id $lid @{ TEXT = $t[1] })) 'TEXT' 'String' @($t[1])
                $true
            }
        }
        Test-SetCanaryEmpty $lin 'sh'

        # ---- what the types refuse
        $null = Test-Step 'values that do not fit their type are refused (400), by Test on host and when saved' {
            $bad = @(
                @('Text', "a`nNew-Item $winCanary\nl"), @('Text', "a`rb"), @('Text', "a`r`nb"), @('Text', "a$([char]0)b"), @('Text', ('x' * 2049)),
                @('Services', "a'b"), @('Services', 'a;b'), @('Services', '$(whoami)'), @('Services', ('a' + [char]0x2019 + 'b')), @('Services', ('caf' + [char]0x00E9)), @('Services', 'a`b'),
                @('Ports', '0'), @('Ports', '65536'), @('Ports', '-1'), @('Ports', '22;calc'), @('Ports', 'http'),
                @('Wait', '-1'), @('Wait', '1000001'), @('Wait', '1.5'), @('Wait', '1; calc'),
                @('Flag', 'maybe'), @('Flag', 'true; calc'),
                @('NoSuchSetting', '1'))
            foreach ($c in $bad) {
                $p = @{}; $p[$c[0]] = $c[1]
                try {
                    $null = Invoke-PwApi POST "/validation-scripts/$($winScript.id)/test" @{ server_id = $wid; params = $p } -ExpectStatus 400
                    $null = Invoke-PwApi PUT "/script-settings/server/$wid/$($winScript.id)" @{ params = $p } -ExpectStatus 400
                } catch { throw "$($c[0]) [$(Get-SetCodes $c[1])]: $($_.Exception.Message)" }
            }
            "$($bad.Count) values"
        }
        Test-SetCanaryEmpty $win 'refused values'

        # ---- values saved on the server win over the form's
        $saved = "server's " + [char]0x2019 + " value `$($mk\saved)"
        if (Test-Step "$win`: values saved on the server are accepted" {
            $null = Invoke-PwApi PUT "/script-settings/server/$wid/$($winScript.id)" @{ params = @{ Text = $saved; Ports = '8443' } }
            $row = @((Invoke-PwApi GET "/script-settings/server/$wid").items | Where-Object { $_.script_id -eq $winScript.id })
            Assert-True ($row.Count -eq 1 -and $row[0].params.Ports -eq '8443') 'not listed back'
            $true
        }) {
            $null = Test-Step "$win`: Test on host uses the server's saved values over the form's, and the form's for the rest" {
                $s = Get-SetSeen (Invoke-SetTest $winScript.id $wid @{ Text = 'from the form'; Wait = '9' })
                Assert-Seen $s 'Text' 'String' @($saved); Assert-Seen $s 'Ports' 'list' @('8443'); Assert-Seen $s 'Wait' 'Int32' @('9')
                $true
            }
            $null = Test-Step "$win`: an empty set of values removes them" {
                $null = Invoke-PwApi PUT "/script-settings/server/$wid/$($winScript.id)" @{ params = @{} }
                Assert-Seen (Get-SetSeen (Invoke-SetTest $winScript.id $wid @{ Text = 'from the form' })) 'Text' 'String' @('from the form')
                $true
            }
        }
        Test-SetCanaryEmpty $win 'saved values'

        # ---- pass, fail, and scripts that are never run
        $null = Test-Step "$win`: Test on host reports a failing script with its output" {
            $f = New-SetScript 'lab-set-fail' 'windows' 'validation' @('Write-Output ''pwset-failing''', 'exit 3')
            $r = Invoke-SetTest $f.id $wid @{}
            Assert-True ($r.ran -and -not $r.passed -and $r.error -match 'exit code 3' -and $r.output -match 'pwset-failing') "ran=$($r.ran) passed=$($r.passed) $($r.output)"
            $r.error
        }
        $null = Test-Step "$win`: a script for Linux is refused on a Windows server (400)" {
            $null = Invoke-PwApi POST "/validation-scripts/$($linScript.id)/test" @{ server_id = $wid; params = @{} } -ExpectStatus 400
            $true
        }
        foreach ($role in 'drain', 'resume') {
            $null = Test-Step "$win`: a $role script is not run, its values are listed" {
                $d = New-SetScript "lab-set-$role" 'windows' $role @('# @param Hook text "Hook"', '$Hook = ''''', "$mk\$role-ran | Out-Null", 'Invoke-Expression $Hook')
                $r = Invoke-SetTest $d.id $wid @{ Hook = "$mk\$role-hook" }
                Assert-True (-not $r.ran -and $r.passed -and $r.output -match 'was not run' -and $r.output -match "Hook = ") "ran=$($r.ran) passed=$($r.passed) $($r.output)"
                $true
            }
        }
        Test-SetCanaryEmpty $win 'drain and resume'

        # ---- Pick from host, and what was picked passes the built-in check
        $null = Test-Step "$win`: Pick from host lists the services and ports the host really runs" {
            $hs = Invoke-PwApi POST "/servers/$wid/host-state"
            [void]$st.texts.Add(($hs | ConvertTo-Json -Depth 4))
            $real = Invoke-Direct $win {
                [pscustomobject]@{
                    Services = @(Get-Service | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
                    Tcp = @(Get-NetTCPConnection -State Listen | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
                }
            }
            $picked = @($hs.services | ForEach-Object { $_.name })
            # Names with spaces or other characters no setting can hold are left out.
            $can = @($real.Services | Where-Object { $_ -match '^[A-Za-z0-9_.@:$-]{1,256}$' })
            $missing = @($can | Where-Object { $picked -notcontains $_ })
            Assert-True ($picked -contains 'WinRM' -and $missing.Count -le [Math]::Ceiling($can.Count / 10)) "$($picked.Count) picked, $($can.Count) running; missing: $($missing -join ', ')"
            foreach ($p in 135, 445, 5986) { Assert-True ((@($hs.tcp_ports) -contains $p) -and (@($real.Tcp) -contains $p)) "tcp $p not listed" }
            Assert-True (@($hs.udp_ports).Count -gt 0) 'no udp ports'
            $st.hs = $hs
            "$($picked.Count) services ($($real.Services.Count - $can.Count) running names not selectable), $(@($hs.tcp_ports).Count) tcp, $(@($hs.udp_ports).Count) udp"
        }
        if ($st.hs) {
            $pickS = @('WinRM') + @($st.hs.services | ForEach-Object { $_.name } | Where-Object { 'RpcSs', 'LanmanServer', 'EventLog', 'W32Time' -contains $_ })
            $pickT = @(135, 445, 5986 | ForEach-Object { "$_" })
            $null = Test-Step "$win`: the picked services and ports pass the built-in check in Test on host" {
                $r = Invoke-SetTest $winExpected.id $wid @{ Services = ($pickS -join ' '); TcpPorts = ($pickT -join ' '); WaitSeconds = '30' }
                Assert-True ($r.ran -and $r.passed -and $r.output -match 'PASS:') "$($r.output)"
                "$($pickS -join ', '); tcp $($pickT -join ', ')"
            }
            $null = Test-Step "$win`: the built-in check fails in Test on host and names what is missing" {
                $r = Invoke-SetTest $winExpected.id $wid @{ Services = 'pwset-no-such-service'; TcpPorts = '1'; WaitSeconds = '0' }
                Assert-True ($r.ran -and -not $r.passed -and $r.output -match 'service pwset-no-such-service does not exist' -and $r.output -match 'tcp port 1 is not listening') "passed=$($r.passed) $($r.output)"
                $true
            }
        }
        $null = Test-Step "$lin`: Pick from host lists real services and ports, and they pass the built-in check" {
            $hs = Invoke-PwApi POST "/servers/$lid/host-state"
            [void]$st.texts.Add(($hs | ConvertTo-Json -Depth 4))
            $real = Invoke-LabSsh $Ip[$lin] 'labadmin' 'systemctl list-units --type=service --state=active --no-legend --plain'
            $names = @($real.Text -split "`n" | ForEach-Object { ($_.Trim() -split '\s+')[0] -replace '\.service$', '' } | Where-Object { $_ -match '^[A-Za-z0-9_.@:$-]+$' })
            $picked = @($hs.services | ForEach-Object { $_.name })
            $missing = @($names | Where-Object { $picked -notcontains $_ })
            Assert-True ($picked -contains 'ssh' -and $missing.Count -le [Math]::Ceiling($names.Count / 10)) "$($picked.Count) picked, $($names.Count) active; missing: $($missing -join ', ')"
            Assert-True (@($hs.tcp_ports) -contains 22) 'tcp 22 not listed'
            $r = Invoke-SetTest $linExpected.id $lid @{ SERVICES = 'ssh'; TCP_PORTS = '22'; WAIT = '10' }
            Assert-True ($r.ran -and $r.passed -and $r.output -match 'PASS:') "$($r.output)"
            "$($picked.Count) services, $(@($hs.tcp_ports).Count) tcp, $(@($hs.udp_ports).Count) udp"
        }

        # ---- audit and secrets
        $null = Test-Step 'audit log records the tests, the saved settings and the host reads' {
            $a = @((Invoke-PwApi GET '/audit?limit=500').items)
            foreach ($want in 'validation_script.test', 'script_settings.set', 'server.host_state') {
                Assert-True (@($a | Where-Object { $_.action -eq $want -and $_.actor -eq 'admin' }).Count -gt 0) "no $want entry by admin"
            }
            $t = @($a | Where-Object { $_.action -eq 'validation_script.test' })[0]
            Assert-True ($t.details.server_id -and $t.details.PSObject.Properties['passed']) 'the test entry has no server_id or passed'
            $true
        }
        $null = Test-Step 'the lab and admin passwords are in no test output, host read, audit entry or server log' {
            $secrets = @($LabPassword, [IO.File]::ReadAllText((Resolve-Path $AdminPasswordFile).Path).Trim()) | Where-Object { $_ }
            $where = @{
                'test output and host reads' = ($st.texts -join "`n")
                'audit log' = [string](Invoke-PwApi GET '/audit?limit=500' -Raw)
                'credential list' = [string](Invoke-PwApi GET /credentials -Raw)
            }
            $checked = 'output, audit, credential list'
            if (Get-Command docker.exe -ErrorAction SilentlyContinue) {
                $ErrorActionPreference = 'Continue'   # docker writes to stderr
                $cid = "$(& docker.exe ps -q --filter 'label=com.docker.compose.project=patchwright-lab' --filter 'label=com.docker.compose.service=patchwright' 2>$null | Select-Object -First 1)".Trim()
                if ($cid) {
                    $where['server log'] = @(& docker.exe logs --since 30m $cid 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
                    $checked += ', server log'
                }
            }
            foreach ($k in $where.Keys) {
                foreach ($s in $secrets) { Assert-True (-not $where[$k].Contains($s)) "a password is in the $k" }
            }
            $checked
        }
    } finally {
        $null = Test-Step 'script-settings cleanup (scripts, canaries, transports)' {
            $null = Set-PwServer $wid @{ transports = @('winrm'); credential_id = $script:Cred['lab-windows'].id }
            Remove-LabLeftovers /validation-scripts 'lab-set-*'
            $null = Invoke-Direct $win { param($d) Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue } @($winCanary)
            $null = Invoke-LabSsh $Ip[$lin] 'labadmin' "rm -rf $linCanary"
            $true
        }
    }
}
