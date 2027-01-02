# Stage 'second-dc': pw-dc2 becomes a second domain controller of pwlab.test.
# Dot-sourced by Invoke-LabTests.ps1; uses its helpers. Keep it pure ASCII.
#
# Checkpoints and two DCs: pw-dc's lab-baseline is from before pw-dc2 was
# promoted. Restoring one DC without the other leaves a domain whose members
# disagree (orphaned DC object, replication errors, USN rollback where the
# hypervisor gives no VM-GenerationID). So this stage only ever restores them
# as a pair, with pw-dc2 turned off first so it cannot replicate into the
# restored pw-dc: at the start (clean promotion) and at the end (both back to
# lab-baseline: one-DC domain, pw-dc2 in a workgroup, so later stages can reset
# pw-dc alone). With -NoReset, or without both checkpoints, neither is restored
# and pw-dc2 stays a DC.
#
# krb5.conf: pw-dc2 is listed as a second KDC only while this stage runs. The
# Kerberos library picks KDCs in random order, and a pw-dc2 that is not a DC
# would cost every other stage a dial timeout on many of its requests. The
# container reads the bind-mounted file on each connection.

Invoke-Stage 'second-dc' 'pw-dc2 as a second DC: replication, Patchwright over Kerberos, pw-dc off, HA deployment over both DCs' {
    foreach ($n in 'pw-dc', 'pw-dc2') {
        if (-not (Get-VM -Name $n -ErrorAction SilentlyContinue)) { Add-Result SKIP 'second domain controller' "$n is not built"; return }
    }
    $dcFqdn = "pw-dc.$DomainName"
    $dc2Fqdn = "pw-dc2.$DomainName"
    $dcIp = $Ip['pw-dc']
    $dc2Ip = $Ip['pw-dc2']
    $baseDn = 'DC=' + ($DomainName -replace '\.', ',DC=')
    $domainAdmin = 'PWLAB\Administrator'
    $localAdmin = 'pw-dc2\Administrator'
    $log = 'C:\Windows\Temp\pw-lab-2dc.log'
    $settle = 60
    $labDir = Split-Path $PSScriptRoot -Parent   # this file is in stages\
    $krbFile = Join-Path $labDir 'krb5.conf'
    # State shared with the Test-Step blocks (they cannot assign to our variables).
    $st = @{ restore = @(); deployment = $null }

    # ---- Helpers
    # PowerShell Direct with a chosen account: after its promotion pw-dc2 has no
    # local accounts, so Invoke-Direct (pw-dc2\Administrator) does not work.
    function Invoke-2dc([string]$vm, [scriptblock]$block, [object[]]$arguments = @(), [string]$user = 'PWLAB\Administrator') {
        $c = New-Object System.Management.Automation.PSCredential($user, (ConvertTo-SecureString $LabPassword -AsPlainText -Force))
        Invoke-Command -VMName $vm -Credential $c -ScriptBlock $block -ArgumentList $arguments -ErrorAction Stop
    }
    function Get-2dcRole([string]$user) {
        Invoke-2dc 'pw-dc2' { $c = Get-CimInstance Win32_ComputerSystem; [pscustomobject]@{ Role = [int]$c.DomainRole; Domain = [string]$c.Domain } } @() $user
    }
    function Test-2dcPort([string]$address, [int]$port) {
        $c = New-Object System.Net.Sockets.TcpClient
        try { $ar = $c.BeginConnect($address, $port, $null, $null); $ok = $ar.AsyncWaitHandle.WaitOne(1500) -and $c.Connected } catch { $ok = $false }
        $c.Close()
        $ok
    }
    # Adds or removes the "kdc = pw-dc2" line, in place (the container's bind
    # mount follows the file).
    function Set-2dcKdc([bool]$on) {
        $text = [IO.File]::ReadAllText($krbFile)
        $new = $text -replace "(?m)^[ \t]*kdc = $([regex]::Escape($dc2Ip)):88[ \t]*\r?\n", ''
        if ($on) {
            $new = $new -replace "(?m)^([ \t]*)kdc = $([regex]::Escape($dcIp)):88[ \t]*(\r?\n)", "`$0`$1kdc = ${dc2Ip}:88`$2"
            Assert-True ($new -match [regex]::Escape("kdc = ${dc2Ip}:88")) "krb5.conf has no 'kdc = ${dcIp}:88' line to add pw-dc2 after"
        }
        if ($new -ne $text) { [IO.File]::WriteAllText($krbFile, $new, (New-Object Text.UTF8Encoding $false)) }
    }
    function Remove-2dcObjects {
        Remove-LabLeftovers '/deployment-plans' 'lab-2dc-*'
        foreach ($g in @((Invoke-PwApi GET /groups).items) | Where-Object { $_.name -like 'lab-2dc-*' }) {
            try { foreach ($h in @((Invoke-PwApi GET "/groups/$($g.id)/holds").items)) { if ($h) { $null = Invoke-PwApi DELETE "/holds/$($h.id)" } } } catch { Write-Warning "holds of $($g.name): $($_.Exception.Message)" }
        }
        Remove-LabLeftovers '/groups' 'lab-2dc-*'
        Remove-LabLeftovers '/validation-scripts' 'lab-2dc-*'
        Remove-LabLeftovers '/import-sources' 'lab-2dc-*'
        foreach ($s in @(Get-PwServer) | Where-Object { $_.tags -contains 'lab-2dc' }) {
            try { $null = Invoke-PwApi DELETE "/servers/$($s.id)" } catch { Write-Warning "server $($s.name): $($_.Exception.Message)" }
        }
        Update-ServerMap
    }
    # Both DCs: every partition replicated from the other without error, and a
    # new object made on either one shows up on the other.
    $replication = {
        $deadline = (Get-Date).AddMinutes(12)
        while ($true) {
            $state = @(); $bad = 0
            foreach ($pair in @(@('pw-dc', 'PW-DC2'), @('pw-dc2', 'PW-DC'))) {
                $r = Invoke-2dc $pair[0] {
                    param($other)
                    # The KCC makes the inbound connection from the partner; after a
                    # restore it can lag by its 15 minute cycle, so run it now.
                    $null = & repadmin.exe /kcc 2>&1
                    $null = & repadmin.exe /syncall /Ade 2>&1
                    # repadmin, not Get-ADReplicationPartnerMetadata: that goes
                    # through AD Web Services, which refused the request here.
                    $raw = @(& repadmin.exe /showrepl $env:COMPUTERNAME /csv 2>&1 | ForEach-Object { "$_" })
                    $m = @($raw | ConvertFrom-Csv | Where-Object { $_.'Source DSA' -eq $other })
                    $errors = @($m | Where-Object { $_.'Number of Failures' -ne '0' } | ForEach-Object { "$($_.'Naming Context')=$($_.'Last Failure Status')" }) -join ' '
                    # No row from the partner says nothing by itself: show what repadmin said.
                    if (-not $m.Count) { $errors = "repadmin: $((($raw | Select-Object -First 6) -join ' | '))" }
                    [pscustomobject]@{ Partitions = $m.Count; Errors = $errors }
                } @($pair[1])
                if ($r.Partitions -lt 3 -or $r.Errors) { $bad++ }
                $state += "$($pair[0]): $($r.Partitions) partitions from $($pair[1]) $($r.Errors)"
            }
            if (-not $bad) { break }
            Assert-True ((Get-Date) -lt $deadline) ('replication not healthy: ' + ($state -join '; '))
            Start-Sleep -Seconds 20
        }
        foreach ($pair in @(@('pw-dc', 'pw-dc2'), @('pw-dc2', 'pw-dc'))) {
            $probe = 'pw2dc-' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
            Invoke-2dc $pair[0] { param($n) Import-Module ActiveDirectory; New-ADUser -Name $n -SamAccountName $n } @($probe)
            try {
                $until = (Get-Date).AddMinutes(5)
                while (-not (Invoke-2dc $pair[1] { param($n) Import-Module ActiveDirectory; [bool](Get-ADUser -Filter "SamAccountName -eq '$n'") } @($probe))) {
                    Assert-True ((Get-Date) -lt $until) "a user created on $($pair[0]) did not reach $($pair[1]) in 5 minutes"
                    Start-Sleep -Seconds 10
                }
            } finally {
                Invoke-2dc $pair[0] { param($n) Import-Module ActiveDirectory; Remove-ADUser -Identity $n -Confirm:$false } @($probe)
            }
        }
        ($state -join '; ') + '; new objects replicate both ways'
    }

    # ---- May both DCs be restored? (both or neither, see the top of the file)
    $canRevert = -not $NoReset
    foreach ($n in 'pw-dc', 'pw-dc2') {
        if (-not (Get-VMSnapshot -VMName $n -Name 'lab-baseline' -ErrorAction SilentlyContinue)) { $canRevert = $false }
    }
    $haveMember = [bool](Get-VM -Name 'pw-win2025' -ErrorAction SilentlyContinue)
    $resetSet = @('pw-dc', 'pw-dc2')
    if ($haveMember -and (Get-VMSnapshot -VMName 'pw-win2025' -Name 'lab-baseline' -ErrorAction SilentlyContinue)) { $resetSet += 'pw-win2025' }
    $dc2WasRunning = (Get-VM -Name 'pw-dc2').State -eq 'Running'

    try {
        if ($canRevert) {
            Stop-VM -Name 'pw-dc2' -TurnOff -Force -WarningAction SilentlyContinue
            Reset-LabVM $resetSet
        }
        foreach ($n in $resetSet) { if ((Get-VM -Name $n).State -ne 'Running') { Start-VM -Name $n } }
        if ($haveMember -and (Get-VM -Name 'pw-win2025').State -ne 'Running') { Start-VM -Name 'pw-win2025' }
        if (-not $canRevert) { Wait-LabDomain }

        # ---- Patchwright side: known names, credentials, no leftovers.
        $null = Test-Step 'Patchwright container resolves pw-dc2 (compose.lab.yaml)' {
            $ErrorActionPreference = 'Continue'
            if (-not (Get-Command docker.exe -ErrorAction SilentlyContinue)) { return 'no docker here: not checked' }
            $find = { & docker.exe ps -q --filter label=com.docker.compose.project=patchwright-lab --filter label=com.docker.compose.service=patchwright | Select-Object -First 1 }
            $cid = & $find
            if (-not $cid) { return 'no local lab container: not checked' }
            if ([string](& docker.exe inspect --format '{{json .HostConfig.ExtraHosts}}' $cid) -match [regex]::Escape($dc2Fqdn)) { return 'already pinned' }
            $null = & (Join-Path $labDir 'Start-LabStack.ps1')
            $cid = & $find
            Assert-True ([string](& docker.exe inspect --format '{{json .HostConfig.ExtraHosts}}' $cid) -match [regex]::Escape($dc2Fqdn)) 'extra_hosts still has no pw-dc2'
            'container recreated with the new extra_hosts'
        }
        $null = Connect-Patchwright -BaseUrl $BaseUrl -PasswordFile $AdminPasswordFile
        Set-2dcKdc $true
        Remove-2dcObjects
        $null = New-PwCredential -Name lab-kerberos -Kind winrm_kerberos -Username "svc-patchwright@$DomainName" -Password $LabPassword
        $null = New-PwCredential -Name lab-ldap -Kind winrm_password -Username "svc-ldap-read@$DomainName" -Password $LabPassword
        Update-CredMap

        # ---- Promotion (idempotent), DNS, LDAPS.
        if (-not (Test-Step "pw-dc2 is a domain controller of $DomainName with DNS" {
            $deadline = (Get-Date).AddMinutes(10)
            $role = $null
            while (-not $role) {
                foreach ($u in $domainAdmin, $localAdmin) { try { $role = Get-2dcRole $u; break } catch { } }
                if (-not $role) { Assert-True ((Get-Date) -lt $deadline) 'pw-dc2 does not answer over PowerShell Direct'; Start-Sleep -Seconds 15 }
            }
            if ($role.Role -ge 4) { Assert-True ($role.Domain -eq $DomainName) "pw-dc2 is a DC of $($role.Domain)"; return 'already promoted' }
            Invoke-2dc 'pw-dc2' {
                param($dns, $domain, $admin, $pw)
                $ErrorActionPreference = 'Stop'
                $ifc = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
                Set-DnsClientServerAddress -InterfaceIndex $ifc.ifIndex -ServerAddresses $dns
                Clear-DnsClientCache
                $null = Resolve-DnsName "_ldap._tcp.dc._msdcs.$domain" -Type SRV
                $null = Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
                $sec = ConvertTo-SecureString $pw -AsPlainText -Force
                $c = New-Object System.Management.Automation.PSCredential($admin, $sec)
                $r = Install-ADDSDomainController -DomainName $domain -Credential $c -SafeModeAdministratorPassword $sec `
                    -InstallDns -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
                if ($r.Status -eq 'Error') { throw "promotion: $($r.Message)" }
            } @($dcIp, $DomainName, $domainAdmin, $LabPassword) $localAdmin
            Stop-VM -Name 'pw-dc2' -Force
            Start-VM -Name 'pw-dc2'
            $deadline = (Get-Date).AddMinutes(25)
            while ($true) {
                try { if ((Get-2dcRole $domainAdmin).Role -ge 4) { break } } catch { }
                Assert-True ((Get-Date) -lt $deadline) 'pw-dc2 did not come back as a DC within 25 minutes'
                Start-Sleep -Seconds 15
            }
            'promoted'
        })) { return }

        if (-not (Test-Step 'pw-dc2: AD, DNS, SYSVOL ready; LDAPS with a certificate it trusts' {
            Invoke-2dc 'pw-dc2' {
                param($domain, $fqdn, $self, $partner)
                $ErrorActionPreference = 'Stop'
                Import-Module ActiveDirectory
                for ($i = 0; $i -lt 60; $i++) { try { $null = Get-ADDomain -Server localhost; break } catch { Start-Sleep -Seconds 10 } }
                for ($i = 0; $i -lt 30 -and (Get-Service DNS).Status -ne 'Running'; $i++) { try { Start-Service DNS } catch { Start-Sleep -Seconds 10 } }
                $ifc = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
                Set-DnsClientServerAddress -InterfaceIndex $ifc.ifIndex -ServerAddresses $self, $partner
                Set-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8 -ErrorAction SilentlyContinue
                # SYSVOL is shared once its first replication is done.
                for ($i = 0; $i -lt 90 -and -not ((Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue) -and (Get-SmbShare -Name NETLOGON -ErrorAction SilentlyContinue)); $i++) { Start-Sleep -Seconds 10 }
                if (-not (Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue)) { throw 'SYSVOL is not shared after 15 minutes' }
                for ($i = 0; $i -lt 60; $i++) { try { $null = Resolve-DnsName $fqdn -Server 127.0.0.1 -Type A; $null = Resolve-DnsName "pw-dc.$domain" -Server 127.0.0.1 -Type A; break } catch { Start-Sleep -Seconds 10 } }
                $null = Resolve-DnsName "pw-dc.$domain" -Server 127.0.0.1 -Type A
                # As Initialize-LabDomain does for pw-dc.
                $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$fqdn" } | Select-Object -First 1
                if (-not $cert) {
                    $cert = New-SelfSignedCertificate -DnsName $fqdn -CertStoreLocation Cert:\LocalMachine\My `
                        -KeyUsage DigitalSignature, KeyEncipherment -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1') `
                        -NotAfter (Get-Date).AddYears(5)
                }
                $public = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $cert.RawData)
                $root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
                $root.Open('ReadWrite'); $root.Add($public); $root.Close()
                $ldaps = $false
                for ($i = 0; $i -lt 12 -and -not $ldaps; $i++) {
                    $tcp = $null
                    try {
                        $tcp = New-Object Net.Sockets.TcpClient('localhost', 636)
                        $tls = New-Object Net.Security.SslStream($tcp.GetStream(), $false, { $true })
                        $tls.AuthenticateAsClient($fqdn); $ldaps = $true
                    } catch { Start-Sleep -Seconds 5 } finally { if ($tcp) { $tcp.Close() } }
                }
                if (-not $ldaps) { throw "LDAPS on $fqdn does not answer with its certificate" }
            } @($DomainName, $dc2Fqdn, $dc2Ip, $dcIp)
            # Each side can find the domain without the other.
            $setDns = {
                param($servers)
                $ifc = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
                Set-DnsClientServerAddress -InterfaceIndex $ifc.ifIndex -ServerAddresses $servers
                Clear-DnsClientCache
            }
            Invoke-2dc 'pw-dc' $setDns @(, @('127.0.0.1', $dc2Ip))
            if ($haveMember) { Invoke-Direct 'pw-win2025' $setDns @(, @($dcIp, $dc2Ip)) }
            'SYSVOL, DNS zone and port 636 answer'
        })) { return }

        if (-not (Test-Step 'replication between pw-dc and pw-dc2 is healthy' $replication)) { return }

        # ---- Both DCs in Patchwright, imported from pw-dc2 and scanned over Kerberos.
        if (-not (Test-Step 'AD import from pw-dc2 (LDAPS) lists both DCs; both are in Patchwright' {
            $src = Invoke-PwApi POST /import-sources @{ name = 'lab-2dc-ad'; kind = 'ad'; credential_id = $script:Cred['lab-ldap'].id
                settings = @{ url = "ldaps://$dc2Fqdn"; base_dn = $baseDn; insecure = $true } }
            $st.source = $src.id
            $run = Invoke-PwApi POST "/import-sources/$($src.id)/preview"
            $dcs = @($run.items | Where-Object { $_.name -eq 'pw-dc' -or $_.name -eq 'pw-dc2' })
            Assert-True ($dcs.Count -eq 2) ('found: ' + (($run.items | ForEach-Object { $_.name }) -join ', '))
            $conflict = @($dcs | Where-Object { $_.status -eq 'conflict' -or $_.status -eq 'invalid' })
            Assert-True (-not $conflict.Count) (($conflict | ForEach-Object { "$($_.name): $($_.reason)" }) -join '; ')
            # Servers already there (the CSV import) are pointed at their FQDN
            # for Kerberos and put back afterwards.
            foreach ($i in @($dcs | Where-Object { $_.status -ne 'new' })) {
                $old = Get-PwServer -Id $i.server_id
                $st.restore += $old
                $null = Set-PwServer $old.id @{ address = "$($i.name).$DomainName" }
            }
            $new = @($dcs | Where-Object { $_.status -eq 'new' } | ForEach-Object { $_.key })
            if ($new.Count) {
                $a = Invoke-PwApi POST "/import-sources/$($src.id)/apply" @{ run_id = $run.id; candidates = $new
                    options = @{ credential_id = $script:Cred['lab-kerberos'].id; transports = @('winrm'); tags = @('lab', 'lab-2dc') } }
                $failed = @($a.items | Where-Object { $_.applied -ne 'created' })
                Assert-True (-not $failed.Count) (($failed | ForEach-Object { "$($_.name): $($_.applied) $($_.reason)" }) -join '; ')
            }
            Update-ServerMap
            $null = Get-ServerId 'pw-dc'; $null = Get-ServerId 'pw-dc2'
            ($dcs | ForEach-Object { "$($_.name)=$($_.status)" }) -join ' '
        })) { return }
        $dcId = Get-ServerId 'pw-dc'; $dc2Id = Get-ServerId 'pw-dc2'
        $a = Test-ScanVia 'pw-dc' @('winrm') 'lab-kerberos' 'windows' 'windows'
        $b = Test-ScanVia 'pw-dc2' @('winrm') 'lab-kerberos' 'windows' 'windows'
        if (-not ($a -and $b)) { return }

        # ---- pw-dc off: the domain keeps working through pw-dc2.
        $member = $null
        if ($haveMember) {
            $member = New-PwServer -Name 'lab-2dc-member' -Address "pw-win2025.$DomainName" -Transports winrm -CredentialId $script:Cred['lab-kerberos'].id -WinRMInsecure -Tags lab, lab-2dc
        }
        try {
            $null = Test-Step 'pw-dc powered off' {
                Stop-VM -Name 'pw-dc' -Force -WarningAction SilentlyContinue
                Assert-True ((Get-VM -Name 'pw-dc').State -eq 'Off') 'pw-dc is not off'
                Assert-True (-not (Test-2dcPort $dcIp 88)) "something still answers Kerberos on $dcIp"
                Assert-True (Test-2dcPort $dc2Ip 88) 'pw-dc2 does not answer Kerberos'
                $true
            }
            if ($member) {
                $null = Test-Step 'pw-dc off: pw-win2025 finds pw-dc2 as its DC' {
                    Invoke-Direct 'pw-win2025' {
                        param($d)
                        $ErrorActionPreference = 'Continue'
                        $out = [string](& nltest.exe "/dsgetdc:$d" /force 2>&1)
                        if ($LASTEXITCODE -or $out -notmatch 'PW-DC2') { throw "nltest: $out" }
                        $true
                    } @($DomainName)
                }
                $null = Test-Step 'pw-dc off: Kerberos WinRM scan of the member pw-win2025 (KDC pw-dc2)' {
                    # Slow is expected: each request may first try the dead KDC.
                    $j = Start-PwScan $member.id | Wait-PwJob -TimeoutSec 2400
                    "job $($j.id)"
                }
            } else { Add-Result SKIP 'pw-dc off: member over Kerberos' 'pw-win2025 is not built' }
            $null = Test-Step 'pw-dc off: AD import over LDAPS from pw-dc2' {
                $run = Invoke-PwApi POST "/import-sources/$($st.source)/preview"
                $names = @($run.items | ForEach-Object { $_.name })
                Assert-True ($names -contains 'pw-dc' -and $names -contains 'pw-dc2') ('found: ' + ($names -join ', '))
                $names -join ' '
            }
        } finally {
            Start-VM -Name 'pw-dc'
            Wait-LabDomain
        }

        if (-not (Test-Step 'pw-dc back: replication healthy again' $replication)) { return }

        # ---- HA group of the two DCs: a deployment reboots them one at a time.
        $null = Test-Step 'both DCs scan again after pw-dc is back' {
            # A DC that has just started can still answer WMI with "Call cancelled" (Get-HotFix) for a few
            # minutes after its domain answers. The deployment below treats a server whose scan failed as
            # offline, so scan again (up to 4 tries, a minute apart) before calling it a failure.
            foreach ($id in $dcId, $dc2Id) {
                for ($try = 1; $try -le 4; $try++) {
                    try { $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500; break }
                    catch { if ($try -eq 4) { throw }; Start-Sleep -Seconds 60 }
                }
            }
            $true
        }
        $mk = { param($n, $body) Invoke-PwApi POST /validation-scripts @{ name = $n; os_family = 'windows'; shell = 'powershell'; timeout_sec = 900; script = $body } }
        $mark = { param($what) "Add-Content -Path '$log' -Value ('$what ' + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -ErrorAction Stop`r`n" }
        $healthy = @'
$deadline = (Get-Date).AddMinutes(10)
while ($true) {
    $down = @(Get-Service NTDS, DNS, Kdc, Netlogon | Where-Object { $_.Status -ne 'Running' })
    if (-not $down.Count -and (Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue)) { break }
    if ((Get-Date) -gt $deadline) { Write-Output "DC not healthy: $($down | ForEach-Object { $_.Name })"; exit 1 }
    Start-Sleep -Seconds 10
}

'@
        if (-not (Test-Step "HA group lab-2dc-ha (N+1, settle $settle s, drain/validate/resume scripts)" {
            $drain = & $mk 'lab-2dc-drain' (& $mark 'drain')
            $valid = & $mk 'lab-2dc-validate' ($healthy + (& $mark 'validate'))
            $resume = & $mk 'lab-2dc-resume' (& $mark 'resume')
            $st.ha = Invoke-PwApi POST /groups @{ name = 'lab-2dc-ha'; description = 'lab: the two domain controllers'; server_ids = @($dcId, $dc2Id)
                ha_cluster = $true; redundancy = 'N+1'; settle_seconds = $settle
                drain_script_id = $drain.id; validation_script_id = $valid.id; resume_script_id = $resume.id }
            Assert-True ($st.ha.ha_cluster) 'ha_cluster not set'
            # Reboot only: hold every pending update, so no Windows Update install
            # (30-90 minutes per DC) happens in this test.
            $names = @(foreach ($id in $dcId, $dc2Id) { (Invoke-PwApi GET "/servers/$id/updates").items | ForEach-Object { $_.name } }) | Where-Object { $_ } | Sort-Object -Unique
            foreach ($n in @($names)) { $null = Invoke-PwApi POST "/groups/$($st.ha.id)/holds" @{ name = $n; reason = 'lab: reboot-only deployment' } }
            "group $($st.ha.id), $(@($names).Count) updates held"
        })) { return }

        $null = Test-Step 'deployment over the two DCs: one at a time, and one always answers Kerberos' {
            foreach ($vm in 'pw-dc', 'pw-dc2') { Invoke-2dc $vm { param($f) Remove-Item $f -Force -ErrorAction SilentlyContinue } @($log) }
            $plan = Invoke-PwApi POST /deployment-plans @{ name = 'lab-2dc-plan'; description = 'lab: rolling reboot of the DCs'
                target_server_ids = @(); target_group_ids = @($st.ha.id); snapshot = $false; snapshot_required = $false
                install = @{ security_only = $true }; reboot = 'always'; checks = @(@{ kind = 'host_reachable' })
                validations = @(); revert_on_failure = $false; max_parallel = 2; max_failures = 0; health_check_timeout_sec = 900 }
            $d = Invoke-PwApi POST /deployments @{ plan_id = $plan.id }
            $st.deployment = $d.id
            $deadline = (Get-Date).AddMinutes(90)
            $seenDown = @{}; $bothDown = 0
            while (@('succeeded', 'incomplete', 'failed', 'cancelled') -notcontains $d.status) {
                Assert-True ((Get-Date) -lt $deadline) "deployment $($d.id) still $($d.status) after 90 minutes"
                $up1 = Test-2dcPort $dcIp 88; $up2 = Test-2dcPort $dc2Ip 88
                if (-not $up1) { $seenDown['pw-dc'] = $true }
                if (-not $up2) { $seenDown['pw-dc2'] = $true }
                if (-not $up1 -and -not $up2) { $bothDown++ }
                Start-Sleep -Seconds 5
                $d = Invoke-PwApi GET "/deployments/$($d.id)"
            }
            Assert-True ($d.status -eq 'succeeded') "deployment $($d.status): $($d.error) $(($d.servers | ForEach-Object { $_.error }) -join ' ')"
            Assert-True ($bothDown -eq 0) "both DCs were unreachable on port 88 in $bothDown samples"
            $n = @{}
            foreach ($vm in 'pw-dc', 'pw-dc2') {
                $n[$vm] = Invoke-2dc $vm {
                    param($f)
                    $x = @{ boot = ([DateTimeOffset](Get-CimInstance Win32_OperatingSystem).LastBootUpTime).ToUnixTimeSeconds() }
                    foreach ($l in (Get-Content $f -ErrorAction Stop)) { $p = $l -split '\s+'; if ($p.Count -ge 2) { $x[$p[0]] = [long]$p[1] } }
                    $x
                } @($log)
                Assert-True ($n[$vm]['drain'] -and $n[$vm]['validate'] -and $n[$vm]['resume']) "$vm log incomplete"
                Assert-True ($n[$vm]['drain'] -lt $n[$vm]['boot'] -and $n[$vm]['boot'] -lt $n[$vm]['resume']) "$vm order drain $($n[$vm]['drain']) boot $($n[$vm]['boot']) resume $($n[$vm]['resume'])"
                Assert-True (($n[$vm]['resume'] - $n[$vm]['boot']) -ge $settle) "$vm resumed $($n[$vm]['resume'] - $n[$vm]['boot']) s after boot (< settle $settle s)"
            }
            $first, $second = @('pw-dc', 'pw-dc2') | Sort-Object { $n[$_]['drain'] }
            # 5 s: the two clocks are synced, not identical.
            Assert-True ($n[$second]['drain'] -ge ($n[$first]['resume'] - 5)) "$second drained at $($n[$second]['drain']) before $first resumed at $($n[$first]['resume']): two DCs down"
            "$first then $second; seen down: $(($seenDown.Keys | Sort-Object) -join ', '), never both"
        }
        $null = Test-Step 'replication healthy after the rolling reboot' $replication
    } finally {
        try { Set-2dcKdc $false } catch { Add-Result FAIL 'second-dc: take pw-dc2 out of krb5.conf' ($_.Exception.Message -replace '\s+', ' ') }
        try {
            if ($st.deployment) {
                $d = Invoke-PwApi GET "/deployments/$($st.deployment)"
                if (@('succeeded', 'incomplete', 'failed', 'cancelled') -notcontains $d.status) { $null = Invoke-PwApi POST "/deployments/$($d.id)/cancel" }
            }
            # Its lab-2dc-* objects stay, to look at (the next run removes them);
            # servers it pointed at their FQDN get their settings back.
            foreach ($s in $st.restore) {
                $null = Set-PwServer $s.id @{ address = $s.address; transports = @($s.transports); credential_id = $s.credential_id; winrm_insecure = [bool]$s.winrm_insecure }
            }
        } catch { Add-Result FAIL 'second-dc: give the servers their settings back' ($_.Exception.Message -replace '\s+', ' ') }
        try {
            if ($canRevert) {
                Stop-VM -Name 'pw-dc2' -TurnOff -Force -WarningAction SilentlyContinue
                Reset-LabVM $resetSet
                if (-not $dc2WasRunning) { Stop-VM -Name 'pw-dc2' -Force -WarningAction SilentlyContinue }
                Add-Result PASS 'pw-dc and pw-dc2 restored to lab-baseline together'
            } else {
                Write-Warning 'pw-dc2 is still a DC of the lab domain. Do not restore pw-dc alone: restore pw-dc and pw-dc2 together, with pw-dc2 turned off first.'
            }
        } catch { Add-Result FAIL 'second-dc: restore both DCs' ($_.Exception.Message -replace '\s+', ' ') }
        $null = Test-Step 'pw-dc is left running' {
            if ((Get-VM -Name 'pw-dc').State -ne 'Running') { Start-VM -Name 'pw-dc'; Wait-LabDomain }
            (Get-VM -Name 'pw-dc').State -eq 'Running'
        }
    }
}
