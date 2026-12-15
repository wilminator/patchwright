# Stage 'enterprise': an enterprise with a test and a production environment,
# each with three HA pairs (domain controllers, database stand-ins, web
# stand-ins). Each test pair is the source of one tracking baseline and the
# production pair follows it, in five steps:
#   1. create the tracking baseline from the test pair; it adopts their level
#   2. add the production pair; no findings, both at revision 1
#   3. patch test
#   4. the baseline publishes the new level and production stages it
#   5. patch production from the baseline (the patch cache may serve it)
# Dot-sourced by
# Invoke-LabTests.ps1; uses its helpers and those of 40-ha-cluster.ps1
# (Get-HaclEvidence, Get-HaclMaxDown, $HaclLog). Keep it pure ASCII.
#
#   test        pwtest.test (own forest)   production  pwprod.test (own forest)
#   DCs         pwe-t-dc1   pwe-t-dc2      pwe-p-dc1   pwe-p-dc2    Server 2025
#   DB pair     pwe-t-db1   pwe-t-db2      pwe-p-db1   pwe-p-db2    Ubuntu 24.04
#   web pair    pwe-t-web1  pwe-t-web2     pwe-p-web1  pwe-p-web2   Oracle Linux 9
#   others      -                          pwe-p-ws2022 pwe-p-ws2019
#                                          pwe-p-debian pwe-p-alma  (no baseline)
#
# No trust between the forests. The web and database machines run no web or
# database software: their health check is a generic one. The domain
# controllers are real. The VMs are listed in enterprise-vms.ps1 and are this
# scenario's alone.
#
# Every run starts with fresh VMs: New-PatchwrightLab.ps1 -VM enterprise
# deletes these names and clones them from the clean base disks (never booted).
# Running lab VMs outside the scenario are shut down for the run and started
# again afterwards; nothing else happens to them. At the end the scenario VMs
# are shut down (-NoReset leaves them running). The Patchwright objects
# (lab-ent-*, servers pwe-*) stay.
#
# Runs only when named (-Stage enterprise): it needs about 32 GB of memory.
# Windows Update installs only with -IncludeWindowsUpdates. Without it the DC
# pairs are rebooted but not patched, and there is no DC baseline.

Invoke-Stage 'enterprise' 'fresh test and production environments: HA pairs, test first, baselines, then production' {
    $testDomain = 'pwtest.test'; $testNetbios = 'PWTEST'
    $prodDomain = 'pwprod.test'; $prodNetbios = 'PWPROD'
    $testAdmin = "$testNetbios\Administrator"
    $prodAdmin = "$prodNetbios\Administrator"
    $testUser = "$testNetbios\svc-pwtest"
    $prodUser = "$prodNetbios\svc-patchwright"
    $dcLog = 'C:\Windows\Temp\pw-lab-ent.log'
    $settle = 60
    $canary = 'patch'
    $labDir = Split-Path $PSScriptRoot -Parent   # this file is in stages\
    $testKey = Join-Path $LabRoot 'keys\pwtest_ed25519'
    . (Join-Path $labDir 'enterprise-vms.ps1')

    $pick = { param($envName, $role) @($EnterpriseVms | Where-Object { $_.Env -eq $envName -and $_.Role -eq $role } | ForEach-Object { $_.Name }) }
    # Reboot order: domain controllers, then databases, then web.
    $roles = @(foreach ($r in 'dc', 'db', 'web') { @{ Role = $r; Test = @(& $pick 'test' $r); Prod = @(& $pick 'prod' $r) } })
    $testVms = @($roles | ForEach-Object { $_.Test })
    $prodCore = @($roles | ForEach-Object { $_.Prod })
    $others = @(& $pick 'prod' 'other')
    $allVms = @($EnterpriseVms | ForEach-Object { $_.Name })
    $windows = @($EnterpriseVms | Where-Object { $_.Os -like 'Windows*' } | ForEach-Object { $_.Name })
    $linux = @($allVms | Where-Object { $windows -notcontains $_ })
    $testDcs = @(& $pick 'test' 'dc'); $prodDcs = @(& $pick 'prod' 'dc')
    $testDb = @(& $pick 'test' 'db'); $prodDb = @(& $pick 'prod' 'db')
    $testLinux = @($testVms | Where-Object { $linux -contains $_ })
    $prodWin = @(@($prodCore) + @($others) | Where-Object { $windows -contains $_ })
    $prodLin = @(@($prodCore) + @($others) | Where-Object { $linux -contains $_ })
    $otherWin = @($others | Where-Object { $windows -contains $_ })
    $otherLin = @($others | Where-Object { $linux -contains $_ })
    $seededUbuntu = @($testDb) + @($prodDb)
    $seededRpm = @(& $pick 'test' 'web') + @(& $pick 'prod' 'web')
    foreach ($e in $EnterpriseVms) { $Ip[$e.Name] = "$SubnetPrefix.$($e.Octet)" }

    # State shared with the Test-Step blocks (they cannot assign to our variables).
    $st = @{ groups = @{}; ha = @{}; scripts = @{}; baselines = @{}; updated = @{}; rejected = ''; release = ''; testRun = $null; ubr = @{} }

    # ------------------------------------------------------------------ Windows
    function Invoke-Ent([string]$vm, [scriptblock]$block, [object[]]$arguments = @(), [string]$user = '') {
        if (-not $user) { $user = if ($testDcs -contains $vm) { $testAdmin } elseif ($prodDcs -contains $vm) { $prodAdmin } else { "$vm\Administrator" } }
        $c = New-Object System.Management.Automation.PSCredential($user, (ConvertTo-SecureString $LabPassword -AsPlainText -Force))
        Invoke-Command -VMName $vm -Credential $c -ScriptBlock $block -ArgumentList $arguments -ErrorAction Stop
    }
    function Restart-EntDc([string]$vm, [string]$domainAdmin) {
        Stop-VM -Name $vm -Force
        Start-VM -Name $vm
        $deadline = (Get-Date).AddMinutes(25)
        while ($true) {
            try { if ((Invoke-Ent $vm { (Get-CimInstance Win32_ComputerSystem).DomainRole } @() $domainAdmin) -ge 4) { return } } catch { }
            Assert-True ((Get-Date) -lt $deadline) "$vm did not come back as a DC within 25 minutes"
            Start-Sleep -Seconds 15
        }
    }
    # AD, DNS and SYSVOL answer; DNS points at itself and then the partner.
    function Wait-EntDc([string]$vm, [string]$domain, [string]$partnerIp) {
        Invoke-Ent $vm {
            param($domain, $partner)
            $ErrorActionPreference = 'Stop'
            Import-Module ActiveDirectory
            for ($i = 0; $i -lt 60; $i++) { try { $null = Get-ADDomain -Server localhost; break } catch { Start-Sleep -Seconds 10 } }
            for ($i = 0; $i -lt 30 -and (Get-Service DNS).Status -ne 'Running'; $i++) { try { Start-Service DNS } catch { Start-Sleep -Seconds 10 } }
            $ifc = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
            Set-DnsClientServerAddress -InterfaceIndex $ifc.ifIndex -ServerAddresses '127.0.0.1', $partner
            Set-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8 -ErrorAction SilentlyContinue
            for ($i = 0; $i -lt 90 -and -not ((Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue) -and (Get-SmbShare -Name NETLOGON -ErrorAction SilentlyContinue)); $i++) { Start-Sleep -Seconds 10 }
            if (-not (Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue)) { throw 'SYSVOL is not shared after 15 minutes' }
        } @($domain, $partnerIp)
    }
    function New-EntForest([string]$vm, [string]$domain, [string]$netbios) {
        Invoke-Ent $vm {
            param($domain, $netbios, $pw)
            $ErrorActionPreference = 'Stop'
            $null = Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
            $sec = ConvertTo-SecureString $pw -AsPlainText -Force
            $null = Install-ADDSForest -DomainName $domain -DomainNetbiosName $netbios -SafeModeAdministratorPassword $sec `
                -InstallDns -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
        } @($domain, $netbios, $LabPassword) "$vm\Administrator"
        Restart-EntDc $vm "$netbios\Administrator"
    }
    function Add-EntDc([string]$vm, [string]$domain, [string]$domainAdmin, [string]$firstIp) {
        Invoke-Ent $vm {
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
        } @($firstIp, $domain, $domainAdmin, $LabPassword) "$vm\Administrator"
        Restart-EntDc $vm $domainAdmin
    }
    # The forest, its second DC, and the account Patchwright uses (an
    # administrator of this domain only, with a password of its own).
    function New-EntDomain([string]$domain, [string]$netbios, [string[]]$pair, [string]$account, [string]$password) {
        New-EntForest $pair[0] $domain $netbios
        Wait-EntDc $pair[0] $domain $Ip[$pair[1]]
        Add-EntDc $pair[1] $domain "$netbios\Administrator" $Ip[$pair[0]]
        Wait-EntDc $pair[1] $domain $Ip[$pair[0]]
        Invoke-Ent $pair[0] {
            param($domain, $name, $pw)
            $ErrorActionPreference = 'Stop'
            Import-Module ActiveDirectory
            $sec = ConvertTo-SecureString $pw -AsPlainText -Force
            New-ADUser -Name $name -SamAccountName $name -UserPrincipalName "$name@$domain" -AccountPassword $sec -Enabled $true -PasswordNeverExpires $true -Description 'Patchwright'
            Add-ADGroupMember -Identity 'S-1-5-32-544' -Members $name
        } @($domain, $account, $password)
        $trusts = Invoke-Ent $pair[0] { Import-Module ActiveDirectory; @(Get-ADTrust -Filter *).Count }
        Assert-True ($trusts -eq 0) "$domain has $trusts trusts"
    }
    # Every partition replicated from the partner without error, and a new
    # object made on either DC shows up on the other.
    function Test-EntReplication([string[]]$pair) {
        $deadline = (Get-Date).AddMinutes(12)
        $ways = @(@($pair[0], $pair[1]), @($pair[1], $pair[0]))
        while ($true) {
            $state = @(); $bad = 0
            foreach ($w in $ways) {
                $r = Invoke-Ent $w[0] {
                    param($other)
                    # A new DC can take long to get its inbound link: have the
                    # KCC build the topology now instead of on its timer.
                    $null = & repadmin.exe /kcc 2>&1
                    $null = & repadmin.exe /syncall /Ade 2>&1
                    $m = @(& repadmin.exe /showrepl $env:COMPUTERNAME /csv 2>$null | ConvertFrom-Csv | Where-Object { $_.'Source DSA' -eq $other })
                    [pscustomobject]@{ Partitions = $m.Count; Errors = @($m | Where-Object { $_.'Number of Failures' -ne '0' } | ForEach-Object { "$($_.'Naming Context')=$($_.'Last Failure Status')" }) -join ' ' }
                } @($w[1])
                if ($r.Partitions -lt 3 -or $r.Errors) { $bad++ }
                $state += "$($w[0]): $($r.Partitions) partitions from $($w[1]) $($r.Errors)"
            }
            if (-not $bad) { break }
            Assert-True ((Get-Date) -lt $deadline) ('replication not healthy: ' + ($state -join '; '))
            Start-Sleep -Seconds 20
        }
        foreach ($w in $ways) {
            $probe = 'pwent-' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
            Invoke-Ent $w[0] { param($n) Import-Module ActiveDirectory; New-ADUser -Name $n -SamAccountName $n } @($probe)
            try {
                $until = (Get-Date).AddMinutes(5)
                while (-not (Invoke-Ent $w[1] { param($n) Import-Module ActiveDirectory; [bool](Get-ADUser -Filter "SamAccountName -eq '$n'") } @($probe))) {
                    Assert-True ((Get-Date) -lt $until) "a user created on $($w[0]) did not reach $($w[1]) in 5 minutes"
                    Start-Sleep -Seconds 10
                }
            } finally {
                Invoke-Ent $w[0] { param($n) Import-Module ActiveDirectory; Remove-ADUser -Identity $n -Confirm:$false } @($probe)
            }
        }
        ($state -join '; ') + '; new objects replicate both ways'
    }
    # -------------------------------------------------------------------- Linux
    # A sh script as root. The sudo rule of pwremote allows sh only.
    function Invoke-EntRoot([string]$vm, [string]$script, [string]$doing) {
        $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($script -replace "`r", '')))
        $x = Invoke-LabSsh $Ip[$vm] 'pwremote' "echo $b64 | base64 -d | sudo -n sh"
        if ($x.Code -ne 0) { throw "$vm`: $doing failed: $($x.Text)" }
        $x.Text
    }
    # ssh with the test environment's key. (Invoke-LabSsh reads $KeyPath from
    # its caller's scope.)
    function Invoke-EntTestSsh([string]$vm, [string]$user, [string]$command) {
        $KeyPath = $testKey
        Invoke-LabSsh $Ip[$vm] $user $command
    }
    function Get-EntVersion([string]$vm, [string]$package) {
        (Invoke-EntRoot $vm "dpkg-query -W -f='`${Version}' $package" "version of $package").Trim()
    }

    # ------------------------------------------------------------------- Secrets
    # A random password of its own in <LabRoot>\keys (never printed).
    function Get-EntSecret([string]$name) {
        $file = Join-Path $LabRoot "keys\$name"
        if (-not (Test-Path $file)) {
            $chars = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
            $bytes = New-Object byte[] 18
            (New-Object System.Security.Cryptography.RNGCryptoServiceProvider).GetBytes($bytes)
            Set-Content -Path $file -Value ('Pt-' + (-join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })) + '7a') -Encoding ascii
            $null = icacls $file /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
        }
        [IO.File]::ReadAllText($file).Trim()
    }

    # ----------------------------------------------------------------- Fresh VMs
    function Test-EntPort([string]$address, [int]$port) {
        $c = New-Object System.Net.Sockets.TcpClient
        try { $ar = $c.BeginConnect($address, $port, $null, $null); $ar.AsyncWaitHandle.WaitOne(1500) -and $c.Connected } catch { $false } finally { $c.Close() }
    }
    # First-boot setup has finished, not just a port open.
    function Wait-EntVm([string]$vm) {
        $deadline = (Get-Date).AddMinutes(20)
        while ($true) {
            try {
                if ($windows -contains $vm) {
                    if ((Test-EntPort $Ip[$vm] 5986) -and (Invoke-Ent $vm { Test-Path C:\Lab\setup.done } @() "$vm\Administrator")) { return }
                } elseif (Test-EntPort $Ip[$vm] 22) {
                    if ((Invoke-LabSsh $Ip[$vm] 'pwremote' 'test -f /var/lib/cloud/instance/boot-finished').Code -eq 0) { return }
                }
            } catch { }
            Assert-True ((Get-Date) -lt $deadline) "$vm did not finish its first boot (look at its console in Hyper-V Manager)"
            Start-Sleep -Seconds 15
        }
    }
    # Nothing but Patchwright may install anything during the run.
    function Disable-EntAutoUpdates {
        foreach ($vm in $windows) {
            # Before the promotions: the local Administrator.
            Invoke-Ent $vm {
                $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
                $null = New-Item -Path $k -Force
                $null = New-ItemProperty -Path $k -Name NoAutoUpdate -PropertyType DWord -Value 1 -Force
            } @() "$vm\Administrator"
        }
        $sh = 'for u in apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service apt-daily.service apt-daily-upgrade.service dnf-makecache.timer dnf-automatic.timer; do systemctl disable --now $u >/dev/null 2>&1; done; true'
        foreach ($vm in $linux) { $null = Invoke-EntRoot $vm $sh 'turning automatic updates off' }
    }

    # --------------------------------------------------------------- Patchwright
    function Stop-EntDeployments {
        foreach ($x in @((Invoke-PwApi GET /deployments).items)) {
            if (@('pending', 'running', 'cancelling') -notcontains $x.status -or $x.plan.name -notlike 'lab-ent-*') { continue }
            try {
                if ($x.status -ne 'cancelling') { $null = Invoke-PwApi POST "/deployments/$($x.id)/cancel" }
                $null = Wait-PwDeployment $x.id 1800
            } catch { Write-Warning "cleanup deployment $($x.id): $($_.Exception.Message)" }
        }
    }
    # What an earlier run left. Its servers were on VMs that are about to go.
    function Clear-EntPatchwright {
        Remove-LabLeftovers /deployment-plans 'lab-ent-*'
        foreach ($b in @((Invoke-PwApi GET /baselines).items) | Where-Object { $_.name -like 'lab-ent-*' }) {
            foreach ($a in @((Invoke-PwApi GET "/baselines/$($b.id)/assignments").items)) {
                if ($a) { try { $null = Invoke-PwApi DELETE "/baseline-assignments/$($a.id)" } catch { Write-Warning "assignment $($a.id): $($_.Exception.Message)" } }
            }
        }
        Remove-LabLeftovers /baselines 'lab-ent-*'
        Remove-LabLeftovers /groups 'lab-ent-*'
        Remove-LabLeftovers /validation-scripts 'lab-ent-*'
        foreach ($s in @(Get-PwServer) | Where-Object { $allVms -contains $_.name }) {
            foreach ($snap in @((Invoke-PwApi GET "/servers/$($s.id)/snapshots").items) | Where-Object { $_.status -eq 'ready' -or $_.status -eq 'reverted' }) {
                try { $null = Remove-PwSnapshot $snap.id -TimeoutSec 120 } catch { Write-Warning "snapshot $($snap.id): $($_.Exception.Message)" }
            }
            try { $null = Invoke-PwApi DELETE "/servers/$($s.id)" } catch { Write-Warning "server $($s.name): $($_.Exception.Message)" }
        }
        Remove-LabLeftovers /credentials 'lab-ent-*'
        Update-ServerMap
        Update-CredMap
    }
    function Set-EntServer([string]$vm, [string]$address, [string]$transport, [string]$cred) {
        $s = Get-PwServer -Name $vm
        $id = $script:Cred[$cred].id
        if (-not $s) { $null = New-PwServer -Name $vm -Address $address -Transports $transport -CredentialId $id -WinRMInsecure -Tags lab, lab-ent }
        else { $null = Set-PwServer $s.id @{ address = $address; transports = @($transport); credential_id = $id; winrm_insecure = $true } }
    }
    # The VM is new, and so is its SSH host key.
    function Reset-EntHostKey([string]$vm) {
        try { $null = Invoke-PwApi DELETE "/servers/$((Get-PwServer -Name $vm).id)/host-key" } catch { Write-Warning "host key $vm`: $($_.Exception.Message)" }
    }
    function Invoke-EntScan([string[]]$vms) {
        $jobs = @(foreach ($vm in $vms) { @{ Vm = $vm; Job = (Start-PwScan (Get-ServerId $vm)) } })
        $bad = @(foreach ($j in $jobs) {
            try { $null = Wait-PwJob -Id $j.Job.id -TimeoutSec 2400 } catch { "$($j.Vm): $($_.Exception.Message -replace '\s+', ' ')" }
        })
        Assert-True (-not $bad.Count) ($bad -join '; ')
    }
    # Starts a saved plan. Servers whose updates could not be undone are
    # accepted (and returned): the plan would refuse them otherwise.
    function Invoke-EntDeployment([hashtable]$plan, [int]$timeoutSec) {
        $p = Invoke-PwApi POST /deployment-plans $plan
        $u = Invoke-PwApi POST "/deployment-plans/$($p.id)/undo-check" @{}
        $accept = @(@($u.problems) | Where-Object { $_ } | ForEach-Object { $_.server_id })
        $req = @{ plan_id = $p.id }
        if ($accept.Count) { $req.accept_no_snapshot = $accept }
        $d = Invoke-PwApi POST /deployments $req
        [pscustomobject]@{ D = (Wait-PwDeployment $d.id $timeoutSec); Accepted = $accept }
    }
    function Get-EntName([long]$id) { ($script:Srv.Values | Where-Object { $_.id -eq $id } | Select-Object -First 1).name }
    function Assert-EntSucceeded($run) {
        $d = $run.D
        $rows = @($d.servers | Where-Object { $_.stage -ne 'done' -or $_.error } | ForEach-Object { "$(Get-EntName $_.server_id)=$($_.stage): $($_.error)" }) -join '; '
        Assert-True ($d.status -eq 'succeeded') "deployment $($d.id) $($d.status): $($d.error) [$rows]"
        foreach ($sv in @($d.servers)) {
            Assert-True ($sv.snapshot_id -or $run.Accepted -contains $sv.server_id) "$(Get-EntName $sv.server_id) has no snapshot: $($sv.snapshot_note)"
        }
        $open = @($run.Accepted | ForEach-Object { Get-EntName $_ })
        "deployment $($d.id), $(@($d.servers).Count) servers" + $(if ($open.Count) { "; no snapshot (updates cannot be undone): $($open -join ', ')" })
    }
    # What the deployment's install jobs installed on these servers.
    function Get-EntInstalled($d, [string[]]$vms) {
        $ids = @(foreach ($vm in $vms) { Get-ServerId $vm })
        foreach ($sv in @($d.servers) | Where-Object { $ids -contains $_.server_id }) {
            foreach ($jid in @($sv.install_job_id, $sv.catchup_job_id)) {
                if (-not $jid) { continue }
                $j = Invoke-PwApi GET "/jobs/$jid"
                if ($j.PSObject.Properties['result'] -and $j.result -and $j.result.PSObject.Properties['install']) { @($j.result.install.installed) | Where-Object { $_ } }
            }
        }
    }
    # A revision's entries (the newest approved one is latest_rev).
    function Get-EntEntries([long]$id, [int]$rev) {
        @((Invoke-PwApi GET "/baselines/$id/revisions/$rev").entries | ForEach-Object {
            @{ name = $_.name; version = $_.version; arch = $(if ($_.PSObject.Properties['arch']) { [string]$_.arch } else { '' }) }
        })
    }
    # What the deployment installed, by the names a baseline uses (a KB number on Windows).
    function Get-EntInstalledNames($d, [string[]]$vms) {
        @(Get-EntInstalled $d $vms | ForEach-Object {
            if ($_.PSObject.Properties['kb'] -and $_.kb) { $_.kb } else { $_.name }
        } | Where-Object { $_ } | Sort-Object -Unique)
    }
    # Every follower of the baseline is at revision $rev, and nothing needs attention.
    function Assert-EntLevel([long]$id, [int]$rev, [int]$followers) {
        $l = Invoke-PwApi GET "/baselines/$id/levels"
        $states = (@($l.servers) | ForEach-Object { "$(Get-EntName $_.server_id)=$($_.state) (behind $($_.behind), ahead $($_.ahead))" }) -join '; '
        Assert-True ($l.rev -eq $rev -and $l.total -eq $followers -and $l.current -eq $followers) "$($l.current) of $($l.total) at revision $($l.rev), wanted $followers of $followers at $rev`: $states"
        $al = @(@((Invoke-PwApi GET "/baselines/$id/alerts").items) | Where-Object { $_ })
        Assert-True (-not $al.Count) (($al | Select-Object -First 5 | ForEach-Object { "$(Get-EntName $_.server_id): $($_.decision.name) $($_.decision.action) $($_.decision.reason)" }) -join '; ')
        "$($l.current) of $($l.total) servers at revision $($l.rev)"
    }
    # The staging jobs of revision $rev have reported for every server.
    function Wait-EntStaged([long]$id, [int]$rev, [string[]]$vms) {
        $ids = @(foreach ($vm in $vms) { Get-ServerId $vm })
        $deadline = (Get-Date).AddMinutes(45)
        while ($true) {
            $rows = @(@((Invoke-PwApi GET "/baselines/$id/staging").items) | Where-Object { $_ -and $_.rev -eq $rev -and $ids -contains $_.server_id })
            if ($rows.Count -eq $ids.Count) { return $rows }
            Assert-True ((Get-Date) -lt $deadline) "revision $rev was staged on $($rows.Count) of $($ids.Count) servers after 45 minutes (look at the stage jobs)"
            Start-Sleep -Seconds 15
        }
    }
    function Test-EntHas([object[]]$packages, $entry) {
        @($packages | Where-Object { $_.name -eq $entry.name -and (-not $entry.arch -or $_.arch -eq $entry.arch) -and ($_.source -eq 'hotfix' -or $_.version -ceq $entry.version) }).Count -gt 0
    }

    # ------------------------------------------------------------------ Evidence
    # A DC's log, in the shape Get-HaclEvidence returns for Linux.
    function Get-EntDcEvidence([string]$vm) {
        $best = $null
        foreach ($i in 1..3) {
            $t0 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
            $g = Invoke-Ent $vm { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0 }
            $t1 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
            if (-not $best -or ($t1 - $t0) -lt $best.Rtt) { $best = @{ Rtt = $t1 - $t0; Offset = $g - ($t0 + $t1) / 2 } }
        }
        $x = Invoke-Ent $vm {
            param($f)
            @{ boot = ([DateTimeOffset](Get-CimInstance Win32_OperatingSystem).LastBootUpTime).ToUnixTimeSeconds(); lines = @(Get-Content $f -ErrorAction SilentlyContinue) }
        } @($dcLog)
        $inv = [Globalization.CultureInfo]::InvariantCulture
        $times = { param($k) @(foreach ($l in $x.lines) { $p = "$l" -split '\s+'; if ($p.Count -ge 2 -and $p[0] -eq $k) { [double]::Parse($p[1], $inv) - $best.Offset } }) }
        [pscustomobject]@{ Vm = $vm; Boot = $x.boot - $best.Offset; Drain = @(& $times 'drain'); Validate = @(& $times 'validate'); Resume = @(& $times 'resume') }
    }
    function Clear-EntLogs([string]$envName) {
        foreach ($r in $roles) {
            foreach ($vm in $r[$envName]) {
                if ($r.Role -eq 'dc') { Invoke-Ent $vm { param($f) Remove-Item $f -Force -ErrorAction SilentlyContinue } @($dcLog) }
                else { $null = Invoke-EntRoot $vm "rm -f $HaclLog" 'clearing the log' }
            }
        }
    }
    # From the hosts' own logs: every node drained, rebooted and resumed once,
    # never both nodes of a pair down, and DCs before DBs before web.
    function Assert-EntHa([string]$envName) {
        $text = @(); $prevEnd = $null; $prevRole = ''
        foreach ($r in $roles) {
            $ev = @{}
            foreach ($vm in $r[$envName]) {
                $ev[$vm] = if ($r.Role -eq 'dc') { Get-EntDcEvidence $vm } else { Get-HaclEvidence $vm }
                $e = $ev[$vm]
                Assert-True ($e.Drain.Count -eq 1 -and $e.Resume.Count -eq 1 -and $e.Validate.Count -ge 1) "$vm`: drain/validate/resume ran $($e.Drain.Count)/$($e.Validate.Count)/$($e.Resume.Count) times"
                Assert-True ($e.Drain[0] -lt ($e.Boot + $HaclSlack) -and $e.Boot -lt $e.Resume[0]) "$vm`: boot is not between drain and resume"
            }
            $max = Get-HaclMaxDown $ev
            Assert-True ($max -le 1) "$($r.Role) pair: $max nodes down at once"
            $start = ($ev.Values | ForEach-Object { $_.Drain[0] } | Measure-Object -Minimum).Minimum
            if ($prevRole) { Assert-True ($start -ge ($prevEnd - $HaclSlack)) "$($r.Role) was drained $([int]($prevEnd - $start)) s before the $prevRole pair had resumed" }
            $prevEnd = ($ev.Values | ForEach-Object { $_.Resume[0] } | Measure-Object -Maximum).Maximum
            $prevRole = $r.Role
            $text += "$($r.Role): " + (($ev.Values | Sort-Object { $_.Drain[0] } | ForEach-Object { $_.Vm }) -join ' then ')
        }
        ($text -join '; ') + '; never both of a pair'
    }

    # ----------------------------------------------------------------------- Run
    $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $elevated) { Add-Result FAIL 'enterprise' 'needs an elevated run to clone the VMs: .\Invoke-LabElevated.ps1 test health,enterprise'; return }
    # Running lab VMs of other stages: off for the run, to free memory.
    $wasRunning = @(Get-VM | Where-Object { $_.Notes -like 'patchwright-lab:*' -and $_.State -eq 'Running' -and $allVms -notcontains $_.Name } | ForEach-Object { $_.Name })

    try {
        Stop-EntDeployments
        Clear-EntPatchwright

        # ------------------------------------------------------------- Fresh VMs
        if (-not (Test-Step "$($allVms.Count) scenario VMs destroyed and cloned again from clean base disks" {
            foreach ($vm in $wasRunning) { Stop-VM -Name $vm -Force -WarningAction SilentlyContinue }
            $started = Get-Date
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $labDir 'New-PatchwrightLab.ps1') `
                -VM enterprise -NoElevatedRunner -WaitMinutes 60 -SubnetPrefix $SubnetPrefix -LabRoot $LabRoot | Out-Host
            Assert-True ($LASTEXITCODE -eq 0) "New-PatchwrightLab.ps1 -VM enterprise ended with exit code $LASTEXITCODE"
            foreach ($vm in $allVms) {
                $v = Get-VM -Name $vm -ErrorAction SilentlyContinue
                Assert-True ($v -and $v.Notes -like "$EnterpriseNote*" -and $v.CreationTime -ge $started.AddMinutes(-1)) "$vm was not created by this run"
            }
            foreach ($vm in $allVms) { Wait-EntVm $vm }
            Disable-EntAutoUpdates
            $true
        })) { return }

        # -------------------------------------------------- Secrets of each side
        if (-not (Test-Step 'own account passwords per environment, own SSH key for test' {
            if (-not (Test-Path $testKey)) {
                $kg = (Get-Command ssh-keygen.exe -ErrorAction Stop).Source
                Start-Process -FilePath $kg -NoNewWindow -Wait -ArgumentList "-q -t ed25519 -N `"`" -C patchwright-lab-test -f `"$testKey`""
                $null = icacls $testKey /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
            }
            $null = Get-EntSecret 'pwtest-password.txt'
            $null = Get-EntSecret 'pwprod-password.txt'
            $true
        })) { return }
        $testPassword = Get-EntSecret 'pwtest-password.txt'
        $prodPassword = Get-EntSecret 'pwprod-password.txt'

        # ---------------------------------------------------------------- Domains
        if (-not (Test-Step "new forest $testDomain (two DCs, no trust)" { New-EntDomain $testDomain $testNetbios $testDcs 'svc-pwtest' $testPassword; $true })) { return }
        if (-not (Test-Step "new forest $prodDomain (two DCs, no trust)" { New-EntDomain $prodDomain $prodNetbios $prodDcs 'svc-patchwright' $prodPassword; $true })) { return }
        if (-not (Test-Step "replication healthy in $testDomain" { Test-EntReplication $testDcs })) { return }
        if (-not (Test-Step "replication healthy in $prodDomain" { Test-EntReplication $prodDcs })) { return }

        # ------------------------------------------------------------ Linux hosts
        if (-not (Test-Step 'test Linux servers have their own login (pwtest, test key)' {
            $pub = (Get-Content "$testKey.pub" -Raw).Trim()
            foreach ($vm in $testLinux) {
                $sh = @"
set -e
id pwtest >/dev/null 2>&1 || useradd -m -s /bin/bash pwtest
usermod -p '*' pwtest
install -d -m 700 -o pwtest -g pwtest /home/pwtest/.ssh
echo '$pub' > /home/pwtest/.ssh/authorized_keys
chown pwtest:pwtest /home/pwtest/.ssh/authorized_keys
chmod 600 /home/pwtest/.ssh/authorized_keys
printf 'Defaults:pwtest !requiretty\npwtest ALL=(root) NOPASSWD: /bin/sh, /usr/bin/sh\n' > /etc/sudoers.d/pwtest
chmod 440 /etc/sudoers.d/pwtest
visudo -cf /etc/sudoers.d/pwtest >/dev/null
command -v restorecon >/dev/null && restorecon -R /home/pwtest/.ssh || true
"@
                $null = Invoke-EntRoot $vm $sh 'creating pwtest'
                $x = Invoke-EntTestSsh $vm 'pwtest' 'id -un'
                Assert-True ($x.Code -eq 0 -and $x.Text -eq 'pwtest') "$vm`: test key login: $($x.Text)"
            }
            $testLinux -join ', '
        })) { return }

        # Older versions that are still downloadable, so there is something to
        # patch and to undo. Test and production get the same treatment.
        if (-not (Test-Step "DB pairs put back to release versions (canary package '$canary'), web pairs where the repositories allow" {
            $apt = @"
export DEBIAN_FRONTEND=noninteractive
apt='apt-get -o DPkg::Lock::Timeout=600'
`$apt -q update >/dev/null || exit 1
for p in $canary less wget nano; do
  v=`$(apt-cache madison `$p | grep noble/main | head -n1 | cut -d'|' -f2 | tr -d ' ')
  [ -n "`$v" ] || continue
  `$apt install -y -q --allow-downgrades --no-remove "`$p=`$v" >/dev/null 2>&1 || echo "kept `$p"
done
v=`$(apt-cache madison $canary | grep noble/main | head -n1 | cut -d'|' -f2 | tr -d ' ')
echo "release=`$v"
"@
            $release = @{}
            foreach ($vm in $seededUbuntu) {
                $out = Invoke-EntRoot $vm $apt 'seeding old versions'
                Assert-True ($out -match '(?m)^release=(\S+)') "$vm`: no release version of $canary`: $out"
                $release[$vm] = $Matches[1]
                Assert-True ((Get-EntVersion $vm $canary) -eq $release[$vm]) "$vm`: $canary is not at $($release[$vm])"
            }
            Assert-True (@($release.Values | Sort-Object -Unique).Count -eq 1) 'the DB servers see different release versions'
            $st.release = $release[$testDb[0]]
            foreach ($vm in $seededRpm) {
                $null = Invoke-EntRoot $vm 'for p in less tar nano; do dnf -y -q downgrade $p >/dev/null 2>&1; done; true' 'seeding old versions'
            }
            "$canary $($st.release)"
        })) { return }

        # ------------------------------------------- Credentials, servers, groups
        if (-not (Test-Step 'credentials (separate per environment) and servers' {
            $null = New-PwCredential -Name lab-ent-test-ssh -Kind ssh_key -Username pwtest -PrivateKeyFile $testKey -Sudo
            $null = New-PwCredential -Name lab-ent-test-windows -Kind winrm_password -Username $testUser -Password $testPassword
            $null = New-PwCredential -Name lab-ent-prod-ssh -Kind ssh_key -Username pwremote -PrivateKeyFile $KeyPath -Sudo
            $null = New-PwCredential -Name lab-ent-prod-windows -Kind winrm_password -Username $prodUser -Password $prodPassword
            $null = New-PwCredential -Name lab-ent-prod-local -Kind winrm_password -Username '.\pwremote' -Password $LabPassword
            Update-CredMap
            foreach ($vm in $testDcs) { Set-EntServer $vm $Ip[$vm] 'winrm' 'lab-ent-test-windows' }
            foreach ($vm in $testLinux) { Set-EntServer $vm $Ip[$vm] 'ssh' 'lab-ent-test-ssh' }
            foreach ($vm in $prodDcs) { Set-EntServer $vm $Ip[$vm] 'winrm' 'lab-ent-prod-windows' }
            foreach ($vm in $prodLin) { Set-EntServer $vm $Ip[$vm] 'ssh' 'lab-ent-prod-ssh' }
            foreach ($vm in $otherWin) { Set-EntServer $vm $Ip[$vm] 'winrm' 'lab-ent-prod-local' }
            foreach ($vm in $linux) { Reset-EntHostKey $vm }
            Update-ServerMap
            $null = Get-OrCreateOsProvider
            "$($allVms.Count) servers"
        })) { return }
        if (-not (Test-Step 'every server scans' { Invoke-EntScan $allVms; $allVms -join ', ' })) { return }

        # --------------------------------------------- Test cannot reach production
        $null = Test-Step 'the test domain account and the test SSH key are refused by production servers' {
            $dc = $prodDcs[0]; $lx = @(& $pick 'prod' 'web')[0]
            foreach ($t in @(@{ Vm = $dc; Transport = 'winrm'; Test = 'lab-ent-test-windows'; Prod = 'lab-ent-prod-windows' },
                    @{ Vm = $lx; Transport = 'ssh'; Test = 'lab-ent-test-ssh'; Prod = 'lab-ent-prod-ssh' })) {
                try {
                    Set-EntServer $t.Vm $Ip[$t.Vm] $t.Transport $t.Test
                    $j = Start-PwScan (Get-ServerId $t.Vm) | Wait-PwJob -TimeoutSec 900 -AllowFailure
                    Assert-True ($j.status -eq 'failed') "$($t.Vm): scan with the test credential $($j.status)"
                    Assert-True ([string]$j.error -match '(?i)401|unauthori|authenticat|denied|logon') "$($t.Vm): failed, but not for authentication: $($j.error)"
                } finally {
                    Set-EntServer $t.Vm $Ip[$t.Vm] $t.Transport $t.Prod
                    Invoke-EntScan @($t.Vm)
                }
            }
            $c = New-Object System.Management.Automation.PSCredential($testUser, (ConvertTo-SecureString $testPassword -AsPlainText -Force))
            $in = $false
            try { $null = Invoke-Command -VMName $dc -Credential $c -ScriptBlock { 1 } -ErrorAction Stop; $in = $true } catch { }
            Assert-True (-not $in) "$testUser can log on to $dc"
            foreach ($u in 'pwtest', 'pwremote') {
                $x = Invoke-EntTestSsh $lx $u 'true'
                Assert-True ($x.Code -ne 0 -and $x.Text -match 'Permission denied') "$lx took the test key for $u (exit $($x.Code))"
            }
            'WinRM, PowerShell Direct and SSH all refused'
        }

        # ------------------------------------------- Health scripts, HA, rules
        if (-not (Test-Step 'health scripts, HA pairs (N+1) in both environments, reboot order DCs, DBs, web; patching groups' {
            $mk = { param($n, $os, $body) (Invoke-PwApi POST /validation-scripts @{ name = $n; os_family = $os; shell = $(if ($os -eq 'windows') { 'powershell' } else { 'posix' }); timeout_sec = 900; script = $(if ($os -eq 'windows') { $body } else { $body -replace "`r", '' }) }).id }
            $line = { param($k) "echo `"$k `$(date +%s.%N)`" | sudo -n sh -c 'cat >> $HaclLog'`n" }
            $health = @'
i=0
while :; do
  s=$(systemctl is-system-running 2>/dev/null)
  case "$s" in running|degraded) break ;; esac
  i=$((i+1)); [ $i -lt 60 ] || { echo "system is $s"; exit 1; }
  sleep 5
done
systemctl is-active --quiet ssh || systemctl is-active --quiet sshd || { echo 'sshd is not running'; exit 1; }
t=$(mktemp /var/tmp/pw-health.XXXXXX) || { echo '/var is not writable'; exit 1; }
rm -f "$t"
if command -v dpkg >/dev/null; then
  [ -z "$(dpkg --audit)" ] || { echo 'dpkg reports broken packages'; exit 1; }
else
  rpm -q bash >/dev/null || { echo 'the rpm database does not answer'; exit 1; }
fi

'@
            $mark = { param($k) "Add-Content -Path '$dcLog' -Value ('$k ' + ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0).ToString([Globalization.CultureInfo]::InvariantCulture)) -ErrorAction Stop`r`n" }
            $dcHealth = @'
$deadline = (Get-Date).AddMinutes(12)
while ($true) {
    $why = ''
    $down = @(Get-Service NTDS, DNS, Kdc, Netlogon | Where-Object { $_.Status -ne 'Running' })
    if ($down.Count) { $why = "not running: $(($down | ForEach-Object { $_.Name }) -join ' ')" }
    elseif (-not (Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue)) { $why = 'SYSVOL is not shared' }
    else {
        $null = & repadmin.exe /syncall /Ade 2>&1
        $rows = @(& repadmin.exe /showrepl $env:COMPUTERNAME /csv 2>$null | ConvertFrom-Csv)
        if (-not $rows.Count) { $why = 'repadmin lists no replication partner' }
        elseif (@($rows | Where-Object { $_.'Number of Failures' -ne '0' }).Count) { $why = 'replication failures' }
    }
    if (-not $why) { break }
    if ((Get-Date) -gt $deadline) { Write-Output "DC not healthy: $why"; exit 1 }
    Start-Sleep -Seconds 15
}

'@
            $st.scripts.linux = @{ drain = (& $mk 'lab-ent-linux-drain' 'linux' (& $line 'drain')); validate = (& $mk 'lab-ent-linux-health' 'linux' ($health + (& $line 'validate'))); resume = (& $mk 'lab-ent-linux-resume' 'linux' (& $line 'resume')) }
            $st.scripts.windows = @{ drain = (& $mk 'lab-ent-dc-drain' 'windows' (& $mark 'drain')); validate = (& $mk 'lab-ent-dc-health' 'windows' ($dcHealth + (& $mark 'validate'))); resume = (& $mk 'lab-ent-dc-resume' 'windows' (& $mark 'resume')) }
            $st.scripts.fail = & $mk 'lab-ent-fail' 'linux' "echo 'deliberate failure'`nexit 1`n"

            $group = { param($n, $desc, $vms) Invoke-PwApi POST /groups @{ name = $n; description = $desc; server_ids = @(foreach ($vm in $vms) { Get-ServerId $vm }) } }
            $st.groups.test = & $group 'lab-ent-test' 'lab: patching group, all test servers' $testVms
            $st.groups.windows = & $group 'lab-ent-prod-windows' 'lab: patching group, production Windows' $prodWin
            $st.groups.linux = & $group 'lab-ent-prod-linux' 'lab: patching group, production Linux' $prodLin
            foreach ($envName in 'test', 'prod') {
                $before = $null
                foreach ($r in $roles) {
                    $sc = if ($r.Role -eq 'dc') { $st.scripts.windows } else { $st.scripts.linux }
                    $g = Invoke-PwApi POST /groups @{ name = "lab-ent-ha-$envName-$($r.Role)"; description = "lab: HA pair ($envName $($r.Role))"
                        server_ids = @(foreach ($vm in $r[$envName]) { Get-ServerId $vm }); ha_cluster = $true; redundancy = 'N+1'; settle_seconds = $settle
                        drain_script_id = $sc.drain; validation_script_id = $sc.validate; resume_script_id = $sc.resume }
                    $st.ha["$envName-$($r.Role)"] = $g
                    if ($before) { $null = Invoke-PwApi POST /reboot-dependencies @{ before_group_id = $before.id; after_group_id = $g.id } }
                    $before = $g
                }
            }
            $true
        })) { return }

        # ------------- Step 1: a tracking baseline per pair, sources = test
        foreach ($r in $roles) {
            $role = $r.Role
            if ($role -eq 'dc' -and -not $IncludeWindowsUpdates) { Add-Result SKIP 'baseline lab-ent-dc' 'Windows updates are not included'; continue }
            $null = Test-Step "step 1: tracking baseline lab-ent-$role adopts the test pair's current level" {
                $bl = Invoke-PwApi POST /baselines @{ name = "lab-ent-$role"; description = "lab: what the test $role pair runs"; kind = 'tracking'
                    source_group_ids = @($st.ha["test-$role"].id); cache_mode = 'repo_first' }
                Assert-True ($bl.kind -eq 'tracking' -and $bl.sources -eq $r.Test.Count -and $bl.latest_rev -eq 1) "kind $($bl.kind), sources $($bl.sources), revision $($bl.latest_rev)"
                $entries = @(Get-EntEntries $bl.id 1)
                Assert-True ($entries.Count -gt 0) 'revision 1 is empty'
                if ($role -eq 'db') {
                    $c = @($entries | Where-Object { $_.name -eq $canary })
                    Assert-True ($c.Count -and $c[0].version -eq $st.release) "revision 1 does not have $canary $($st.release)"
                }
                $edited = $false
                try { $null = Invoke-PwApi POST "/baselines/$($bl.id)/revisions" @{ entries = @($entries[0]) }; $edited = $true } catch { }
                Assert-True (-not $edited) 'a tracking baseline took a hand-written revision'
                $st.baselines[$role] = @{ Id = $bl.id }
                "$($entries.Count) entries from $($bl.sources) servers"
            }
        }

        # ------------------------ Step 2: production follows, nothing to report
        foreach ($r in $roles) {
            $role = $r.Role
            if (-not $st.baselines.ContainsKey($role)) { continue }
            $null = Test-Step "step 2: the production $role pair follows lab-ent-$role without findings" {
                $id = $st.baselines[$role].Id
                $a = Invoke-PwApi PUT "/baselines/$id/assignments" @{ group_id = $st.ha["prod-$role"].id }
                $warns = @(@($a.warnings) | Where-Object { $_ })
                Assert-True (-not $warns.Count) ($warns -join '; ')
                Assert-EntLevel $id 1 $r.Prod.Count
            }
        }

        # ----------------------------------------------- A change test rejects
        if (-not (Test-Step "test: an update of '$canary' on $($testDb[0]) fails validation and is reverted" {
            $id = Get-ServerId $testDb[0]
            $offer = @((Invoke-PwApi GET "/servers/$id/updates").items | Where-Object { $_.name -eq $canary })
            Assert-True ($offer.Count -ge 1) "no update offered for $canary ($($st.release))"
            $st.rejected = [string]$offer[0].new_version
            $p = Invoke-PwApi POST /deployment-plans @{ name = 'lab-ent-plan-reject'; description = 'lab: a change that fails on test'
                target_server_ids = @($id); target_group_ids = @(); snapshot = $true; snapshot_required = $true
                install = @{ packages = @($canary) }; reboot = 'never'; checks = @(); validations = @(@{ script_id = $st.scripts.fail; version = 0 })
                revert_on_failure = $true; max_parallel = 1; max_failures = 0; health_check_timeout_sec = 900 }
            $d = Wait-PwDeployment (Invoke-PwApi POST /deployments @{ plan_id = $p.id }).id 3600
            $sv = @($d.servers)[0]
            Assert-True ($d.status -eq 'failed' -and $sv.reverted) "deployment $($d.status), reverted $($sv.reverted), error $($sv.error)"
            Assert-True ($sv.output -match 'deliberate failure') 'validation output not captured'
            $job = Invoke-PwApi GET "/jobs/$($sv.install_job_id)"
            Assert-True (@($job.result.install.installed | Where-Object { $_.name -eq $canary }).Count) "$canary was not updated, so there was nothing to revert"
            $now = Get-EntVersion $testDb[0] $canary
            Assert-True ($now -eq $st.release) "$canary is '$now' after the revert, was '$($st.release)'"
            Invoke-EntScan @($testDb[0])
            "$canary $($st.rejected) installed, rejected, back at $now"
        })) { return }

        # ----------------------------------------------- Step 3: patch all of test
        if (-not (Test-Step 'test: holds for what must not be installed' {
            # The rejected package stays held on the test DB pair.
            $null = Invoke-PwApi POST "/groups/$($st.ha['test-db'].id)/holds" @{ name = $canary; reason = 'lab: rejected by validation' }
            if ($IncludeWindowsUpdates) { return "$canary held" }
            $names = @(foreach ($vm in $testDcs) { (Invoke-PwApi GET "/servers/$(Get-ServerId $vm)/updates").items | ForEach-Object { $_.name } }) | Where-Object { $_ } | Sort-Object -Unique
            foreach ($n in @($names)) { $null = Invoke-PwApi POST "/groups/$($st.ha['test-dc'].id)/holds" @{ name = $n; reason = 'lab: no Windows updates in this run' } }
            "$canary held; $(@($names).Count) Windows updates held (no -IncludeWindowsUpdates)"
        })) { return }

        if (-not (Test-Step 'test: all servers patched with snapshots, validation and revert_on_failure' {
            Clear-EntLogs 'Test'
            $st.testRun = Invoke-EntDeployment @{ name = 'lab-ent-plan-test'; description = 'lab: patch all test servers'
                target_server_ids = @(); target_group_ids = @($st.groups.test.id); snapshot = $true; snapshot_required = $true
                install = @{}; reboot = 'always'; checks = @(@{ kind = 'host_reachable' }); validations = @()
                revert_on_failure = $true; max_parallel = $testVms.Count; max_failures = 0; health_check_timeout_sec = 3600 } $(if ($IncludeWindowsUpdates) { 21600 } else { 7200 })
            Assert-EntSucceeded $st.testRun
        })) { return }
        $null = Test-Step 'test: never both nodes of a pair down; DCs, then DBs, then web' { Assert-EntHa 'Test' }
        $null = Test-Step "replication healthy in $testDomain after patching" { Test-EntReplication $testDcs }
        if (-not (Test-Step "test: the rejected $canary is not on the test DB pair" {
            foreach ($vm in $testDb) { $v = Get-EntVersion $vm $canary; Assert-True ($v -eq $st.release) "$vm has $canary $v" }
            Invoke-EntScan $testVms
            $true
        })) { return }

        # ------------------- Step 4: the baselines follow, production stages
        foreach ($r in $roles) {
            $role = $r.Role
            if (-not $st.baselines.ContainsKey($role)) { continue }
            $null = Test-Step "step 4: lab-ent-$role publishes the test pair's new level and production stages it" {
                $id = $st.baselines[$role].Id
                $names = @(Get-EntInstalledNames $st.testRun.D $r.Test)
                if (-not $names.Count) {
                    Assert-True ((Invoke-PwApi GET "/baselines/$id").latest_rev -eq 1) 'nothing was installed on test, yet a revision was published'
                    return "nothing was pending on the test $role pair: still revision 1"
                }
                # Published just after the deployment is marked succeeded.
                $deadline = (Get-Date).AddMinutes(5)
                while (($bl = Invoke-PwApi GET "/baselines/$id").latest_rev -lt 2) {
                    Assert-True ((Get-Date) -lt $deadline) "no new revision 5 minutes after deployment $($st.testRun.D.id)"
                    Start-Sleep -Seconds 5
                }
                $rev = [int]$bl.latest_rev
                $entries = @(Get-EntEntries $id $rev)
                $have = @{}
                foreach ($vm in $r.Test) { $have[$vm] = @((Invoke-PwApi GET "/servers/$(Get-ServerId $vm)/packages").items) }
                $new = @($entries | Where-Object { $names -contains $_.name })
                if ($role -ne 'dc') {
                    # An update can replace a package (rsyslog takes over
                    # rsyslog-logrotate): what no server has is not part of a level.
                    $present = @($names | Where-Object { $n = $_; @($r.Test | Where-Object { @($have[$_] | Where-Object { $_.name -eq $n }).Count }).Count })
                    $missing = @($present | Where-Object { $n = $_; -not @($new | Where-Object { $_.name -eq $n }).Count })
                    Assert-True (-not $missing.Count) "installed on test but not in revision $rev`: $(($missing | Select-Object -First 8) -join ' ')"
                    $off = @($new | Where-Object { $e = $_; -not @($r.Test | Where-Object { Test-EntHas $have[$_] $e }).Count })
                    Assert-True (-not $off.Count) "revision $rev names versions no test server has: $(($off | Select-Object -First 8 | ForEach-Object { "$($_.name) $($_.version)" }) -join '; ')"
                }
                if ($role -eq 'db') {
                    $c = @($entries | Where-Object { $_.name -eq $canary })
                    Assert-True ($c.Count -and $c[0].version -eq $st.release) "revision $rev does not keep $canary at $($st.release)"
                }
                $rows = @(Wait-EntStaged $id $rev $r.Prod)
                $text = @(foreach ($row in $rows) {
                    $vm = Get-EntName $row.server_id
                    $fail = @(@($row.failures) | Where-Object { $_ })
                    Assert-True (-not $fail.Count -and $row.done -eq $row.total) "$vm staged $($row.done)/$($row.total): $(($fail | Select-Object -First 5) -join '; ')"
                    # A full level is staged as a difference, not as a whole.
                    Assert-True ($row.total -lt $entries.Count) "$vm was told to download all $($row.total) entries"
                    "$vm $($row.done)/$($row.total)"
                })
                foreach ($vm in $r.Prod) {
                    $blocked = @(@((Invoke-PwApi GET "/servers/$(Get-ServerId $vm)/baselines").effective.decisions) | Where-Object { $_ -and $_.action -eq 'blocked' })
                    Assert-True (-not $blocked.Count) "$vm would fail its preflight: $(($blocked | Select-Object -First 5 | ForEach-Object { "$($_.name) $($_.want): $($_.reason)" }) -join '; ')"
                }
                $st.updated[$role] = @{ Rev = $rev; Names = $names }
                "revision $rev, $($entries.Count) entries; staged $($text -join ', ')"
            }
        }

        foreach ($vm in $testDcs) { $st.ubr[$vm] = Invoke-Ent $vm { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR } }

        # ----------------------------------------------- Step 5: patch production
        if (-not (Test-Step "production DB pair is offered the rejected $canary" {
            foreach ($vm in $prodDb) {
                $u = @((Invoke-PwApi GET "/servers/$(Get-ServerId $vm)/updates").items | Where-Object { $_.name -eq $canary })
                Assert-True ($u.Count -and $u[0].new_version -eq $st.rejected) "$vm is not offered $canary $($st.rejected), so nothing would be proved"
            }
            $true
        })) { return }
        if (-not (Test-Step 'step 5: production Windows and Linux patched from the baselines' {
            Clear-EntLogs 'Prod'
            $run = Invoke-EntDeployment @{ name = 'lab-ent-plan-prod'; description = 'lab: production, baselines only'
                target_server_ids = @(); target_group_ids = @($st.groups.windows.id, $st.groups.linux.id); snapshot = $true; snapshot_required = $true
                apply_baselines = $true; install = @{}; reboot = 'always'; checks = @(@{ kind = 'host_reachable' }); validations = @()
                revert_on_failure = $true; max_parallel = ($prodWin.Count + $prodLin.Count); max_failures = 0; health_check_timeout_sec = 3600 } $(if ($IncludeWindowsUpdates) { 21600 } else { 7200 })
            Assert-EntSucceeded $run
        })) { return }
        $null = Test-Step 'production: never both nodes of a pair down; DCs, then DBs, then web' { Assert-EntHa 'Prod' }
        $null = Test-Step "replication healthy in $prodDomain after patching" { Test-EntReplication $prodDcs }
        $null = Test-Step 'production scans after patching' { Invoke-EntScan $prodCore; $true }

        foreach ($r in $roles) {
            $role = $r.Role
            if (-not $st.updated.ContainsKey($role)) { Add-Result SKIP "$role`: production versions equal test's" 'no new revision for this pair'; continue }
            $null = Test-Step "$role`: production versions equal test's" {
                $names = $st.updated[$role].Names
                if ($role -eq 'db') { $names = @($names) + $canary }
                $entries = @(Get-EntEntries $st.baselines[$role].Id $st.updated[$role].Rev | Where-Object { $names -contains $_.name })
                $have = @{}
                foreach ($vm in @($r.Test) + @($r.Prod)) { $have[$vm] = @((Invoke-PwApi GET "/servers/$(Get-ServerId $vm)/packages").items) }
                # A Windows update that is not listed as a hotfix on test cannot be compared.
                if ($role -eq 'dc') { $entries = @($entries | Where-Object { $e = $_; Test-EntHas $have[$r.Test[0]] $e }) }
                $diff = @(foreach ($e in $entries) {
                    foreach ($vm in $have.Keys) { if (-not (Test-EntHas $have[$vm] $e)) { "$vm lacks $($e.name) $($e.version)" } }
                })
                Assert-True (-not $diff.Count) (($diff | Select-Object -First 8) -join '; ')
                if ($role -eq 'dc') {
                    foreach ($vm in $r.Prod) { $st.ubr[$vm] = Invoke-Ent $vm { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR } }
                    Assert-True (@($st.ubr.Values | Sort-Object -Unique).Count -eq 1) ('OS build revisions differ: ' + (($st.ubr.Keys | ForEach-Object { "$_=$($st.ubr[$_])" }) -join ' '))
                }
                "$($entries.Count) entries identical on $($have.Count) servers"
            }
        }
        foreach ($r in $roles) {
            $role = $r.Role
            if (-not $st.baselines.ContainsKey($role)) { continue }
            $null = Test-Step "$role`: the baseline shows the production pair at its newest revision" {
                $id = $st.baselines[$role].Id
                Assert-EntLevel $id ([int](Invoke-PwApi GET "/baselines/$id").latest_rev) $r.Prod.Count
            }
        }
        $null = Test-Step "the rejected $canary did not reach production" {
            foreach ($vm in $prodDb) {
                $v = Get-EntVersion $vm $canary
                Assert-True ($v -ne $st.rejected -and $v -eq $st.release) "$vm has $canary $v (rejected $($st.rejected), was $($st.release))"
            }
            "still $($st.release)"
        }

        # Servers without a baseline: the plan above only rebooted them.
        $rest = @($otherLin)
        if ($IncludeWindowsUpdates) { $rest += $otherWin } elseif ($otherWin.Count) { Add-Result SKIP 'other Windows servers: updates' 'Windows updates are not included' }
        if ($rest.Count) {
            $null = Test-Step "other production servers (no baseline) patched: $($rest -join ', ')" {
                $run = Invoke-EntDeployment @{ name = 'lab-ent-plan-others'; description = 'lab: production servers without a test counterpart'
                    target_server_ids = @(foreach ($vm in $rest) { Get-ServerId $vm }); target_group_ids = @(); snapshot = $true; snapshot_required = $true
                    install = @{}; reboot = 'if_required'; checks = @(@{ kind = 'host_reachable' }); validations = @()
                    revert_on_failure = $true; max_parallel = $rest.Count; max_failures = 0; health_check_timeout_sec = 3600 } $(if ($IncludeWindowsUpdates) { 21600 } else { 7200 })
                Assert-EntSucceeded $run
            }
        }
    } finally {
        try { Stop-EntDeployments } catch { Write-Warning "enterprise: $($_.Exception.Message)" }
        if (-not $NoReset) {
            # Only VMs with this scenario's names and mark.
            foreach ($v in @(Get-VM | Where-Object { $allVms -contains $_.Name -and $_.Notes -like "$EnterpriseNote*" -and $_.State -ne 'Off' })) {
                try { Stop-VM -VM $v -Force -WarningAction SilentlyContinue } catch { Write-Warning "enterprise: $($v.Name): $($_.Exception.Message)" }
            }
        }
        foreach ($vm in $wasRunning) {
            try { if ((Get-VM -Name $vm).State -ne 'Running') { Start-VM -Name $vm } } catch { Add-Result FAIL "enterprise: start $vm again" ($_.Exception.Message -replace '\s+', ' ') }
        }
        if ($wasRunning -contains 'pw-dc') { try { Wait-LabDomain } catch { Write-Warning "enterprise: $($_.Exception.Message)" } }
    }
}
