# 40-ha-cluster.ps1 - HA cluster groups of 3 and 4 nodes (docs/groups.md,
# internal/deploy/cluster.go). Dot-sourced by Invoke-LabTests.ps1; extends
# the two-node 'ha-groups' stage. Every invariant is proved from what the
# hosts themselves recorded (drain / validate / resume lines with their own
# clock, boot id, uptime), not only from what the API reports.

$HaclLog = '/var/log/pw-lab-hacl.log'
$HaclSettle = 60     # seconds a rebooted node must stay up
$HaclSlack = 3.0     # seconds of clock measurement error tolerated between hosts

# Running deployments of this stage are cancelled and waited for.
function Stop-HaclDeployments {
    foreach ($x in @((Invoke-PwApi GET /deployments).items)) {
        if (@('pending', 'running', 'cancelling') -notcontains $x.status -or $x.plan.name -notlike 'lab-hacl-*') { continue }
        try {
            if ($x.status -ne 'cancelling') { $null = Invoke-PwApi POST "/deployments/$($x.id)/cancel" }
            $null = Wait-PwDeployment $x.id 1800
        } catch { Write-Warning "cleanup deployment $($x.id): $($_.Exception.Message)" }
    }
}

# What an earlier run of this stage left (lab-hacl-*), and what other stages
# left that would change what is measured here (Clear-LabRolloutLimits).
function Clear-HaclLeftovers([long[]]$nodeIds) {
    Stop-HaclDeployments
    Clear-LabRolloutLimits $nodeIds
    Remove-LabLeftovers /deployment-plans 'lab-hacl-*'
    # Deleting a group also deletes the rules that have it as an end.
    Remove-LabLeftovers /groups 'lab-hacl-*'
    Remove-LabLeftovers /validation-scripts 'lab-hacl-*'
}

# What stays visible at the end. A node can be in only one HA cluster, so the
# widest one is switched on (4 nodes N+2, else 3 nodes N+1) and the others
# stay as plain groups, with the group -> group reboot rule.
function Show-HaclConfiguration {
    $g = @{}
    foreach ($x in @((Invoke-PwApi GET /groups).items)) { if ($x.name -like 'lab-hacl-*') { $g[$x.name] = $x } }
    $keep = @('lab-hacl-n2', 'lab-hacl-badcheck') | Where-Object { $g[$_] } | Select-Object -First 1
    if ($keep) { $null = Invoke-PwApi PATCH "/groups/$($g[$keep].id)" @{ ha_cluster = $true } }
    if ($g['lab-hacl-first'] -and $g['lab-hacl-then']) {
        $null = Invoke-PwApi POST /reboot-dependencies @{ before_group_id = $g['lab-hacl-first'].id; after_group_id = $g['lab-hacl-then'].id }
    }
}

# host clock minus this machine's clock, in seconds (the sample with the
# shortest round trip of three).
function Get-HaclClockOffset([string]$addr) {
    $best = $null
    foreach ($i in 1..3) {
        $t0 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
        $x = Invoke-LabSsh $addr 'pwremote' 'date +%s.%N'
        $t1 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
        if ($x.Code -ne 0) { throw "ssh to $addr failed: $($x.Text)" }
        $o = [double]::Parse($x.Text, [Globalization.CultureInfo]::InvariantCulture) - ($t0 + $t1) / 2
        if (-not $best -or ($t1 - $t0) -lt $best.Rtt) { $best = @{ Rtt = $t1 - $t0; Offset = $o } }
    }
    $best.Offset
}

# What one node recorded. All times are moved to this machine's clock, so
# that they can be compared between hosts.
function Get-HaclEvidence([string]$vm) {
    $addr = $Ip[$vm]
    $offset = Get-HaclClockOffset $addr
    $cmd = 'echo boot_id $(cat /proc/sys/kernel/random/boot_id); echo uptime $(cut -d. -f1 /proc/uptime); echo now $(date +%s.%N); sudo -n sh -c ''cat ' + $HaclLog + ' 2>/dev/null''; true'
    $x = Invoke-LabSsh $addr 'pwremote' $cmd
    if ($x.Code -ne 0) { throw "ssh to $vm failed: $($x.Text)" }
    $v = @{}
    foreach ($l in ($x.Text -split "`n")) {
        $p = $l.Trim() -split '\s+'
        if ($p.Count -lt 2) { continue }
        if (-not $v.ContainsKey($p[0])) { $v[$p[0]] = New-Object System.Collections.ArrayList }
        [void]$v[$p[0]].Add($p[1])
    }
    if (-not ($v['boot_id'] -and $v['uptime'] -and $v['now'])) { throw "$vm`: unreadable answer: $($x.Text -replace '\s+', ' ')" }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $times = { param($k) @(foreach ($s in @($v[$k])) { if ($s) { [double]::Parse($s, $inv) - $offset } }) }
    [pscustomobject]@{
        Vm = $vm
        BootId = $v['boot_id'][0]
        Boot = [double]::Parse($v['now'][0], $inv) - [double]::Parse($v['uptime'][0], $inv) - $offset
        Drain = @(& $times 'drain')
        Validate = @(& $times 'validate')
        Resume = @(& $times 'resume')
    }
}

# Clears the hosts' logs, makes an HA cluster group over $vms and a plan that
# reboots all of them at once as far as the plan is concerned (max_parallel =
# all), so that only the cluster rule holds nodes back. Returns the finished
# deployment, the evidence per node and the boot ids from before.
function Invoke-HaclRollout([string]$tag, [string]$redundancy, [string[]]$vms, [hashtable]$scripts, [long]$validateScript, [object[]]$checks) {
    $ids = @(foreach ($vm in $vms) { Get-ServerId $vm })
    $before = @{}
    foreach ($vm in $vms) {
        $x = Invoke-LabSsh $Ip[$vm] 'pwremote' "sudo -n sh -c 'rm -f $HaclLog' && cat /proc/sys/kernel/random/boot_id"
        Assert-True ($x.Code -eq 0) "$vm`: could not clear the log: $($x.Text)"
        $before[$vm] = $x.Text.Trim()
    }
    $g = Invoke-PwApi POST /groups @{ name = "lab-hacl-$tag"; description = "lab: $($vms.Count)-node cluster"; server_ids = $ids
        ha_cluster = $true; redundancy = $redundancy; settle_seconds = $HaclSettle
        drain_script_id = $scripts.drain; validation_script_id = $validateScript; resume_script_id = $scripts.resume }
    $plan = Invoke-PwApi POST /deployment-plans @{ name = "lab-hacl-plan-$tag"; description = 'lab: rolling reboot of an HA cluster'
        target_server_ids = @(); target_group_ids = @($g.id); snapshot = $false; snapshot_required = $false
        install = @{ security_only = $true }; reboot = 'always'; checks = @($checks)
        validations = @(); revert_on_failure = $false; max_parallel = $vms.Count; max_failures = 0; health_check_timeout_sec = 900 }
    try {
        $d = Invoke-PwApi POST /deployments @{ plan_id = $plan.id }
        $d = Wait-PwDeployment $d.id 5400
        $ev = @{}
        foreach ($vm in $vms) { $ev[$vm] = Get-HaclEvidence $vm }
    } finally {
        # The group stays, as a plain group: the next rollout's nodes must not
        # be in two clusters.
        $null = Invoke-PwApi PATCH "/groups/$($g.id)" @{ ha_cluster = $false }
    }
    [pscustomobject]@{ Deployment = $d; Evidence = $ev; BootBefore = $before; Ids = $ids }
}

# The most nodes that were between drain and resume at the same moment. Each
# interval is shortened by the clock slack at both ends.
function Get-HaclMaxDown([hashtable]$ev) {
    $events = @(foreach ($e in $ev.Values) {
        [pscustomobject]@{ T = $e.Drain[0] + $HaclSlack; D = 1 }
        [pscustomobject]@{ T = $e.Resume[0] - $HaclSlack; D = -1 }
    })
    $n = 0; $max = 0
    foreach ($x in ($events | Sort-Object T, D)) { $n += $x.D; if ($n -gt $max) { $max = $n } }
    $max
}

# A rollout that must succeed: every node drained once, rebooted while
# drained, up for the settle time, resumed once, and never more than
# $allowed nodes down.
function Assert-HaclRollout($run, [string[]]$vms, [int]$allowed) {
    $d = $run.Deployment
    $rows = ($d.servers | ForEach-Object { "$($_.server_id)=$($_.stage)" }) -join ' '
    Assert-True ($d.status -eq 'succeeded') "deployment $($d.id) $($d.status): $($d.error) [$rows]"
    $c = @($d.clusters)[0]
    Assert-True ($c.max_down -eq $allowed -and $c.size -eq $vms.Count) "frozen policy: max_down $($c.max_down), size $($c.size)"
    foreach ($vm in $vms) {
        $e = $run.Evidence[$vm]
        Assert-True ($e.Drain.Count -eq 1 -and $e.Validate.Count -eq 1 -and $e.Resume.Count -eq 1) "$vm`: drain/validate/resume ran $($e.Drain.Count)/$($e.Validate.Count)/$($e.Resume.Count) times"
        Assert-True ($e.BootId -ne $run.BootBefore[$vm]) "$vm was not rebooted"
        Assert-True ($e.Drain[0] -lt ($e.Boot + $HaclSlack) -and $e.Boot -lt $e.Resume[0]) "$vm`: boot is not between drain and resume"
        Assert-True (($e.Resume[0] - $e.Boot) -ge ($HaclSettle - $HaclSlack)) "$vm resumed $([int]($e.Resume[0] - $e.Boot)) s after boot (settle $HaclSettle s)"
    }
    $max = Get-HaclMaxDown $run.Evidence
    Assert-True ($max -le $allowed) "$max nodes were down at once, $allowed allowed"
    $t0 = ($run.Evidence.Values | ForEach-Object { $_.Drain[0] } | Measure-Object -Minimum).Minimum
    ($run.Evidence.Values | Sort-Object { $_.Drain[0] } | ForEach-Object { "$($_.Vm) down $([int]($_.Drain[0] - $t0))-$([int]($_.Resume[0] - $t0)) s" }) -join ', '
}

# A rollout in which whichever node goes first fails: it stays drained and
# no other node is drained or rebooted.
function Assert-HaclHalt($run, [string[]]$vms, [string]$why) {
    $d = $run.Deployment
    $rows = @($d.servers)
    $summary = ($rows | ForEach-Object { "$($_.server_id)=$($_.stage)" }) -join ' '
    Assert-True ($d.status -eq 'failed') "deployment $($d.id) $($d.status) [$summary]"
    $bad = @($rows | Where-Object { $_.stage -eq 'failed' })
    $skipped = @($rows | Where-Object { $_.stage -eq 'skipped' })
    Assert-True ($bad.Count -eq 1 -and $skipped.Count -eq ($vms.Count - 1)) "want 1 failed, $($vms.Count - 1) skipped: $summary"
    Assert-True ($bad[0].rebooted -and "$($bad[0].error) $($bad[0].output)" -match $why) "failed node: rebooted $($bad[0].rebooted), error $($bad[0].error)"
    foreach ($s in $skipped) {
        Assert-True (-not $s.rebooted -and $s.error -match 'HA cluster .+ failed; not taking down more nodes') "skipped node $($s.server_id): rebooted $($s.rebooted), error $($s.error)"
    }
    $failedVm = $null
    foreach ($vm in $vms) {
        $e = $run.Evidence[$vm]
        if ((Get-ServerId $vm) -eq $bad[0].server_id) {
            $failedVm = $vm
            Assert-True ($e.Drain.Count -eq 1 -and $e.BootId -ne $run.BootBefore[$vm]) "$vm (failed): drain ran $($e.Drain.Count) times or it did not reboot"
            Assert-True ($e.Resume.Count -eq 0) "$vm failed but was resumed"
        } else {
            Assert-True ($e.Drain.Count -eq 0 -and $e.Resume.Count -eq 0 -and $e.BootId -eq $run.BootBefore[$vm]) "$vm was taken down after another node failed"
        }
    }
    "$failedVm failed and stays drained; the other $($vms.Count - 1) not drained, same boot id"
}

Invoke-Stage 'ha-cluster' 'HA clusters of 3 and 4 nodes: N+1, N+2, halt on a failed node, group dependency' {
    $octets = @{ 'pw-ubuntu' = 11; 'pw-rocky' = 12; 'pw-debian12' = 42; 'pw-alma9' = 46 }
    $three = @('pw-ubuntu', 'pw-rocky', 'pw-debian12')
    $four = @($three) + 'pw-alma9'
    Reset-LabBuiltVM $four
    $up = @()
    foreach ($vm in $four) {
        $addr = "$SubnetPrefix.$($octets[$vm])"
        $tc = New-Object System.Net.Sockets.TcpClient
        try { $ok = $tc.BeginConnect($addr, 22, $null, $null).AsyncWaitHandle.WaitOne(1500) -and $tc.Connected } catch { $ok = $false }
        $tc.Close()
        if ($ok) { $Ip[$vm] = $addr; $up += $vm }
    }
    $missing = @($four | Where-Object { $up -notcontains $_ })
    if (@($three | Where-Object { $up -notcontains $_ }).Count) { Add-Result SKIP 'HA clusters of 3 and 4 nodes' "not built or not answering on SSH: $($missing -join ', ')"; return }
    $nodes = @($up)

    if (-not $script:Cred.ContainsKey('lab-ssh-key')) { Update-CredMap }
    Reset-LabVM $nodes
    foreach ($vm in $nodes) {
        if (-not (Get-PwServer -Name $vm)) { $null = New-PwServer -Name $vm -Address $Ip[$vm] -Transports ssh -CredentialId $script:Cred['lab-ssh-key'].id -Tags lab }
    }
    Update-ServerMap
    $nodeIds = @(foreach ($vm in $nodes) { Get-ServerId $vm })
    Clear-HaclLeftovers $nodeIds

    try {
        # A node whose last scan failed counts as already down.
        if (-not (Test-Step "all $($nodes.Count) nodes scan over SSH" {
            foreach ($vm in $nodes) {
                $id = Get-ServerId $vm
                $null = Set-PwServer $id @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-key'].id }
                $null = Start-PwScan $id | Wait-PwJob -TimeoutSec 1500
            }
            $nodes -join ', '
        })) { return }

        $scripts = @{}
        if (-not (Test-Step 'cluster drain / validate / resume scripts created' {
            # They run as the login user, so they use sudo.
            $line = { param($kind) "echo `"$kind `$(date +%s.%N)`" | sudo -n sh -c 'cat >> $HaclLog'`n" }
            $bodies = @{ drain = (& $line 'drain'); resume = (& $line 'resume'); validate = (& $line 'validate'); refuse = (& $line 'validate') + "echo 'deliberate failure'`nexit 1`n" }
            foreach ($k in $bodies.Keys) {
                $scripts[$k] = (Invoke-PwApi POST /validation-scripts @{ name = "lab-hacl-$k"; os_family = 'linux'; shell = 'posix'; timeout_sec = 120; script = $bodies[$k] }).id
            }
            $true
        })) { return }
        $reach = @(@{ kind = 'host_reachable' })

        if ($missing.Count) { Add-Result SKIP '4-node clusters (N+1, N+2, group dependency)' "not built or not answering on SSH: $($missing -join ', ')" }
        else {
            $null = Test-Step '4 nodes, N+1: one node down at a time, all rebooted' {
                $run = Invoke-HaclRollout 'n1' 'N+1' $four $scripts $scripts.validate $reach
                Assert-HaclRollout $run $four 1
            }
            $null = Test-Step '4 nodes, N+2: two nodes down together, never three' {
                $run = Invoke-HaclRollout 'n2' 'N+2' $four $scripts $scripts.validate $reach
                $text = Assert-HaclRollout $run $four 2
                $e = @($run.Evidence.Values | Sort-Object { $_.Drain[0] })
                $both = [Math]::Min($e[0].Resume[0], $e[1].Resume[0]) - $e[1].Drain[0]
                Assert-True ($both -gt $HaclSlack) "the rule allows two down but the nodes went one by one: $text"
                $text
            }
            $null = Test-Step '4 nodes, N+2, group -> group dependency: the second pair waits for the first' {
                $first = @('pw-debian12', 'pw-alma9'); $then = @('pw-ubuntu', 'pw-rocky')
                $a = Invoke-PwApi POST /groups @{ name = 'lab-hacl-first'; server_ids = @(foreach ($vm in $first) { Get-ServerId $vm }) }
                $b = Invoke-PwApi POST /groups @{ name = 'lab-hacl-then'; server_ids = @(foreach ($vm in $then) { Get-ServerId $vm }) }
                try {
                    $null = Invoke-PwApi POST /reboot-dependencies @{ before_group_id = $a.id; after_group_id = $b.id }
                    $run = Invoke-HaclRollout 'dep' 'N+2' $four $scripts $scripts.validate $reach
                    $text = Assert-HaclRollout $run $four 2
                    $done = ($first | ForEach-Object { $run.Evidence[$_].Resume[0] } | Measure-Object -Maximum).Maximum
                    $start = ($then | ForEach-Object { $run.Evidence[$_].Drain[0] } | Measure-Object -Minimum).Minimum
                    Assert-True ($start -ge ($done - $HaclSlack)) "the second group was drained $([int]($done - $start)) s before the first had resumed: $text"
                    $text
                } finally {
                    # The rule would order the 3-node rollouts below; it is put back at the end.
                    try { $null = Invoke-PwApi DELETE /reboot-dependencies @{ before_group_id = $a.id; after_group_id = $b.id } } catch { Write-Warning "group rule: $($_.Exception.Message)" }
                }
            }
        }

        $null = Test-Step '3 nodes, N+1: a node failing cluster validation halts the rollout' {
            $run = Invoke-HaclRollout 'badval' 'N+1' $three $scripts $scripts.refuse $reach
            $text = Assert-HaclHalt $run $three 'validation script'
            Assert-True (@($run.Evidence.Values | Where-Object { $_.Validate.Count -eq 1 }).Count -eq 1) 'validation script did not run on exactly one node'
            $text
        }
        $null = Test-Step '3 nodes, N+1: a node failing the plan''s host check halts the rollout' {
            $run = Invoke-HaclRollout 'badcheck' 'N+1' $three $scripts $scripts.validate @(@{ kind = 'service_running'; arg = 'pw-lab-no-such-service' })
            Assert-HaclHalt $run $three 'pw-lab-no-such-service'
        }
    } finally {
        try { Stop-HaclDeployments; Show-HaclConfiguration } catch { Write-Warning "ha-cluster: $($_.Exception.Message)" }
    }
}
