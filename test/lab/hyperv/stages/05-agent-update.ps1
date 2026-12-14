# Stage 'agent-update': one-click agent updates (docs/agent.md, "Updating
# agents") on real service managers: the swap under systemd (pw-ubuntu,
# pw-rocky) and the Windows service manager (pw-win2025), and the automatic
# rollback. Dot-sourced by Invoke-LabTests.ps1; uses its helpers. Keep it
# pure ASCII.
#
# Where the versions come from: the stage builds extra agents from this
# checkout with a golang container, from a throwaway COPY of the source (the
# checkout is mounted read-only, the product has no test hooks):
#
#   v99.0.1  the unchanged agent: the good update
#   v99.0.2  `run` starts, stays up and never dials the gateway: rolled back
#            after the updater's 5 minute confirmation timeout
#   v99.0.3  `run` exits at once: "does not start" (Windows: StartService
#            fails, rolled back at once; systemd: a restart loop until the
#            timeout)
#
# `apply-update` is untouched in all of them: the NEW binary does the swap.
#
# Each build is put (docker cp) into the agent download directory of the lab's
# own patchwright container, where the server takes what it pushes. The
# originals are saved in <LabRoot>\agent-update\original first and put back
# when the stage ends; a run that was killed leaves them there, and the next
# run of this stage puts them back before it does anything else. By hand:
# recreate the container (Start-LabStack.ps1 after `docker rm -f` of it).
#
# While the builds are in the container, every agent deploy and download gets
# them: the stage must run alone (LabScheduler.ps1, Invoke-LabTestsParallel.ps1).

Invoke-Stage 'agent-update' 'one-click agent update: the swap and the rollback under systemd and the Windows service manager' {
    $vms = @('pw-ubuntu', 'pw-rocky', 'pw-win2025')
    $good = 'v99.0.1'
    $never = 'v99.0.2'
    $exits = 'v99.0.3'
    $liar = 'v99.0.4'   # announced for a binary that says v99.0.1
    $repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..\..'))
    $work = Join-Path $LabRoot 'agent-update'
    $builds = Join-Path $work 'builds'
    $orig = Join-Path $work 'original'
    $marker = Join-Path $work 'original.container'   # written once $orig is complete
    $publish = Join-Path $work 'publish'
    $agentDir = '/opt/patchwright/agents'
    $binNames = 'patchwright-agent-linux-amd64', 'patchwright-agent-windows-amd64.exe'
    $st = @{ cid = ''; agents = @{}; before = @{} }   # Test-Step blocks cannot assign to our variables

    # ---- docker and the container's download directory
    function Invoke-UpdDocker([string[]]$arguments) {
        $ErrorActionPreference = 'Continue'   # docker writes to stderr
        $out = & docker.exe @arguments 2>&1
        if ($LASTEXITCODE -ne 0) { throw "docker $($arguments[0]) failed: $(($out | ForEach-Object { [string]$_ } | Select-Object -Last 15) -join ' | ')" }
        ($out | ForEach-Object { [string]$_ }) -join "`n"
    }
    # Puts the saved originals back and checks that they arrived. Returns what
    # it did. The backup stays when anything fails.
    function Restore-UpdBinaries {
        if (-not (Test-Path $marker)) { return 'nothing to restore' }
        if ([IO.File]::ReadAllText($marker).Trim() -ne $st.cid) {
            # The container was recreated: it has the image's own files again.
            Remove-Item -Recurse -Force $orig, $marker -ErrorAction SilentlyContinue
            return 'the container was recreated since: nothing to restore'
        }
        $null = Invoke-UpdDocker @('cp', "$orig\.", "$($st.cid):$agentDir/")
        $check = Join-Path $work 'check'
        Remove-Item -Recurse -Force $check -ErrorAction SilentlyContinue
        $null = Invoke-UpdDocker @('cp', "$($st.cid):$agentDir/.", $check)
        foreach ($f in (Get-ChildItem $orig -File)) {
            if ((Get-FileHash (Join-Path $check $f.Name)).Hash -ne (Get-FileHash $f.FullName).Hash) { throw "$($f.Name) in the container differs from the saved original ($orig)" }
        }
        $n = @(Get-ChildItem $orig -File).Count
        Remove-Item -Recurse -Force $check, $marker, $orig
        "$n original files back in the container"
    }
    # Makes the server offer the build $from as version $as. -BadHash writes a
    # .sha256 that does not match.
    function Publish-UpdBuild([string]$from, [string]$as, [switch]$BadHash) {
        Remove-Item -Recurse -Force $publish -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force $publish | Out-Null
        foreach ($n in $binNames) {
            $file = Join-Path $publish $n
            Copy-Item (Join-Path (Join-Path $builds $from) $n) $file
            # The server caches a binary by path, time and size: a new time
            # makes it read the .version and .sha256 files again.
            (Get-Item $file).LastWriteTime = Get-Date
            $sum = if ($BadHash) { '0' * 64 } else { (Get-FileHash $file).Hash.ToLower() }
            [IO.File]::WriteAllText("$file.sha256", "$sum`n")
            [IO.File]::WriteAllText("$file.version", "$as`n")
        }
        $null = Invoke-UpdDocker @('cp', "$publish\.", "$($st.cid):$agentDir/")
    }
    function Get-UpdBuildHash([string]$ver, [string]$vm) {
        $n = if (Test-IsLinuxVM $vm) { $binNames[0] } else { $binNames[1] }
        (Get-FileHash (Join-Path (Join-Path $builds $ver) $n)).Hash.ToLower()
    }

    # ---- the hosts, looked at without Patchwright
    function Get-UpdHostState([string]$vm) {
        if (Test-IsLinuxVM $vm) {
            $sh = @'
a=/usr/local/bin/patchwright-agent
u=/etc/patchwright-agent/update
p=$(systemctl show -p MainPID --value patchwright-agent)
echo "state=$(systemctl is-active patchwright-agent)"
echo "pid=$p"
[ "$p" != 0 ] && echo "exe=$(readlink /proc/$p/exe)"
echo "version=$($a version 2>&1)"
echo "sha=$(sha256sum $a | cut -d' ' -f1)"
[ -e $a.old ] && echo "oldsha=$(sha256sum $a.old | cut -d' ' -f1)"
[ -e $u/result.json ] && echo "result=$(cat $u/result.json)"
[ -e $u/apply.log ] && echo "log=$(tail -n 12 $u/apply.log | tr '\n' '|')"
true
'@
            $b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(($sh -replace "`r", '')))
            $r = Invoke-LabSsh $Ip[$vm] 'pwremote' "echo $b64 | base64 -d | sudo -n sh"
            if ($r.Code -ne 0) { throw "ssh to $vm failed: $($r.Text)" }
            $v = @{ state = ''; pid = '0'; exe = ''; version = ''; sha = ''; oldsha = ''; result = ''; log = '' }
            foreach ($line in ($r.Text -split "`n")) { $k, $val = $line.Trim() -split '=', 2; if ($v.ContainsKey($k)) { $v[$k] = "$val" } }
        } else {
            $v = Invoke-Direct $vm {
                $a = 'C:\Program Files\Patchwright\patchwright-agent.exe'
                $u = 'C:\ProgramData\Patchwright\agent\update'
                $s = Get-CimInstance Win32_Service -Filter "Name='PatchwrightAgent'"
                $h = @{ state = ''; pid = '0'; exe = ''; version = ''; sha = ''; oldsha = ''; result = ''; log = '' }
                if ($s) {
                    $h.state = "$($s.State)"; $h.pid = "$($s.ProcessId)"
                    if ($s.ProcessId) { $h.exe = "$((Get-Process -Id $s.ProcessId -ErrorAction SilentlyContinue).Path)" }
                }
                if (Test-Path $a) { $h.version = "$(& $a version)"; $h.sha = (Get-FileHash $a).Hash.ToLower() }
                if (Test-Path "$a.old") { $h.oldsha = (Get-FileHash "$a.old").Hash.ToLower() }
                if (Test-Path "$u\result.json") { $h.result = "$(Get-Content "$u\result.json" -Raw)" }
                if (Test-Path "$u\apply.log") { $h.log = @(Get-Content "$u\apply.log" -Tail 12) -join '|' }
                $h
            }
        }
        $result = $null
        if ($v.result) { $result = $v.result | ConvertFrom-Json }
        $running = if (Test-IsLinuxVM $vm) { $v.state -eq 'active' -and $v.exe -eq '/usr/local/bin/patchwright-agent' }
            else { $v.state -eq 'Running' -and $v.exe -eq 'C:\Program Files\Patchwright\patchwright-agent.exe' }
        [pscustomobject]@{ State = $v.state; ProcessId = [int]$v.pid; Exe = $v.exe; Running = $running; Version = $v.version.Trim()
            Sha = $v.sha; OldSha = $v.oldsha; Status = $(if ($result) { $result.status } else { '' }); Target = $(if ($result) { $result.target } else { '' }); Log = $v.log }
    }
    # The updater writes its result a moment after the agent is back.
    function Wait-UpdResult([string]$vm, [string]$target, [string]$status) {
        $deadline = (Get-Date).AddSeconds(60)
        do {
            $h = Get-UpdHostState $vm
            if ($h.Target -eq $target -and $h.Status -eq $status) { break }
            Start-Sleep -Seconds 3
        } while ((Get-Date) -lt $deadline)
        $h
    }

    # ---- the API
    function Get-UpdProp($object, [string]$name) { if ($object.PSObject.Properties[$name]) { $object.$name } else { $null } }
    # One push for all, as the "Update selected" button does.
    function Start-UpdPush([string]$target) {
        $ids = @($vms | ForEach-Object { $st.agents[$_] })
        $res = @((Invoke-PwApi POST /agents/update @{ agent_ids = $ids }).results)
        foreach ($vm in $vms) {
            $r = @($res | Where-Object { $_.agent_id -eq $st.agents[$vm] })
            Assert-True ($r.Count -eq 1 -and $r[0].status -eq 'started') "$vm`: $($r | ForEach-Object { "$($_.status) $(Get-UpdProp $_ 'message')" })"
            Assert-True ($r[0].to -eq $target) "$vm`: pushed $($r[0].to), not $target"
        }
    }
    # Waits until no agent is "updating" any more and returns them by VM. The
    # server gives up on an update after 12 minutes.
    function Wait-UpdOutcome([string]$target) {
        $deadline = (Get-Date).AddMinutes(14)
        do {
            Start-Sleep -Seconds 10
            $all = @{}; $open = 0
            foreach ($vm in $vms) {
                $a = Get-PwAgent -Id $st.agents[$vm]
                $all[$vm] = $a
                $u = Get-UpdProp $a 'update'
                if (-not $u -or $u.target -ne $target -or $u.status -eq 'updating' -or ($u.status -ne 'failed' -and -not $a.connected)) { $open++ }
            }
        } while ($open -and (Get-Date) -lt $deadline)
        $all
    }
    function Test-UpdScan([string]$vm, [string]$when) {
        $null = Test-Step "$vm`: a scan through the agent works $when" {
            $j = Start-PwScan (Get-ServerId $vm) | Wait-PwJob -TimeoutSec 1500
            "job $($j.id)"
        }
    }
    function Get-UpdClockSkew([string]$vm) {
        $date = (Invoke-WebRequest -UseBasicParsing "$BaseUrl/healthz" -TimeoutSec 15).Headers['Date']
        $server = [DateTimeOffset]::Parse($date, [Globalization.CultureInfo]::InvariantCulture).ToUnixTimeSeconds()
        $t0 = Get-Date
        if (Test-IsLinuxVM $vm) { $r = Invoke-LabSsh $Ip[$vm] 'labadmin' 'date +%s'; $there = [long]$r.Text }
        else { $there = [long](Invoke-Direct $vm { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }) }
        [long]($there - $server - ((Get-Date) - $t0).TotalSeconds / 2)
    }

    # ---- preconditions
    if ($BaseUrl -notmatch '^https://(localhost|127\.0\.0\.1):18444/?$') { Add-Result SKIP 'agent update' "needs the lab's own container; -BaseUrl is $BaseUrl"; return }
    if (-not (Get-Command docker.exe -ErrorAction SilentlyContinue)) { Add-Result SKIP 'agent update' 'docker is not here'; return }
    $ids = Invoke-UpdDocker @('ps', '-q', '--no-trunc', '--filter', 'label=com.docker.compose.project=patchwright-lab', '--filter', 'label=com.docker.compose.service=patchwright')
    $st.cid = ($ids -split "`n")[0].Trim()
    if (-not $st.cid) { Add-Result SKIP 'agent update' 'no patchwright-lab container runs here'; return }
    New-Item -ItemType Directory -Force $work, $builds | Out-Null
    # Before anything downloads an agent: what a killed run left behind.
    if (-not (Test-Step 'agent binaries of the lab container are the originals' { Restore-UpdBinaries })) { return }

    if (-not (Test-Step "agents $good, $never (never reconnects) and $exits (exits at once) built from a copy of this checkout" {
        $buildSh = @'
set -eu
rm -rf /tmp/src && mkdir -p /tmp/src
cd /src
tar -cf - go.mod go.sum cmd internal scripts | tar -xf - -C /tmp/src
cd /tmp/src
main=cmd/patchwright-agent/main.go
cp $main /tmp/main.go.orig
build() {
    mkdir -p /work/builds/$1
    for p in linux/amd64 windows/amd64; do
        os=${p%/*}; arch=${p#*/}; ext=; [ $os = windows ] && ext=.exe
        CGO_ENABLED=0 GOTOOLCHAIN=local GOOS=$os GOARCH=$arch go build -trimpath \
            -ldflags "-s -w -X github.com/wilminator/patchwright/internal/version.Version=$1" \
            -o /work/builds/$1/patchwright-agent-$os-$arch$ext ./cmd/patchwright-agent
    done
}
build @GOOD@
sed -i 's|^[[:space:]]*return (&agent\.Agent{.*$|if ctx != nil {\nlog.Error("lab build: never connects")\n<-ctx.Done()\nreturn nil\n}\n&|' $main
grep -q 'lab build: never connects' $main || { echo "main.go changed: no place for the never-connects edit"; exit 1; }
build @NEVER@
cp /tmp/main.go.orig $main
sed -i 's|^func cmdRun(args \[\]string) error {$|&\nif len(args) >= 0 {\nreturn errors.New("lab build: exits at once")\n}|' $main
grep -q 'lab build: exits at once' $main || { echo "main.go changed: no place for the exits-at-once edit"; exit 1; }
build @EXITS@
'@
        $buildSh = $buildSh.Replace('@GOOD@', $good).Replace('@NEVER@', $never).Replace('@EXITS@', $exits) -replace "`r", ''
        [IO.File]::WriteAllText((Join-Path $work 'build.sh'), $buildSh, (New-Object Text.ASCIIEncoding))
        Remove-Item -Recurse -Force $builds -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force $builds | Out-Null
        $null = Invoke-UpdDocker @('run', '--rm', '-v', "${repo}:/src:ro", '-v', "${work}:/work", '-v', 'pwgomod:/go/pkg/mod', '-v', 'pwgocache:/root/.cache/go-build', 'golang:1.24', 'sh', '/work/build.sh')
        foreach ($v in $good, $never, $exits) { foreach ($n in $binNames) { Assert-True (Test-Path (Join-Path (Join-Path $builds $v) $n)) "no $v/$n" } }
        "in $builds"
    })) { return }

    # ---- agents to update: a fresh install of the server's own agent
    Reset-LabVM $vms
    foreach ($vm in $vms) {
        $t = if (Test-IsLinuxVM $vm) { 'ssh' } else { 'winrm' }
        $cred = if (Test-IsLinuxVM $vm) { 'lab-ssh-key' } else { 'lab-windows' }
        if (-not (Test-Step "$vm`: agent deployed and connected" {
            $a = Install-LabAgent $vm @($t) $cred
            $st.agents[$vm] = $a.id
            "agent $($a.id), version $($a.version)"
        })) { return }
    }
    try {
        if (-not (Get-UpdProp (Get-PwAgent -Id $st.agents[$vms[0]]) 'update_supported')) {
            Add-Result SKIP 'agent update' 'this Patchwright build has no agent updates, or its agents do not offer them (rebuild: Start-LabStack.ps1)'
            return
        }
        foreach ($vm in $vms) {
            # Agent only: every later job proves the tunnel of the agent there now.
            $null = Set-PwServer (Get-ServerId $vm) @{ transports = @('agent') }
            $null = Test-Step "$vm`: the clock is close to the server's (the rollback report is matched by time)" {
                $s = Get-UpdClockSkew $vm
                Assert-True ([Math]::Abs($s) -lt 45) "the VM clock is off by $s s"
                "off by $s s"
            }
        }

        if (-not (Test-Step "the container's agent binaries saved" {
            Remove-Item -Recurse -Force $orig -ErrorAction SilentlyContinue
            $null = Invoke-UpdDocker @('cp', "$($st.cid):$agentDir/.", $orig)
            foreach ($n in $binNames) { Assert-True (Test-Path (Join-Path $orig $n)) "$agentDir has no $n" }
            [IO.File]::WriteAllText($marker, $st.cid)
            "in $orig"
        })) { return }

        # ---- the update that works
        foreach ($vm in $vms) { $st.before[$vm] = Get-UpdHostState $vm }
        if (-not (Test-Step "$good published: every agent shows as outdated" {
            Publish-UpdBuild $good $good
            foreach ($vm in $vms) {
                $a = Get-PwAgent -Id $st.agents[$vm]
                Assert-True ((Get-UpdProp $a 'outdated') -and (Get-UpdProp $a 'latest_version') -eq $good -and $a.update_supported) "$vm`: outdated=$(Get-UpdProp $a 'outdated') latest=$(Get-UpdProp $a 'latest_version') supported=$(Get-UpdProp $a 'update_supported')"
            }
            $true
        })) { return }
        if (Test-Step "POST /agents/update starts the update to $good on all of them" { Start-UpdPush $good; $true }) {
            $after = Wait-UpdOutcome $good
            foreach ($vm in $vms) {
                $null = Test-Step "$vm`: updated: the API shows $good, connected, no longer outdated" {
                    $a = $after[$vm]; $u = Get-UpdProp $a 'update'
                    Assert-True ($u -and $u.status -eq 'updated' -and $a.version -eq $good -and $a.connected) "version $($a.version), connected $($a.connected), update $($u.status) $(Get-UpdProp $u 'message') [$((Get-UpdHostState $vm).Log)]"
                    Assert-True (-not (Get-UpdProp $a 'outdated')) 'still outdated'
                    "from $($u.from)"
                }
                $null = Test-Step "$vm`: on the host the service runs the new binary, the old one is kept as .old" {
                    $h = Wait-UpdResult $vm $good 'applied'
                    $b = $st.before[$vm]
                    Assert-True $h.Running "service $($h.State), exe $($h.Exe) [$($h.Log)]"
                    Assert-True ($h.Sha -eq (Get-UpdBuildHash $good $vm) -and $h.Version -match [regex]::Escape(" $good ")) "installed binary: $($h.Version), sha $($h.Sha)"
                    Assert-True ($h.OldSha -eq $b.Sha) ".old is $($h.OldSha), the previous binary was $($b.Sha)"
                    Assert-True ($h.ProcessId -and $h.ProcessId -ne $b.ProcessId) "same process $($h.ProcessId) as before"
                    Assert-True ($h.Status -eq 'applied' -and $h.Target -eq $good) "result.json: $($h.Target) $($h.Status) [$($h.Log)]"
                    "$($h.Version), PID $($b.ProcessId) -> $($h.ProcessId), result applied"
                }
                Test-UpdScan $vm 'after the update'
            }
        }

        # ---- pushes that are refused: nothing on the host changes
        foreach ($vm in $vms) { $st.before[$vm] = Get-UpdHostState $vm }
        foreach ($case in @(
                @{ Name = 'a binary that does not match its .sha256 is not pushed'; As = $liar; Bad = $true; Say = 'does not match' },
                @{ Name = "a binary that is not the announced version ($liar) is refused by the agent"; As = $liar; Bad = $false; Say = [regex]::Escape($liar) })) {
            $null = Test-Step $case.Name {
                Publish-UpdBuild $good $case.As -BadHash:$case.Bad
                $said = @()
                foreach ($vm in $vms) {
                    $r = Invoke-PwApi POST "/agents/$($st.agents[$vm])/update"
                    Assert-True ($r.status -eq 'failed' -and $r.message -match $case.Say) "$vm`: $($r.status) $($r.message)"
                    $said += "$($r.message)"
                }
                foreach ($vm in $vms) {
                    $h = Get-UpdHostState $vm; $b = $st.before[$vm]; $a = Get-PwAgent -Id $st.agents[$vm]
                    Assert-True ($h.Running -and $h.ProcessId -eq $b.ProcessId -and $h.Sha -eq $b.Sha -and $a.connected) "$vm changed: $($h.State) PID $($h.ProcessId), $($h.Version)"
                }
                $said[0]
            }
        }

        # ---- the updates that fail: rolled back
        foreach ($bad in @(
                @{ Ver = $never; What = 'never reconnects' },
                @{ Ver = $exits; What = 'exits at once' })) {
            $ver = $bad.Ver
            foreach ($vm in $vms) { $st.before[$vm] = Get-UpdHostState $vm }
            if (-not (Test-Step "$ver ($($bad.What)): the push is accepted on all (it starts and reports its version)" {
                Publish-UpdBuild $ver $ver
                Start-UpdPush $ver
                $true
            })) { continue }
            # The window: swapped, and waiting for a reconnect that never comes.
            # (A Windows service that exits at once is rolled back right away.)
            Start-Sleep -Seconds 60
            foreach ($vm in $vms) {
                if ($ver -eq $exits -and -not (Test-IsLinuxVM $vm)) { continue }
                $null = Test-Step "$vm`, $ver`: the broken binary really was installed, and the agent is away" {
                    $h = Get-UpdHostState $vm
                    Assert-True ($h.Sha -eq (Get-UpdBuildHash $ver $vm)) "installed: $($h.Version) [$($h.Log)]"
                    $a = Get-PwAgent -Id $st.agents[$vm]
                    Assert-True (-not $a.connected -and $a.update.status -eq 'updating') "connected $($a.connected), update $($a.update.status)"
                    "service $($h.State)"
                }
            }
            $after = Wait-UpdOutcome $ver
            foreach ($vm in $vms) {
                $b = $st.before[$vm]
                $old = ($b.Version -split ' ')[1]
                $null = Test-Step "$vm`, $ver`: the API shows rolled back with the reason, the agent connected on $old" {
                    $a = $after[$vm]; $u = Get-UpdProp $a 'update'
                    Assert-True ($u -and $u.status -eq 'rolled_back') "update $($u.status) $(Get-UpdProp $u 'message'), connected $($a.connected) [$((Get-UpdHostState $vm).Log)]"
                    Assert-True ($a.connected -and $a.version -eq $old) "version $($a.version), connected $($a.connected)"
                    Assert-True ($u.message -match 'did not (reconnect|start)') "reason: $($u.message)"
                    $u.message
                }
                $null = Test-Step "$vm`, $ver`: on the host the previous binary is back and running" {
                    $h = Wait-UpdResult $vm $ver 'rolled_back'
                    Assert-True $h.Running "service $($h.State), exe $($h.Exe) [$($h.Log)]"
                    Assert-True ($h.Sha -eq $b.Sha -and $h.Version -eq $b.Version) "installed: $($h.Version), before: $($b.Version) [$($h.Log)]"
                    Assert-True ($h.Status -eq 'rolled_back' -and $h.Target -eq $ver) "result.json: $($h.Target) $($h.Status)"
                    Assert-True ($h.Log -match "starting the service on version $([regex]::Escape($ver))" -and $h.Log -match 'rolling back') "apply.log: $($h.Log)"
                    "$($h.Version), PID $($h.ProcessId)"
                }
                Test-UpdScan $vm "after the rollback from $ver"
            }
        }
    } finally {
        $null = Test-Step "the container's original agent binaries are back" { Restore-UpdBinaries }
        foreach ($vm in $vms) {
            if (-not $st.agents[$vm]) { continue }
            $null = Test-Step "$vm`: agent removed (cleanup)" {
                $t = if (Test-IsLinuxVM $vm) { 'ssh' } else { 'winrm' }
                $null = Set-PwServer (Get-ServerId $vm) @{ transports = @('agent', $t) }
                $r = Remove-PwAgent $st.agents[$vm] -Purge
                if ($r.PSObject.Properties['kind']) { $null = Wait-PwJob $r.id -TimeoutSec 900 }
                $true
            }
        }
    }
}
