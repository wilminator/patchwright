# Stage 'linux-staging': where an uploaded package waits on a Linux host before
# it is installed as root (docs/third-party-apps.md, docs/security-review.md
# finding 4), on pw-ubuntu and pw-rocky. Dot-sourced by Invoke-LabTests.ps1;
# uses its helpers. Keep it pure ASCII.
#
# The package is a small sh script that reports, from inside the install, where
# it lies and who owns what, and then has a second unprivileged local user
# (pwlabintruder, made and removed by the stage) try to read, change, replace,
# remove and move it: that is the moment after the checksum was verified, with
# root about to run the file.
#
# Before the deployment that user takes the old fixed names (/tmp/patchwright
# and a directory in it), which must neither block nor steer the deployment.
# Afterwards a second login account (labadmin, without sudo) deploys to the
# same host, which must work too: nothing owned by the first account may be in
# its way.

Invoke-Stage 'linux-staging' 'the Linux package staging directory: private, per deployment, safe from other local users' {
    $vms = @('pw-ubuntu', 'pw-rocky')
    $intruder = 'pwlabintruder'
    $ver = Get-Date -Format 'yyyyMMdd.HHmmss'
    $tmp = Join-Path $env:TEMP 'pwlab-staging'
    $st = @{ probe = $null; other = $null; seen = @{} }   # Test-Step blocks cannot assign to our variables

    # A sh script as root (pwremote may sudo to sh, nothing else).
    function Invoke-StgRoot([string]$vm, [string]$sh) {
        $b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(($sh -replace "`r", '')))
        $r = Invoke-LabSsh $Ip[$vm] 'pwremote' "echo $b64 | base64 -d | sudo -n sh"
        if ($r.Code -ne 0) { throw "ssh to $vm failed: $($r.Text)" }
        $r.Text
    }
    # Deploys and returns the "pws name=value" lines the package printed.
    function Invoke-StgDeploy([string]$vm, $artifact) {
        $j = Install-PwArtifact (Get-ServerId $vm) -ArtifactId $artifact.id | Wait-PwJob -TimeoutSec 600 -AllowFailure
        $out = if ($j.PSObject.Properties['output']) { "$($j.output)" } else { '' }
        $why = if ($j.PSObject.Properties['error']) { "$($j.error)" } else { '' }
        Assert-True ($j.status -eq 'succeeded') "job $($j.id) $($j.status): $why $(($out -split "`n" | Select-Object -Last 6) -join ' | ')"
        $seen = @{}
        foreach ($line in ($out -split "`n")) { if ($line.Trim() -match '^pws (\w+)=(.*)$') { $seen[$Matches[1]] = $Matches[2] } }
        $seen
    }
    function Get-StgSeen([string]$vm, [string]$name) {
        Assert-True ($st.seen.ContainsKey($vm) -and $st.seen[$vm].ContainsKey($name)) "the package reported no '$name'"
        $st.seen[$vm][$name]
    }
    # Staging directories still on the host, the intruder's own excluded.
    function Get-StgLeftovers([string]$vm) {
        (Invoke-StgRoot $vm "find /tmp -maxdepth 1 -name 'patchwright-*' -type d; true").Trim()
    }

    $probe = @'
#!/bin/sh
# lab artifact @VER@
f=$0
d=$(dirname "$f")
say() { echo "pws $1=$2"; }
say path "$f"
say uid "$(id -u)"
say dir "$(stat -c '%U %a %F' "$d")"
say parent "$(stat -c '%U %a %F' "$(dirname "$d")")"
say file "$(stat -c '%U %a %F' "$f")"
say sha "$(sha256sum "$f" | cut -c1-64)"
cd /
as_intruder() {
    if runuser -u @INTRUDER@ -- sh -c "$2" sh "$d" "$f" >/dev/null 2>&1; then say "$1" done; else say "$1" refused; fi
}
as_intruder control 'echo x > /tmp/pwstage-control && rm /tmp/pwstage-control'
as_intruder list 'ls "$1"'
as_intruder read 'cat "$2"'
as_intruder append 'echo "# tampered" >> "$2"'
as_intruder replace 'echo "echo evil" > /tmp/pwstage-evil && mv -f /tmp/pwstage-evil "$2"'
as_intruder create 'touch "$1/evil"'
as_intruder remove 'rm -f "$2"'
as_intruder movedir 'mv "$1" "$1.moved"'
say sha_after "$(sha256sum "$f" | cut -c1-64)"
rm -f /tmp/pwstage-evil
true
'@
    $other = @'
#!/bin/sh
# lab artifact @VER@
echo "pws user=$(id -un)"
echo "pws path=$0"
echo "pws dir=$(stat -c '%U %a %F' "$(dirname "$0")")"
'@

    Reset-LabVM $vms
    foreach ($kv in @(@('lab-ssh-key', 'pwremote', $true), @('lab-ssh-admin', 'labadmin', $false))) {
        $null = New-PwCredential -Name $kv[0] -Kind ssh_key -Username $kv[1] -PrivateKeyFile $KeyPath -Sudo:$kv[2]
    }
    Update-CredMap

    if (-not (Test-Step 'two probe packages uploaded' {
        New-Item -ItemType Directory -Force $tmp | Out-Null
        foreach ($p in @(@('probe', 'lab-stage.sh', 'lab-stage-probe', $probe), @('other', 'lab-stage-other.sh', 'lab-stage-other', $other))) {
            $file = Join-Path $tmp $p[1]
            [IO.File]::WriteAllText($file, (($p[3].Replace('@VER@', $ver).Replace('@INTRUDER@', $intruder)) -replace "`r", '') + "`n", (New-Object Text.ASCIIEncoding))
            $st[$p[0]] = Send-PwArtifact -Name $p[2] -Version $ver -OSFamily linux -File $file -InstallCommand 'sh {file}'
        }
        $true
    })) { return }

    try {
        foreach ($vm in $vms) {
            $id = Get-ServerId $vm
            $null = Set-PwServer $id @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-key'].id }
            $sub = $st.probe.sha256.Substring(0, 16)

            if (-not (Test-Step "$vm`: a second local user takes the names /tmp/patchwright and /tmp/patchwright/$sub" {
                $null = Invoke-StgRoot $vm @"
set -e
id $intruder >/dev/null 2>&1 || useradd -M -s /bin/sh $intruder
rm -rf /tmp/patchwright /tmp/pwstage-evil /tmp/pwstage-control
find /tmp -maxdepth 1 -name 'patchwright-*' -type d -exec rm -rf {} +
cd /
runuser -u $intruder -- sh -c 'mkdir -m 777 /tmp/patchwright /tmp/patchwright/$sub'
"@
                $true
            })) { continue }

            if (-not (Test-Step "$vm`: the deployment succeeds all the same (SSH, pwremote, sudo)" { $st.seen[$vm] = Invoke-StgDeploy $vm $st.probe; $true })) { continue }

            $null = Test-Step "$vm`: staged in a new random directory, mode 700, owned by the login user, directly in the sticky /tmp" {
                $path = Get-StgSeen $vm 'path'
                Assert-True ($path -cmatch '^/tmp/patchwright-[0-9a-f]{32}/lab-stage\.sh$') "staged at $path"
                Assert-True ((Get-StgSeen $vm 'dir') -eq 'pwremote 700 directory') "directory: $(Get-StgSeen $vm 'dir')"
                Assert-True ((Get-StgSeen $vm 'parent') -eq 'root 1777 directory') "parent: $(Get-StgSeen $vm 'parent')"
                Assert-True ((Get-StgSeen $vm 'file') -eq 'pwremote 600 regular file') "file: $(Get-StgSeen $vm 'file')"
                $path
            }
            $null = Test-Step "$vm`: the install ran as root on the uploaded bytes" {
                Assert-True ((Get-StgSeen $vm 'uid') -eq '0') "uid $(Get-StgSeen $vm 'uid')"
                Assert-True ((Get-StgSeen $vm 'sha') -eq $st.probe.sha256 -and (Get-StgSeen $vm 'sha_after') -eq $st.probe.sha256) "sha $(Get-StgSeen $vm 'sha'), after the attempts $(Get-StgSeen $vm 'sha_after')"
                $true
            }
            $null = Test-Step "$vm`: during the install another local user cannot list, read, change, replace, remove or move it" {
                Assert-True ((Get-StgSeen $vm 'control') -eq 'done') 'the control attempt did not work: the other attempts prove nothing'
                $got = @('list', 'read', 'append', 'replace', 'create', 'remove', 'movedir' | Where-Object { (Get-StgSeen $vm $_) -ne 'refused' })
                Assert-True (-not $got.Count) "TAMPERING possible: $($got -join ', ')"
                $true
            }
            $null = Test-Step "$vm`: nothing is left behind, and the other user's directories were not used" {
                $left = Get-StgLeftovers $vm
                Assert-True (-not $left) "left: $left"
                $t = (Invoke-StgRoot $vm "find /tmp/patchwright -printf '%u:%P\n' | sort; true").Trim() -replace "`n", ', '
                Assert-True ($t -eq "${intruder}:, ${intruder}:$sub") "/tmp/patchwright holds: $t"
                $true
            }
            $null = Test-Step "$vm`: a second login account (labadmin) can deploy to the same host" {
                $null = Set-PwServer $id @{ credential_id = $script:Cred['lab-ssh-admin'].id }
                try {
                    $s = Invoke-StgDeploy $vm $st.other
                } finally {
                    $null = Set-PwServer $id @{ credential_id = $script:Cred['lab-ssh-key'].id }
                }
                Assert-True ($s['user'] -eq 'labadmin' -and $s['dir'] -eq 'labadmin 700 directory') "ran as $($s['user']), directory $($s['dir'])"
                Assert-True ($s['path'] -cmatch '^/tmp/patchwright-[0-9a-f]{32}/lab-stage-other\.sh$') "staged at $($s['path'])"
                $left = Get-StgLeftovers $vm
                Assert-True (-not $left) "left: $left"
                $s['path']
            }
        }
    } finally {
        $null = Test-Step 'linux-staging cleanup (second user, probe packages, credential)' {
            foreach ($vm in $vms) {
                $null = Set-PwServer (Get-ServerId $vm) @{ transports = @('ssh'); credential_id = $script:Cred['lab-ssh-key'].id }
                $null = Invoke-StgRoot $vm "rm -rf /tmp/patchwright /tmp/pwstage-evil /tmp/pwstage-control; ! id $intruder >/dev/null 2>&1 || userdel $intruder"
            }
            foreach ($a in @($st.probe, $st.other)) { if ($a) { $null = Invoke-PwApi DELETE "/artifacts/$($a.id)" } }
            $null = Invoke-PwApi DELETE "/credentials/$($script:Cred['lab-ssh-admin'].id)"
            Update-CredMap
            Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
            $true
        }
    }
}
