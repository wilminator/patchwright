<#
.SYNOPSIS
  The scheduling rules of the lab runner (dot-sourced by Start-LabUnattended.ps1):
  what a job may contain, what it needs for itself, and which queued jobs may
  start now. Nothing here runs a lab script.
.DESCRIPTION
  A job's "claims" are what no other running job may share: VM names, plus
    *               everything (the job runs alone)
    stack           the lab's own Patchwright containers
    image:<edition> creating or copying a base disk
    wsl             the WSL helper that makes Linux disks and seed ISOs
  A job with no claims (inspect) never waits.
#>

# Which VMs ("pw-" left off) each test stage resets, changes or authenticates
# against, read from Invoke-LabTests.ps1 and stages\. '*' = alone: the stage
# changes state every other stage sees (setup deletes everything, import
# creates the servers, second-dc recreates the Patchwright container and takes
# the DC down, reports/audit describe the run so far). A stage that is not
# listed here also runs alone.
$LabStageClaims = @{
    'health'                = 'stack'           # may start the lab stack
    'setup'                 = '*'
    'import'                = '*'
    'ssh-linux'             = 'ubuntu rocky'
    'ssh-windows'           = 'win2025'
    'winrm-ntlm'            = 'win2025'
    'winrm-kerberos'        = 'dc win2025'
    'winrm-https'           = 'dc win2025 win11'
    'rpc'                   = 'dc win2025'
    'agent'                 = 'ubuntu rocky win2025 win11'
    'agent-removal'         = 'ubuntu rocky win2025 win11'
    'gmsa'                  = 'dc win2025'
    'windows-update-source' = 'dc win2025 win11 wsus win2022'
    'older-windows'         = 'win2022 win2019 win2016 win10 win2012r2'
    'ha-groups'             = 'ubuntu rocky'
    'win-install-progress'  = 'dc win2025 win11'
    'patching'              = 'ubuntu rocky win2025'
    'os-snapshots'          = 'ubuntu rocky win2025'
    'hyperv-snapshots'      = 'hv'
    'hypervisor-kit'        = 'hv'              # makes the same pwkit-* objects
    'host-checks'           = 'ubuntu rocky win2025 win11'
    'deployments'           = 'ubuntu rocky win2025'
    'artifacts'             = 'ubuntu win2025'
    'apps'                  = 'ubuntu win2025'
    'rbac'                  = 'ubuntu rocky'
    'ad-import'             = 'dc'
    'linux-distros'         = 'debian11 debian12 debian13 ubuntu2204 alma8 alma9 alma10 rocky8 centos7 stream9 stream10 fedora44 fedora45 leap156 leap160 ol8 ol9 ol10 al2023 al2027 al2 rhel8 rhel9 rhel10'
    'release-lock'          = 'al2023'
    'catch-up'              = 'ubuntu win2019'
    'baselines'             = 'ubuntu win2019'
    'reboot-callback'       = 'ubuntu win2012r2'
    'agent-update'          = '*'               # swaps the agent binaries the lab container serves
    'script-settings'       = 'ubuntu win2025'
    'group-admin'           = 'ubuntu'
    'password-logout'       = 'stack'           # API and a headless browser only
    'sso'                   = 'stack'           # its own containers; checks the lab's stay untouched
    'second-dc'             = '*'
    'wsus'                  = 'wsus win2022'
    'ha-cluster'            = 'ubuntu rocky debian12 alma9'
    'enterprise'            = '*'               # stops other lab VMs; needs the memory
    'reports'               = '*'
    'audit'                 = '*'
}

# Stages that take screenshots (two headless browsers share a debugging port).
$LabShotStages = 'ha-groups', 'win-install-progress', 'deployments'

# Largest memory a VM takes, in GB; VMs not listed (the Linux ones) take 2.
$LabVmGB = @{ 'pw-dc' = 3; 'pw-win2025' = 4; 'pw-win11' = 4; 'pw-hv' = 3; 'pw-dc2' = 3; 'pw-wsus' = 8
    'pw-win2022' = 3; 'pw-win2019' = 3; 'pw-win2016' = 3; 'pw-win10' = 4; 'pw-win2012r2' = 3 }

function Get-LabVmName([string]$key) { if ($key -eq 'winserver') { 'pw-win2025' } else { "pw-$key" } }

function Get-LabValidateSet([string]$script, [string]$parameter) {
    @((Get-Command $script).Parameters[$parameter].Attributes |
        Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] } | ForEach-Object { $_.ValidValues })
}

# "<verb> [name,name ...]" -> @{ Verb; Items }. Throws on anything else: a job
# with one bad name is rejected whole (dropping the name could turn "reset x"
# into "reset everything").
function ConvertTo-LabJob([string]$line, [string]$here) {
    $verb, $rest = $line.Trim() -split '\s+', 2
    $verb = "$verb".ToLowerInvariant()
    if (@('build', 'test', 'reset', 'remove', 'inspect', 'stop', 'grow') -notcontains $verb) { throw "unknown action '$verb'" }
    $items = @("$rest" -split '[,\s]+' | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $known = switch ($verb) {
        'build' { Get-LabValidateSet (Join-Path $here 'New-PatchwrightLab.ps1') 'VM' }
        'test' { (Get-LabValidateSet (Join-Path $here 'Invoke-LabTests.ps1') 'Stage') + 'parallel' + 'windows-updates' }
        'grow' { @('kvmhost') }
    }
    foreach ($i in $items) {
        if ($i -notmatch '^[a-z0-9][a-z0-9-]*$') { throw "not a VM or stage name: '$i'" }
        if ($known -and $known -notcontains $i) { throw "unknown name for ${verb}: '$i'" }
    }
    if ($verb -eq 'remove' -and -not $items) { throw 'remove needs VM names' }
    if ($verb -eq 'grow' -and -not $items) { throw 'grow needs kvmhost' }
    @{ Verb = $verb; Items = $items }
}

# 'test parallel,...' becomes one job per stage, in the suite's order; jobs that
# share a VM then run one after another in that order.
function Split-LabTestJob($job, [string]$here) {
    if ($job.Verb -ne 'test' -or $job.Items -notcontains 'parallel') { return "$($job.Verb) $($job.Items -join ',')".Trim() }
    $all = Get-LabValidateSet (Join-Path $here 'Invoke-LabTests.ps1') 'Stage'
    $named = @($job.Items | Where-Object { $_ -ne 'parallel' -and $_ -ne 'windows-updates' })
    $flag = if ($job.Items -contains 'windows-updates') { 'windows-updates,' } else { '' }
    # 'enterprise' only when named (Invoke-LabTests.ps1).
    foreach ($s in $all) { if ($named -contains $s -or (-not $named -and $s -ne 'enterprise')) { "test $flag$s" } }
}

# $lab: @{ Images = <dir>; Ready = <network and keys exist>; Vms = @{ name = state } }
function Get-LabClaims($job, $lab) {
    $claims = @()
    switch ($job.Verb) {
        'test' {
            $stages = @($job.Items | Where-Object { $_ -ne 'windows-updates' -and $_ -ne 'parallel' })
            if (-not $stages) { return @('*') }
            foreach ($s in $stages) {
                if (-not $LabStageClaims.ContainsKey($s)) { return @('*') }
                foreach ($c in ($LabStageClaims[$s] -split ' ')) {
                    if ($c -eq '*') { return @('*') }
                    $claims += if ($c -eq 'stack') { $c } else { Get-LabVmName $c }
                }
            }
        }
        'build' {
            # The first build creates the switch, NAT, keys and password.
            # 'enterprise' deletes and clones many VMs: alone.
            if (-not $lab.Ready -or $job.Items -contains 'enterprise') { return @('*') }
            foreach ($k in $job.Items) {
                $vm = Get-LabVmName $k
                $claims += $vm
                if ($lab.Vms.ContainsKey($vm)) { continue }
                $windows = $k -match '^(dc2?|winserver|wsus|hv|win.*)$'
                $edition = if (-not $windows) { $k } elseif ($k -eq 'win11' -or $k -eq 'win10') { "$k-enterprise" }
                    elseif ($k -match '^win(\d.*)$') { "server$($Matches[1])-core" } else { 'server2025-core' }
                if (-not (Test-Path (Join-Path $lab.Images "$edition.vhdx"))) {
                    $claims += "image:$edition"
                    # 2012 R2 borrows the boot manager from the mounted 2019 base disk.
                    if ($k -eq 'win2012r2') { $claims += 'image:server2019-core' }
                }
                if ($k -eq 'win2019') { $claims += 'image:server2019-core' }
                if (-not $windows) { $claims += 'wsl' }
            }
        }
        'reset' { if (-not $job.Items) { return @('*') }; $claims = $job.Items }
        'remove' { $claims = $job.Items }
        'stop' { $claims = $job.Items }
        'grow' { $claims = @('pw-kvmhost') }
    }
    @($claims | Select-Object -Unique)
}

# Memory the job will add by creating or starting VMs.
function Get-LabJobGB($job, [string[]]$claims, $lab) {
    if (@('build', 'test', 'reset') -notcontains $job.Verb) { return 0 }
    $vms = if ($claims -contains '*') { @($lab.Vms.Keys) } else { @($claims | Where-Object { $_ -like 'pw-*' }) }
    $gb = 0
    foreach ($vm in $vms) {
        if ($lab.Vms.ContainsKey($vm)) { if ($lab.Vms[$vm] -eq 'Running') { continue } }
        elseif ($job.Verb -ne 'build') { continue }   # only a build creates it
        $gb += if ($LabVmGB.ContainsKey($vm)) { $LabVmGB[$vm] } else { 2 }
    }
    $gb
}

function Test-LabConflict([string[]]$a, [string[]]$b) {
    if (-not $a -or -not $b) { return $false }
    if ($a -contains '*' -or $b -contains '*') { return $true }
    foreach ($x in $a) { if ($b -contains $x) { return $true } }
    $false
}

# Which of $queued (in submission order; .Claims, .GB) may start now. A job that
# has to wait reserves its claims, so a later job never overtakes it on
# anything it needs: nothing starves. A job waiting for memory holds back
# every later job that has claims.
function Select-LabJobs([object[]]$queued, [object[]]$running, [int]$maxJobs, [double]$availableGB) {
    $taken = New-Object System.Collections.ArrayList
    $count = 0
    foreach ($r in $running) { [void]$taken.Add([string[]]@($r.Claims)); if (@($r.Claims).Count) { $count++ } }
    $memoryBlocked = $false
    foreach ($q in $queued) {
        $claims = [string[]]@($q.Claims)
        if ($claims.Count) {
            $wait = $memoryBlocked -or $count -ge $maxJobs
            if (-not $wait) { foreach ($t in $taken) { if (Test-LabConflict $claims $t) { $wait = $true; break } } }
            # With nothing running, waiting frees no memory: let it try.
            if (-not $wait -and $q.GB -gt 0 -and $q.GB -gt $availableGB -and $count -gt 0) { $wait = $true; $memoryBlocked = $true }
            [void]$taken.Add($claims)
            if ($wait) { continue }
            $count++
            $availableGB -= $q.GB
        }
        $q
    }
}
