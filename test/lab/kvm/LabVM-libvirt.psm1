# LabVM-libvirt.psm1: the KVM side of the lab.
#
# The test suite (..\hyperv\Invoke-LabTests.ps1) and the reset script talk to
# VMs through a handful of Hyper-V cmdlets and Invoke-Direct. This module
# gives PowerShell 7 on Linux the same names on top of virsh and the QEMU
# guest agent, so the same test file runs on both hypervisors.
#
# Needs: libvirt 10 or newer (internal snapshots of UEFI guests), virsh, and
# qemu-guest-agent in every guest the tests run commands inside.
#
# Differences from Hyper-V that a test can see:
#   - Invoke-Direct runs as SYSTEM (the guest agent), not as the given user.
#   - A snapshot taken while a VM runs includes its memory, as a Hyper-V
#     standard checkpoint does.

$ErrorActionPreference = 'Stop'

function Invoke-Virsh {
    $out = & virsh -c qemu:///system @args 2>&1
    if ($LASTEXITCODE -ne 0) { throw "virsh $($args -join ' '): $($out -join ' ')" }
    $global:LASTEXITCODE = 0
    $out | ForEach-Object { "$_" }
}

function Get-DomainXml([string]$name) { [xml]((Invoke-Virsh dumpxml $name) -join "`n") }

function New-VMObject([string]$name) {
    $state = ((Invoke-Virsh domstate $name) -join '').Trim()
    $xml = Get-DomainXml $name
    [pscustomobject]@{
        PSTypeName = 'Patchwright.LabVM'
        Name       = $name
        # The lab marks its VMs in the description, as Hyper-V Notes do.
        Notes      = [string]$xml.domain.description
        State      = if ($state -eq 'running') { 'Running' } elseif ($state -eq 'shut off') { 'Off' } else { $state }
    }
}

function Get-VM {
    [CmdletBinding()] param([string[]]$Name)
    $all = @(Invoke-Virsh list --all --name | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() })
    if ($Name) {
        foreach ($n in $Name) {
            $found = @($all | Where-Object { $_ -like $n })
            if (-not $found -and $n -notmatch '[*?]') { Write-Error "no VM named '$n'" }
            $found | ForEach-Object { New-VMObject $_ }
        }
    } else { $all | ForEach-Object { New-VMObject $_ } }
}

function Resolve-VMName($VM, [string]$Name) { if ($Name) { $Name } else { [string]$VM.Name } }

function Start-VM {
    [CmdletBinding()] param([Parameter(Position = 0)][string]$Name, $VM)
    $n = Resolve-VMName $VM $Name
    if ((New-VMObject $n).State -ne 'Running') { $null = Invoke-Virsh start $n }
}

function Stop-VM {
    [CmdletBinding()] param([Parameter(Position = 0)][string]$Name, $VM, [switch]$TurnOff, [switch]$Force)
    $n = Resolve-VMName $VM $Name
    if ((New-VMObject $n).State -eq 'Off') { return }
    if ($TurnOff) { $null = Invoke-Virsh destroy $n; return }
    $null = Invoke-Virsh shutdown $n
    for ($i = 0; $i -lt 120 -and (New-VMObject $n).State -ne 'Off'; $i++) { Start-Sleep -Seconds 2 }
    if ((New-VMObject $n).State -ne 'Off') { $null = Invoke-Virsh destroy $n }
}

function Get-VMSnapshot {
    [CmdletBinding()] param($VM, [string]$VMName, [string]$Name)
    $n = Resolve-VMName $VM $VMName
    Invoke-Virsh snapshot-list $n --name | ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and (-not $Name -or $_ -eq $Name) } |
        ForEach-Object { [pscustomobject]@{ VMName = $n; Name = $_ } }
}

function Checkpoint-VM {
    [CmdletBinding()] param([Parameter(Position = 0)][string]$Name, $VM, [string]$SnapshotName)
    $null = Invoke-Virsh snapshot-create-as (Resolve-VMName $VM $Name) $SnapshotName
}

function Restore-VMSnapshot {
    [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)]$VMSnapshot)
    $null = Invoke-Virsh snapshot-revert $VMSnapshot.VMName $VMSnapshot.Name
}

# MacAddress without separators, as Hyper-V reports it: the lab reads the last
# octet of a VM's address from it.
function Get-VMNetworkAdapter {
    [CmdletBinding()] param($VM, [string]$VMName)
    $xml = Get-DomainXml (Resolve-VMName $VM $VMName)
    foreach ($i in @($xml.domain.devices.interface)) {
        [pscustomobject]@{ MacAddress = ([string]$i.mac.address).Replace(':', '').ToUpper() }
    }
}

function Get-VMMemory {
    [CmdletBinding()] param([string]$VMName)
    $xml = Get-DomainXml $VMName
    [pscustomobject]@{ Startup = [long]$xml.domain.currentMemory.'#text' * 1KB }
}

function Set-VMMemory {
    [CmdletBinding()] param([string]$VMName, [long]$StartupBytes, [long]$MinimumBytes, [long]$MaximumBytes)
    $null = Invoke-Virsh setmaxmem $VMName "$([long]($MaximumBytes / 1KB))" --config
    $null = Invoke-Virsh setmem $VMName "$([long]($StartupBytes / 1KB))" --config
}

# ---- running commands inside a guest (the Invoke-Direct of this side) ------

function Invoke-GuestAgent([string]$vm, [hashtable]$command) {
    $json = $command | ConvertTo-Json -Depth 5 -Compress
    ((Invoke-Virsh qemu-agent-command $vm $json) -join "`n" | ConvertFrom-Json).return
}

# Invoke-GuestProcess runs a program in the guest and waits for it.
function Invoke-GuestProcess([string]$vm, [string]$path, [string[]]$argument, [int]$TimeoutSec = 3600) {
    $started = Invoke-GuestAgent $vm @{ execute = 'guest-exec'; arguments = @{ path = $path; arg = @($argument); 'capture-output' = $true } }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    do {
        Start-Sleep -Milliseconds 500
        $st = Invoke-GuestAgent $vm @{ execute = 'guest-exec-status'; arguments = @{ pid = $started.pid } }
    } while (-not $st.exited -and (Get-Date) -lt $deadline)
    if (-not $st.exited) { throw "$vm`: $path did not finish within $TimeoutSec s" }
    $decode = { param($b64) if ($b64) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) } else { '' } }
    [pscustomobject]@{
        Code   = $st.exitcode
        Stdout = & $decode $st.'out-data'
        Stderr = & $decode $st.'err-data'
    }
}

# A guest's address: the last byte of its MAC address is the last octet of the
# lab address (Get-LabMac in ..\hyperv\New-PatchwrightLab.ps1).
function Get-GuestAddress([string]$vm) {
    $mac = (Get-VMNetworkAdapter -VMName $vm | Select-Object -First 1).MacAddress
    '192.168.250.{0}' -f [Convert]::ToInt32($mac.Substring($mac.Length - 2), 16)
}

# Invoke-Direct runs a script block in a Windows guest and returns objects, as
# Invoke-Command -VMName does: arguments and results travel as CliXml. The
# guests have OpenSSH with the lab key for administrators (windows-setup.ps1),
# so the script goes over SSH; $User is the account named in the credential
# the Hyper-V lab would have used (the key logs in as any administrator).
function Invoke-Direct([string]$vm, [scriptblock]$block, [object[]]$arguments = @(), [string]$User = 'Administrator') {
    $b64 = { param($s) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)) }
    $code = & $b64 $block.ToString()
    $argXml = & $b64 ([Management.Automation.PSSerializer]::Serialize([object[]]$arguments))
    $wrapper = @"
`$ProgressPreference = 'SilentlyContinue'
`$d = { param(`$s) [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(`$s)) }
try {
    `$a = [object[]][Management.Automation.PSSerializer]::Deserialize((& `$d '$argXml'))
    `$r = @(& ([scriptblock]::Create((& `$d '$code'))) @a)
    `$o = @{ ok = `$true; data = [Management.Automation.PSSerializer]::Serialize(`$r) }
} catch { `$o = @{ ok = `$false; error = "`$_" } }
[Console]::Out.Write('<<PW>>' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json `$o -Compress))))
"@
    # The script goes in on standard input: a command line (cmd.exe takes 8191
    # characters) is too short for some of them. One line, read with ReadLine:
    # Windows' sshd does not always pass on the end of the input, so a
    # ReadToEnd would wait for ever.
    $stub = '$ErrorActionPreference = ''Stop''; iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine())))'
    $encodedStub = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($stub))
    $stdin = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($wrapper))
    $address = Get-GuestAddress $vm
    # ssh takes no backslash: "pw-win2025\Administrator" is the local account, "PWLAB\x" is x@PWLAB.
    if ($User -match '^([^\\]+)\\(.+)$') { $User = if ($Matches[1] -eq $vm) { $Matches[2] } else { "$($Matches[2])@$($Matches[1])" } }
    # Password, not the key: a key login has no credentials of its own, so the session cannot
    # reach the network as the user (Active Directory cmdlets on a member fail). A password
    # login is a full logon, as PowerShell Direct is.
    if (-not (Test-Path /tmp/pw-askpass.sh)) {
        [IO.File]::WriteAllText('/tmp/pw-askpass.sh', "#!/bin/sh`ncat /lab/keys/lab-password.txt`n")
        & chmod 700 /tmp/pw-askpass.sh
    }
    $env:SSH_ASKPASS = '/tmp/pw-askpass.sh'
    $env:SSH_ASKPASS_REQUIRE = 'force'
    $sshArgs = @('-T', '-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no', '-o', 'NumberOfPasswordPrompts=1', '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=8',
        '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR', '-l', $User, $address,
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encodedStub")
    # A connection that dies before any result (ssh exit 255: sshd on Windows drops sessions
    # while a script changes WinRM, firewall or the network) is tried again, up to 12 times;
    # the commands the suite sends are safe to repeat. A freshly promoted domain controller
    # keeps refusing SSH for a few minutes while it restarts services, so the tries add up
    # to about five minutes (5, 10, 15, 20, 25, then 30 seconds between twelve tries).
    for ($try = 1; $try -le 12; $try++) {
        $out = ($stdin | & ssh @sshArgs 2>$null) -join "`n"
        $code = $LASTEXITCODE
        $global:LASTEXITCODE = 0
        if ($out.Contains('<<PW>>') -or $code -ne 255) { break }
        Start-Sleep -Seconds ([Math]::Min(30, 5 * $try))
    }
    $at = $out.LastIndexOf('<<PW>>')
    if ($at -lt 0) { throw "$vm`: no result over SSH to $User@$address (exit $code): $($out.Trim())" }
    $o = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($out.Substring($at + 6).Trim())) | ConvertFrom-Json
    if (-not $o.ok) { throw "$vm`: $($o.error)" }
    [Management.Automation.PSSerializer]::Deserialize($o.data)
}

Export-ModuleMember -Function Get-VM, Start-VM, Stop-VM, Get-VMSnapshot, Checkpoint-VM, Restore-VMSnapshot, Get-VMNetworkAdapter, Get-VMMemory, Set-VMMemory, Invoke-GuestProcess, Invoke-Direct, Get-GuestAddress, Invoke-Virsh
