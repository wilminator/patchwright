# Dot-sourced into a runtime copy of ..\hyperv\Invoke-LabTests.ps1, after its
# helper functions and before the first stage (Invoke-KvmLabTests.ps1 does
# that). It replaces only what depends on Hyper-V or on Windows VMs, which the
# KVM lab does not have.

# Checks that need a Windows VM the KVM lab does not have become SKIP rows.
# A check names its VM first ("pw-win2025: ..."); the others ("Windows ...",
# "... refused for a Windows server") need any Windows VM.
$script:LabVMNames = @(Get-VM | ForEach-Object Name)
$script:WindowsCheck = '^(pw-win|pw-dc|pw-hv)|^Windows |refused for a Windows server'
$script:HyperVTestStep = ${function:Test-Step}
function Test-Step([string]$check, [scriptblock]$block) {
    if ($check -match $script:WindowsCheck) {
        $named = [regex]::Match($check, '^(pw-[a-z0-9]+)').Groups[1].Value
        $have = if ($named) { $script:LabVMNames -contains $named } else { @($script:LabVMNames | Where-Object { $_ -match '^pw-(win|dc|hv|wsus)' }).Count -gt 0 }
        if (-not $have) { Add-Result SKIP $check 'needs a Windows VM the KVM lab does not have'; return $false }
    }
    & $script:HyperVTestStep $check $block
}

# Server id 0 stands for a Windows server that is not there, so that a stage
# mixing Linux and Windows goes on with its Linux checks.
$script:HyperVGetServerId = ${function:Get-ServerId}
function Get-ServerId([string]$name) {
    if ($name -match '^pw-(win|dc|hv)' -and -not (Get-PwServer -Name $name)) { return 0 }
    & $script:HyperVGetServerId $name
}
function Set-PwServer([long]$Id, [hashtable]$Fields) {
    if (-not $Id) { return }
    PatchwrightLab\Set-PwServer $Id $Fields
}
function Invoke-PwApi {
    if ($args.Count -ge 2 -and "$($args[1])" -match '^/servers/0($|/|\?)') { return [pscustomobject]@{ os_family = 'windows' } }
    PatchwrightLab\Invoke-PwApi @args
}

# PowerShell Direct becomes SSH (LabVM-libvirt.psm1), as the account the credential names.
function Invoke-Direct([string]$vm, [scriptblock]$block, [object[]]$arguments = @()) {
    LabVM-libvirt\Invoke-Direct $vm $block $arguments -User (Get-VmCred $vm).UserName
}
$script:KvmModule = (Get-Module LabVM-libvirt).Path
# Invoke-Command -VMName (PowerShell Direct) does not exist on Linux.
function Invoke-Command {
    [CmdletBinding()]
    param([string]$VMName, [pscredential]$Credential, [scriptblock]$ScriptBlock, [object[]]$ArgumentList, [switch]$AsJob,
        [Parameter(ValueFromRemainingArguments)]$Rest)
    if (-not $VMName) {
        $real = Get-Command Invoke-Command -CommandType Cmdlet
        return & $real @PSBoundParameters
    }
    $user = if ($Credential) { $Credential.UserName } else { 'Administrator' }
    if ($AsJob) {
        return Start-Job -ArgumentList $script:KvmModule, $VMName, $ScriptBlock.ToString(), $ArgumentList, $user -ScriptBlock {
            param($module, $vm, $code, $arguments, $user)
            Import-Module $module
            $sb = [scriptblock]::Create($code)
            LabVM-libvirt\Invoke-Direct -vm $vm -block $sb -arguments @($arguments) -User $user
        }
    }
    LabVM-libvirt\Invoke-Direct $VMName $ScriptBlock $ArgumentList -User $user
}

# The original asks Windows whether it runs elevated.
function Reset-LabVM([string[]]$names) {
    if ($NoReset) { return }
    $have = @(Get-VM | ForEach-Object Name)
    $names = @($names | Where-Object { $have -contains $_ })
    if (-not $names) { return }
    Write-Host "  .... resetting $($names -join ', ') to lab-baseline" -ForegroundColor DarkGray
    & (Join-Path $PSScriptRoot 'Reset-PatchwrightLab.ps1') -Name $names -SubnetPrefix $SubnetPrefix -LabRoot $LabRoot | Out-Null
    Start-Sleep -Seconds 10
    # SSH answers before WinRM does on Windows 11 (the service starts late after a boot); a
    # check that works on the guest at once would find it stopped.
    foreach ($n in @($names | Where-Object { $_ -match '^pw-(win|dc|wsus)' })) {
        for ($i = 0; $i -lt 24; $i++) {
            # Started by hand if need be: on Windows 11 the service can sit stopped for minutes
            # after a restore (it is a trigger-start service there).
            try { if (LabVM-libvirt\Invoke-Direct $n { if ((Get-Service WinRM).Status -ne 'Running') { Start-Service WinRM -ErrorAction SilentlyContinue }; (Get-Service WinRM).Status -eq 'Running' } @() -User 'Administrator') { break } } catch { }
            Start-Sleep -Seconds 5
        }
    }
}

# Domain members resolve names through pw-dc, which is still booting just after the lab
# is started; a scan run then cannot find Windows Update.
if ($script:LabVMNames -contains 'pw-dc') {
    if ((Get-VM -Name pw-dc).State -ne 'Running') { Start-VM -Name pw-dc }
    $resolves = $false
    for ($i = 0; $i -lt 60 -and -not $resolves; $i++) {
        try { $resolves = [bool](LabVM-libvirt\Invoke-Direct pw-dc { Resolve-DnsName download.windowsupdate.com -Type A -ErrorAction Stop } @() -User 'Administrator') }
        catch { Start-Sleep -Seconds 10 }
    }
    if (-not $resolves) { Write-Warning 'pw-dc does not resolve public names yet; scans on domain members may fail' }
}
