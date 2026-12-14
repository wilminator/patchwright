# Dot-sourced into a runtime copy of ..\hyperv\Invoke-LabTests.ps1, after its
# helper functions and before the first stage (Invoke-KvmLabTests.ps1 does
# that). It replaces only what depends on Hyper-V or on Windows VMs, which the
# KVM lab does not have.

# Checks that need a Windows VM become SKIP rows.
$script:WindowsCheck = '^(pw-win|pw-dc|pw-hv)|^Windows |refused for a Windows server'
$script:HyperVTestStep = ${function:Test-Step}
function Test-Step([string]$check, [scriptblock]$block) {
    if ($check -match $script:WindowsCheck) { Add-Result SKIP $check 'needs a Windows VM; the KVM lab has none'; return $false }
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

function Invoke-Direct([string]$vm, [scriptblock]$block, [object[]]$arguments = @()) { throw "${vm}: the KVM lab has no Windows VMs" }

# The original asks Windows whether it runs elevated.
function Reset-LabVM([string[]]$names) {
    if ($NoReset) { return }
    $have = @(Get-VM | ForEach-Object Name)
    $names = @($names | Where-Object { $have -contains $_ })
    if (-not $names) { return }
    Write-Host "  .... resetting $($names -join ', ') to lab-baseline" -ForegroundColor DarkGray
    & (Join-Path $PSScriptRoot 'Reset-PatchwrightLab.ps1') -Name $names -SubnetPrefix $SubnetPrefix -LabRoot $LabRoot | Out-Null
    Start-Sleep -Seconds 10
}
