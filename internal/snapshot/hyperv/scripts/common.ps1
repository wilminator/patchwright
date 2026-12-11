# Shared helpers, prepended to every Hyper-V script.
# Target: Windows PowerShell 4.0 through 5.1 on the Hyper-V host. The
# Hyper-V module itself needs 5.1 on Server 2016+/Windows 10+, but we keep
# to 4.0 syntax like every other Patchwright script (pslint checks it).
#
# Cmdlets are module-qualified (Hyper-V\Get-VM, not Get-VM) because VMware
# PowerCLI also exports a Get-VM; on a host with both installed the
# unqualified name could run the wrong one.

# Stop on the first error so a failure never looks like an empty result.
$ErrorActionPreference = 'Stop'
# Progress records travel back over WinRM as CLIXML noise; switch them off.
$ProgressPreference = 'SilentlyContinue'

# Write-PWResult prints exactly one JSON document between marker lines so the
# Go side can ignore any banner, warning or stray output around it.
# -InputObject (not the pipeline) keeps PowerShell from unrolling arrays.
function Write-PWResult {
    param($Object)
    $json = ConvertTo-Json -InputObject $Object -Depth 5 -Compress
    Write-Output '===PW-BEGIN==='
    Write-Output $json
    Write-Output '===PW-END==='
}

# Get-PWVM returns the VM with this VMId, or $null when there is none.
# Get-VM -Id throws a *localized* error for a missing VM, which the Go side
# could not reliably tell apart from "access denied"; filtering the list
# makes "not found" an ordinary $null.
function Get-PWVM {
    param([string]$Id)
    Hyper-V\Get-VM | Where-Object { [string]$_.Id -eq $Id } | Select-Object -First 1
}

# Get-PWCheckpoint returns one checkpoint of a VM by its Id, or $null.
function Get-PWCheckpoint {
    param($VM, [string]$Id)
    Hyper-V\Get-VMSnapshot -VM $VM | Where-Object { [string]$_.Id -eq $Id } | Select-Object -First 1
}

# Get-PWVMStatus returns the facts the Go side polls on. Enums are turned
# into strings: ConvertTo-Json would otherwise write their numeric values.
# Enum *names* (Running, MergingDisks, OkApplicationsHealthy) are not
# localized, unlike the Status text shown in Hyper-V Manager.
function Get-PWVMStatus {
    param($VM)
    $ops = @()
    foreach ($o in @($VM.OperationalStatus)) {
        if ($o -ne $null) { $ops += [string]$o }
    }
    @{
        id                = ([string]$VM.Id).ToLower()
        name              = $VM.Name
        state             = [string]$VM.State
        heartbeat         = [string]$VM.Heartbeat
        operationalStatus = $ops
    }
}
