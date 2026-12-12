<#
.SYNOPSIS
  Puts lab VMs back to their "lab-baseline" checkpoint in seconds.
.DESCRIPTION
  New-PatchwrightLab.ps1 takes a Production checkpoint called lab-baseline
  of every VM once its first-boot setup (and the domain join) finished.
  Restoring it undoes everything since: installed updates, an installed
  agent, files the tests wrote. That is how the test suite gives every
  transport (SSH, WinRM NTLM, WinRM Kerberos, agent) a clean VM without a
  rebuild.

  A Production checkpoint holds no memory, so a restored VM is off; this
  script starts it and waits until it answers again (SSH 22 / WinRM 5986).

  Needs an elevated PowerShell, or membership in the local "Hyper-V
  Administrators" group (see the README).

  Domain note: members change their computer-account password with the DC
  every 30 days. Restore pw-dc together with its members (the default: all
  lab VMs) so they keep agreeing on it.
.EXAMPLE
  .\Reset-PatchwrightLab.ps1                    # every lab VM
.EXAMPLE
  .\Reset-PatchwrightLab.ps1 -Name pw-ubuntu,pw-rocky
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$Name,
    [string]$SubnetPrefix = '192.168.250',
    [int]$WaitMinutes = 10,
    [string]$LabRoot = 'C:\PatchwrightLab'
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended

$vms = @(Get-VM | Where-Object { $_.Notes -like 'patchwright-lab:*' })
if ($Name) { $vms = @($vms | Where-Object { $Name -contains $_.Name }) }
if (-not $vms.Count) { throw 'No lab VMs found (VMs whose Notes start with "patchwright-lab:").' }

$restored = @()
foreach ($v in $vms) {
    $cp = Get-VMSnapshot -VM $v -Name 'lab-baseline' -ErrorAction SilentlyContinue
    if (-not $cp) { Write-Warning "$($v.Name) has no lab-baseline checkpoint; skipped. Re-run New-PatchwrightLab.ps1 to take one."; continue }
    if (-not $PSCmdlet.ShouldProcess($v.Name, 'Restore lab-baseline')) { continue }
    Restore-VMSnapshot -VMSnapshot $cp -Confirm:$false
    # A Linux VM with 1 GB can run out of memory while a kernel update builds
    # its initramfs; the update is then killed and the VM no longer boots.
    # A checkpoint taken while running restores as Saved, and only a VM that
    # is off can get more memory: drop the saved state, the VM boots instead.
    if ($v.Notes -notlike '*Windows*' -and (Get-VMMemory -VMName $v.Name).Startup -lt 2GB) {
        try {
            # Hyper-V can still show the state from before the restore.
            for ($i = 0; $i -lt 30 -and @('Saved', 'Off') -notcontains [string](Get-VM -Name $v.Name).State; $i++) { Start-Sleep -Seconds 1 }
            if ((Get-VM -Name $v.Name).State -eq 'Saved') { Remove-VMSavedState -VMName $v.Name }
            Set-VMMemory -VMName $v.Name -StartupBytes 2GB -MinimumBytes 1GB -MaximumBytes 2GB -ErrorAction Stop
            Write-Host "$($v.Name): memory raised to 2 GB"
        } catch { Write-Warning "$($v.Name): memory not raised to 2 GB: $($_.Exception.Message)" }
    }
    # A checkpoint taken while running restores as running already.
    if ((Get-VM -Name $v.Name).State -ne 'Running') { Start-VM -VM $v }
    $restored += $v
    Write-Host "$($v.Name): restored lab-baseline, starting"
}

# The lab's fixed addresses: the last octet is in the MAC (00-15-5D-FA-00-xx).
function Get-LabIP($vm) {
    $mac = (Get-VMNetworkAdapter -VM $vm | Select-Object -First 1).MacAddress
    "$SubnetPrefix.$([Convert]::ToInt32($mac.Substring(10, 2), 16))"
}
function Test-Port([string]$ip, [int]$port) {
    $c = New-Object System.Net.Sockets.TcpClient
    try { $ar = $c.BeginConnect($ip, $port, $null, $null); $ok = $ar.AsyncWaitHandle.WaitOne(1500) -and $c.Connected } catch { $ok = $false }
    $c.Close()
    $ok
}

$deadline = (Get-Date).AddMinutes($WaitMinutes)
$pending = $restored
while ($pending.Count -and (Get-Date) -lt $deadline) {
    $still = @()
    foreach ($v in $pending) {
        $ip = Get-LabIP $v
        $port = if ($v.Notes -like '*Windows*') { 5986 } else { 22 }
        if (Test-Port $ip $port) { Write-Host "$($v.Name) ($ip) answers on $port" } else { $still += $v }
    }
    $pending = $still
    if ($pending.Count) { Start-Sleep -Seconds 5 }
}
# A lab-baseline taken before New-PatchwrightLab.ps1 made pw-dc trust its own
# LDAPS certificate lacks that trust, and LDAPS then drops every connection.
# Adding it is harmless when it is there already.
if ($restored | Where-Object { $_.Name -eq 'pw-dc' }) {
    $pwFile = Join-Path $LabRoot 'keys\lab-password.txt'
    try {
        $cred = New-Object Management.Automation.PSCredential('PWLAB\Administrator', (ConvertTo-SecureString ([IO.File]::ReadAllText($pwFile).Trim()) -AsPlainText -Force))
        $trust = {
            $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -like 'CN=pw-dc.*' } | Select-Object -First 1
            if (-not $cert) { throw 'no LDAPS certificate on pw-dc' }
            $public = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $cert.RawData)
            $root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
            $root.Open('ReadWrite'); $root.Add($public); $root.Close()
        }
        $opt = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck
        # Domain logons are refused for about a minute after a restore.
        for ($i = 1; ; $i++) {
            try { Invoke-Command -ComputerName "$SubnetPrefix.20" -UseSSL -SessionOption $opt -Credential $cred -ScriptBlock $trust -ErrorAction Stop; break }
            catch { if ($i -ge 20) { throw }; Start-Sleep -Seconds 10 }
        }
        Write-Host 'pw-dc: trusts its LDAPS certificate'
    } catch { Write-Warning "pw-dc: LDAPS not repaired: $($_.Exception.Message)" }
}
foreach ($v in $pending) { Write-Warning "$($v.Name) did not answer within $WaitMinutes minutes." }
if ($pending.Count) { exit 1 }
