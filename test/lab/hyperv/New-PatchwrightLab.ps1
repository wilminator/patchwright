<#
.SYNOPSIS
  Builds a small Hyper-V lab on this laptop for testing Patchwright.

.DESCRIPTION
  Idempotent: run it again after a reboot or a failure and it skips what is
  already done. Steps, in order:

    1. Hyper-V on? (enables it and asks for a reboot if not)
    2. A private lab network: an Internal virtual switch "PatchwrightLab",
       the laptop at <prefix>.1 on it, and Windows NAT so the VMs reach the
       internet (to download updates) through the laptop.
    3. A lab SSH key and a random lab password in <LabRoot>\keys.
    4. Linux VMs from official cloud images: WSL downloads and converts the
       image, cloud-init configures the VM on first boot (users, static IP,
       SSH key, sudo rule, Hyper-V daemons).
    5. Windows VMs from the evaluation ISOs: the image is applied once onto
       a base VHDX (no installer clicking), each VM gets a copy of it with
       an answer file (unattend.xml) for the name, IP and passwords, and a
       first-boot script that turns on WinRM HTTPS and OpenSSH.
    6. Waits until every VM answers on SSH/WinRM.
    7. With pw-dc in the set: promotes it to the domain controller of a new
       lab-only Active Directory domain (pwlab.test), creates the Kerberos
       service account Patchwright uses, and joins pw-win2025. pw-win11 stays in a
  workgroup on purpose (agent and agentless tests without any domain account)
       to the domain. All of it through PowerShell Direct (Invoke-Command
       -VMName), which talks to the VM over Hyper-V's VMBus, not the network.
    8. Writes a CSV that Patchwright's CSV import accepts.

  Lab VMs (defaults: 6 GB RAM at start, 11 GB at most):

    VM          OS                         IP     RAM (dynamic)  Disk (grows)
    pw-ubuntu   Ubuntu 24.04 LTS           .11    1-2 GB         20 GB
    pw-rocky    Rocky Linux 9              .12    1-2 GB         20 GB
    pw-dc       Windows Server 2025 (DC)   .20    2-3 GB         40 GB
    pw-win2025  Windows Server 2025 Std    .21    2-4 GB         40 GB
    pw-win11    Windows 11 Enterprise      .22    4 GB           64 GB   (workgroup, never joined)
    pw-hv       Server 2025, Hyper-V host  .30    3 GB static    40 GB   (only with -VM ...,hv)

  pw-hv is a Hyper-V host *inside* a VM (nested virtualization) holding one
  tiny VM, pw-nested: Patchwright's hyperv snapshot provider and import are
  tested against it, never against this laptop.

  -VM enterprise builds the VMs of the 'enterprise' test stage (listed in
  enterprise-vms.ps1, names pwe-*). Unlike every other VM here they are
  deleted and cloned again from the base disks each time; they get no
  lab-baseline checkpoint, join no domain (the stage makes their forests) and
  are not in the import CSV. Only those names are ever deleted. They need
  about 32 GB of memory.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\New-PatchwrightLab.ps1
.EXAMPLE
  .\New-PatchwrightLab.ps1 -VM ubuntu,rocky,dc,winserver,win11 -ServerDesktop
.EXAMPLE
  .\New-PatchwrightLab.ps1 -VM ubuntu,rocky,winserver      # no domain
#>
[CmdletBinding()]
param(
    [ValidateSet('ubuntu', 'rocky', 'dc', 'winserver', 'win11', 'hv', 'dc2', 'wsus', 'win2022', 'win2019', 'win2016', 'win10', 'win2012r2', 'debian11', 'debian12', 'debian13', 'ubuntu2204', 'alma8', 'alma9', 'alma10', 'rocky8', 'centos7', 'stream9', 'stream10', 'fedora44', 'fedora45', 'leap156', 'leap160', 'ol8', 'ol9', 'ol10', 'al2023', 'al2027', 'al2', 'rhel8', 'rhel9', 'rhel10', 'enterprise', 'kvmhost')]
    [string[]]$VM = @('ubuntu', 'rocky', 'dc', 'winserver', 'win11'),
    # The lab's Active Directory domain (only used with pw-dc). ".test" is
    # reserved for testing (RFC 2606), so it can never clash with a real one.
    [string]$DomainName = 'pwlab.test',
    [string]$DomainNetbios = 'PWLAB',
    [string]$LabRoot = 'C:\PatchwrightLab',
    [string]$IsoDir = $(if (Test-Path 'C:\PatchwrightLab\isodir.txt') { (Get-Content 'C:\PatchwrightLab\isodir.txt' -Raw).Trim() } else { 'D:\ISOs' }),
    [string]$SubnetPrefix = '192.168.250',
    [string[]]$DnsServers = @('1.1.1.1', '8.8.8.8'),
    # Server with the desktop (GUI) instead of Server Core. Core is smaller
    # and patches the same way; the desktop is friendlier to poke around in.
    [switch]$ServerDesktop,
    [string]$WindowsServerIsoUrl = 'https://go.microsoft.com/fwlink/?linkid=2345730&clcid=0x409&culture=en-us&country=us',
    # Official Microsoft Evaluation Center links (go.microsoft.com redirects).
    [string]$WindowsServer2022IsoUrl = 'https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US',
    [string]$WindowsServer2019IsoUrl = 'https://go.microsoft.com/fwlink/p/?LinkID=2195167&clcid=0x409&culture=en-us&country=US',
    [string]$WindowsServer2012R2IsoUrl = 'https://go.microsoft.com/fwlink/p/?LinkID=2195443&clcid=0x409&culture=en-us&country=US',
    [string]$Windows11IsoUrl = 'https://go.microsoft.com/fwlink/?LinkId=2382600&clcid=0x409&culture=en-us&country=us',
    # WSL distro that does the Linux image work; empty = "patchwright-lab" if
    # Install-LabPrerequisites.ps1 made it, else your default distro.
    [string]$WslDistro = '',
    [int]$WaitMinutes = 30,
    # Adds you to the local "Hyper-V Administrators" group, so Reset-PatchwrightLab.ps1
    # and the test suite work without an elevated window (after you sign out and in).
    [switch]$AddMeToHyperVAdministrators,
    # Skip registering the on-demand task PatchwrightLab-Elevated (Register-LabRunner.ps1),
    # which lets the lab scripts run elevated later without a UAC prompt.
    [switch]$NoElevatedRunner
)

# Self-elevate: one UAC prompt when started from a normal window.
. (Join-Path $PSScriptRoot 'Invoke-SelfElevate.ps1'); Invoke-SelfElevate $PSCommandPath $PSBoundParameters
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'   # never ask: these scripts also run unattended
$SwitchName = 'PatchwrightLab'
$NatName = 'PatchwrightLabNAT'
$LabSubnet = "$SubnetPrefix.0/24"
$HostIP = "$SubnetPrefix.1"
if (-not $WslDistro) {
    $env:WSL_UTF8 = '1'   # otherwise wsl.exe lists names in UTF-16
    if (@(wsl.exe --list --quiet) -contains 'patchwright-lab') { $WslDistro = 'patchwright-lab' }
}

$Defs = [ordered]@{
    ubuntu    = @{ Name = 'pw-ubuntu';  Kind = 'linux';   Distro = 'ubuntu'; Octet = 11; Cpu = 2; Start = 2GB; Min = 1GB; Max = 2GB; Disk = 20GB; Os = 'Ubuntu 24.04 LTS' }
    rocky     = @{ Name = 'pw-rocky';   Kind = 'linux';   Distro = 'rocky';  Octet = 12; Cpu = 2; Start = 2GB; Min = 1GB; Max = 2GB; Disk = 20GB; Os = 'Rocky Linux 9' }
    # Scale profile (-VM ...): one VM per other Linux distro Patchwright supports.
    debian11  = @{ Name = 'pw-debian11'; Kind = 'linux'; Distro = 'debian11'; Family = 'deb'; Octet = 41; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Debian 11' }
    debian12  = @{ Name = 'pw-debian12'; Kind = 'linux'; Distro = 'debian12'; Family = 'deb'; Octet = 42; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Debian 12' }
    debian13  = @{ Name = 'pw-debian13'; Kind = 'linux'; Distro = 'debian13'; Family = 'deb'; Octet = 43; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Debian 13' }
    ubuntu2204= @{ Name = 'pw-ubuntu2204'; Kind = 'linux'; Distro = 'ubuntu2204'; Family = 'deb'; Octet = 44; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Ubuntu 22.04 LTS' }
    alma8     = @{ Name = 'pw-alma8'; Kind = 'linux'; Distro = 'alma8'; Family = 'rhel'; Octet = 45; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'AlmaLinux 8' }
    alma9     = @{ Name = 'pw-alma9'; Kind = 'linux'; Distro = 'alma9'; Family = 'rhel'; Octet = 46; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'AlmaLinux 9' }
    alma10    = @{ Name = 'pw-alma10'; Kind = 'linux'; Distro = 'alma10'; Family = 'rhel'; Octet = 63; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'AlmaLinux 10' }
    rocky8    = @{ Name = 'pw-rocky8'; Kind = 'linux'; Distro = 'rocky8'; Family = 'rhel'; Octet = 47; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Rocky Linux 8' }
    centos7   = @{ Name = 'pw-centos7'; Kind = 'linux'; Distro = 'centos7'; Family = 'rhel'; Octet = 48; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'CentOS 7'; Bios = $true }
    stream9   = @{ Name = 'pw-stream9'; Kind = 'linux'; Distro = 'stream9'; Family = 'rhel'; Octet = 49; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'CentOS Stream 9' }
    stream10  = @{ Name = 'pw-stream10'; Kind = 'linux'; Distro = 'stream10'; Family = 'rhel'; Octet = 61; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'CentOS Stream 10' }
    fedora44  = @{ Name = 'pw-fedora44'; Kind = 'linux'; Distro = 'fedora44'; Family = 'rhel'; Octet = 50; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Fedora 44' }
    fedora45  = @{ Name = 'pw-fedora45'; Kind = 'linux'; Distro = 'fedora45'; Family = 'rhel'; Octet = 51; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Fedora 45' }
    leap156   = @{ Name = 'pw-leap156'; Kind = 'linux'; Distro = 'leap156'; Family = 'suse'; Octet = 52; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'openSUSE Leap 15.6' }
    leap160   = @{ Name = 'pw-leap160'; Kind = 'linux'; Distro = 'leap160'; Family = 'suse'; Octet = 62; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'openSUSE Leap 16.0' }
    ol8       = @{ Name = 'pw-ol8'; Kind = 'linux'; Distro = 'ol8'; Family = 'rhel'; Octet = 53; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Oracle Linux 8'; Bios = $true; ImageTag = '-hv' }
    ol9       = @{ Name = 'pw-ol9'; Kind = 'linux'; Distro = 'ol9'; Family = 'rhel'; Octet = 54; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Oracle Linux 9' }
    ol10      = @{ Name = 'pw-ol10'; Kind = 'linux'; Distro = 'ol10'; Family = 'rhel'; Octet = 55; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Oracle Linux 10' }
    al2023    = @{ Name = 'pw-al2023'; Kind = 'linux'; Distro = 'al2023'; Family = 'rhel'; Octet = 56; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Amazon Linux 2023'; NoSecureBoot = $true }
    al2027    = @{ Name = 'pw-al2027'; Kind = 'linux'; Distro = 'al2027'; Family = 'rhel'; Octet = 64; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Amazon Linux 2027 (preview)'; NoSecureBoot = $true }
    al2       = @{ Name = 'pw-al2'; Kind = 'linux'; Distro = 'al2'; Family = 'rhel'; Octet = 57; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Amazon Linux 2'; NoSecureBoot = $true; Bios = $true }
    rhel8     = @{ Name = 'pw-rhel8'; Kind = 'linux'; Distro = 'rhel8'; Family = 'rhel'; Octet = 58; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Red Hat Enterprise Linux 8' }
    rhel9     = @{ Name = 'pw-rhel9'; Kind = 'linux'; Distro = 'rhel9'; Family = 'rhel'; Octet = 59; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Red Hat Enterprise Linux 9' }
    rhel10    = @{ Name = 'pw-rhel10'; Kind = 'linux'; Distro = 'rhel10'; Family = 'rhel'; Octet = 60; Cpu = 2; Start = 2GB; Min = 1536MB; Max = 2GB; Disk = 20GB; Os = 'Red Hat Enterprise Linux 10' }
    # Opt-in (-VM kvmhost): one Ubuntu with Docker and nested KVM, which runs the Linux half of the
    # suite in test\lab\kvm (Invoke-KvmHostRun.ps1). Standalone: not in the import list, no baseline.
    kvmhost   = @{ Name = 'pw-kvmhost'; Kind = 'linux'; Distro = 'ubuntu'; Octet = 70; Cpu = 14; Start = 48GB; Disk = 160GB; Os = 'Ubuntu 24.04 LTS (Docker and nested KVM)'; NestedVirt = $true; Docker = $true; Standalone = $true }
    dc        = @{ Name = 'pw-dc';      Kind = 'windows'; Octet = 20; Cpu = 2; Start = 2GB; Min = 1GB; Max = 3GB; Disk = 40GB; Os = 'Windows Server 2025 (domain controller)'
                   IsoPattern = '*SERVER*EVAL*.iso'; IsoFile = 'WindowsServer2025-Eval.iso'; IsoExclude = '2012|2016|2019|2022'; IsoUrl = $WindowsServerIsoUrl; Tpm = $false; Dc = $true }
    # Bigger setup: a second domain controller and a WSUS server. Both are built as
    # workgroup machines; the second-dc and wsus test stages give them their role.
    dc2       = @{ Name = 'pw-dc2';  Kind = 'windows'; Octet = 28; Cpu = 2; Start = 2GB; Min = 1GB; Max = 3GB; Disk = 40GB; Os = 'Windows Server 2025 (second domain controller)'
                   IsoPattern = '*SERVER*EVAL*.iso'; IsoFile = 'WindowsServer2025-Eval.iso'; IsoExclude = '2012|2016|2019|2022'; IsoUrl = $WindowsServerIsoUrl; Tpm = $false; Workgroup = $true }
    wsus      = @{ Name = 'pw-wsus'; Kind = 'windows'; Octet = 29; Cpu = 4; Start = 4GB; Min = 2GB; Max = 8GB; Disk = 120GB; Os = 'Windows Server 2025 (WSUS)'
                   IsoPattern = '*SERVER*EVAL*.iso'; IsoFile = 'WindowsServer2025-Eval.iso'; IsoExclude = '2012|2016|2019|2022'; IsoUrl = $WindowsServerIsoUrl; Tpm = $false; Workgroup = $true }
    # Opt-in (-VM ...,hv): a nested Hyper-V host, so Patchwright's hyperv
    # snapshot provider and import are tested against a host Patchwright
    # manages, never against this laptop. It holds one tiny VM, pw-nested.
    hv        = @{ Name = 'pw-hv';      Kind = 'windows'; Octet = 30; Cpu = 2; Start = 3GB; Disk = 40GB; Os = 'Windows Server 2025 (nested Hyper-V host)'
                   IsoPattern = '*SERVER*EVAL*.iso'; IsoFile = 'WindowsServer2025-Eval.iso'; IsoExclude = '2012|2016|2019|2022'; IsoUrl = $WindowsServerIsoUrl; Tpm = $false; NestedHyperV = $true }
    winserver = @{ Name = 'pw-win2025'; Kind = 'windows'; Octet = 21; Cpu = 2; Start = 2GB; Min = 1GB; Max = 4GB; Disk = 40GB; Os = 'Windows Server 2025'
                   IsoPattern = '*SERVER*EVAL*.iso'; IsoFile = 'WindowsServer2025-Eval.iso'; IsoExclude = '2012|2016|2019|2022'; IsoUrl = $WindowsServerIsoUrl; Tpm = $false }
    win11     = @{ Name = 'pw-win11';   Kind = 'windows'; Octet = 22; Cpu = 2; Start = 4GB; Min = 2GB; Max = 4GB; Disk = 64GB; Os = 'Windows 11 Enterprise'
                   IsoPattern = '*CLIENTENTERPRISEEVAL*.iso'; IsoFile = 'Windows11-Enterprise-Eval.iso'; IsoUrl = $Windows11IsoUrl; Tpm = $true; Workgroup = $true }
    # Opt-in older Windows Server versions (-VM ...,win2022,win2019,win2012r2),
    # workgroup machines like pw-win11. 2012 R2 is the oldest supported
    # platform: Windows PowerShell 4.0, no OpenSSH, no PowerShell Direct (the
    # lab reaches it over WinRM HTTPS instead), and the Go agent does not run.
    win2022   = @{ Name = 'pw-win2022'; Kind = 'windows'; Octet = 23; Cpu = 2; Start = 2GB; Min = 1GB; Max = 3GB; Disk = 40GB; Os = 'Windows Server 2022'; Ver = '2022'
                   IsoPattern = 'WindowsServer2022-Eval.iso'; IsoFile = 'WindowsServer2022-Eval.iso'; IsoUrl = $WindowsServer2022IsoUrl; Tpm = $false; Workgroup = $true }
    win2019   = @{ Name = 'pw-win2019'; Kind = 'windows'; Octet = 24; Cpu = 2; Start = 2GB; Min = 1GB; Max = 3GB; Disk = 40GB; Os = 'Windows Server 2019'; Ver = '2019'
                   IsoPattern = 'WindowsServer2019-Eval.iso'; IsoFile = 'WindowsServer2019-Eval.iso'; IsoUrl = $WindowsServer2019IsoUrl; Tpm = $false; Workgroup = $true }
    # Server 2016 and Windows 10 Enterprise: put the evaluation ISOs in the ISO folder as
    # WindowsServer2016-Eval.iso and Windows10-Enterprise-Eval.iso (no download link is built in).
    win2016   = @{ Name = 'pw-win2016'; Kind = 'windows'; Octet = 26; Cpu = 2; Start = 2GB; Min = 1GB; Max = 3GB; Disk = 40GB; Os = 'Windows Server 2016'; Ver = '2016'
                   IsoPattern = 'WindowsServer2016-Eval.iso'; IsoFile = 'WindowsServer2016-Eval.iso'; IsoUrl = ''; Tpm = $false; Workgroup = $true }
    win10     = @{ Name = 'pw-win10';   Kind = 'windows'; Octet = 27; Cpu = 2; Start = 3GB; Min = 2GB; Max = 4GB; Disk = 64GB; Os = 'Windows 10 Enterprise'; Ver = '10'
                   IsoPattern = 'Windows10-Enterprise-Eval.iso'; IsoFile = 'Windows10-Enterprise-Eval.iso'; IsoUrl = ''; Tpm = $false; Client = $true; Workgroup = $true }
    win2012r2 = @{ Name = 'pw-win2012r2'; Kind = 'windows'; Octet = 25; Cpu = 2; Start = 2GB; Min = 1GB; Max = 3GB; Disk = 40GB; Os = 'Windows Server 2012 R2'; Ver = '2012r2'; NoSecureBoot = $true
                   IsoPattern = 'WindowsServer2012R2-Eval.iso'; IsoFile = 'WindowsServer2012R2-Eval.iso'; IsoUrl = $WindowsServer2012R2IsoUrl; Tpm = $false; Workgroup = $true; Legacy = $true }
}

# The 'enterprise' stage's VMs, from the entries above (same images and sizes),
# keyed by VM name.
. (Join-Path $PSScriptRoot 'enterprise-vms.ps1')
foreach ($e in $EnterpriseVms) {
    $d = $Defs[$e.Template].Clone()
    $d.Name = $e.Name; $d.Octet = $e.Octet; $d.Enterprise = $true
    $d.Os = $e.Os
    $Defs[$e.Name] = $d
}

function Write-Step($text) { Write-Host ''; Write-Host "==> $text" -ForegroundColor Cyan }
function Write-Note($text) { Write-Host "    $text" -ForegroundColor Gray }

# Hyper-V MACs start with Microsoft's 00-15-5D. A fixed MAC per VM lets the
# answer file and cloud-init find "the" network card without guessing names.
function Get-LabMac([int]$octet) { '00155DFA00{0:X2}' -f $octet }
function Format-Mac([string]$mac, [string]$sep) { ($mac -split '(..)' | Where-Object { $_ }) -join $sep }

# ---------------------------------------------------------------------------
# 1. Hyper-V
# ---------------------------------------------------------------------------
function Confirm-HyperV {
    Write-Step 'Checking Hyper-V'
    $f = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
    if ($null -eq $f) { throw 'This edition of Windows has no Hyper-V (Home?). Pro, Enterprise or Education is needed.' }
    if ($f.State -ne 'Enabled') {
        Write-Note 'Enabling Hyper-V (platform + management tools)...'
        Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart | Out-Null
        Write-Host ''
        Write-Host 'Hyper-V is enabled. REBOOT the laptop, then run this script again.' -ForegroundColor Yellow
        exit 3010
    }
    Import-Module Hyper-V
    Write-Note 'Hyper-V is on.'
}

# ---------------------------------------------------------------------------
# 2. Lab network: Internal switch + host IP + NAT
# ---------------------------------------------------------------------------
# Why not the "Default Switch"? It picks a new subnet after every reboot, so
# VM addresses change. An Internal switch with our own NAT keeps them fixed.
function Confirm-Network {
    Write-Step "Lab network $LabSubnet (switch '$SwitchName', laptop = $HostIP)"
    if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
        $clash = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like "$SubnetPrefix.*" }
        if ($clash) { throw "$SubnetPrefix.x is already used by '$($clash[0].InterfaceAlias)'. Pick another -SubnetPrefix." }
        New-VMSwitch -Name $SwitchName -SwitchType Internal | Out-Null
        Write-Note 'Created the Internal switch.'
    }
    $ifc = Get-NetAdapter | Where-Object { $_.Name -eq "vEthernet ($SwitchName)" }
    if (-not (Get-NetIPAddress -InterfaceIndex $ifc.ifIndex -IPAddress $HostIP -ErrorAction SilentlyContinue)) {
        New-NetIPAddress -InterfaceIndex $ifc.ifIndex -IPAddress $HostIP -PrefixLength 24 | Out-Null
        Write-Note "Gave the laptop $HostIP on it."
    }
    if (-not (Get-NetNat -Name $NatName -ErrorAction SilentlyContinue)) {
        try {
            New-NetNat -Name $NatName -InternalIPInterfaceAddressPrefix $LabSubnet | Out-Null
            Write-Note 'Created the NAT (VMs reach the internet through the laptop).'
        } catch {
            Write-Warning "New-NetNat failed: $($_.Exception.Message)"
            Write-Warning 'Existing NATs (Get-NetNat):'
            Get-NetNat | Format-Table Name, InternalIPInterfaceAddressPrefix | Out-String | Write-Warning
            throw
        }
    }
    # Agents in the VMs connect back to the Patchwright gateway on the laptop
    # (18443), and a deploy-agent job makes the VM download the agent binary
    # from Patchwright's web port (18444).
    if (-not (Get-NetFirewallRule -Name PW-Lab-Gateway -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name PW-Lab-Gateway -DisplayName 'Patchwright lab: agent gateway 18443' -Direction Inbound `
            -Protocol TCP -LocalPort 18443 -RemoteAddress $LabSubnet -Action Allow -Profile Any | Out-Null
        Write-Note 'Firewall: VMs may reach the laptop on TCP 18443 (Patchwright agent gateway).'
    }
    # A lab built before the web port became 18444 has a rule for the old one.
    $web = Get-NetFirewallRule -Name PW-Lab-Web -ErrorAction SilentlyContinue
    if ($web -and ($web | Get-NetFirewallPortFilter).LocalPort -ne '18444') { Remove-NetFirewallRule -Name PW-Lab-Web }
    if (-not (Get-NetFirewallRule -Name PW-Lab-Web -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name PW-Lab-Web -DisplayName 'Patchwright lab: web/agent download 18444' -Direction Inbound `
            -Protocol TCP -LocalPort 18444 -RemoteAddress $LabSubnet -Action Allow -Profile Any | Out-Null
        Write-Note 'Firewall: VMs may reach the laptop on TCP 18444 (agent binary download).'
    }
}

# ---------------------------------------------------------------------------
# 3. Lab key and password
# ---------------------------------------------------------------------------
function Lock-File($path) {
    # Only the person running the script (and SYSTEM/Administrators) can read it.
    icacls $path /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:F" '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
}

function Confirm-Secrets {
    Write-Step "Lab key and password ($LabRoot\keys)"
    $dir = Join-Path $LabRoot 'keys'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $script:KeyPath = Join-Path $dir 'patchwright_lab_ed25519'
    if (-not (Test-Path $script:KeyPath)) {
        $kg = Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue
        if (-not $kg) { throw 'ssh-keygen.exe not found: add the "OpenSSH Client" optional feature.' }
        # Start-Process with one argument string: the only way -N "" (no
        # passphrase) survives both Windows PowerShell 5.1 and PowerShell 7.
        Start-Process -FilePath $kg.Source -NoNewWindow -Wait `
            -ArgumentList "-q -t ed25519 -N `"`" -C patchwright-lab -f `"$script:KeyPath`""
        Lock-File $script:KeyPath
        Write-Note 'Created an ed25519 key pair for Patchwright and for you.'
    }
    $script:PubKey = (Get-Content "$script:KeyPath.pub" -Raw).Trim()

    $pwFile = Join-Path $dir 'lab-password.txt'
    if (-not (Test-Path $pwFile)) {
        # Letters, digits and '-' only (no quoting trouble in XML, JSON or
        # shells), with every class present so Windows' complexity rules pass.
        $chars = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
        $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
        $bytes = New-Object byte[] 18
        $rng.GetBytes($bytes)
        $pw = 'Pw-' + (-join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })) + '7a'
        Set-Content -Path $pwFile -Value $pw -Encoding ascii
        Lock-File $pwFile
        Write-Note "Created a random lab password in $pwFile."
    }
    $script:LabPassword = (Get-Content $pwFile -Raw).Trim()
}

# ---------------------------------------------------------------------------
# WSL helpers (the Linux image work happens in WSL, never Git Bash)
# ---------------------------------------------------------------------------
function Get-WslArgs { if ($WslDistro) { @('-d', $WslDistro) } else { @() } }

function ConvertTo-WslPath([string]$winPath) {
    $wa = Get-WslArgs
    $p = (& wsl.exe @wa -e wslpath -a $winPath | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $p) { throw "wslpath failed for $winPath" }
    $p
}

function Initialize-Wsl {
    if ($script:WslScript) { return }
    $wa = Get-WslArgs
    & wsl.exe @wa -e true 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'WSL is not working. Install a distro (wsl --install -d Ubuntu) and try again.' }
    # The tools must already be there: installing them needs sudo, which
    # would sit waiting for a password in this (elevated) window.
    & wsl.exe @wa -e sh -c 'command -v qemu-img >/dev/null && command -v cloud-localds >/dev/null' 2>$null
    if ($LASTEXITCODE -ne 0) {
        # WSL's root user needs no password, so install the tools unattended.
        & wsl.exe @wa -u root -e sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-utils cloud-image-utils' 2>$null | Out-Null
        & wsl.exe @wa -e sh -c 'command -v qemu-img >/dev/null && command -v cloud-localds >/dev/null' 2>$null
    }
    if ($LASTEXITCODE -ne 0) {
        $d = if ($WslDistro) { "-d $WslDistro " } else { '' }
        throw "qemu-img / cloud-localds are missing in WSL. In a normal PowerShell run:  wsl $d-- sh -c `"sudo apt-get update && sudo apt-get install -y qemu-utils cloud-image-utils`"  (then run this script again; -WslDistro picks another distro)"
    }
    # Not under /tmp: that is emptied when WSL stops the idle distro, which it
    # does while this script is busy with the Windows VMs.
    # Copy the helper into WSL with Windows line endings removed: a CRLF in a
    # bash script breaks it ("$'\r': command not found").
    $src = ConvertTo-WslPath (Join-Path $PSScriptRoot 'linux-image.sh')
    & wsl.exe @wa -e bash -c "tr -d '\r' < '$src' > /var/tmp/pw-linux-image.sh && chmod +x /var/tmp/pw-linux-image.sh"
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy linux-image.sh into WSL.' }
    $script:WslScript = '/var/tmp/pw-linux-image.sh'
}

function Invoke-LinuxHelper([string[]]$helperArgs, [string]$stdin, [switch]$AsRoot) {
    Initialize-Wsl
    $wa = @(Get-WslArgs)
    if ($AsRoot) { $wa += @('-u', 'root') }
    if ($stdin) { $stdin | & wsl.exe @wa -e bash $script:WslScript @helperArgs }
    else { & wsl.exe @wa -e bash $script:WslScript @helperArgs }
    if ($LASTEXITCODE -ne 0) { throw "linux-image.sh $($helperArgs[0]) failed (exit $LASTEXITCODE)." }
}

# ---------------------------------------------------------------------------
# Common VM creation
# ---------------------------------------------------------------------------
function New-LabVMShell($d, [string]$vhd, [string]$secureBootTemplate) {
    $vmPath = Join-Path $LabRoot 'vms'
    # CentOS 7 and Amazon Linux 2 cloud images are BIOS only, and Oracle Linux 8
    # runs as Generation 1 too (linux-image.sh adds its Hyper-V drivers).
    $generation = if ($d.Bios) { 1 } else { 2 }
    $v = New-VM -Name $d.Name -Generation $generation -MemoryStartupBytes $d.Start -VHDPath $vhd -SwitchName $SwitchName -Path $vmPath
    # Checkpoints: Production (application-consistent, what Patchwright's
    # Hyper-V provider expects); no automatic checkpoint on every start, which
    # client Hyper-V does by default and which would clutter snapshot tests.
    # Stop action ShutDown: "Save" would reserve a file as big as the RAM.
    Set-VM -VM $v -ProcessorCount $d.Cpu -CheckpointType Production -AutomaticCheckpointsEnabled $false `
        -AutomaticStopAction ShutDown -AutomaticStartAction Nothing -Notes $(if ($d.Enterprise) { "$EnterpriseNote, $($d.Os)" } else { "patchwright-lab: $($d.Os)" })
    if ($d.NestedHyperV -or $d.NestedVirt) {
        # A Hyper-V host inside a VM: the CPU's virtualization extensions are
        # passed through, which only works with static memory, and the nested
        # VMs' traffic leaves with their own MACs (MAC address spoofing).
        Set-VM -VM $v -StaticMemory
        Set-VMProcessor -VMName $d.Name -ExposeVirtualizationExtensions $true
        Set-VMNetworkAdapter -VMName $d.Name -MacAddressSpoofing On
    } else {
        Set-VM -VM $v -DynamicMemory -MemoryMinimumBytes $d.Min -MemoryMaximumBytes $d.Max
    }
    Set-VMNetworkAdapter -VMName $d.Name -StaticMacAddress (Get-LabMac $d.Octet)
    if ($generation -eq 2) {
        # A host's Secure Boot revocation list (DBX) refuses some old boot
        # loaders (Windows Server 2012 R2's: "The image's hash was denied").
        if ($d.NoSecureBoot) {
            Set-VMFirmware -VMName $d.Name -EnableSecureBoot Off -FirstBootDevice (Get-VMHardDiskDrive -VMName $d.Name)
        } else {
            Set-VMFirmware -VMName $d.Name -EnableSecureBoot On -SecureBootTemplate $secureBootTemplate `
                -FirstBootDevice (Get-VMHardDiskDrive -VMName $d.Name)
        }
    }
    # Debian's cloud images panic on the first boot after their disk was grown
    # unless the VM has a serial port.
    if ($d.Family -eq 'deb') { Set-VMComPort -VMName $d.Name -Number 1 -Path "\\.\pipe\$($d.Name)-com1" }
    Enable-VMIntegrationService -VMName $d.Name -Name 'Guest Service Interface' -ErrorAction SilentlyContinue
    $v
}

# ---------------------------------------------------------------------------
# 4. Linux VMs (cloud image + cloud-init)
# ---------------------------------------------------------------------------
function New-LinuxVM($d) {
    $ip = "$SubnetPrefix.$($d.Octet)"
    $images = Join-Path $LabRoot 'images'
    # ImageTag: a new name when the image is built differently, so an older one is not reused.
    $base = Join-Path $images "$($d.Distro)$($d.ImageTag).vhdx"
    if (-not (Test-Path $base)) {
        Write-Note "Preparing the $($d.Os) base disk in WSL (download + convert, once)..."
        New-Item -ItemType Directory -Force -Path $images, (Join-Path $IsoDir 'cloud-images') | Out-Null
        # Oracle Linux 8's image is mounted to add drivers, which needs root.
        Invoke-LinuxHelper @('image', $d.Distro, (ConvertTo-WslPath (Join-Path $IsoDir 'cloud-images')), (ConvertTo-WslPath $base)) -AsRoot:($d.Distro -eq 'ol8')
    }
    $dir = Join-Path (Join-Path $LabRoot 'vms') $d.Name
    $seedDir = Join-Path $dir 'seed'
    New-Item -ItemType Directory -Force -Path $seedDir | Out-Null
    $vhd = Join-Path $dir "$($d.Name).vhdx"
    Copy-Item $base $vhd -Force
    # The cloud image is ~3.5 GB; grow the virtual disk. cloud-init's growpart
    # extends the root partition to fill it on first boot.
    # Some cloud images (Oracle Linux) are already bigger than this: only grow.
    if ((Get-VHD -Path $vhd).Size -lt $d.Disk) { Resize-VHD -Path $vhd -SizeBytes $d.Disk }

    $mac = (Format-Mac (Get-LabMac $d.Octet) ':').ToLower()
    $family = if ($d.Family) { $d.Family } elseif ($d.Distro -eq 'ubuntu') { 'deb' } else { 'rhel' }
    if ($d.Distro -like 'ubuntu*') {
        # linux-cloud-tools = the Hyper-V KVP daemon, which reports the VM's IP
        # and FQDN to the host (Patchwright matches VMs by them).
        $pkgs = '[linux-cloud-tools-virtual, curl]'; $kvp = 'hv-kvp-daemon'
    } elseif ($family -eq 'deb') {
        $pkgs = '[hyperv-daemons, curl]'; $kvp = 'hv-kvp-daemon'
    } elseif ($family -eq 'suse') {
        $pkgs = '[hyper-v, curl]'; $kvp = 'hv_kvp_daemon'
    } else {
        $pkgs = '[hyperv-daemons, curl]'; $kvp = 'hypervkvpd'
    }
    $extraRun = ''
    if ($d.Docker) {
        $pkgs = '[linux-cloud-tools-virtual, curl, docker.io, docker-compose-v2, git]'
        $extraRun = "
  - [usermod, -aG, docker, labadmin]
  - [sh, -c, ""modprobe kvm_intel || modprobe kvm_amd || true""]"
    }
    # Amazon Linux 2023 and 2027 have no Hyper-V daemons and ships curl-minimal.
    if ($d.Distro -in 'al2023', 'al2027') { $pkgs = '[]' }
    # RHEL registers with the activation key in <LabRoot>\rhel-activation.txt
    # ("org=..." and "key=..."); without it the VM builds but has no repositories.
    $subscription = ''
    if ($d.Distro -like 'rhel*') {
        $keyFile = Join-Path $LabRoot 'rhel-activation.txt'
        if (Test-Path $keyFile) {
            $kv = @{}; Get-Content $keyFile | ForEach-Object { $n, $v = $_ -split '=', 2; if ($v) { $kv[$n.Trim()] = $v.Trim() } }
            $subscription = "rh_subscription:`n  activation-key: `"$($kv['key'])`"`n  org: `"$($kv['org'])`""
        } else { Write-Warning "$keyFile is missing: $($d.Name) is not registered, so it has no package repositories." }
    }
    $ipEarly = "$SubnetPrefix.$($d.Octet)"
    $bootcmd = ''
    if ($family -eq 'rhel') {
        # RHEL family: write the NetworkManager connection ourselves, early
        # (bootcmd runs before packages are installed), instead of relying on
        # how this image's cloud-init renders network-config. On Hyper-V the
        # rendered profile never came up, and nothing works without a network.
        $nmDns = (($DnsServers | ForEach-Object { $_ }) -join ';') + ';'
        # Matched by MAC, not interface name: at bootcmd time the NIC may not be named yet.
        $macUpper = (Format-Mac (Get-LabMac $d.Octet) ':').ToUpper()
        $bootcmd = @"
bootcmd:
  - |
    f=/etc/NetworkManager/system-connections/lab.nmconnection
    if [ ! -f "`$f" ]; then
      printf '%s\n' '[connection]' 'id=lab' 'type=ethernet' 'autoconnect=true' 'autoconnect-priority=100' '[ethernet]' 'mac-address=$macUpper' '[ipv4]' 'method=manual' 'address1=$ipEarly/24,$HostIP' 'dns=$nmDns' '[ipv6]' 'method=disabled' > "`$f"
      chmod 600 "`$f"
      nmcli connection reload || true
      nmcli connection up lab || true
    fi
"@
    }
    if ($family -eq 'deb' -and $d.Distro -notlike 'ubuntu*') {
        # Debian 11's image does not apply the static DNS servers: without one
        # the first boot cannot install packages.
        $bootcmd = "bootcmd:`n  - grep -q '^nameserver' /etc/resolv.conf || printf 'nameserver %s\n' $($DnsServers -join ' ') >> /etc/resolv.conf"
    }
    # Debian 11 is end of life (LTS ended 2026-08-31) and its security packages
    # are gone from security.debian.org: use the archive.
    $aptArchive = ''
    if ($d.Distro -eq 'debian11') {
        $aptArchive = @"
apt:
  primary: [{arches: [default], uri: "http://archive.debian.org/debian"}]
  security: [{arches: [default], uri: "http://archive.debian.org/debian-security"}]
  conf: 'Acquire::Check-Valid-Until "false";'
"@
    }
    if ($d.Distro -eq 'centos7') {
        # CentOS 7 is end of life: its mirrors are gone, use the vault.
        $bootcmd += "`n  - |`n    sed -i -e 's/^mirrorlist=/#mirrorlist=/' -e 's|^#\?baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo"
    }
    # pwremote = the account Patchwright uses (docs/clients/ubuntu.md, rhel.md):
    # key only, usable only from the lab subnet, sudo to sh without a password.
    # labadmin = you, at the Hyper-V console (password) or over SSH (key).
    $userData = @"
#cloud-config
hostname: $($d.Name)
manage_etc_hosts: true
ssh_pwauth: false
$subscription
$aptArchive
$bootcmd
users:
  - name: labadmin
    gecos: Lab administrator
    shell: /bin/bash
    sudo: ALL=(ALL) ALL
    lock_passwd: false
    passwd: __PASSWORD_HASH__
    ssh_authorized_keys:
      - $($script:PubKey)
  - name: pwremote
    gecos: Patchwright remote management
    shell: /bin/bash
    ssh_authorized_keys:
      - from="$LabSubnet",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty $($script:PubKey)
write_files:
  - path: /etc/sudoers.d/pwremote
    permissions: '0440'
    content: |
      # Patchwright agentless management. Commands arrive as "sudo -n sh -c '<script>'".
      Defaults:pwremote !requiretty
      pwremote ALL=(root) NOPASSWD: /bin/sh, /usr/bin/sh
package_update: true
package_upgrade: false
packages: $pkgs
runcmd:
  - [usermod, -p, '*', pwremote]
  - [visudo, -cf, /etc/sudoers.d/pwremote]
  # Rocky ships the daemon as a static unit (started by udev): enable fails there,
  # and a failed runcmd marks the whole first boot as an error.
  - [sh, -c, "systemctl enable --now $kvp || systemctl start $kvp || true"]$extraRun
"@
    $metaData = "instance-id: $($d.Name)-1`nlocal-hostname: $($d.Name)`n"
    $dns = ($DnsServers | ForEach-Object { $_ }) -join ', '
    # The key must be the real device name (set-name pins it): Ubuntu's netplan
    # matches by MAC alone, but RHEL-family cloud-init writes an ifcfg/keyfile
    # for a device named after the key, and "lab0" would never come up.
    $netCfg = @"
version: 2
ethernets:
  eth0:
    match:
      macaddress: "$mac"
    set-name: eth0
    addresses: [$ip/24]
    routes:
      - to: 0.0.0.0/0   # not "default": Rocky's cloud-init rejects it and renders no network
        via: $HostIP
    nameservers:
      addresses: [$dns]
"@
    # UTF-8 without BOM: cloud-init chokes on a BOM before "#cloud-config".
    $enc = New-Object System.Text.UTF8Encoding $false
    [IO.File]::WriteAllText((Join-Path $seedDir 'user-data'), $userData, $enc)
    [IO.File]::WriteAllText((Join-Path $seedDir 'meta-data'), $metaData, $enc)
    [IO.File]::WriteAllText((Join-Path $seedDir 'network-config'), $netCfg, $enc)
    $seedIso = Join-Path $dir 'seed.iso'
    Invoke-LinuxHelper @('seed', (ConvertTo-WslPath $seedDir), (ConvertTo-WslPath $seedIso)) $script:LabPassword
    Remove-Item $seedDir -Recurse -Force

    New-LabVMShell $d $vhd 'MicrosoftUEFICertificateAuthority' | Out-Null
    if ($d.NoSecureBoot -and -not $d.Bios) { Set-VMFirmware -VMName $d.Name -EnableSecureBoot Off }
    Add-VMDvdDrive -VMName $d.Name -Path $seedIso
    Start-VM -Name $d.Name
}

# ---------------------------------------------------------------------------
# 5. Windows VMs (apply the ISO's image to a VHDX + answer file)
# ---------------------------------------------------------------------------
function Get-WindowsIso($d) {
    New-Item -ItemType Directory -Force -Path $IsoDir | Out-Null
    # The exact file name first: several Server versions match the pattern.
    $exact = Join-Path $IsoDir $d.IsoFile
    if (Test-Path $exact) { return $exact }
    $iso = Get-ChildItem -Path $IsoDir -Filter *.iso | Where-Object { $_.Name -like $d.IsoPattern -and ($d.IsoExclude -eq $null -or $_.Name -notmatch $d.IsoExclude) } | Select-Object -First 1
    if ($iso) { return $iso.FullName }
    $dest = $exact
    Write-Note "Downloading the $($d.Os) evaluation ISO to $dest (about 5-7 GB)..."
    # curl.exe ships with Windows 10 1803+. -C - resumes; a stall (under 50 KB/s
    # for a minute, e.g. after a Wi-Fi drop) reconnects and resumes, up to 30 times.
    for ($try = 1; $try -le 30; $try++) {
        & curl.exe -L --fail -C - -s -S --speed-limit 50000 --speed-time 60 --connect-timeout 30 -o "$dest.part" $d.IsoUrl
        if ($LASTEXITCODE -eq 0) { break }
        Write-Note "  download interrupted (curl $LASTEXITCODE), resuming ($try/30)..."
        Start-Sleep -Seconds 15
    }
    if ($LASTEXITCODE -ne 0) { throw "Download failed. Get the ISO from the Microsoft Evaluation Center and put it in $IsoDir." }
    if ((Get-Item "$dest.part").Length -lt 1GB) {
        throw "The download is not an ISO (Microsoft may want the registration form). Download it in a browser into $IsoDir."
    }
    Move-Item "$dest.part" $dest -Force
    $dest
}

function New-Unattend($d) {
    $ip = "$SubnetPrefix.$($d.Octet)"
    $macId = Format-Mac (Get-LabMac $d.Octet) '-'
    $pw = [Security.SecurityElement]::Escape($script:LabPassword)
    $dnsXml = ''
    $i = 1
    foreach ($s in $DnsServers) { $dnsXml += "<IpAddress wcm:action=`"add`" wcm:keyValue=`"$i`">$s</IpAddress>"; $i++ }
    $arch = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"'
    @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $arch>
      <ComputerName>$($d.Name)</ComputerName>
      <TimeZone>Pacific Standard Time</TimeZone>
    </component>
    <component name="Microsoft-Windows-TCPIP" $arch>
      <Interfaces>
        <Interface wcm:action="add">
          <Identifier>$macId</Identifier>
          <Ipv4Settings><DhcpEnabled>false</DhcpEnabled></Ipv4Settings>
          <UnicastIpAddresses><IpAddress wcm:action="add" wcm:keyValue="1">$ip/24</IpAddress></UnicastIpAddresses>
          <Routes><Route wcm:action="add"><Identifier>0</Identifier><Prefix>0.0.0.0/0</Prefix><NextHopAddress>$HostIP</NextHopAddress></Route></Routes>
        </Interface>
      </Interfaces>
    </component>
    <component name="Microsoft-Windows-DNS-Client" $arch>
      <Interfaces>
        <Interface wcm:action="add">
          <Identifier>$macId</Identifier>
          <DNSServerSearchOrder>$dnsXml</DNSServerSearchOrder>
        </Interface>
      </Interfaces>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $arch>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" $arch>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword><Value>$pw</Value><PlainText>true</PlainText></AdministratorPassword>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>labadmin</Name><Group>Administrators</Group><DisplayName>Lab administrator</DisplayName>
            <Password><Value>$pw</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
    </component>
  </settings>
</unattend>
"@
}

# Secure Boot blocks the boot manager on the Server 2012 R2 ISO (its hash is
# revoked, "denied (DBX)"). The one of Server 2019 is allowed and still starts
# 2012 R2; Windows 11's is too new for that (status 0xc0000059). Copies it out
# of the lab's Server 2019 base disk and returns the copy's path.
function Get-NewerBootManager([string]$images) {
    $vhd = Get-ChildItem (Join-Path $images 'server2019-*.vhdx') -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*.building.vhdx' } | Select-Object -First 1
    if (-not $vhd) { throw 'Windows Server 2012 R2 needs the boot manager of Server 2019: build win2019 first (-VM win2019).' }
    $copy = Join-Path $env:TEMP 'pw-lab-bootmgfw.efi'
    $disk = Mount-VHD -Path $vhd.FullName -ReadOnly -Passthru | Get-Disk
    try {
        $os = Get-Partition -DiskNumber $disk.Number | Where-Object { $_.Type -eq 'Basic' } | Sort-Object Size -Descending | Select-Object -First 1
        if (-not $os.DriveLetter) {
            Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $os.PartitionNumber -AssignDriveLetter
            $os = Get-Partition -DiskNumber $disk.Number -PartitionNumber $os.PartitionNumber
        }
        Copy-Item "$($os.DriveLetter):\Windows\Boot\EFI\bootmgfw.efi" $copy -Force
    } finally { Dismount-VHD -Path $vhd.FullName }
    $copy
}

# The applied image is the same for every VM of one edition, and applying it
# takes 5-15 minutes, so it happens once into images\<edition>.vhdx. Each VM
# gets a copy, and only its own answer file and settings are written into
# the copy. install.wim holds a *generalized* image (like after sysprep), so
# copies are fine: each one gets its own machine SID during first boot.
function Get-WindowsBaseDisk($d) {
    $ver = if ($d.Ver) { $d.Ver } else { '2025' }
    $edition = if ($d.Tpm) { 'win11-enterprise' } elseif ($d.Client) { "win$ver-enterprise" } elseif ($ServerDesktop) { "server$ver-desktop" } else { "server$ver-core" }
    $images = Join-Path $LabRoot 'images'
    New-Item -ItemType Directory -Force -Path $images | Out-Null
    $base = Join-Path $images "$edition.vhdx"
    if (Test-Path $base) { return $base }

    $bootMgr = if ($d.Legacy) { Get-NewerBootManager $images }
    $isoPath = Get-WindowsIso $d
    # New-VHD insists on a .vhdx extension, also for the temporary file.
    $tmp = Join-Path $images "$edition.building-$PID.vhdx"   # per run: a hung earlier run may still hold its own
    foreach ($old in Get-ChildItem $images -Filter "$edition.building*.vhdx" -ErrorAction SilentlyContinue) { try { Dismount-VHD -Path $old.FullName -ErrorAction SilentlyContinue } catch { }; Remove-Item $old.FullName -Force -ErrorAction SilentlyContinue }   # leftover from a failed run
    Write-Note "Mounting $isoPath"
    $isoImg = Mount-DiskImage -ImagePath $isoPath -PassThru
    # Stop Explorer from popping up "format this disk?" for each new partition.
    $shw = Get-Service ShellHWDetection -ErrorAction SilentlyContinue
    if ($shw -and $shw.Status -eq 'Running') { Stop-Service ShellHWDetection }
    $disk = $null
    try {
        $isoLetter = ($isoImg | Get-Volume).DriveLetter
        $wim = "${isoLetter}:\sources\install.wim"
        if (-not (Test-Path $wim)) { $wim = "${isoLetter}:\sources\install.esd" }
        $all = Get-WindowsImage -ImagePath $wim
        if ($d.Tpm -or $d.Client) {
            $img = $all | Where-Object { $_.ImageName -like '*Enterprise*' } | Select-Object -First 1
        } elseif ($ServerDesktop) {
            $img = $all | Where-Object { $_.ImageName -like '*Standard*Desktop*' } | Select-Object -First 1
        } else {
            $img = $all | Where-Object { $_.ImageName -like '*Standard*' -and $_.ImageName -notlike '*Desktop*' } | Select-Object -First 1
        }
        if (-not $img) { throw "No matching edition in $wim. Editions: $(($all | ForEach-Object ImageName) -join '; ')" }
        Write-Note "Edition: $($img.ImageName)"

        # A GPT disk: EFI system partition (FAT32) + Windows (NTFS).
        # Initialize-Disk adds the small Microsoft Reserved partition itself.
        New-VHD -Path $tmp -SizeBytes $d.Disk -Dynamic | Out-Null
        $disk = Mount-VHD -Path $tmp -Passthru | Get-Disk
        Initialize-Disk -Number $disk.Number -PartitionStyle GPT
        # Created as a normal data partition so it can get a drive letter;
        # it is turned into the EFI partition type after bcdboot (below).
        $esp = New-Partition -DiskNumber $disk.Number -Size 260MB -GptType '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' -AssignDriveLetter
        Format-Volume -Partition $esp -FileSystem FAT32 -NewFileSystemLabel System -Confirm:$false -Force | Out-Null
        $osPart = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
        Format-Volume -Partition $osPart -FileSystem NTFS -NewFileSystemLabel Windows -Confirm:$false -Force | Out-Null
        $espL = (Get-Partition -DiskNumber $disk.Number -PartitionNumber $esp.PartitionNumber).DriveLetter
        $osL = (Get-Partition -DiskNumber $disk.Number -PartitionNumber $osPart.PartitionNumber).DriveLetter

        Write-Note "Applying the image to the base disk (5-15 minutes, once per edition)..."
        # dism.exe rather than Expand-WindowsImage: it reports progress to a log and
        # can be stopped, where the cmdlet has been seen to hang for over an hour.
        $dismLog = Join-Path $images "$edition.apply.log"
        $p = Start-Process dism.exe -NoNewWindow -PassThru -RedirectStandardOutput $dismLog -ArgumentList @(
            '/Apply-Image', "/ImageFile:$wim", "/Index:$($img.ImageIndex)", "/ApplyDir:${osL}:\")
        $null = $p.Handle   # without this, ExitCode can come back empty
        if (-not $p.WaitForExit(30 * 60 * 1000)) { $p.Kill(); throw "dism did not finish applying the image within 30 minutes (progress in $dismLog)" }
        if ($p.ExitCode -ne 0) { throw "dism failed to apply the image, exit $($p.ExitCode) (see $dismLog)" }

        # Boot files onto the EFI partition, then give it its real type.
        if (-not $espL) {
            # New-Partition -AssignDriveLetter sometimes leaves FAT32 without a letter.
            Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $esp.PartitionNumber -AssignDriveLetter
            $espL = (Get-Partition -DiskNumber $disk.Number -PartitionNumber $esp.PartitionNumber).DriveLetter
        }
        # The host's bcdboot first; if it refuses this image, the image's own.
        $bcdOut = & bcdboot.exe "${osL}:\Windows" /s "${espL}:" /f UEFI 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            $bcdOut += & "${osL}:\Windows\System32\bcdboot.exe" "${osL}:\Windows" /s "${espL}:" /f UEFI 2>&1 | Out-String
        }
        if ($LASTEXITCODE -ne 0) { throw "bcdboot failed (Windows on ${osL}:, EFI partition on '${espL}:'): $($bcdOut.Trim() -replace '\s+', ' ')" }
        if ($d.Legacy) {
            foreach ($f in 'EFI\Microsoft\Boot\bootmgfw.efi', 'EFI\Boot\bootx64.efi') {
                Copy-Item $bootMgr "${espL}:\$f" -Force
            }
            Remove-Item $bootMgr -Force
        }
        Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $esp.PartitionNumber -AccessPath "${espL}:\"
        $dp = Join-Path $env:TEMP 'pw-lab-diskpart.txt'
        Set-Content -Path $dp -Encoding ascii -Value @(
            "select disk $($disk.Number)", "select partition $($esp.PartitionNumber)",
            'set id=c12a7328-f81f-11d2-ba4b-00a0c93ec93b override')
        & diskpart.exe /s $dp | Out-Null
        Remove-Item $dp -Force
    } finally {
        if ($disk) { Dismount-VHD -Path $tmp -ErrorAction SilentlyContinue }
        Dismount-DiskImage -ImagePath $isoPath | Out-Null
        if ($shw -and $shw.Status -eq 'Running') { Start-Service ShellHWDetection -ErrorAction SilentlyContinue }
    }
    Move-Item $tmp $base -Force
    $base
}

function New-WindowsVM($d) {
    $base = Get-WindowsBaseDisk $d
    $dir = Join-Path (Join-Path $LabRoot 'vms') $d.Name
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $vhd = Join-Path $dir "$($d.Name).vhdx"
    Copy-Item $base $vhd -Force

    # Mount the copy and write this VM's answer file and first-boot script.
    $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
    try {
        $osPart = Get-Partition -DiskNumber $disk.Number | Where-Object { $_.Type -eq 'Basic' } |
            Sort-Object Size -Descending | Select-Object -First 1
        if (-not $osPart.DriveLetter) {
            Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $osPart.PartitionNumber -AssignDriveLetter
            $osPart = Get-Partition -DiskNumber $disk.Number -PartitionNumber $osPart.PartitionNumber
        }
        $osL = $osPart.DriveLetter
        # Answer file: Windows setup reads Panther\unattend.xml on first boot.
        New-Item -ItemType Directory -Force -Path "${osL}:\Windows\Panther", "${osL}:\Lab", "${osL}:\Windows\Setup\Scripts" | Out-Null
        $enc = New-Object System.Text.UTF8Encoding $false
        [IO.File]::WriteAllText("${osL}:\Windows\Panther\unattend.xml", (New-Unattend $d), $enc)
        # First-boot script and its settings (lab.json is deleted after use).
        Copy-Item (Join-Path $PSScriptRoot 'guest\windows-setup.ps1') "${osL}:\Lab\"
        Copy-Item (Join-Path $PSScriptRoot 'guest\SetupComplete.cmd') "${osL}:\Windows\Setup\Scripts\"
        $cfg = @{ Password = $script:LabPassword; IP = "$SubnetPrefix.$($d.Octet)"; LabSubnet = $LabSubnet; SshPublicKey = $script:PubKey }
        [IO.File]::WriteAllText("${osL}:\Lab\lab.json", ($cfg | ConvertTo-Json), $enc)
    } finally {
        Dismount-VHD -Path $vhd
    }

    New-LabVMShell $d $vhd 'MicrosoftWindows' | Out-Null
    if ($d.Tpm) {
        # Windows 11 expects a TPM. The local key protector is fine for a lab.
        Set-VMKeyProtector -VMName $d.Name -NewLocalKeyProtector
        Enable-VMTPM -VMName $d.Name
    }
    Start-VM -Name $d.Name
}

# ---------------------------------------------------------------------------
# 6. Wait until first-boot setup has *finished* (not just a port open)
# ---------------------------------------------------------------------------
function Test-Port([string]$ip, [int]$port) {
    $c = New-Object System.Net.Sockets.TcpClient
    try { $ar = $c.BeginConnect($ip, $port, $null, $null); $ok = $ar.AsyncWaitHandle.WaitOne(1500) -and $c.Connected } catch { $ok = $false }
    $c.Close()
    $ok
}

# PowerShell Direct: Invoke-Command -VMName runs a script block inside a
# Windows VM over Hyper-V's VMBus. No network, firewall or WinRM involved;
# it needs only a local (or domain) account of the guest.
function Get-LabCred([string]$user) {
    New-Object System.Management.Automation.PSCredential($user, (ConvertTo-SecureString $script:LabPassword -AsPlainText -Force))
}

function Invoke-InVM([string]$vmName, $cred, [scriptblock]$block, [object[]]$argList = @()) {
    Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock $block -ArgumentList $argList -ErrorAction Stop
}

# Waits until PowerShell Direct works with $cred and $test returns $true.
function Wait-InVM([string]$vmName, $cred, [scriptblock]$test, [int]$minutes, [string]$what) {
    $deadline = (Get-Date).AddMinutes($minutes)
    while ((Get-Date) -lt $deadline) {
        try { if (Invoke-InVM $vmName $cred $test) { return } } catch { }
        Start-Sleep -Seconds 15
    }
    throw "$vmName`: $what did not happen within $minutes minutes. Look at its console in Hyper-V Manager."
}

function Invoke-LabSsh([string]$ip, [string]$user, [string]$command) {
    # BatchMode: never prompt. The lab VMs are rebuilt often, so their host
    # keys change: don't record them in your known_hosts. -F NUL: ignore your
    # own ~/.ssh/config (elevated, ssh.exe refuses one it thinks is unsafe).
    # Continue: in 5.1 anything on stderr would otherwise stop the script.
    $ErrorActionPreference = 'Continue'
    $out = & ssh.exe -n -F NUL -i $script:KeyPath -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o StrictHostKeyChecking=no `
        -o UserKnownHostsFile=NUL -o LogLevel=ERROR "$user@$ip" $command 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    ($out | Out-String).Trim()
}

function Test-LabReady($d) {
    $ip = "$SubnetPrefix.$($d.Octet)"
    if ($d.Kind -eq 'linux') {
        if (-not (Test-Port $ip 22)) { return $false }
        # cloud-init writes "status: done" once every module has run
        # (users, packages, runcmd); "running" means it is still busy.
        # "; true": a degraded-but-done boot makes cloud-init status exit 2.
        # The Python 2 cloud-init (CentOS 7, Amazon Linux 2) crashes on "status"
        # for a normal user; boot-finished says the same thing there.
        $s = Invoke-LabSsh $ip 'labadmin' 'cloud-init status 2>&1 | grep -q PermissionError && test -f /var/lib/cloud/instance/boot-finished && echo status: done; cloud-init status 2>/dev/null; true'
        return ($s -match 'status: done')
    }
    if (-not (Test-Port $ip 5986)) { return $false }
    # windows-setup.ps1 writes C:\Lab\setup.done as its very last step. On a
    # domain controller the local accounts are gone, so try the domain one.
    if ($d.Legacy) {
        # No PowerShell Direct before Windows 10 / Server 2016: ask over WinRM HTTPS.
        $so = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck
        try { return [bool](Invoke-Command -ComputerName $ip -UseSSL -Port 5986 -SessionOption $so -Credential (Get-LabCred "$($d.Name)\Administrator") -ScriptBlock { Test-Path C:\Lab\setup.done } -ErrorAction Stop) } catch { return $false }
    }
    # Windows 11 keeps the built-in Administrator disabled; labadmin works everywhere but a DC.
    foreach ($u in @("$($d.Name)\Administrator", "$($d.Name)\labadmin", "$DomainNetbios\Administrator")) {
        # Also turns the built-in Administrator on (Windows 11 keeps it off): the lab signs in with it.
        try { if (Invoke-InVM $d.Name (Get-LabCred $u) { $ok = Test-Path C:\Lab\setup.done; if ($ok) { & net.exe user Administrator /active:yes | Out-Null }; $ok }) { return $true } } catch { }
    }
    $false
}

function Wait-Lab($defs) {
    Write-Step "Waiting for the VMs to finish first-boot setup (up to $WaitMinutes min)"
    Write-Note 'Linux: cloud-init done, ~3-6 min. Windows: setup.done written, ~10-15 min (it reboots during setup).'
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    $pending = @($defs)
    while ($pending.Count -and (Get-Date) -lt $deadline) {
        $still = @()
        foreach ($d in $pending) {
            if (Test-LabReady $d) { Write-Note "$($d.Name) ($SubnetPrefix.$($d.Octet)) is ready." } else { $still += $d }
        }
        $pending = $still
        if ($pending.Count) { Start-Sleep -Seconds 20 }
    }
    foreach ($d in $pending) { Write-Warning "$($d.Name) did not finish setup in time. Look at its console in Hyper-V Manager." }
    @($defs | Where-Object { $pending -notcontains $_ })
}

# ---------------------------------------------------------------------------
# 7. Active Directory: pw-dc becomes the domain controller, members join
# ---------------------------------------------------------------------------
function Initialize-LabDomain($dc, $members) {
    Write-Step "Active Directory domain $DomainName on $($dc.Name)"
    $dcIp = "$SubnetPrefix.$($dc.Octet)"
    $local = Get-LabCred "$($dc.Name)\Administrator"
    $domainAdmin = Get-LabCred "$DomainNetbios\Administrator"

    $role = $null
    try { $role = Invoke-InVM $dc.Name $domainAdmin { (Get-CimInstance Win32_ComputerSystem).DomainRole } } catch { }
    if ($role -ge 4) {
        Write-Note 'Already a domain controller.'
    } else {
        # A forest is a new, empty AD. Promotion turns the built-in
        # Administrator into the domain's Administrator (same password) and
        # makes the DC the DNS server for the domain.
        Write-Note 'Installing AD DS and creating the forest (5-10 minutes)...'
        Invoke-InVM $dc.Name $local {
            param($domain, $netbios, $pw)
            Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Out-Null
            $sec = ConvertTo-SecureString $pw -AsPlainText -Force
            Install-ADDSForest -DomainName $domain -DomainNetbiosName $netbios -SafeModeAdministratorPassword $sec `
                -InstallDns -NoRebootOnCompletion -Force -WarningAction SilentlyContinue | Out-Null
        } @($DomainName, $DomainNetbios, $script:LabPassword)
        Write-Note 'Restarting the new domain controller...'
        Stop-VM -Name $dc.Name -Force
        Start-VM -Name $dc.Name
        Wait-InVM $dc.Name $domainAdmin { (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4 } 20 'the first boot as a DC'
    }

    # Objects Patchwright needs. Idempotent, so a re-run is harmless.
    Invoke-InVM $dc.Name $domainAdmin {
        param($domain, $pw, $fqdn)
        Import-Module ActiveDirectory
        # AD Web Services (what the AD cmdlets talk to) start a little after boot.
        for ($i = 0; $i -lt 60; $i++) { try { Get-ADDomain | Out-Null; break } catch { Start-Sleep -Seconds 10 } }
        # DNS starts once AD is up; make sure it runs (an earlier run may have left it stopped).
        for ($i = 0; $i -lt 30 -and (Get-Service DNS).Status -ne 'Running'; $i++) { try { Start-Service DNS -ErrorAction Stop } catch { Start-Sleep -Seconds 10 } }
        $sec = ConvertTo-SecureString $pw -AsPlainText -Force
        $grp = 'Patchwright Server Admins'
        if (-not (Get-ADGroup -Filter "Name -eq '$grp'")) {
            New-ADGroup -Name $grp -GroupScope Global -GroupCategory Security `
                -Description 'Local administrators on servers Patchwright patches (added by the lab script)'
        }
        # svc-patchwright: the winrm_kerberos account. It is an admin on the
        # members through the group above, and on the DC through the domain's
        # built-in Administrators group (a DC has no local groups).
        if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc-patchwright'")) {
            New-ADUser -Name svc-patchwright -SamAccountName svc-patchwright -UserPrincipalName "svc-patchwright@$domain" `
                -AccountPassword $sec -Enabled $true -PasswordNeverExpires $true -Description 'Patchwright (Kerberos WinRM)'
        }
        Add-ADGroupMember -Identity $grp -Members svc-patchwright
        Add-ADGroupMember -Identity 'S-1-5-32-544' -Members $grp
        # svc-ldap-read: a plain domain user for Patchwright's AD import.
        if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc-ldap-read'")) {
            New-ADUser -Name svc-ldap-read -SamAccountName svc-ldap-read -UserPrincipalName "svc-ldap-read@$domain" `
                -AccountPassword $sec -Enabled $true -PasswordNeverExpires $true -Description 'Patchwright AD import (read only)'
        }
        # labadmin: you, as a domain admin (the local labadmin is gone on a DC).
        if (-not (Get-ADUser -Filter "SamAccountName -eq 'labadmin'")) {
            New-ADUser -Name labadmin -SamAccountName labadmin -UserPrincipalName "labadmin@$domain" `
                -AccountPassword $sec -Enabled $true -PasswordNeverExpires $true -Description 'Lab administrator'
        }
        Add-ADGroupMember -Identity 'Domain Admins' -Members labadmin
        # Names outside the domain (package mirrors) go to public DNS.
        Set-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8 -ErrorAction SilentlyContinue
        # LDAPS for the AD import: AD DS uses any certificate in the machine
        # store that names the DC and allows server authentication. A
        # self-signed one is fine for a lab (the import source sets insecure).
        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$fqdn" } | Select-Object -First 1
        if (-not $cert) {
            $cert = New-SelfSignedCertificate -DnsName $fqdn -CertStoreLocation Cert:\LocalMachine\My `
                -KeyUsage DigitalSignature, KeyEncipherment -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1') `
                -NotAfter (Get-Date).AddYears(5) | Out-Null
        }
        # AD DS only uses a certificate the DC itself trusts. Without this,
        # port 636 listens but drops every TLS connection (Schannel event
        # 36886, "No suitable default server credential"). AD DS finds the
        # certificate on the next connection: no restart needed.
        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$fqdn" } | Select-Object -First 1
        $public = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $cert.RawData)
        $root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
        $root.Open('ReadWrite'); $root.Add($public); $root.Close()
        $ldaps = $false
        for ($i = 0; $i -lt 12 -and -not $ldaps; $i++) {
            $tcp = $null
            try {
                $tcp = New-Object Net.Sockets.TcpClient('localhost', 636)
                $tls = New-Object Net.Security.SslStream($tcp.GetStream(), $false, { $true })
                $tls.AuthenticateAsClient($fqdn); $ldaps = $true
            } catch { Start-Sleep -Seconds 5 } finally { if ($tcp) { $tcp.Close() } }
        }
        if (-not $ldaps) { throw "LDAPS on $fqdn does not answer with its certificate" }
    } @($DomainName, $script:LabPassword, "$($dc.Name).$DomainName")
    Write-Note "Accounts: svc-patchwright@$DomainName (Kerberos WinRM), svc-ldap-read (AD import), $DomainNetbios\labadmin (you)."

    # gMSA prerequisites (docs/gmsa.md): a KDS root key, two OUs, and the AD
    # integration account with exactly the delegation the repo's script
    # grants. Patchwright itself creates the gMSA and its group (the gmsa
    # test stage), so neither exists yet.
    $delegation = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\..\scripts\gmsa\Set-PatchwrightGmsaDelegation.ps1'))
    Invoke-InVM $dc.Name $domainAdmin {
        param($pw, $scriptText)
        Import-Module ActiveDirectory
        # A real forest waits 10 hours for the key to replicate; a one-DC lab
        # may back-date it so gMSAs work at once.
        if (-not (Get-KdsRootKey)) { Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null }
        $base = (Get-ADDomain).DistinguishedName
        foreach ($ou in 'Patchwright gMSA', 'Patchwright Hosts') {
            if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$ou'")) {
                New-ADOrganizationalUnit -Name $ou -Path $base -ProtectedFromAccidentalDeletion $false
            }
        }
        if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc-pw-gmsa'")) {
            New-ADUser -Name svc-pw-gmsa -SamAccountName svc-pw-gmsa -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
                -Enabled $true -PasswordNeverExpires $true -Description 'Patchwright: manages Patchwright gMSAs and their host groups'
            Set-ADAccountControl svc-pw-gmsa -AccountNotDelegated $true
        }
        $file = Join-Path $env:TEMP 'Set-PatchwrightGmsaDelegation.ps1'
        [IO.File]::WriteAllText($file, $scriptText)
        & $file -Account svc-pw-gmsa -GmsaOU "OU=Patchwright gMSA,$base" -GroupOU "OU=Patchwright Hosts,$base" | Out-Null
        Remove-Item $file -Force
    } @($script:LabPassword, $delegation)
    Write-Note "gMSA: KDS root key, OUs 'Patchwright gMSA' and 'Patchwright Hosts', $DomainNetbios\svc-pw-gmsa delegated by scripts\gmsa."

    foreach ($m in $members) {
        $cred = Get-LabCred "$($m.Name)\Administrator"
        $joined = Invoke-InVM $m.Name $cred { (Get-CimInstance Win32_ComputerSystem).PartOfDomain }
        if (-not $joined) {
            Write-Note "Joining $($m.Name) to $DomainName..."
            # The member must find the domain through the DC's DNS.
            Invoke-InVM $m.Name $cred {
                param($dcIp, $domain, $user, $pw)
                $ifc = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
                Set-DnsClientServerAddress -InterfaceIndex $ifc.ifIndex -ServerAddresses $dcIp
                $c = New-Object System.Management.Automation.PSCredential($user, (ConvertTo-SecureString $pw -AsPlainText -Force))
                Add-Computer -DomainName $domain -Credential $c -Force -WarningAction SilentlyContinue
            } @($dcIp, $DomainName, "$DomainNetbios\Administrator", $script:LabPassword)
            Stop-VM -Name $m.Name -Force
            Start-VM -Name $m.Name
            Wait-InVM $m.Name $cred { (Get-CimInstance Win32_ComputerSystem).PartOfDomain } 15 'the domain join'
        }
        Invoke-InVM $m.Name $cred {
            param($grp)
            Add-LocalGroupMember -SID S-1-5-32-544 -Member $grp -ErrorAction SilentlyContinue
            # Test-ADServiceAccount (the gmsa stage) comes with RSAT's AD module.
            if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) { Install-WindowsFeature RSAT-AD-PowerShell | Out-Null }
        } @("$DomainNetbios\Patchwright Server Admins")
        Write-Note "$($m.Name) is a member of $DomainName; Patchwright Server Admins are its local admins."
    }
}

# ---------------------------------------------------------------------------
# 7b. Nested Hyper-V host: the role inside pw-hv plus one tiny VM
# ---------------------------------------------------------------------------
function Initialize-NestedHost($d) {
    Write-Step "$($d.Name): Hyper-V role and the nested VM pw-nested"
    $cred = Get-LabCred "$($d.Name)\Administrator"
    $has = Invoke-InVM $d.Name $cred { (Get-WindowsFeature Hyper-V).Installed }
    if (-not $has) {
        Write-Note 'Installing the Hyper-V role (it restarts the VM twice)...'
        Invoke-InVM $d.Name $cred { Install-WindowsFeature Hyper-V -IncludeManagementTools | Out-Null }
        Stop-VM -Name $d.Name -Force
        Start-VM -Name $d.Name
        Wait-InVM $d.Name $cred { $null -ne (Get-Command Get-VM -ErrorAction SilentlyContinue) -and (Get-Service vmms).Status -eq 'Running' } 20 'the Hyper-V role'
    }
    # The role is only usable once the hypervisor runs, which can take one
    # more restart after the feature install finished (vmms alone runs earlier).
    $hvReady = { try { $null -ne (Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_VirtualSystemManagementService -ErrorAction Stop) } catch { $false } }
    for ($try = 1; -not (Invoke-InVM $d.Name $cred $hvReady); $try++) {
        if ($try -gt 2) { throw "Hyper-V inside $($d.Name) does not start (check nested virtualization: Get-VMProcessor $($d.Name) | Select ExposeVirtualizationExtensions)" }
        Write-Note "Hyper-V inside $($d.Name) is not running yet; restarting it ($try/2)..."
        try { Invoke-InVM $d.Name $cred { Restart-Computer -Force } } catch { }
        Start-Sleep -Seconds 30
        Wait-InVM $d.Name $cred { (Get-Service vmms).Status -eq 'Running' } 15 'the restart with Hyper-V'
    }
    # pw-nested has no OS: snapshots don't care what is inside. The tests
    # change a file on its disk to prove that a revert really happened.
    # 256 MB, 1 GB disk, no network.
    Invoke-InVM $d.Name $cred {
        if (-not (Get-VM -Name pw-nested -ErrorAction SilentlyContinue)) {
            New-Item -ItemType Directory -Force C:\VMs | Out-Null
            New-VHD -Path C:\VMs\pw-nested.vhdx -SizeBytes 1GB -Dynamic | Out-Null
            New-VM -Name pw-nested -Generation 2 -MemoryStartupBytes 256MB -VHDPath C:\VMs\pw-nested.vhdx -Path C:\VMs | Out-Null
            Set-VM -Name pw-nested -CheckpointType Standard -AutomaticCheckpointsEnabled $false -Notes 'patchwright-lab: nested test VM'
        }
        if ((Get-VM -Name pw-nested).State -ne 'Running') { Start-VM -Name pw-nested }
    }
    Write-Note 'pw-nested is running inside pw-hv (no OS; only for snapshot tests).'
}

# ---------------------------------------------------------------------------
# 8. Baseline checkpoints and the import CSV
# ---------------------------------------------------------------------------
# "lab-baseline" is the state right after setup. Reset-PatchwrightLab.ps1
# goes back to it in seconds, so each transport (SSH, WinRM, Kerberos,
# agent) can be tested on a clean VM without a rebuild. Patchwright's own
# checkpoints have other names, and the test suite never deletes this one.
function Set-LabBaseline($d, [switch]$Replace) {
    $old = Get-VMSnapshot -VMName $d.Name -Name 'lab-baseline' -ErrorAction SilentlyContinue
    if ($old -and -not $Replace) { return }
    if ((Get-VM -Name $d.Name).Notes -notlike 'patchwright-lab:*') { Write-Warning "REFUSED checkpoint change on $($d.Name): not a lab VM"; return }
    if ($old) { Write-Host "DELETE checkpoint $($d.Name)/lab-baseline (replaced)"; $old | Remove-VMSnapshot -Confirm:$false; while ((Get-VM -Name $d.Name).Status -match 'Merging') { Start-Sleep -Seconds 2 } }
    Checkpoint-VM -Name $d.Name -SnapshotName 'lab-baseline'
    Write-Note "$($d.Name): checkpoint lab-baseline taken."
}

function Write-Inventory($defs) {
    $csv = Join-Path $LabRoot 'patchwright-import.csv'
    $lines = @('name,address,port,os_family,transports,credential,groups,tags')
    foreach ($d in $defs) {
        $ip = "$SubnetPrefix.$($d.Octet)"
        if ($d.Kind -eq 'linux') { $lines += "$($d.Name),$ip,,linux,ssh,lab-ssh-key,hyperv-lab,lab" }
        elseif ($d.Dc) { $lines += "$($d.Name),$($d.Name).$DomainName,,windows,winrm,lab-kerberos,hyperv-lab,lab;domain" }
        else { $lines += "$($d.Name),$ip,,windows,winrm,lab-windows,hyperv-lab,lab" }
    }
    Set-Content -Path $csv -Value $lines -Encoding ascii
    $csv
}

# Deletes the enterprise scenario's VMs, so that they are cloned anew. Only the
# names in enterprise-vms.ps1, and only VMs this scenario made.
function Remove-EnterpriseVMs {
    $mine = @($EnterpriseVms | ForEach-Object { $_.Name })
    $old = @(Get-VM | Where-Object { $mine -contains $_.Name })
    foreach ($v in $old) {
        if ($v.Notes -notlike "$EnterpriseNote*") { throw "A VM named $($v.Name) exists that is not the enterprise scenario's; rename or remove it yourself." }
    }
    # Never without names: Remove-PatchwrightLab.ps1 would take every lab VM.
    if (-not $old.Count) { return }
    Write-Step "Enterprise scenario: deleting its old VMs ($(($old | ForEach-Object { $_.Name }) -join ', '))"
    & (Join-Path $PSScriptRoot 'Remove-PatchwrightLab.ps1') -Name ([string[]]@($old | ForEach-Object { $_.Name })) -LabRoot $LabRoot -Confirm:$false
    $left = @(Get-VM | Where-Object { $mine -contains $_.Name })
    if ($left.Count) { throw "Could not delete: $(($left | ForEach-Object { $_.Name }) -join ', ') (see the REFUSED lines above)" }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
Confirm-HyperV
if ($AddMeToHyperVAdministrators) {
    # S-1-5-32-578 = Hyper-V Administrators (found by SID, so it works in any language).
    Add-LocalGroupMember -SID S-1-5-32-578 -Member "$env:USERDOMAIN\$env:USERNAME" -ErrorAction SilentlyContinue
    Write-Note "Added $env:USERNAME to Hyper-V Administrators (sign out and in for it to apply)."
}
New-Item -ItemType Directory -Force -Path $LabRoot | Out-Null
Confirm-Network
Confirm-Secrets
if (-not $NoElevatedRunner) {
    Write-Step 'Elevated lab runner (scheduled task PatchwrightLab-Elevated)'
    & (Join-Path $PSScriptRoot 'Register-LabRunner.ps1') -WslDistro $WslDistro
    Write-Note 'Runs only the lab scripts in this folder, on demand. Remove: .\Register-LabRunner.ps1 -Unregister'
}

# 'enterprise' stands for that scenario's VMs, always cloned anew.
$keys = @($VM)
if ($VM -contains 'enterprise') {
    Remove-EnterpriseVMs
    $keys += @($EnterpriseVms | ForEach-Object { $_.Name })
}

# Build in a fixed order: the DC before the machines that join it.
$want = @($Defs.Keys | Where-Object { $keys -contains $_ } | ForEach-Object { $Defs[$_] })
$startTotal = ($want | ForEach-Object { $_.Start } | Measure-Object -Sum).Sum   # hashtables: no -Property
$free = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB
Write-Note ("VMs start with {0:N1} GB RAM in total; {1:N1} GB is free now." -f ($startTotal / 1GB), ($free / 1GB))

$created = @()
foreach ($d in $want) {
    Write-Step "$($d.Name): $($d.Os)"
    $have = Get-VM -Name $d.Name -ErrorAction SilentlyContinue
    if ($have -and $have.Notes -notlike 'patchwright-lab:*') { throw "A VM named $($d.Name) exists that is not a lab VM; rename or remove it yourself." }
    if ($have -and $d.Standalone -and $d.NestedVirt -and ((Get-VMMemory -VMName $d.Name).Startup -ne $d.Start -or (Get-VMProcessor -VMName $d.Name).Count -ne $d.Cpu)) {
        # The VM that hosts the KVM lab holds guests of its own: a change of its size in the
        # definition above is applied to the VM that exists (it restarts, and so do its guests).
        Write-Note ('Resizing to {0} CPUs and {1:N0} GB (it restarts).' -f $d.Cpu, ($d.Start / 1GB))
        if ($have.State -ne 'Off') { Stop-VM -Name $d.Name -Force }
        Set-VMProcessor -VMName $d.Name -Count $d.Cpu
        Set-VMMemory -VMName $d.Name -StartupBytes $d.Start
        $have = Get-VM -Name $d.Name
    }
    if ($have) {
        # Off after a host reboot (the lab VMs never auto-start): start it, so this run can finish its setup.
        if ($have.State -ne 'Running') { Start-VM -Name $d.Name; Write-Note 'Exists already; started.' } else { Write-Note 'Exists already; skipped.' }
        continue
    }
    if ($d.Kind -eq 'linux') { New-LinuxVM $d } else { New-WindowsVM $d }
    $created += $d
    Write-Note 'Created and started.'
}

if ($WaitMinutes -gt 0) {
    $ready = Wait-Lab $want
    $dc = $ready | Where-Object { $_.Dc }
    $joiners = @($ready | Where-Object { $_.Kind -eq 'windows' -and -not $_.Dc -and -not $_.NestedHyperV -and -not $_.Workgroup })
    $hv = $ready | Where-Object { $_.NestedHyperV }
    if ($dc) { Initialize-LabDomain $dc $joiners }
    elseif ($joiners -and (Get-VM -Name 'pw-dc' -ErrorAction SilentlyContinue)) { Write-Warning 'pw-dc exists but was not in -VM; new Windows VMs were not joined to the domain.' }
    if ($hv) { Initialize-NestedHost $hv }
    # Baselines: new VMs get one; after a domain join or a nested-host setup
    # the old one is stale, so it is replaced.
    foreach ($d in @($ready | Where-Object { -not $_.Enterprise -and -not $_.Standalone })) {
        $replace = ($created -contains $d) -or ($dc -and ($joiners -contains $d -or $d -eq $dc)) -or ($d -eq $hv)
        Set-LabBaseline $d -Replace:$replace
    }
}
# Every lab VM that exists, not only the ones this run built: a later
# partial build (e.g. -VM rocky) must not drop the others from the import.
$csv = Write-Inventory @($Defs.Values | Where-Object { -not $_.Enterprise -and -not $_.Standalone } | Where-Object { $v = Get-VM -Name $_.Name -ErrorAction SilentlyContinue; $v -and $v.Notes -like 'patchwright-lab:*' })

Write-Step 'Done'
Write-Host @"
    Lab network : $LabSubnet, laptop = $HostIP (Patchwright agents use $HostIP`:18443)
    Password    : $LabRoot\keys\lab-password.txt (labadmin, Administrator, pwremote on Windows; $DomainNetbios accounts)
    SSH key     : $($script:KeyPath)  (pwremote and labadmin on Linux; administrators on Windows)
    Import CSV  : $csv
    Reset       : .\Reset-PatchwrightLab.ps1 [-Name pw-ubuntu]   (back to lab-baseline in seconds)

    Try it:
      ssh -i $($script:KeyPath) labadmin@$SubnetPrefix.11
      ssh -i $($script:KeyPath) pwremote@$SubnetPrefix.11 "sudo -n sh -c 'id -u'"    # prints 0
      ssh -i $($script:KeyPath) pwremote@$SubnetPrefix.21                            # Windows, PowerShell via SSH
"@
