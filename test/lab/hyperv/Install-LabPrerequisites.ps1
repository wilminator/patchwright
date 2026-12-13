<#
.SYNOPSIS
  Prepares this computer for the Hyper-V lab: installs the lab's own WSL
  distribution and the packages the build needs, then checks the rest.
.DESCRIPTION
  Safe to run again: it only adds what is missing.

    1. WSL 2 (installs it if missing; Windows then needs a restart).
    2. A separate WSL distribution, "patchwright-lab" (Ubuntu 24.04), so the
       lab does not touch your own distributions. New-PatchwrightLab.ps1 uses
       it automatically once it exists. It has no user account: it runs as root.
    3. Its packages: qemu-utils, cloud-image-utils, lvm2, openssl, curl.
    4. A check of the requirements this script does not install (Hyper-V,
       OpenSSH Client, Docker Desktop, memory, disk). Exit code 1 if one is missing.

  Remove the distribution again with: wsl --unregister patchwright-lab
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Install-LabPrerequisites.ps1
#>
[CmdletBinding()]
param(
    [string]$Name = 'patchwright-lab',
    # An entry of "wsl --list --online"; Ubuntu or Debian (the packages use apt).
    [string]$Image = 'Ubuntu-24.04'
)
$ErrorActionPreference = 'Stop'
$env:WSL_UTF8 = '1'   # otherwise wsl.exe writes UTF-16 and names do not compare

function Write-Step($text) { Write-Host ''; Write-Host "==> $text" -ForegroundColor Cyan }

# wsl.exe with its error text kept from stopping the script.
function Invoke-Wsl([string[]]$wslArgs) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & wsl.exe @wslArgs } finally { $ErrorActionPreference = $old }
}

Write-Step 'WSL'
$null = Invoke-Wsl '--status' 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Installing WSL (confirm the administrator prompt)...'
    Invoke-Wsl '--install', '--no-distribution'
    Write-Host 'Restart Windows, then run this script again.' -ForegroundColor Yellow
    exit 1
}
Write-Host 'WSL is installed.'

Write-Step "WSL distribution $Name"
if (@(Invoke-Wsl '--list', '--quiet') -contains $Name) {
    Write-Host 'Already installed.'
} else {
    Write-Host "Installing $Image as $Name (a download of a few hundred MB)..."
    Invoke-Wsl '--install', '--distribution', $Image, '--name', $Name, '--no-launch'
    if ($LASTEXITCODE -ne 0 -or @(Invoke-Wsl '--list', '--quiet') -notcontains $Name) {
        throw "Could not install the WSL distribution. An old WSL does not know --name: run 'wsl --update', then this script again."
    }
}
# The lab mounts disk images, which WSL 1 cannot do.
$line = @(Invoke-Wsl '--list', '--verbose') | Where-Object { $_ -match "\s$([regex]::Escape($Name))\s" }
if ("$line" -notmatch '\s2\s*$') {
    Invoke-Wsl '--set-version', $Name, '2'
    if ($LASTEXITCODE -ne 0) { throw "Could not switch $Name to WSL 2." }
}

Write-Step 'Packages'
Invoke-Wsl '-d', $Name, '-u', 'root', '-e', 'sh', '-c', 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-utils cloud-image-utils lvm2 openssl curl ca-certificates'
if ($LASTEXITCODE -ne 0) { throw 'apt-get failed (see above). Check the internet connection and run the script again.' }
Write-Host 'Packages are installed.'

Write-Step 'Other requirements'
$missing = 0
function Test-Requirement([string]$what, [bool]$ok, [string]$fix) {
    if ($ok) { Write-Host "OK      $what" }
    else { Write-Host "MISSING $what. $fix" -ForegroundColor Yellow; $script:missing++ }
}
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
Test-Requirement 'Windows edition with Hyper-V' ($os.Caption -notmatch 'Home') 'Home editions have no Hyper-V.'
Test-Requirement 'Hyper-V turned on' ([bool]$cs.HypervisorPresent -and [bool](Get-Service vmms -ErrorAction SilentlyContinue)) 'New-PatchwrightLab.ps1 turns it on and asks for a restart.'
Test-Requirement 'OpenSSH Client' ([bool](Get-Command ssh.exe, ssh-keygen.exe -ErrorAction SilentlyContinue | Select-Object -Skip 1)) 'Settings > System > Optional features > add "OpenSSH Client".'
Test-Requirement 'Docker Desktop' (Test-Path (Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe')) 'Install it from https://docs.docker.com/desktop/setup/install/windows-install/'
# A 16 GB computer reports a little less than 16.
Test-Requirement '16 GB of memory' ($cs.TotalPhysicalMemory -ge 15GB) 'The lab VMs do not fit in less.'
$free = (Get-PSDrive C).Free
Test-Requirement '150 GB free on C:' ($free -ge 150GB) ("Only {0:N0} GB free. A lab that is already built uses part of this." -f ($free / 1GB))

Write-Host ''
if ($missing) { Write-Host "$missing requirement(s) to fix before building the lab." -ForegroundColor Yellow; exit 1 }
Write-Host 'Ready. Next, in an elevated window: .\New-PatchwrightLab.ps1' -ForegroundColor Green
