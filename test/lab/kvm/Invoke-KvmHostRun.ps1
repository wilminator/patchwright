<#
.SYNOPSIS
  Runs the KVM lab (compose.yaml) on the Ubuntu VM pw-kvmhost, which has
  Docker and nested KVM, instead of in Docker Desktop.
.DESCRIPTION
  Build the VM once (it takes about ten minutes):
    .\test\lab\hyperv\Invoke-LabElevated.ps1 build kvmhost
  Then, from the Windows machine that runs the Hyper-V lab:
    .\test\lab\kvm\Invoke-KvmHostRun.ps1                  # copy the repo, build, test
    .\test\lab\kvm\Invoke-KvmHostRun.ps1 test -Stage health,ssh-linux
  The committed files of the checkout (git archive HEAD) are copied to
  ~/patchwright on the VM, so what runs is what is committed. Actions:
    all    sync, up, build, test (default)
    sync   copy the repo
    up     build the images and start the lab host, Postgres and Patchwright
    build  build the lab's VMs (Ubuntu, Rocky)
    test   run the suite (-Stage picks stages)
    down   stop and delete the lab, its VMs and volumes
.PARAMETER Address
  The VM's address (192.168.250.70 in the Hyper-V lab).
#>
[CmdletBinding()]
param(
    [ValidateSet('all', 'sync', 'up', 'build', 'test', 'down')][string]$Action = 'all',
    [string[]]$VM = @('ubuntu', 'rocky'),
    [string[]]$Stage,
    [string]$Address = '192.168.250.70',
    # sync: copy the working tree (committed, changed and new files) instead of HEAD.
    [switch]$Working,
    # test: install real Windows updates too (slow).
    [switch]$WindowsUpdates,
    [string]$KeyPath = 'C:\PatchwrightLab\keys\patchwright_lab_ed25519'
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$sshOptions = @('-i', $KeyPath, '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=NUL', '-o', 'LogLevel=ERROR', '-o', 'ServerAliveInterval=30')
$target = "labadmin@$Address"

function Invoke-Remote([string]$command) {
    # Windows PowerShell 5.1 mangles quotes in the arguments of native commands, so the
    # command travels as base64 and the VM decodes it.
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($command))
    # docker writes its progress to stderr, which Windows PowerShell turns into errors.
    $ErrorActionPreference = 'Continue'
    & ssh.exe @sshOptions $target "echo $encoded | base64 -d | bash" 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "On ${Address}: '$command' failed ($LASTEXITCODE)." }
}

function Wait-Host {
    # cloud-init installs Docker on the first boot; a fresh VM is not ready until it is done.
    Invoke-Remote 'cloud-init status --wait >/dev/null 2>&1 || true; for i in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 5; done; docker info >/dev/null 2>&1 || { echo "Docker is not running"; exit 1; }; test -e /dev/kvm || { echo "/dev/kvm is missing: nested virtualization is off (Set-VMProcessor -ExposeVirtualizationExtensions $true)"; exit 1; }'
}

$compose = 'cd ~/patchwright && docker compose -f test/lab/kvm/compose.yaml'
# "export": an assignment in front of the compose line would apply to its first command, cd.
$memory = if ($env:PW_KVM_LAB_MEMORY) { "export PW_KVM_LAB_MEMORY=$($env:PW_KVM_LAB_MEMORY); " } elseif ($VM.Count -gt 2) { 'export PW_KVM_LAB_MEMORY=10g; ' } else { '' }
if ($env:PW_KVM_LAB_CPUS) { $memory += "export PW_KVM_LAB_CPUS=$($env:PW_KVM_LAB_CPUS); " }
# Disk images in ~/images on the VM (Windows base disks, cloud images) are mounted read-only into the lab.
$images = 'export PW_KVM_IMAGES=$HOME/images; '

if ($Action -in 'all', 'sync') {
    Wait-Host
    Write-Host "Copying the committed files of $repo to ${Address}:~/patchwright"
    # Extracted over the old copy, not into a new folder: the running lab has bind mounts of it.
    Invoke-Remote 'mkdir -p ~/patchwright'
    # A pipe through cmd.exe: PowerShell's own pipeline would turn the bytes into text.
    $sshLine = (@('ssh.exe') + ($sshOptions | ForEach-Object { '"' + $_ + '"' }) + $target + 'tar -x -C patchwright') -join ' '
    if ($Working) {
        $list = Join-Path $env:TEMP 'pw-kvm-sync-list.txt'
        git -C $repo ls-files -co --exclude-standard | Where-Object { Test-Path -LiteralPath (Join-Path $repo $_) } | Set-Content $list -Encoding ascii
        & cmd.exe /c "tar -C `"$repo`" -cf - -T `"$list`" | $sshLine"
        Remove-Item $list -Force -ErrorAction SilentlyContinue
    } else {
        & cmd.exe /c "git -C `"$repo`" archive --format=tar HEAD | $sshLine"
    }
    if ($LASTEXITCODE -ne 0) { throw "Copying the repository failed ($LASTEXITCODE)." }
}
if ($Action -in 'all', 'up') {
    Wait-Host
    Invoke-Remote "mkdir -p ~/images; $images$memory$compose up -d --build --wait --wait-timeout 900"
}
if ($Action -in 'all', 'build') {
    Invoke-Remote "$compose exec -T lab pwsh -NoProfile -File /testlab/kvm/New-KvmLab.ps1 -VM $($VM -join ',')"
}
if ($Action -in 'all', 'test') {
    $stages = if ($Stage) { " -Stage $($Stage -join ',')" } else { '' }
    if ($WindowsUpdates) { $stages += ' -IncludeWindowsUpdates' }
    Invoke-Remote "$compose exec -T lab pwsh -NoProfile -File /testlab/kvm/Invoke-KvmLabTests.ps1$stages"
}
if ($Action -eq 'down') { Invoke-Remote "$compose down -v --remove-orphans" }
