#!/usr/bin/env pwsh
# The lab container's main process (compose.yaml): generates the lab's secrets
# once, makes the lab bridge with NAT, starts libvirt and then just waits.
$ErrorActionPreference = 'Stop'
$SubnetPrefix = '192.168.250'
$Bridge = 'pwbr0'

function New-RandomText([int]$length) {
    $set = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    -join (1..$length | ForEach-Object { $set[[Security.Cryptography.RandomNumberGenerator]::GetInt32($set.Length)] })
}
function New-SecretFile([string]$path, [string]$value) {
    if (Test-Path $path) { return }
    [IO.File]::WriteAllText($path, $value)
    # Patchwright (uid 65532) and Postgres (999) read them.
    & chmod 644 $path
}
function New-Key32 { [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)) }

# Patchwright's and Postgres's secrets.
New-SecretFile /secrets/patchwright_master_key (New-Key32)
New-SecretFile /secrets/patchwright_master_key_previous ''
New-SecretFile /secrets/patchwright_cookie_key (New-Key32)
New-SecretFile /secrets/patchwright_admin_password ((New-RandomText 24) + '-a1')
New-SecretFile /secrets/patchwright_db_password (New-RandomText 32)

# The VMs' password and SSH key, where the Hyper-V lab keeps them under LabRoot.
New-Item -ItemType Directory -Force /lab/keys | Out-Null
if (-not (Test-Path /lab/keys/lab-password.txt)) {
    [IO.File]::WriteAllText('/lab/keys/lab-password.txt', "Pw1!$(New-RandomText 20)")
    & chmod 600 /lab/keys/lab-password.txt
}
if (-not (Test-Path /lab/keys/patchwright_lab_ed25519)) {
    & ssh-keygen -q -t ed25519 -N '' -C patchwright-kvm-lab -f /lab/keys/patchwright_lab_ed25519
    if ($LASTEXITCODE) { throw 'ssh-keygen failed' }
}

# The lab network: a bridge in this container, NAT to the outside.
if (-not (Test-Path "/sys/class/net/$Bridge")) {
    & ip link add $Bridge type bridge
    & ip addr add "$SubnetPrefix.1/24" dev $Bridge
    & ip link set $Bridge up
    if ($LASTEXITCODE) { throw 'cannot make the lab bridge (NET_ADMIN?)' }
}
& iptables -t nat -C POSTROUTING -s "$SubnetPrefix.0/24" ! -d "$SubnetPrefix.0/24" -j MASQUERADE 2>$null
if ($LASTEXITCODE) {
    & iptables -t nat -A POSTROUTING -s "$SubnetPrefix.0/24" ! -d "$SubnetPrefix.0/24" -j MASQUERADE
    if ($LASTEXITCODE) { throw 'cannot set up NAT for the lab network' }
}

# DNS for the lab host and Patchwright (which shares its network): names of the lab
# domain go to the domain controller, as the Hyper-V lab's laptop does; everything else,
# including the compose service names, to Docker's own resolver. Kerberos and LDAP
# lookups of pwlab.test fail without this.
if (-not (Test-Path /run/pw-dnsmasq.pid)) {
    & dnsmasq --listen-address=$SubnetPrefix.1 --bind-interfaces --no-resolv --no-hosts --all-servers --server=127.0.0.11 "--server=/pwlab.test/$SubnetPrefix.20" "--server=/pwlab.test/$SubnetPrefix.28" --pid-file=/run/pw-dnsmasq.pid
    if ($LASTEXITCODE) { throw 'dnsmasq did not start' }
}
[IO.File]::WriteAllText('/etc/resolv.conf', "nameserver $SubnetPrefix.1`noptions ndots:0`n")

Remove-Item /run/libvirtd.pid, /run/virtlogd.pid -ErrorAction SilentlyContinue
& virtlogd -d
& libvirtd -d
for ($i = 0; $i -lt 30; $i++) {
    & virsh -c qemu:///system list 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { break }
    Start-Sleep -Seconds 1
}
if ($LASTEXITCODE) { throw 'libvirtd does not answer' }

New-Item -ItemType File -Force /run/pw-lab-ready | Out-Null
Write-Host "lab host ready: bridge $Bridge $SubnetPrefix.1/24, libvirt up"
while ($true) { Start-Sleep -Seconds 3600 }
