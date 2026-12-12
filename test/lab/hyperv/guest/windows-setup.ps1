# Runs once inside a Windows lab VM, as SYSTEM, at the end of Windows setup
# (C:\Windows\Setup\Scripts\SetupComplete.cmd calls it). It prepares the VM
# for Patchwright the way docs/clients/windows-server.md describes:
#   - a local admin "pwremote" for WinRM/SSH, with UAC remote filtering off
#   - WinRM over HTTPS (5986) with a self-signed certificate
#   - OpenSSH Server with the lab key for administrators
#   - firewall rules limited to the lab subnet, and ping
# Settings come from C:\Lab\lab.json, which is deleted at the end because it
# holds the lab password.
$ErrorActionPreference = 'Continue'
Start-Transcript -Path C:\Lab\setup.log -Append | Out-Null
$cfg = Get-Content C:\Lab\lab.json -Raw | ConvertFrom-Json

# --- 1. The Patchwright account --------------------------------------------
$pw = ConvertTo-SecureString $cfg.Password -AsPlainText -Force
if (Get-Command New-LocalUser -ErrorAction SilentlyContinue) {
    if (-not (Get-LocalUser -Name pwremote -ErrorAction SilentlyContinue)) {
        New-LocalUser -Name pwremote -Password $pw -PasswordNeverExpires -Description 'Patchwright remote management' | Out-Null
    }
    Add-LocalGroupMember -SID S-1-5-32-544 -Member pwremote -ErrorAction SilentlyContinue   # Administrators
} else {
    # Windows PowerShell 4.0 (Server 2012 R2) has no LocalAccounts module.
    # /y: without it, net.exe waits for an answer about passwords over 14 characters.
    & net.exe user pwremote $cfg.Password /add /expires:never /comment:"Patchwright remote management" /y | Out-Null
    & wmic.exe useraccount where "name='pwremote'" set PasswordExpires=FALSE | Out-Null
    $admins = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    & net.exe localgroup $admins pwremote /add | Out-Null
}
# Local admins other than the built-in Administrator get a filtered token over
# the network; this lab uses local accounts, so turn the filter off.
New-ItemProperty -Path HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System `
    -Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force | Out-Null

# Client Windows keeps the built-in Administrator disabled even with a password
# from the answer file; the lab (PowerShell Direct, resets) signs in with it.
& net.exe user Administrator /active:yes | Out-Null

# --- 2. WinRM over HTTPS ---------------------------------------------------
# The network may come up as "Public" (no domain); -SkipNetworkProfileCheck
# lets Enable-PSRemoting work anyway.
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
if ((Get-Command New-SelfSignedCertificate).Parameters.ContainsKey('NotAfter')) {
    $cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME, $cfg.IP -CertStoreLocation Cert:\LocalMachine\My `
        -NotAfter (Get-Date).AddYears(5)
} else {
    # Server 2012 R2: the old cmdlet has no -NotAfter (one year is plenty).
    $cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME, $cfg.IP -CertStoreLocation Cert:\LocalMachine\My
}
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Remove-Item -Recurse -Force
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint `
    -HostName $env:COMPUTERNAME -Force | Out-Null
New-NetFirewallRule -Name PW-Lab-WinRM-HTTPS -DisplayName 'WinRM HTTPS (Patchwright lab)' -Direction Inbound `
    -Protocol TCP -LocalPort 5986 -RemoteAddress $cfg.LabSubnet -Action Allow -Profile Any | Out-Null

# --- 3. OpenSSH Server -----------------------------------------------------
# Built in (but disabled) on Server 2025; a Windows Update download on Windows 11.
if (-not (Get-Service sshd -ErrorAction SilentlyContinue) -and (Get-Command Add-WindowsCapability -ErrorAction SilentlyContinue)) {
    for ($i = 1; $i -le 10 -and -not (Get-Service sshd -ErrorAction SilentlyContinue); $i++) {
        Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
        if (-not (Get-Service sshd -ErrorAction SilentlyContinue) -and (Get-Command Add-WindowsCapability -ErrorAction SilentlyContinue)) { Start-Sleep -Seconds 30 }
    }
}
if (Get-Service sshd -ErrorAction SilentlyContinue) {
    Set-Service sshd -StartupType Automatic
    Start-Service sshd
    # Keys for members of Administrators live here, not in the user profile,
    # and sshd ignores the file unless only Administrators and SYSTEM can write it.
    $ak = 'C:\ProgramData\ssh\administrators_authorized_keys'
    Set-Content -Path $ak -Value $cfg.SshPublicKey -Encoding ascii
    icacls $ak /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
    if (-not (Get-NetFirewallRule -Name OpenSSH-Server-In-TCP -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name OpenSSH-Server-In-TCP -DisplayName 'OpenSSH Server (sshd)' -Direction Inbound `
            -Protocol TCP -LocalPort 22 -Action Allow -Profile Any | Out-Null
    }
    # The capability's own rule is Private only; after a domain join the
    # network is Domain and SSH would be blocked.
    Set-NetFirewallRule -Name OpenSSH-Server-In-TCP -Profile Any
} else {
    Write-Warning 'OpenSSH Server could not be installed (no internet?). WinRM still works.'
}

# --- 4. Ping and SMB from the lab subnet ----------------------------------
New-NetFirewallRule -Name PW-Lab-ICMP -DisplayName 'Ping (Patchwright lab)' -Direction Inbound `
    -Protocol ICMPv4 -IcmpType 8 -RemoteAddress $cfg.LabSubnet -Action Allow -Profile Any | Out-Null
# SMB (445) is what an RPC/SMB-style Windows transport would use. Domain
# members already allow it (File and Printer Sharing, domain profile); this
# rule covers workgroup VMs, and only from the lab subnet.
New-NetFirewallRule -Name PW-Lab-SMB -DisplayName 'SMB 445 (Patchwright lab)' -Direction Inbound `
    -Protocol TCP -LocalPort 445 -RemoteAddress $cfg.LabSubnet -Action Allow -Profile Any | Out-Null

# --- Done ------------------------------------------------------------------
Remove-Item C:\Lab\lab.json -Force
Set-Content -Path C:\Lab\setup.done -Value (Get-Date -Format o)
Stop-Transcript | Out-Null
