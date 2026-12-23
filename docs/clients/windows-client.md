# Windows 10 and Windows 11

How to prepare Windows desktops and laptops for Patchwright, patch them,
and remove the agent. Driver: `windows`, the same as for
[Windows Server](windows-server.md); this page covers what is different
on clients and repeats the commands you need.

## Supported versions

| Version | Build | Status (Dec 2026) |
|---|---|---|
| Windows 11 25H2 | 26200 | current |
| Windows 11 24H2 | 26100 | Enterprise/Education only (Home/Pro ended) |
| Windows 11 23H2 | 22631 | ended Nov 2026 |
| Windows 11 Enterprise LTSC 2024 (and IoT) | 26100 | until 2029-10-09 (IoT 2034-10-10) |
| Windows 10 22H2 | 19045 | **ESU only** (commercial ESU; consumer ESU ended 2026-10-13) |
| Windows 10 Enterprise LTSC 2019 / 2021 (and IoT) | 17763 / 19044 | 2029-01-09 / 2027-01-12 (IoT 2021: 2032-01-13) |

Pro, Enterprise and Education are the intended editions. **Home** works
but has no Group Policy and cannot join a domain, so it is not
recommended. Windows 10 needs an activated **ESU** license to keep
receiving security updates; without it, it scans but finds nothing new.

## Prerequisites

- Network: clients often move between networks and sleep. For machines
  that leave the office, **use the agent**: it dials out from wherever
  the machine is (outbound TCP 8443 and HTTPS to Patchwright), needs no
  inbound port and keeps no admin password in Patchwright.
- Windows Update works locally (*Settings > Windows Update*).
- Task Scheduler running (default).

## Agentless setup

**Remote management is off by default on clients:** WinRM is not running,
OpenSSH Server is not installed, and the firewall blocks file sharing
(TCP 445). Pick one.

### Option A: WinRM over HTTPS

The [WinRM HTTPS setup and check tool](winrm-https.md) checks and does
the steps below (UI tab or downloadable script) and works on Windows 10
and 11 as well as Server.

1. **Account.** A domain account in the local Administrators group via
   Group Policy is best. With a local account you must also set
   `LocalAccountTokenFilterPolicy` (below), because UAC gives remote
   logons by local accounts a filtered, non-admin token.
2. **Enable WinRM** (elevated PowerShell):

   ```powershell
   Enable-PSRemoting -Force
   ```

   This fails if any network adapter is on the **Public** profile.
   Domain-joined machines on the office network are *Domain*; otherwise set
   the network to Private (`Set-NetConnectionProfile -InterfaceAlias Ethernet -NetworkCategory Private`).
   `-SkipNetworkProfileCheck` works too but then only allows connections
   from the local subnet on Public networks.
3. **Certificate and HTTPS listener**: autoenrolled computer certificate
   from your CA (or self-signed for a lab):

   ```powershell
   $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
   $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$fqdn" } | Select-Object -First 1
   # lab only: $cert = New-SelfSignedCertificate -DnsName $fqdn -CertStoreLocation Cert:\LocalMachine\My
   New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * `
     -CertificateThumbPrint $cert.Thumbprint -HostName $fqdn -Force
   ```

4. **Firewall**, from the workers only:

   ```powershell
   New-NetFirewallRule -DisplayName 'WinRM HTTPS (Patchwright)' -Direction Inbound -Protocol TCP `
     -LocalPort 5986 -RemoteAddress 10.0.5.0/24 -Action Allow -Profile Domain,Private
   ```

5. **Local account only:**

   ```powershell
   New-ItemProperty -Path HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System `
     -Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force
   ```

   This disables UAC remote restrictions for **every** local admin on the
   machine (a pass-the-hash mitigation). Use unique random local admin
   passwords per machine (Windows LAPS) if you do this.

For a fleet, do steps 2-5 with Group Policy (*Windows Components >
Windows Remote Management > WinRM Service > Allow remote server
management through WinRM*, a firewall rule, certificate autoenrollment
and a startup script for the HTTPS listener) or Intune.

In Patchwright: a **Local Windows account** credential (NTLM) and a server with
`"transports": ["winrm"], "port": 5986` (`winrm_https` defaults to
`true`).
If the certificate comes from an internal CA, Patchwright's containers
must trust it ([how](../maintenance/troubleshooting.md#winrm-authentication-and-connection-failures));
`winrm_insecure: true` is for labs only.

### Option B: OpenSSH Server

Available as an optional feature on Windows 10 1809+ and 11:

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Set-Service sshd -StartupType Automatic; Start-Service sshd
Add-Content C:\ProgramData\ssh\administrators_authorized_keys 'ssh-ed25519 AAAA... patchwright'
icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F'
```

Restrict the `OpenSSH-Server-In-TCP` firewall rule to the worker
addresses (`Set-NetFirewallRule -Name OpenSSH-Server-In-TCP -RemoteAddress 10.0.5.0/24`).
In Patchwright use a credential that signs in over SSH with a **private key**
or a Patchwright certificate (the account must be an
administrator) and transports `["ssh"]`. The host key is pinned on first
contact. If it changes later, see [SSH host keys](../maintenance/ssh-host-keys.md).

### Option C: RPC over SMB (TCP 445)

Patchwright runs commands through the Service Control Manager over SMB,
like PsExec; how it works, its event log entries and EDR considerations
are in [Windows Server](windows-server.md#agentless-alternative-rpc-over-smb-tcp-445).
On clients this needs:

1. **Account**: as for Option A, including `LocalAccountTokenFilterPolicy`
   for a local account (step 5): without it a local account gets
   *Access is denied* on `ADMIN$`.
2. **Firewall**: the *File and Printer Sharing (SMB-In)* rule is off on
   clients. Allow TCP 445 from the workers only:

   ```powershell
   New-NetFirewallRule -DisplayName 'SMB from Patchwright' -Direction Inbound -Protocol TCP `
     -LocalPort 445 -RemoteAddress 10.0.5.0/24 -Action Allow -Profile Domain,Private
   ```

3. **Server service** (LanmanServer) running and administrative shares
   present (both default; some hardening baselines set `AutoShareWks = 0`,
   which removes `ADMIN$` and `C$`).

In Patchwright: a Windows or directory account credential with its password stored, and
`"transports": ["rpc"]`, port 0 (445). Opening 445 on a laptop that
travels is a bigger exposure than the agent's outbound-only connection;
prefer the agent for mobile machines.

## Agent deployment

Recommended for clients. Windows 11 or Windows 10 version 1607 and later,
64-bit (amd64). On an older version, **Deploy agent** stops with an error and
installs nothing. ARM64 devices are not supported by the agent build.

### Central

If WinRM, SSH or RPC works, use **Deploy agent** on the server, or
`pw -X POST $PW/api/v1/servers/<id>/deploy-agent -d '{}'`. Transports
become `["agent", "winrm"]` (or `ssh`).

### Manual or mass deployment

Make a token (`POST /api/v1/agents/enrollment-tokens`, `ttl` up to
`168h`; one token per machine, since tokens are single-use), then in an
elevated PowerShell:

```powershell
$f = Join-Path $env:TEMP 'patchwright-agent.exe'
Invoke-WebRequest -UseBasicParsing -Uri 'https://patchwright.example.com/agent/v1/download/windows/amd64' -OutFile $f
$env:PATCHWRIGHT_ENROLL_TOKEN = 'pwe_...'
& $f install --server 'patchwright.example.com:8443' --ca-fingerprint 'SHA256:...'
Remove-Item Env:\PATCHWRIGHT_ENROLL_TOKEN; Remove-Item $f
```

For many machines, wrap this in your software distribution tool (Intune
Win32 app / platform script, Configuration Manager, a GPO startup script),
generating a token per machine through the API. Treat tokens as secrets
until used: anyone holding an unused one can enroll a machine.

### Service account and elevation

Same as on servers: local account `patchwright-svc` in Administrators,
random password managed by the Service Control Manager, *Log on as a
service*, and **denied** interactive, RDP and network logon; service
`PatchwrightAgent`; binary in `C:\Program Files\Patchwright\`; identity and
`agent.log` in `C:\ProgramData\Patchwright\agent\`. Options:
`--run-as system` (LocalSystem), `--gmsa DOMAIN\name$`. Details:
[Windows Server](windows-server.md#service-account-and-elevation),
[agent.md](../agent.md#windows).

If you use Windows LAPS or a policy that removes unknown members from
Administrators (Restricted Groups, Intune *Local user group membership*
with "replace"), **exclude `patchwright-svc`**, or the agent loses its
rights after the next policy refresh. Alternatively run it as
LocalSystem (`--run-as system`).

Check: `Get-Service PatchwrightAgent`,
`Get-Content C:\ProgramData\Patchwright\agent\agent.log -Tail 20`.

## Day-to-day management

Identical to servers: Windows Update Agent search for scans, a one-shot
SYSTEM scheduled task for installs (because WUA refuses installs from
remote sessions), registry checks for pending reboots,
`shutdown.exe /r /t 10 /c Patchwright` for reboots
([details](windows-server.md#day-to-day-management)).

Client-specific:

- **Windows Update for Business / Intune / Autopatch.** Deferrals,
  target release versions and update rings decide what Windows Update
  offers; Patchwright installs what is offered and never changes those
  policies. A "missing" update is usually a deferral. Do not let two
  systems own the same machines: either Patchwright drives installs (and
  WUfB only sets the source) or Intune does (and Patchwright reports).
- **Update source.** Clients can be set to bypass WSUS (Microsoft Update
  or Windows Update) per machine or group, and single KBs can be imported
  from the Microsoft Update Catalog; see
  [Windows update source](../windows-update-source.md). Bypassing WSUS
  does not bypass WUfB deferrals, which still filter what is offered.
- **Active hours** do not stop Patchwright's reboot: a reboot job reboots
  in 10 seconds. Users with unsaved work lose it. Reboot clients in an
  agreed window via a deployment plan, or leave reboots to the user and
  use Patchwright to report `reboot_required`.
- **Feature updates** (24H2 to 25H2) are not installed; use your
  deployment tooling.
- **Drivers and Microsoft Store apps** are outside Patchwright.
- **Sleep and roaming**: a sleeping laptop fails the job; it is retried by
  the next schedule. Agents reconnect after wake.

## Removing the agent

### Central

```sh
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "graceful", "purge": true}'
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "force"}'     # lost or stolen laptop
pw -X POST $PW/api/v1/agents/<agent-id>/revoke                              # immediately, e.g. stolen device
pw -X POST $PW/api/v1/agents/cleanup-stale -d '{"older_than_days": 30, "dry_run": true}'
```

Graceful removal through the tunnel works wherever the laptop is, as long
as it is online; otherwise the server tries WinRM/SSH, and if that also
fails, the job fails *after* revoking the agent. Clean up the machine
later by hand. For a **lost or stolen** device, revoke immediately: the
certificate is then useless, even to someone with the disk.

### On the machine (elevated PowerShell)

```powershell
$u = 'C:\Program Files\Patchwright\patchwright-agent.exe'
& $u uninstall --purge          # or: uninstall, uninstall --keep-account, cleanup --purge
```

`uninstall` follows `install.json`; `cleanup` ignores it and removes
everything at the default names, including a local `patchwright-svc`
account if present. Afterwards remove (`force`) or revoke the agent in
Patchwright as well.

Without the binary, use `scripts/agent-cleanup/cleanup-windows.ps1`
from the repository (read it first):

```powershell
powershell -ExecutionPolicy Bypass -File .\cleanup-windows.ps1 -Purge
```

### Verify

```powershell
Get-Service PatchwrightAgent -ErrorAction SilentlyContinue        # nothing
Get-LocalUser patchwright-svc -ErrorAction SilentlyContinue       # nothing (unless -KeepAccount)
Get-LocalGroupMember -SID S-1-5-32-544 | Where-Object Name -like '*patchwright*'    # nothing
Test-Path 'C:\Program Files\Patchwright', 'C:\ProgramData\Patchwright\agent'        # False, False (with purge)
```

In Patchwright the agent's status is `removed` or `revoked`.

### Removing agentless access

Remove the HTTPS listener and firewall rule (if only Patchwright used
them), `Disable-PSRemoting -Force` and `Stop-Service WinRM; Set-Service WinRM -StartupType Disabled`
to return to the client default, set `LocalAccountTokenFilterPolicy` back
to `0` if you changed it, and remove the account or the
`administrators_authorized_keys` line. For RPC, remove the
`SMB from Patchwright` firewall rule and any leftover `PatchwrightRPC-*`
service ([command](windows-server.md#agentless-alternative-rpc-over-smb-tcp-445)).

## Gotchas

- **WinRM is disabled by default** on clients, and `Enable-PSRemoting`
  refuses Public networks. RPC over SMB (Option C) needs only a firewall
  rule where WinRM cannot be turned on.
- **Windows 10 without ESU** gets no security updates; Patchwright reports
  it as having nothing to install, which is not the same as compliant.
- **Microsoft accounts** (signing in with an `@outlook.com` address) are
  awkward for remote logons; use a dedicated local or domain account.
- **ARM64 (Snapdragon) devices**: agentless only.
