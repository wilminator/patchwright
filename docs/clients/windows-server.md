# Windows Server

How to prepare Windows Server for Patchwright, patch it, and remove the
agent. Driver: `windows` (Windows Update Agent API through PowerShell).

## Supported versions

| Version | Build | Status (Dec 2026) | Agent? |
|---|---|---|---|
| Windows Server 2025 | 26100 | mainstream | yes |
| Windows Server 2022 | 20348 | extended support until 2031-10-14 | yes |
| Windows Server 2019 | 17763 | extended support until 2029-01-09 | yes |
| Windows Server 2016 | 14393 | extended support until **2027-01-12** | yes |
| Windows Server 2012 R2 | 9600 | **EOL** (ESU ended 2026-10-13) | might work (warning) |

Server Core and Desktop Experience both work. Domain controllers work
(with differences for the agent, below). Full details:
[supported-platforms.md](../supported-platforms.md#windows).

## Prerequisites

- PowerShell 4.0 or later (built in everywhere; 2012 R2 ships 4.0, and all
  Patchwright scripts are written for it).
- Network: TCP 5986 (WinRM HTTPS), 22 (OpenSSH) or 445 (RPC over SMB)
  from the Patchwright workers for agentless; outbound TCP 8443 to the gateway and HTTPS to the
  Patchwright URL for the agent.
- A working update source: Windows Update / Microsoft Update or WSUS.
  `Settings > Windows Update > Check for updates` (or `sconfig` option 6
  on Core) must work locally.
- **Task Scheduler** service running (it is by default): installs run as
  a scheduled task, see "Day-to-day management".
- Correct time (domain members get it from the DC).

## Agentless: WinRM over HTTPS

Patchwright connects to WinRM on **5986 over HTTPS with NTLM**. HTTPS
protects the password exchange and proves the server's identity through
its certificate; NTLM works for both local and domain accounts without
joining Patchwright to the domain.

### 1. The account

**Recommended: a domain account** (e.g. `CORP\svc-patchwright`) that is a
member of the local **Administrators** group on the servers it patches.
Put it there with Group Policy (*Computer Configuration > Preferences >
Control Panel Settings > Local Users and Groups*, or *Restricted Groups*)
on an OU of servers, not with Domain Admins: it should be admin on the
patched servers and nowhere else. Give it a long random password and
"password never expires" only if your policy allows; otherwise rotate it
([how](../maintenance/keys-and-rotation.md#credentials-of-managed-servers)).

Why administrator: scanning reads the Windows Update Agent, installing
registers a SYSTEM task, rebooting needs the shutdown privilege, and no
narrower built-in group allows all three.

#### Local accounts and UAC

A **local** account other than the built-in `Administrator`, even when in
Administrators, gets a filtered non-admin token over the network ("UAC
remote restrictions") and fails with *Access is denied*. If you must use a
local account (workgroup servers), turn the filtering off:

```powershell
New-ItemProperty -Path HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System `
  -Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force
```

This weakens a pass-the-hash protection for **all** local admin accounts
on that machine, which is why domain accounts are preferred. Use a
different random password on every server (LAPS-style), never one shared
local admin password.

```powershell
$pw = Read-Host -AsSecureString 'Password for pwremote'
New-LocalUser -Name pwremote -Password $pw -PasswordNeverExpires -Description 'Patchwright remote management'
Add-LocalGroupMember -SID S-1-5-32-544 -Member pwremote      # Administrators, any language
```

(`New-LocalUser` is 2016+; on 2012 R2 use `net user pwremote * /add` and
`net localgroup Administrators pwremote /add`.)

### 2. A certificate

The listener needs a certificate with the **Server Authentication** EKU
whose name matches the address you will enter in Patchwright.

- **Production: AD Certificate Services.** Autoenroll a computer
  certificate (template based on *Computer* or *Web Server*, subject = the
  server's FQDN). Find it:

  ```powershell
  Get-ChildItem Cert:\LocalMachine\My | Where-Object {
    $_.EnhancedKeyUsageList.FriendlyName -contains 'Server Authentication' -and $_.Subject -like "*$env:COMPUTERNAME*" }
  ```

  Patchwright must trust your CA: mount the CA certificate (PEM) into the
  Patchwright containers and set `SSL_CERT_DIR` to its directory
  ([details](../maintenance/troubleshooting.md#winrm-authentication-and-connection-failures)).
- **Lab: self-signed.**

  ```powershell
  $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
  $cert = New-SelfSignedCertificate -DnsName $fqdn -CertStoreLocation Cert:\LocalMachine\My
  ```

  Then set `winrm_insecure: true` on the server in Patchwright, which
  skips certificate verification. That gives encryption but no proof of
  identity (anyone on the path could impersonate the server and receive
  the password), so keep it to labs.

### 3. The HTTPS listener

```powershell
Enable-PSRemoting -Force           # makes sure the WinRM service runs (on by default on Server)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * `
  -CertificateThumbPrint $cert.Thumbprint -HostName $fqdn -Force
winrm enumerate winrm/config/listener                 # shows HTTP (5985) and HTTPS (5986)
winrm get winrm/config/service/auth                   # Negotiate must be true (NTLM)
```

When the certificate is renewed, point the listener at the new thumbprint
(`Set-Item WSMan:\localhost\Listener\<listener>\CertificateThumbprint`),
or recreate it.

### 4. Firewall

```powershell
New-NetFirewallRule -DisplayName 'WinRM HTTPS (Patchwright)' -Direction Inbound -Protocol TCP `
  -LocalPort 5986 -RemoteAddress 10.0.5.0/24 -Action Allow -Profile Domain,Private
```

`10.0.5.0/24` = your Patchwright workers. Leave the default 5985 rule as
it is if Server Manager or other tools use it.

### 5. Test, then add to Patchwright

From another Windows machine:

```powershell
Test-WSMan -ComputerName srv01.corp.example.com -UseSSL -Authentication Negotiate -Credential (Get-Credential)
Invoke-Command -ComputerName srv01.corp.example.com -UseSSL -Credential (Get-Credential) { whoami /groups | findstr S-1-5-32-544 }
```

In Patchwright create a credential: a **Local Windows account** (`pwremote`, NTLM),
or a **Directory account** (`svc-patchwright@corp.example.com`, signing in with
Kerberos or NTLM, see [Kerberos](../deployment/kerberos.md)),
and the server:

```sh
pw -X POST $PW/api/v1/servers -d '{"name": "srv01", "address": "srv01.corp.example.com", "port": 5986,
  "transports": ["winrm"], "winrm_https": true, "credential_id": 4}'
```

Packages and other files travel over the same WinRM connection; no file share
or extra port is needed. Patchwright sends a file as one stream to a single
PowerShell command, which checks the SHA-256 and only then replaces the target,
so an interrupted copy leaves the old file as it was.

`winrm_https` defaults to `true` when omitted. Set it to `false` only for
a lab listener on plain HTTP (5985).
Active Directory import sets the transports for you
([Importing servers](../importing-servers.md#active-directory)).

### At scale with Group Policy

*Computer Configuration > Policies > Administrative Templates > Windows
Components > Windows Remote Management > WinRM Service*: enable *Allow
remote server management through WinRM*; open 5986 with a firewall
policy; deploy certificates by autoenrollment; and run the listener
command from a startup script, since GPO alone only creates HTTP
listeners. [WinRM over HTTPS: setup and check tool](winrm-https.md) has
the complete GPO, a certificate template, and the script to run from it.

### Check it with the WinRM HTTPS tool

Steps 2 to 4 above can be checked, and the local parts done, from the
server page in Patchwright (**WinRM HTTPS** tab) or with the downloadable
`winrm-https.ps1`. It shows which settings Group Policy owns, tests the
listener from Patchwright itself, and switches the server to HTTPS once a
real login works. See [winrm-https.md](winrm-https.md).

## Agentless alternative: OpenSSH Server

Server 2019 and later include OpenSSH Server (installed but not enabled
on 2025). Patchwright always sends PowerShell as
`powershell -NoProfile -EncodedCommand ...`, so the default `cmd.exe`
shell is fine. Patchwright can also install and enable OpenSSH Server (and
WinRM) for you, and make it trust Patchwright's SSH certificate authority:
see [windows-remote-access.md](windows-remote-access.md). By hand:

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0     # not needed on 2025
Set-Service sshd -StartupType Automatic; Start-Service sshd
Get-NetFirewallRule -Name OpenSSH-Server-In-TCP                  # created by the install
```

For **key** authentication of an administrator, the key goes in
`C:\ProgramData\ssh\administrators_authorized_keys` (not the user's
profile), with a strict ACL or sshd ignores it:

```powershell
Add-Content C:\ProgramData\ssh\administrators_authorized_keys 'ssh-ed25519 AAAA... patchwright'
icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F'
```

Then use a credential whose **SSH signs in with** is a private key or a
Patchwright certificate, with transports `["ssh"]`. A credential that signs in
with its password also works over SSH, so a
server can list `["ssh", "winrm"]` with one credential. The same
administrator rules as above apply. SSH host keys are pinned on first use
like on Linux.

## Agentless alternative: RPC over SMB (TCP 445)

Use this where WinRM is switched off or its ports are blocked. It needs
only **TCP 445**, the port Windows file sharing and remote administration
(`sc.exe \\server`, Computer Management, PsExec) already use, which is
open on most domain servers. Transport name: `rpc`.

How it works, briefly (details in `internal/transport/winrpc`):

1. Patchwright logs on over **SMB 3** with NTLM or Kerberos. Signing and
   AES encryption are **required**; a server that only offers SMB 1/2 or
   refuses encryption is rejected.
2. It copies the PowerShell script to `C:\Windows\Temp` through the
   `ADMIN$` share.
3. Through the `\pipe\svcctl` named pipe (MS-RPC to the Service Control
   Manager, same port) it registers a temporary, manual-start service
   `PatchwrightRPC-<random>` whose command line runs the script, and starts
   it. The command runs as **LocalSystem**.
4. Output and the exit code come back as files over `ADMIN$`. The files
   are deleted after each command and the service when the job's
   connection closes.

**Account:** the same as for WinRM (local Administrators member; local
accounts need `LocalAccountTokenFilterPolicy`, above). Use a
local Windows account (NTLM) or directory account credential: one credential
works for WinRM, RPC and SSH password logon, so a server can list
`["winrm", "rpc"]` and fall back to RPC where WinRM is not available.
Kerberos uses the SPN `cifs/<fqdn>`, which every domain computer has
(no `setspn`), and needs the server's FQDN as its address.

**Requirements on the server** (all defaults on Windows Server):

- *Server* service (LanmanServer) running.
- Administrative shares present (`ADMIN$`, and `C$` for files the
  drivers copy to `C:\ProgramData\Patchwright`): not turned off with
  `AutoShareServer = 0`.
- Firewall allows inbound TCP 445 from the Patchwright workers. Check and,
  if needed, enable the built-in rules, ideally scoped to the workers:

  ```powershell
  Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' | Where-Object { $_.DisplayName -like '*SMB-In*' } |
    Format-Table DisplayName, Enabled, Profile
  New-NetFirewallRule -DisplayName 'SMB from Patchwright' -Direction Inbound -Protocol TCP `
    -LocalPort 445 -RemoteAddress 10.0.5.0/24 -Action Allow -Profile Domain,Private
  ```

- Nothing to configure for encryption: every SMB 3 server (2012 and
  later) supports it, and Patchwright requests it for its own session
  only. SMB 1 is not needed and should stay off.

No TCP 135 or dynamic RPC ports are used: the RPC runs inside SMB.

**Test from a Windows machine** with the same account:

```powershell
Test-NetConnection srv01 -Port 445
sc.exe \\srv01 query LanmanServer      # needs the same rights Patchwright uses
dir \\srv01\ADMIN$\Temp
```

Then add the server with `"transports": ["rpc"]` (or `["winrm", "rpc"]`)
and leave `port` at 0 (445).

**Things to know:**

- **Endpoint protection may alert.** Creating a service over the network
  that runs `cmd.exe` is also what attackers' PsExec-style tools do, so
  Microsoft Defender for Endpoint and other EDR products may flag it.
  Allow it by the service-name prefix `PatchwrightRPC-`, the script path
  `C:\Windows\Temp\patchwright-rpc-*.ps1` and the source IP of the
  Patchwright workers, rather than turning detection off.
- **Event log noise.** Each job adds a *service installed* event (System
  7045) and, per command, *service did not respond* errors (7000/7009):
  `cmd.exe` is not a real service, so the Service Control Manager reports
  it as failed even though the command runs. This is expected.
- **Leftover services.** If Patchwright stops in the middle of a job the
  temporary service stays registered (manual start, inert). Remove
  leftovers with:

  ```powershell
  Get-CimInstance Win32_Service -Filter "Name LIKE 'PatchwrightRPC-%'" | ForEach-Object { sc.exe delete $_.Name }
  Remove-Item C:\Windows\Temp\patchwright-rpc-* -ErrorAction SilentlyContinue
  ```

- Commands run as **LocalSystem**, not as the logon account. The Windows
  driver already runs installs as a SYSTEM scheduled task, so behavior is
  the same; it matters only for your own scripts (no user profile, no
  network credentials).

## Agent deployment

Requires **Server 2016 or later**, 64-bit. On older versions, Patchwright
stops the deployment with an error and installs nothing. Manage those
servers without an agent.

### Central: Deploy agent

With WinRM (or SSH, or RPC) already working, use the server's **Deploy agent**
action or:

```sh
pw -X POST $PW/api/v1/servers/<id>/deploy-agent -d '{}'
pw -X POST $PW/api/v1/servers/<id>/deploy-agent -d '{"gmsa": "CORP\\pwagent$"}'    # run as a gMSA
pw -X POST $PW/api/v1/servers/<id>/deploy-agent -d '{"gmsa_id": 1}'                 # a gMSA Patchwright manages (docs/gmsa.md)
pw -X POST $PW/api/v1/servers/<id>/deploy-agent -d '{"run_as": "system"}'          # LocalSystem
```

The job downloads `patchwright-agent.exe` on the server, checks its
SHA-256, enrolls with a 30-minute single-use token (redacted in the job
log), waits for the agent to connect and sets the transports to
`["agent", "winrm"]`.

### Manual install

Get a token (**Administration > Agents > Get install command**, or `POST /api/v1/agents/enrollment-tokens`
`{"server_id": <id>}`), then in an **elevated** PowerShell:

![The Install the agent by hand dialog](../images/agent-install-command.png)

```powershell
$f = Join-Path $env:TEMP 'patchwright-agent.exe'
Invoke-WebRequest -UseBasicParsing -Uri 'https://patchwright.example.com/agent/v1/download/windows/amd64' -OutFile $f
$env:PATCHWRIGHT_ENROLL_TOKEN = 'pwe_...'
& $f install --server 'patchwright.example.com:8443' --ca-fingerprint 'SHA256:...'
Remove-Item Env:\PATCHWRIGHT_ENROLL_TOKEN; Remove-Item $f
```

(`GET /api/v1/agents/install-command?os=windows` returns this with your
values filled in.) The token is passed in an environment variable so it is
not visible in the process list. On 2016, if the download fails with a
TLS error, first run
`[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`.

Flags: `--run-as service|system`, `--gmsa DOMAIN\name$`, `--force`,
`--no-service`, `--config-dir`.

### Service account and elevation

| Item | Value |
|---|---|
| Account | local user `patchwright-svc`, 48-character random password nobody sees (stored by the Service Control Manager), never expires |
| Group | local **Administrators** (found by SID, so localized names work) |
| Rights | *Log on as a service*; **denied** local, RDP and network logon, so the account cannot be used for anything but the service |
| Service | `PatchwrightAgent`, automatic (delayed start), restarts on failure |
| Binary | `C:\Program Files\Patchwright\patchwright-agent.exe` |
| Identity, `install.json`, `agent.log` | `C:\ProgramData\Patchwright\agent\` (SYSTEM, Administrators and the service account only) |

A service gets a full admin token (UAC filtering applies only to
interactive logons). What the dedicated account buys over LocalSystem is
accountability (event logs say `patchwright-svc`) and containment (it is
not the computer account, so it cannot act as the machine in Active
Directory). See [agent.md](../agent.md#windows).

- `--run-as=system`: run as LocalSystem, no account created.
- **Domain controllers** have no local accounts: a "local" user created
  there would be a domain account replicated to every DC. Install
  therefore **falls back to LocalSystem with a warning** on DCs.
- **gMSA**: for a dedicated identity on DCs or across a fleet, create a
  group managed service account and install with `--gmsa 'CORP\pwagent$'`.
  AD rotates its password; Patchwright stores none. Install adds it to the
  local Administrators group (on a DC: the domain's built-in
  Administrators, consider that carefully). Steps: [agent.md](../agent.md#domain-controllers-and-gmsa).
  Or let Patchwright provision the gMSA and manage which hosts may use it:
  [gmsa.md](../gmsa.md), then deploy with `{"gmsa_id": 1}`.

### Check it

```powershell
Get-Service PatchwrightAgent
(Get-CimInstance Win32_Service -Filter "Name='PatchwrightAgent'").StartName     # .\patchwright-svc
Get-Content C:\ProgramData\Patchwright\agent\agent.log -Tail 20
```

## Day-to-day management

| Step | How |
|---|---|
| Detect | `Win32_OperatingSystem` (edition, Server/Core, domain controller) |
| Inventory | registry *Uninstall* keys + `Get-HotFix`; also records the device's update configuration (WSUS URL, default service, Microsoft Update registered, internet-locations policy) |
| Available updates | Windows Update Agent search (`IsInstalled=0`), with KB, classification and MSRC severity |
| Install | a one-shot **scheduled task running as SYSTEM** (see below) |
| Reboot needed? | registry: Component Based Servicing / Windows Update `RebootPending`/`RebootRequired` keys, pending file rename operations |
| Reboot | `shutdown.exe /r /t 10 /c Patchwright` |

**Why a scheduled task.** The Windows Update Agent refuses to download or
install from a remote logon session (WinRM and SSH both count) and
returns `0x80070005` (access denied); searching works. Patchwright
therefore creates `C:\ProgramData\Patchwright\install-<id>` (locked to
SYSTEM and Administrators), copies a worker script there, registers a task
`Patchwright-Install-<id>` that runs it as SYSTEM, and polls its
`progress.log` until `result.json` appears. The task is deleted afterwards
and the folder too when the run succeeded. Cancelling a job does not stop
a running install: interrupting Windows servicing is worse than letting
it finish.

**Security only** installs updates classified *Security Updates* (with
MSRC severity Critical/Important/Moderate/Low). Monthly cumulative updates
are security updates.

**WSUS, Microsoft Update, Windows Update for Business.** By default
Patchwright uses whatever source the server is configured for, and never
changes that policy. With WSUS, only **approved** updates are offered:
approve first, then install. The server page shows the detected
configuration (WSUS server, default service). To bypass WSUS for
Patchwright's scans and installs, set the server or one of its groups to
**Microsoft Update** or **Windows Update**; to install one specific KB
by hand (air-gapped servers, fixes WSUS has not approved yet), import it
from the Microsoft Update Catalog as an artifact. Both are described in
[Windows update source](../windows-update-source.md).

**Feature upgrades** (in-place OS upgrades) are out of scope.

## Removing the agent

See [which removal to use](README.md#which-removal-should-i-use).

### Central

```sh
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "graceful"}'                    # uninstall + revoke
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "graceful", "purge": true}'     # also identity and log
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "graceful", "keep_account": true}'
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "force"}'                       # don't touch the host
pw -X POST $PW/api/v1/agents/<agent-id>/revoke                                              # emergency: revoke only
pw -X POST $PW/api/v1/agents/cleanup-stale -d '{"older_than_days": 30, "dry_run": true}'
```

Graceful removal through the tunnel: the agent answers, then copies its
exe to `%SystemRoot%\Temp` and runs the copy detached (Windows cannot
delete a running exe). The copy stops the service, removes everything and
deletes itself. If the agent is offline, the server runs
`cleanup-windows.ps1` over WinRM/SSH instead. Either way the agent is then
revoked, marked `removed`, and `agent` is taken out of the server's
transports.

### On the server

From an **elevated** PowerShell:

```powershell
$u = 'C:\Program Files\Patchwright\patchwright-agent.exe'
& $u uninstall                 # or: uninstall --purge / uninstall --keep-account
```

Windows cannot delete a running exe, so the binary moves itself to
`%SystemRoot%\Temp` and is deleted a few seconds after it exits. `--purge` also
deletes the agent's identity, `install.json` and log.

`uninstall` follows `install.json`: it removes the service, the account's
rights and Administrators membership, the account (only if install
created it; a gMSA is never deleted) and the binary. Without a readable
`install.json` it keeps the account and tells you to run
`& $u cleanup [--purge] [--keep-account]`, which removes everything at the
default names, **including a local `patchwright-svc` account if one
exists** (add `--keep-account` if that name is used for something else).
The standalone script below is more careful: it deletes the account only
if `install.json` or the account's description shows install created it.

Then remove (`force`) or revoke the agent centrally: removing on the host
does not tell Patchwright.

### Broken install without the binary

Use `scripts/agent-cleanup/cleanup-windows.ps1` from the repository (the
same script the server runs; PowerShell 4.0+). Copy it from the release
you run, read it, then from an elevated prompt:

```powershell
powershell -ExecutionPolicy Bypass -File .\cleanup-windows.ps1 [-Purge] [-KeepAccount]
```

### Verify the cleanup

```powershell
Get-Service PatchwrightAgent -ErrorAction SilentlyContinue        # nothing
Get-Process patchwright-agent -ErrorAction SilentlyContinue       # nothing
Get-LocalUser patchwright-svc -ErrorAction SilentlyContinue       # nothing (2016+; 2012 R2: net user patchwright-svc)
Get-LocalGroupMember -SID S-1-5-32-544 | Where-Object Name -like '*patchwright*'    # nothing
Test-Path 'C:\Program Files\Patchwright'                         # False
Test-Path 'C:\ProgramData\Patchwright\agent'                     # False only with -Purge / --purge
```

`C:\ProgramData\Patchwright\install-*` folders, if any, belong to
agentless installs that failed; they are safe to delete. In Patchwright,
the agent's status is `removed` and the server's transports no longer
include `agent`.

### Removing agentless access

```powershell
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | Remove-Item -Recurse   # if only Patchwright used it
Remove-NetFirewallRule -DisplayName 'WinRM HTTPS (Patchwright)'
Remove-LocalUser pwremote                       # or remove the domain account from local Administrators (GPO)
```

For OpenSSH, delete the Patchwright line from
`C:\ProgramData\ssh\administrators_authorized_keys`. For RPC, remove the
`SMB from Patchwright` firewall rule if you added one (leave the built-in
File and Printer Sharing rules to whoever else uses them) and any
leftover `PatchwrightRPC-*` services (command above).

## Gotchas

- **2012 R2 is EOL.** Patchwright is developed and tested against supported
  versions; on 2012 R2 it might work, with no guarantee. The server page and
  every scan log say so. **Deploy agent** installs the agent there too, with a
  warning: the agent's Go version does not support Windows before Server 2016.
- **2012 R2 and other hosts with .NET Framework 4.5.x: TLS.** PowerShell on
  these hosts fails every second HTTPS connection to Patchwright with "Could
  not create SSL/TLS secure channel" (resumed TLS sessions fail there). This
  affects what the host itself sends to Patchwright, such as the reboot
  callback and pasted install commands; retries hide it, but each failed try
  costs time. Import
  [`scripts/windows-2012r2/patchwright-tls-2012r2.reg`](../../scripts/windows-2012r2/patchwright-tls-2012r2.reg)
  as an administrator (`reg import patchwright-tls-2012r2.reg`) and restart the
  server. It turns off TLS session reuse for the host's outgoing connections.
  Your own scripts on such hosts must also ask for TLS 1.2 first:
  `[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`.
- **Domain controllers**: patch them one at a time. Use reboot
  dependencies or a deployment's `max_parallel: 1` so not all DCs reboot
  together. The agent runs as LocalSystem there unless you use a gMSA.
- **Failover clusters**: do not combine Patchwright installs with
  Cluster-Aware Updating on the same nodes. Use reboot dependencies to
  drain nodes in order.
- **Large cumulative updates** can take 30+ minutes on old hardware;
  the job keeps polling. Do not cancel and retry.
- **Pending reboot from earlier installs** blocks new installs
  (`0x80070bc2`). Reboot first.
- **Application control / EDR** may block the SYSTEM task's PowerShell.
  Allow `C:\ProgramData\Patchwright\install-*\worker.ps1`.
- **NTLM restricted** by policy breaks WinRM and RPC auth with
  a local-account or NTLM credential; use a directory account that signs in with Kerberos
  ([Kerberos](../deployment/kerberos.md)), OpenSSH with keys, or the agent
  there.
- **WinRM off or blocked?** Add `rpc` after `winrm` in the server's
  transports (see "RPC over SMB" above) instead of opening 5986.
- **Server Core** has no Windows Update UI; use `sconfig` to check the
  update source works locally.
