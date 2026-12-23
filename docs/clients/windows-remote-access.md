# Windows remote access: install WinRM or OpenSSH from Patchwright

A new Windows server often has no way in yet: WinRM is off and OpenSSH is
not installed. This tool turns one of them on, from Patchwright, and can
make OpenSSH trust Patchwright's SSH certificate authority so that
Patchwright signs in with a short-lived certificate
([SSH certificates](../ssh-certificates.md)). Patchwright itself stays
agentless: nothing is left on the server except the services you choose.

It is one PowerShell script, `windows-remote-access.ps1`
(`internal/winaccess/winscripts/`), for Windows PowerShell 4.0 (Server
2012 R2) through 5.1, servers and client editions. You can use it three ways:

| Where | How | When |
|---|---|---|
| Patchwright UI | server page, **Remote access** tab | Patchwright can reach the server some way (WinRM, SSH, or only SMB on 445) |
| By hand | **Download script** on that tab, or `GET /api/v1/windows-remote-access/script`; run it elevated | Patchwright cannot reach the machine at all |
| At scale | GPO startup script or your deployment tool, running `-Mode Configure` | new machines should come up ready |

## How Patchwright reaches the server first

The tool runs on the server as SYSTEM through a one-shot scheduled task.
To get it there Patchwright tries the server's own transports in their
order (WinRM, SSH, RPC), and when none works it tries **RPC**: SMB on
**TCP 445** plus the Service Control Manager, with the server's stored
credential. RPC needs only a password credential for an administrator
(a Windows or directory account with its password stored), the Windows file-sharing firewall
rule and the usual remote-administration defaults. A host whose firewall
blocks 445 as well has to be set up by hand with the downloaded script.

## Set up from the UI

Open the server, then **Remote access**. To set up many servers at once, or with a one-time administrator login, use **Bootstrap access to servers** on [SSH certificates](../ssh-certificates.md#bootstrap-access-to-many-servers-from-patchwright).

![The Remote access tab after OpenSSH was installed and the CA trusted](../images/server-remote-access.png)

1. **Run check** shows what is in place without changing anything: the
   WinRM service, listener and firewall rule; the OpenSSH Server service,
   firewall rule and trusted CA keys.
2. Under **Set up** choose what you want:
   - **Install OpenSSH Server and start it** installs the Windows
     capability `OpenSSH.Server` (Windows Server 2019 and later, Windows
     10 1809 and later; it needs access to Windows Update or a WSUS that
     carries Features on Demand), starts `sshd` and sets it to start
     automatically. For Server 2016 and earlier give the Win32-OpenSSH MSI
     address and its SHA-256 under *Older Windows*: the server downloads it
     over https and installs it only when the checksum matches.
   - **Trust the Patchwright SSH certificate authority** writes the CA public
     keys to `C:\ProgramData\ssh\patchwright_ca.pub` (readable only by SYSTEM
     and Administrators) and adds a marked `TrustedUserCAKeys` block to
     `sshd_config`. The configuration is checked with `sshd -t` and put back
     if sshd rejects it. Run it again after a CA rotation to refresh the
     keys.
   - **Enable WinRM** starts the service and creates an HTTP listener on
     5985. Move to HTTPS afterwards with the [WinRM HTTPS tool](winrm-https.md).
   - **Open the Windows Firewall port** adds an inbound rule (optionally
     only from the addresses you list). Group Policy that blocks it is
     reported, not overridden.
   - **Make PowerShell the default OpenSSH shell** sets
     `HKLM:\SOFTWARE\OpenSSH\DefaultShell`.
3. **Preview** shows every change the tool would make and changes nothing.
   **Apply** makes them.
4. After Apply, Patchwright signs in over what was set up, with the server's
   credential. Only when that works does the tab offer **Use SSH for this
   server** or **Use WinRM for this server**, which add the transport to the
   server. A click can never cut Patchwright off.

For certificate sign-in the server's credential must have **SSH signs in
with** set to **Patchwright certificate**, and its login name is the account to sign in as (an administrator, for
example a service account in `Administrators`). Patchwright's certificates
list the account's name in every spelling Windows OpenSSH may compare
(`user`, `DOMAIN\user`, `user@domain`). Until the first certificate sign-in
works, keep the password credential on the server: the RPC and WinRM
transports still use it.

Removing the trust: choose nothing but run the script with `-RemoveCa`, or
call the API with `remove_ca`; the block and key file are removed and sshd
restarts.

## From the command line

```powershell
.\windows-remote-access.ps1                         # check
.\windows-remote-access.ps1 -Mode Configure -OpenSSH -OpenFirewall -WhatIf
.\windows-remote-access.ps1 -Mode Configure -OpenSSH -OpenFirewall -CaKeysFile .\ca.pub
.\windows-remote-access.ps1 -Mode Configure -WinRM -OpenFirewall -FirewallRemoteAddress 10.0.5.0/24
```

Fetch the CA keys for `-CaKeysFile` from `GET /api/v1/ssh-ca/trusted-keys`.
Add `-Json` for machine-readable output.

## API

| Endpoint | Role | What it does |
|---|---|---|
| `GET /api/v1/servers/{id}/remote-access` | operator on the server | check |
| `POST /api/v1/servers/{id}/remote-access/configure` | admin on the server | set up; `what_if: true` previews |
| `GET /api/v1/windows-remote-access/script` | any signed-in user | the script |

Configure body: `winrm`, `openssh`, `trust_ca`, `remove_ca`, `open_firewall`,
`firewall_remote_address[]`, `powershell_shell`, `msi_url`, `msi_sha256`,
`what_if`. Every real run is recorded in the audit log as
`server.remote_access.configure`.
