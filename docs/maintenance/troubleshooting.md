# Troubleshooting

Start with the **job output** (Jobs > the failed job): it contains the
exact error and the last lines the package manager printed. When a
server lists several transports, the error lists every attempt, e.g.
`connect web1: ssh: ...: connection refused` / `winrm: ...: 401`.

For anything the output does not explain, download the job's **error
bundle** (button on the job page): it adds the server's own event log and
version details. See [Error bundles](../error-bundles.md).

## SSH host key mismatch

```
ssh: host key fingerprint mismatch: pinned SHA256:AAAA..., server at 10.0.0.99 presented SHA256:BBBB...
```

**What it means.** The first time Patchwright connects to a server over
SSH it stores ("pins") the server's host key fingerprint (trust on first
use). Every later connection must present the same key. A different key
means you are talking to a different machine, or the same machine with
new keys. Patchwright stops right there and **does not fall back** to
other transports, because the server may be impersonated and the next
step would be sending it a password or running sudo on it.

**Legitimate causes:** the OS was reinstalled, the VM was rebuilt from an
image, SSH host keys were regenerated, or the IP address now belongs to a
different machine (a DHCP or cloud IP that was reused).

**Fix:**

1. Confirm the new key **out of band**, on the machine's console (not
   over the network you are doubting):
   ```sh
   for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done          # Linux
   ```
   ```powershell
   Get-ChildItem C:\ProgramData\ssh\ssh_host_*_key.pub | % { ssh-keygen -lf $_.FullName }   # Windows OpenSSH
   ```
   One of them must equal the "server presented" value.
2. If it matches and you expected the change, open the server page. The
   red **SSH host key changed** banner shows the pinned and presented
   fingerprints with the IP each came from. Click **Verify and trust new
   key…**. This pins exactly the key you checked and is audited.
3. Scan the server.

If the banner says **IP changed**, or you **cannot** explain the change,
do not accept it. Find out what answers on that address first. The full
process, planned rotations and the API are in
[SSH host keys](ssh-host-keys.md).

## WinRM authentication and connection failures

Patchwright uses NTLM over HTTPS (5986) unless the credential's **Windows signs in with**
is Kerberos ([Kerberos](#kerberos) below). Check in this order:

| Error | Likely cause | Fix |
|---|---|---|
| `connection refused` on **5985** | The server record has `winrm_https: false` (set explicitly; the default is `true`). | `PATCH /servers/{id}` `{"winrm_https": true}` (and create servers with it set) |
| timeout / `connection refused` on 5986 | No HTTPS listener, or firewall | On the machine: `winrm enumerate winrm/config/listener`; create one ([Windows Server guide](../clients/windows-server.md#agentless-winrm-over-https)); open TCP 5986 from the workers |
| `x509: certificate signed by unknown authority` | Listener certificate from an internal CA the container does not trust | Mount your CA certificate (PEM) into the containers, e.g. at `/etc/patchwright/ca/corp-ca.pem`, and set `SSL_CERT_DIR=/etc/patchwright/ca` (Go then trusts it in addition to the public roots). Lab only: `winrm_insecure: true` |
| `x509: certificate is valid for X, not Y` | Server address in Patchwright does not match the certificate's name | Use the name in the certificate as the address, or reissue the certificate with that name |
| `401` | Wrong user/password, account locked or expired, or NTLM restricted by policy | Test from another Windows host: `Test-WSMan -ComputerName host -UseSSL -Authentication Negotiate -Credential (Get-Credential)`. Check *Network security: Restrict NTLM* policies; where NTLM is blocked, use a [Kerberos credential](../deployment/kerberos.md). Username formats: `.\user` or `HOST\user` for local, `CORP\user` or `user@corp.example.com` for domain |
| `Access is denied` after authenticating | Account is not an administrator; or a **local** admin account other than the built-in Administrator, filtered by UAC remote restrictions | Use a domain account in local Administrators, or set `LocalAccountTokenFilterPolicy` ([details](../clients/windows-server.md#local-accounts-and-uac)) |
| `Class not registered` (WSManFault `2147746132`, `Shell cmd plugin`) | Windows has only just booted and cannot start a command yet | Patchwright tries 3 more times, 3 seconds apart, and says so in the job log. If it still fails, wait a minute and scan again. If it persists long after boot, run `Restart-Service WinRM` on the server or restart it |
| `MaxEnvelopeSize` / `quota` errors | Very large outputs | `winrm set winrm/config '@{MaxEnvelopeSizekb="8192"}'` |

### Kerberos

For credentials that sign in with Kerberos ([setup](../deployment/kerberos.md)).
Patchwright appends a `(hint: ...)` to these errors.

| Error contains | Cause | Fix |
|---|---|---|
| `Kerberos needs the server's hostname` | The server address is an IP | Use the FQDN |
| `KRB_AP_ERR_SKEW` | Docker host clock more than 5 minutes off | Sync the host with NTP (containers use the host clock) |
| `no KDCs defined` / `lookup _kerberos` | The container cannot find a domain controller in DNS | Give the container AD DNS servers (`dns:` in compose) or list `kdc =` in your own krb5.conf |
| `KDC_ERR_S_PRINCIPAL_UNKNOWN` | No SPN `HTTP/<address>` (WinRM) or `cifs/<address>` (RPC): the address is an alias, or not the name AD knows | Use the computer's real FQDN, or `setspn -S HTTP/<alias> <computer>` (`cifs/<alias>` for RPC) |
| `KDC_ERR_PREAUTH_FAILED` | Wrong password | Replace the credential's secret |
| `KDC_ERR_C_PRINCIPAL_UNKNOWN` / `KDC_ERR_WRONG_REALM` | User or domain wrong | User name must be `user@corp.example.com` (DNS domain) |
| `KDC_ERR_ETYPE_NOSUPP` | Account only has DES/RC4 keys, or none in common | Enable AES on the account (*This account supports Kerberos AES 256 bit encryption*) and reset its password |
| `401` after a ticket was issued | WinRM rejects Kerberos (e.g. `Kerberos = false` in its auth config) or the account is not allowed | `winrm get winrm/config/service/auth`; check local Administrators membership |

## RPC (SMB) failures

For servers with the `rpc` transport
([setup](../clients/windows-server.md#agentless-alternative-rpc-over-smb-tcp-445)).
Patchwright appends a `(hint: ...)` to these errors.

| Error contains | Cause | Fix |
|---|---|---|
| `connection refused` / `i/o timeout` on 445 | Server service stopped, or firewall | `Test-NetConnection <server> -Port 445`; allow TCP 445 from the workers |
| `The attempted logon is invalid` | Wrong user name or password | Fix the credential |
| `Access is denied` when opening ADMIN$, or `ERROR_ACCESS_DENIED` from `ROpenSCManagerW` | Not a local administrator; or a local account filtered by UAC remote restrictions | Domain account in local Administrators, or `LocalAccountTokenFilterPolicy = 1` ([details](../clients/windows-server.md#local-accounts-and-uac)) |
| `The specified share name cannot be found` | Administrative shares turned off (`AutoShareServer` / `AutoShareWks` = 0) | Turn them back on and restart the Server service |
| `smb3 required` | The server negotiated SMB 2.x or refused encryption | Use Windows Server 2012 / Windows 8 or later; do not disable SMB encryption |
| `the command did not start` | The service started but `cmd.exe`/`powershell.exe` never ran: application control or EDR blocked it | Allow the `PatchwrightRPC-*` service and `C:\Windows\Temp\patchwright-rpc-*.ps1` for the workers' IPs |
| `nca_op_rng_error` | The target is not Windows (e.g. Samba), which has no CreateService | Use SSH for non-Windows SMB servers |

## `sudo -n` failing (Linux)

Patchwright never types a password into sudo; it runs `sudo -n` ("never
prompt") so a missing rule fails immediately instead of hanging.

| Message | Cause | Fix |
|---|---|---|
| `sudo: a password is required` | No `NOPASSWD` rule matches. Agentless: Patchwright runs `sudo -n sh -c '<script>'`, so the rule must allow `/bin/sh` (see your OS guide). | Fix `/etc/sudoers.d/<file>`; check with `sudo -l -U <user>` |
| `Permission denied (publickey)` with an *SSH certificate* credential | The server does not trust the CA, the account name is not one of the certificate's principals, the clocks differ, or the source address setting excludes Patchwright | [SSH certificates](../ssh-certificates.md#troubleshooting) |
| `sudo: sorry, you must have a tty to run sudo` | `Defaults requiretty` (old RHEL/CentOS) | Add `Defaults:<user> !requiretty` |
| `<user> is not in the sudoers file` | Rule file not included, or wrong user name | `/etc/sudoers` must contain `@includedir /etc/sudoers.d` (or `#includedir`); file names containing `.` or ending in `~` are ignored by sudo |
| `Permission denied`, `are you root?`, `Could not open lock file` | Command ran **without** sudo: the credential's **Sudo** box is off | Edit the credential, enable `sudo` (or connect as root) |
| `sudo: command not found` | Minimal image without sudo | Install `sudo`, or connect as root (Patchwright skips sudo for root) |

Test exactly what Patchwright does, from a worker-equivalent host:

```sh
ssh -i key pwremote@host "sudo -n sh -c 'id -u'"      # must print 0
```

For the **agent**, the same rules live in `/etc/sudoers.d/patchwright`
(install writes and checks them). `sudo -l -U patchwright` shows them. In
`--sudo-mode=restricted`, scripts that need root for anything other than
the package and reboot tools fail by design ([agent.md](../agent.md#--sudo-moderestricted)).

## Windows Update: access denied (`0x80070005`, `E_ACCESSDENIED`)

The Windows Update Agent refuses to **download or install** from a remote
logon session (WinRM and SSH both count). Patchwright therefore installs
through a one-shot scheduled task that runs as SYSTEM, so this error
means the task route itself is blocked:

- The connecting account is not a **full** administrator (see "Access is
  denied" above): creating a SYSTEM task needs admin rights.
- The **Task Scheduler** service is disabled, or a policy blocks task
  creation.
- Application control (AppLocker, WDAC, EDR) blocks `powershell.exe`
  running `C:\ProgramData\Patchwright\install-<id>\worker.ps1`. Allow
  that path, or the scripts by hash.
- The ACL of `C:\ProgramData\Patchwright` was changed. Delete the folder;
  Patchwright recreates it.

Look at `C:\ProgramData\Patchwright\install-<id>\progress.log` (kept when a
run fails) for the last step reached.

Other common Windows Update codes:

| Code | Meaning |
|---|---|
| `0x8024401c`, `0x80244022` | WSUS server timed out / unavailable |
| `0x8024402c` | Proxy or DNS problem reaching the update source |
| `0x80240438`, `0x8024500c` | Policy blocks access to Windows Update (WSUS-only machine with WSUS unreachable) |
| `0x800f0922`, `0x800f081f` | Servicing stack / component store problem: run `DISM /Online /Cleanup-Image /RestoreHealth` |
| `0x80070bc2` | Reboot pending from an earlier install: reboot first |

## Agent not connecting

Work from the machine outward.

1. **Is it running?**
   Linux: `systemctl status patchwright-agent`, `journalctl -u patchwright-agent -n 50`.
   Windows: `Get-Service PatchwrightAgent`, `Get-Content C:\ProgramData\Patchwright\agent\agent.log -Tail 50`.
2. **Can it reach the gateway?**
   `nc -vz patchwright.example.com 8443` / `Test-NetConnection patchwright.example.com -Port 8443`.
   Fails: DNS, firewall (outbound 8443 from the machine, inbound on the
   gateway), or a proxy that only allows 80/443.
3. **TLS errors in the agent log:**
   - `gateway CA does not match --ca-fingerprint` / `certificate not signed by pinned CA`:
     something between agent and gateway terminates TLS (an
     SSL-inspecting firewall or a TLS load balancer). Exempt the gateway
     address from inspection and use TCP passthrough. Or the database was
     reset, creating a new CA: reinstall agents.
   - certificate name errors: `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR` changed
     after install, or agents use a different name. Agents must dial the
     name in that setting.
   - `certificate has expired`: the agent was offline more than 90 days.
     Reinstall it with a new token.
   - Clock errors (`not yet valid`): fix NTP on the machine.
4. **Is it revoked?** In **Agents**, `status` other than `active` means the
   gateway refuses it. Revocation is permanent: redeploy to get a new
   identity.
5. **Enrollment failures** at install:
   `gateway: ... (HTTP 401/403)` means the token is wrong, used or
   expired (tokens are single-use; deploy tokens live 30 minutes).
   `already enrolled ...; use --force` means an identity exists: add
   `--force`, or uninstall first.
6. **`deploy_agent` failed with `no agent enrolled within 5m0s`**: the
   install script ran but enrollment never reached the gateway. See the job
   output, then steps 2-3 from the machine. `enrolled but did not connect`
   means enrollment (HTTPS on 8443) worked but the long-lived tunnel did
   not; look for a proxy or idle-timeout on the path.

When the agent is down, jobs fall back to SSH/WinRM if they are still in
the server's transport list (`["agent", "ssh"]`).

## The Windows agent service stops and its log cannot be opened

`PatchwrightAgent` stops right after starting, and even an administrator gets
access denied on `C:\ProgramData\Patchwright\agent\agent.log`: the files in
that folder have lost their permissions. Give them the folder's permissions
again and start the service, from an elevated prompt:

```powershell
icacls C:\ProgramData\Patchwright\agent\* /reset /C
Start-Service PatchwrightAgent
```

When the agent stops for any other reason, the last `agent stopped` line in
`agent.log` says why.

## Other frequent problems

| Symptom | Cause | Fix |
|---|---|---|
| Jobs stay `queued` | No worker role running, or all busy | `docker compose logs`, check `--roles`, raise `PATCHWRIGHT_WORKERS` |
| `409 conflict` when starting a job | Another install/reboot/deploy job is queued or running for that server (one mutating job per server) | Wait or cancel it |
| `vault: decryption failed (wrong key or tampered data)` | Wrong master key (restored DB with another key, or `setup.sh --force`) | Put the right key back; if lost, re-enter credentials |
| `image-based (transactional / ostree) systems are not supported yet` | SLE Micro, MicroOS, Fedora CoreOS/Silverblue etc. | Not supported; see [supported-platforms.md](../supported-platforms.md#image-based-systems) |
| Security-only install changes nothing | The OS publishes no security metadata (CentOS 7, often CentOS Stream) | Install all updates instead |
| No updates on a server that should have some | It is locked to an older OS release | Look for the release notice on the **Updates** tab ([details](../using-patchwright.md#servers-held-on-an-older-release)) |
| `the Windows Update service is not working on this server` | The service is disabled, stopped or broken | Start or enable the Windows Update service (`wuauserv`), then scan again |
| `Windows Update could not retrieve updates` | The search itself failed: WSUS or Microsoft Update unreachable, or a damaged update store | Look up the result code in the error; check the [update source](../windows-update-source.md) |
| Updates "missing" on Windows 10/11 | Windows Update for Business deferrals, Intune, WSUS approvals | Patchwright installs what WUA offers; check policy |
| apt: `Could not get lock /var/lib/dpkg/lock-frontend` | unattended-upgrades or a user is running apt | Patchwright waits up to 30 min for the lock; retry later, or schedule unattended-upgrades away from your window |
| `re-scan after reboot: ...` | The server restarted, but five scans in a row failed | The error after the colon says why. Wait until the server has finished its updates, then click **Scan now** |
| `the agent needs Windows Server 2016, Windows 10 version 1607 or later` | **Deploy agent** on an older Windows version; nothing was installed | Manage the server without an agent, over WinRM or RPC |
| Scan OK, reboot job times out | Machine did not come back within the plan's health check timeout | Check the console; increase `health_check_timeout_sec` for slow hosts |
