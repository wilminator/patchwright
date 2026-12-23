# Managing clients: concepts shared by every OS guide

Each OS has its own guide with exact commands:

| Linux | Windows |
|---|---|
| [Ubuntu](ubuntu.md) | [Windows Server](windows-server.md) |
| [Debian](debian.md) | [Windows 10 / 11](windows-client.md) |
| [RHEL, Rocky, Alma, Oracle Linux, CentOS](rhel.md) | [WinRM over HTTPS: setup and check tool](winrm-https.md) |
| [Fedora](fedora.md) | [Windows remote access: install WinRM or OpenSSH](windows-remote-access.md) |
| [Amazon Linux](amazon-linux.md) | |
| [SLES and openSUSE](suse.md) | |

This page explains the choices those guides refer to.

## Agentless or agent?

Patchwright can reach a machine four ways. A server has an ordered list
of **transports**, and the first that works is used.

| | SSH (agentless) | WinRM (agentless) | RPC over SMB (agentless) | Agent |
|---|---|---|---|---|
| Transport name | `ssh` | `winrm` | `rpc` | `agent` |
| Targets | Linux; Windows with OpenSSH Server | Windows | Windows (SMB 3: Server 2012 / Windows 8 and later) | Linux (amd64, arm64), Windows (amd64, Server 2016 / Windows 10 and later) |
| Direction | Patchwright worker → machine, TCP 22 | worker → machine, TCP 5986 | worker → machine, TCP 445 | **machine → Patchwright** gateway, TCP 8443 |
| Inbound port on the machine | yes | yes | yes (usually already open on servers) | **none** |
| Credential stored in Patchwright | SSH key or password | Windows password | Windows password (same credential as WinRM) | none (a client certificate on the machine) |
| Install anything on the machine | no | no | no (a temporary service per job) | one binary + service |
| Good for | most Linux servers on a reachable network | domain-joined Windows servers | Windows servers where WinRM is off or blocked | machines behind NAT/firewalls, DMZs, laptops, sites where storing admin credentials centrally is unwelcome |

A common pattern: start agentless, then use **Deploy agent**, which
installs the agent over the working SSH/WinRM/RPC connection and sets the
transports to `["agent", "ssh"]` (or `["agent", "winrm"]`), so the old
path remains as a fallback when the agent is down. For Windows,
`["winrm", "rpc"]` uses WinRM where it is enabled and RPC where it is not,
with one credential.

The agent has no patching logic. It is a secure remote shell and file
copy; the same driver scripts run whichever transport is used, so
results are identical.

## Using the API from a shell

Everything in the UI is available through the REST API
([api.md](../api.md)). The guides use this helper:

```sh
PW=https://patchwright.example.com
read -rsp 'Password: ' PWPASS; echo
curl -fsS -c ~/.pw-cookie -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$PWPASS\"}" $PW/api/v1/auth/login >/dev/null
unset PWPASS
pw() { curl -fsS -b ~/.pw-cookie -H 'X-Requested-With: patchwright' -H 'Content-Type: application/json' "$@"; }

pw $PW/api/v1/servers | jq '.items[] | {id, name, address}'
```

The `X-Requested-With: patchwright` header is required on every request
that changes something. It is a CSRF defence: a malicious web page can
make your browser send the cookie, but cannot add that header.

## Adding a machine (any OS)

1. Create a **credential** (global admin): **Administration > Credentials** or

   ```sh
   pw -X POST $PW/api/v1/credentials -d '{
     "name": "linux-pwremote", "account_type": "linux_local", "ssh_auth": "key",
     "username": "pwremote", "sudo": true,
     "secret": {"private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n...", "passphrase": ""}}'
   ```

   Account types: `linux_local`, `windows_local` and `directory` (domain
   accounts, [Kerberos](../deployment/kerberos.md)). `ssh_auth` is `password`,
   `key` or `cert` (no secret; [SSH certificates](../ssh-certificates.md)).
   Windows and directory accounts also serve the `rpc`
   transport. Secrets are
   encrypted on arrival and can never be read back.
2. Create the **server**:

   ```sh
   pw -X POST $PW/api/v1/servers -d '{"name": "web01", "address": "10.0.0.11", "port": 22,
     "transports": ["ssh"], "credential_id": 3, "tags": ["web"]}'
   ```

   For WinRM always send `"winrm_https": true`: **if omitted the API
   stores `false`**, meaning plain HTTP on 5985.
   Many machines at once: [Importing servers](../importing-servers.md).
3. **Scan**: `pw -X POST $PW/api/v1/servers/<id>/scan`. The first scan
   detects the OS and, for SSH, pins the host key.

## Daily operations (any OS)

| Task | UI | API |
|---|---|---|
| Scan (inventory + available updates + reboot needed) | Server > Scan | `POST /servers/{id}/scan`, or `POST /servers/scan` `{"server_ids": [...]}` |
| Install all updates | Server > Install | `POST /servers/{id}/install` (empty body) |
| Install security updates only | Install > Security only | `POST /servers/{id}/install` `{"security_only": true}` |
| Install named packages | Install > choose | `POST /servers/{id}/install` `{"packages": ["openssl"]}` |
| Reboot | Server > Reboot | `POST /servers/{id}/reboot` |
| Patch many servers on a schedule, with reboot ordering and validation | Deployments | [deployments.md](../deployments.md) |

A reboot job normally polls until the server answers. For agentless servers
that restart slowly, an opt-in [reboot callback](../reboot-callback.md)
lets the server report back itself; it is off by default.

Install and reboot are deliberately separate jobs: install during the
day, reboot in the maintenance window. "Security only" relies on the
vendor's security metadata; see each OS guide.

## Agent lifecycle at a glance

| Step | Central (UI / API) | On the machine |
|---|---|---|
| Install | **Deploy agent**: `POST /servers/{id}/deploy-agent` | token from `POST /agents/enrollment-tokens`, then the one-liner from `GET /agents/install-command?os=linux\|windows` |
| Check | **Agents** list: `status`, `connected`, `last_seen_at` | service status, agent log |
| Reinstall / move to the service account | **Deploy agent** again | `install --force` with a new token |
| Remove cleanly | `POST /agents/{id}/remove` `{"mode": "graceful"}` | `patchwright-agent uninstall` |
| Remove when the host is gone or untrusted | `POST /agents/{id}/remove` `{"mode": "force"}` or `POST /agents/{id}/revoke` | nothing |
| Remove a broken install | (graceful falls back to the cleanup script over SSH/WinRM) | `patchwright-agent cleanup`, or `scripts/agent-cleanup/cleanup-*.{sh,ps1}` |
| Forgotten agents | `POST /agents/cleanup-stale` `{"older_than_days": 30, "dry_run": true}` | |

The same actions are on **Administration > Agents**:

![The agent list with Remove and Revoke buttons](../images/agents.png)

### Which removal should I use?

- **Machine is healthy, agent online:** central graceful removal. One
  click; the agent uninstalls itself and the server revokes it.
- **Agent offline but SSH/WinRM works:** central graceful removal still
  works: the server runs the cleanup script over SSH/WinRM.
- **Machine decommissioned or compromised:** central `force` (or
  `revoke` first, immediately). Nothing touches the machine; the identity
  is dead the moment it is revoked.
- **No network path from Patchwright, or you are on the console anyway:**
  on-host `uninstall`, then also remove or revoke the agent centrally
  (uninstalling on the host does **not** tell the server).
- **Binary gone, `install.json` lost, half-installed:** `cleanup`, or the
  standalone script if the binary is missing.

**Remove...** on **Administration > Agents** asks how:

![The Remove agent dialog](../images/agent-remove.png)

All removal paths are idempotent: running one twice, or one after the
other, is harmless.

Options everywhere:

| Option | Default | Effect |
|---|---|---|
| purge (`"purge": true`, `--purge`, `-Purge`) | off | Also delete the identity (key, certificate), `install.json` and the agent log. Without it the config directory stays, which helps diagnosis and is harmless once the agent is revoked. |
| keep account (`"keep_account": true`, `--keep-account`, `-KeepAccount`) | off | Keep the service account but still remove its sudo rule / logon rights / admin membership, so it can no longer do anything privileged. |

Full details of what each step removes: [agent.md](../agent.md#removing-the-agent).

## Removing Patchwright from a machine completely

1. Remove the agent (above) with purge.
2. Remove the agentless account you created (each OS guide has the exact
   commands): the SSH user, its `authorized_keys`, its sudoers file, or the
   Windows account and WinRM listener if nothing else uses them.
3. Delete the server in Patchwright (`DELETE /servers/{id}`). This also
   deletes its job and package history; export reports first if you
   need them.
