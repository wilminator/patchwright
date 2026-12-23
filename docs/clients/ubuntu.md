# Ubuntu

How to prepare Ubuntu machines for Patchwright, patch them, and remove the agent. Driver: `apt`.

## Supported versions

| Release | Status (Dec 2026) | Notes |
|---|---|---|
| 26.04 LTS, 24.04 LTS, 22.04 LTS | standard support | |
| 20.04 LTS, 18.04 LTS | **ESM only** (Ubuntu Pro) | without Pro, no more security updates |
| interim releases (e.g. 25.10) | 9 months each | work (same driver) but are not tested; prefer LTS on servers |

Full details, including security metadata per release: [supported-platforms.md](../supported-platforms.md).

## Prerequisites

- A supported release (above) with systemd.
- Network: TCP 22 from the Patchwright workers (agentless), or outbound
  TCP 8443 to the gateway and HTTPS to the Patchwright URL (agent).
- Working package sources: the machine must be able to install updates
  by itself (`sudo apt-get update && apt-get -s dist-upgrade`). Patchwright drives the package manager; it
  does not provide packages.
- Correct time (NTP): TLS and package signatures depend on it.
- `update-notifier-common` installed (default on Ubuntu Server). Its hook
  writes `/var/run/reboot-required`, which is how Patchwright learns that a
  reboot is pending and why.


## Agentless setup (SSH)

Patchwright connects as an ordinary user with an SSH key and elevates
with `sudo -n` for the commands that need root. You need:

- `sshd` reachable on TCP 22 from the Patchwright **workers**;
- a dedicated account (here `pwremote`) with a key, no password;
- a sudo rule that lets it run `/bin/sh` without a password.

### 1. Install what is needed

```sh
sudo apt-get update && sudo apt-get install -y openssh-server sudo curl
```

`curl` is only needed for the agent. `sshd` is enabled on install.

### 2. Create the account

```sh
sudo useradd --create-home --shell /bin/bash --comment "Patchwright remote management" pwremote
sudo usermod -p '*' pwremote
```

`-p '*'` sets a password hash nothing can match, so nobody can log in
with a password. (Unlike `passwd -l`, which writes `!`, it does not make
some `sshd` configurations refuse key logins too.) Do **not** name it
`patchwright`: that name is reserved for the agent's own service account.

### 3. Install the key

Make a key pair on your workstation (not on the target), then copy the
public half:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/patchwright_ed25519 -C patchwright -N ''
```

On the target:

```sh
sudo install -d -m 700 -o pwremote -g pwremote ~pwremote/.ssh
echo 'from="10.0.5.0/24",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA... patchwright' \
  | sudo tee ~pwremote/.ssh/authorized_keys >/dev/null
sudo chown pwremote:pwremote ~pwremote/.ssh/authorized_keys && sudo chmod 600 ~pwremote/.ssh/authorized_keys

```

Replace `10.0.5.0/24` with the addresses of your Patchwright workers.
The options limit what a stolen key can do: it only works from those
addresses and cannot open tunnels. Patchwright needs none of the
forwarding features and does not request a terminal.

### 4. Allow sudo

```sh
sudo tee /etc/sudoers.d/pwremote >/dev/null <<'EOF'
# Patchwright agentless management. Commands arrive as "sudo -n sh -c '<script>'".
Defaults:pwremote !requiretty
pwremote ALL=(root) NOPASSWD: /bin/sh, /usr/bin/sh
EOF
sudo chmod 440 /etc/sudoers.d/pwremote
sudo visudo -cf /etc/sudoers.d/pwremote
```

**Be honest with yourself about what this grants.** Patchwright sends each
privileged step as a shell script (`sudo -n sh -c '<script>'`), so the rule
must allow `sh`, and permission to run a shell as root *is* root. A
"minimal" list of package-manager commands would not work for agentless
SSH. What the setup above does limit is *who* can use it: only someone
holding the private key, connecting from the worker addresses. If you
need a narrower rule, use the agent with `--sudo-mode=restricted` instead
(see below).

`!requiretty` is needed because Patchwright does not allocate a terminal;
`-n` makes sudo fail immediately instead of waiting for a password.
`visudo -cf` checks the syntax: a broken file in `/etc/sudoers.d` can lock
**everyone** out of sudo, so never skip it.

Test from a machine that can reach the target:

```sh
ssh -i ~/.ssh/patchwright_ed25519 pwremote@HOST "sudo -n sh -c 'id -u'"     # prints 0
```

### 5. Firewall

With `ufw` active, allow SSH from the workers only:

```sh
sudo ufw allow from 10.0.5.0/24 to any port 22 proto tcp comment 'Patchwright workers'
```

The agent needs no inbound rule; `ufw` allows outbound traffic by default.

### 6. Add it to Patchwright

Create a credential for `pwremote` (account type **Local Linux account**, SSH signs in with **Private key**) with **sudo enabled**, then
the server with transports `["ssh"]`, and scan
([how](README.md#adding-a-machine-any-os)).

On first contact Patchwright pins the SSH host key. Compare the
fingerprint it shows on the server page with the one on the machine:

```sh
for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done
```

If the key changes later (reinstall, rebuild, regenerated keys), jobs stop
until an admin verifies and accepts the new key: see
[SSH host keys](../maintenance/ssh-host-keys.md).

## Agent deployment

The agent is an alternative (or addition) to SSH. It dials out to the
gateway on TCP 8443, so the machine needs no inbound port.

**Requirements:** systemd, amd64 or arm64, outbound TCP 8443 to
`PATCHWRIGHT_GATEWAY_PUBLIC_ADDR`, outbound HTTPS to
`PATCHWRIGHT_PUBLIC_URL` (to download the binary), `curl` or `wget`, and
`sha256sum`.

### Central: Deploy agent

If the machine already works agentless (SSH with sudo), this is the
easiest route: the server's **Deploy agent** action, or

```sh
pw -X POST $PW/api/v1/servers/<id>/deploy-agent -d '{}'
pw -X POST $PW/api/v1/servers/<id>/deploy-agent -d '{"sudo_mode": "restricted"}'   # narrower sudo
```

The `deploy_agent` job connects over SSH, downloads the binary on the
machine, checks its SHA-256, enrolls with a 30-minute single-use token
(shown as `[REDACTED]` in the job log), waits for the agent to connect,
then sets the server's transports to `["agent", "ssh"]`. SSH stays as a
fallback; remove it from the list (and the `pwremote` account from the
machine) if you want agent-only.

### Manual install

1. Get a token (admin): **Agents > Enrollment token**, or
   `pw -X POST $PW/api/v1/agents/enrollment-tokens -d '{"server_id": <id>, "ttl": "2h"}'`.
   Binding it to `server_id` links the new agent to that server
   automatically. The response includes ready-to-paste commands; the token
   is shown only once.
2. On the machine, as a user with sudo:

   ```sh
   A=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') && \
   curl -fsSL -o /tmp/patchwright-agent https://patchwright.example.com/agent/v1/download/linux/$A && \
   chmod 0755 /tmp/patchwright-agent && \
   printf '%s' 'pwe_...' | sudo /tmp/patchwright-agent install --token-file - \
       --server 'patchwright.example.com:8443' --ca-fingerprint 'SHA256:...' && \
   rm -f /tmp/patchwright-agent
   ```

   The token is piped in so that it does not appear in
   `ps` or in the log `sudo` keeps of its command lines.
   `--ca-fingerprint` pins your gateway's CA: the agent refuses a
   gateway that cannot prove it holds that CA.

   For a checksum-verified download, also fetch
   `.../linux/$A.sha256` and compare with `sha256sum`, preferably against
   a value you obtained over a trusted channel.

Install flags: `--sudo-mode full|restricted`, `--run-as service|root`,
`--force` (re-enroll over an existing install), `--no-service` (enroll
only), `--config-dir` (default `/etc/patchwright-agent`).

### Service account and elevation

`install` creates:

| Item | Value |
|---|---|
| Account | `patchwright`, system account, password locked, shell `/usr/sbin/nologin`, home `/var/lib/patchwright-agent` |
| Binary | `/usr/local/bin/patchwright-agent` |
| Identity and `install.json` | `/etc/patchwright-agent/` (0750, key 0600) |
| Service | `patchwright-agent.service` (systemd, `User=patchwright`, `Restart=always`) |
| Elevation | `/etc/sudoers.d/patchwright` (checked with `visudo` before it is put in place) |
| Restricted-mode shims | `/usr/local/lib/patchwright-agent/sudo-shims/` |

- `--sudo-mode=full` (default): `patchwright ALL=(root) NOPASSWD: ALL`.
  Needed for artifact deployments and validation scripts that do
  arbitrary things.
- `--sudo-mode=restricted`: only the package tools and reboot commands
  found on the host (`/usr/bin/apt-get`, `/usr/bin/dpkg`, `systemctl reboot`, `/usr/sbin/shutdown`). Patching, scanning and rebooting
  work; arbitrary deploy/validation scripts that need root do not.
  Central graceful removal then falls back to SSH (the agent cannot become
  root to uninstall itself).
- `--run-as=root`: no account, no sudo; the service runs as root (the old
  behaviour).

Why an account at all: every privileged action goes through sudo, which
logs it (`journalctl _COMM=sudo`), and logs say `patchwright` rather than
`root`. It is defence in depth, not a sandbox; see
[agent.md](../agent.md#why-a-dedicated-account-at-all).

### Check it

```sh
systemctl status patchwright-agent
journalctl -u patchwright-agent -n 50
sudo -l -U patchwright
```

In Patchwright the agent shows `connected: true` under **Administration > Agents**.

![The agent list](../images/agents.png)

## Day-to-day management

Scan, install (all, security only, or named packages) and reboot from the
server page, a deployment plan, or the API
([table](README.md#daily-operations-any-os)). What Patchwright runs on
this OS:

| Step | Command (run via sudo where noted) |
|---|---|
| Detect | `cat /etc/os-release` |
| Inventory | `dpkg-query -W` |
| Refresh package lists | `apt-get -q update` (sudo) |
| Available updates | `apt-get -s dist-upgrade` (simulation, no root, no lock) |
| Install all | `apt-get -y -q dist-upgrade` (sudo) |
| Install security only / named | `apt-get -y -q install --only-upgrade <packages>` (sudo); never installs new software except required dependencies |
| Reboot needed? | `/var/run/reboot-required` (+ `.pkgs` for reasons), else running kernel vs newest installed |
| Reboot | `systemctl reboot` (2 s delay, falls back to `shutdown -r now`) (sudo) |

Every apt call runs with `DEBIAN_FRONTEND=noninteractive` (no debconf
questions), `NEEDRESTART_MODE=a` (needrestart restarts affected services
automatically instead of asking), and
`-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold`:
when a package ships a new default config file and you changed yours,
**your file is kept** and the new one is saved as `*.dpkg-dist`. Review
those after big upgrades (`find /etc -name '*.dpkg-dist'`).

apt waits up to 30 minutes for the dpkg lock (`DPkg::Lock::Timeout=1800`),
so an `unattended-upgrades` run in progress delays a job rather than
failing it.

**Security only** uses the `-security` pockets (`jammy-security`,
`noble-security`, ...) and, with Ubuntu Pro, `*-infra-security` and
`*-apps-security`. Ubuntu publishes no severity, so severity filters do
not apply.

**Ubuntu Pro / ESM.** On 18.04 and 20.04 security fixes come only from ESM.
Attach the machine (`sudo pro attach <token>`, check with `pro status`);
Patchwright then sees ESM updates like any others. Free for up to 5
machines for personal use.

**unattended-upgrades** is on by default and installs security updates
daily by itself. Either keep it (Patchwright then mostly reports and
handles reboots and non-security updates), or disable it so changes only
happen in your windows: `sudo dpkg-reconfigure -plow unattended-upgrades`
(answer No). Running both is fine; they just take turns on the lock.

**Phased updates.** Ubuntu rolls some updates out gradually; apt holds
them back on a share of machines for a few days ("deferred due to
phasing"). They are not offered until the machine's phase arrives. That
is expected, not a Patchwright error.

**Livepatch** (Pro) patches the running kernel without a reboot, but
`/var/run/reboot-required` is still written after a kernel upgrade; plan
the reboot anyway.

## Removing the agent

See [which removal to use](README.md#which-removal-should-i-use).

### Central

```sh
# Graceful: the agent uninstalls itself; if it is offline the server runs
# the cleanup script over SSH. Then it is revoked and marked removed.
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "graceful"}'
# Also delete identity, install.json and logs on the machine:
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "graceful", "purge": true}'
# Keep the "patchwright" account (its sudo rule is still removed):
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "graceful", "keep_account": true}'
# Machine gone or compromised: do not touch it, only revoke and mark removed.
pw -X POST $PW/api/v1/agents/<agent-id>/remove -d '{"mode": "force"}'
# Emergency brake (admin): revoke immediately, nothing else.
pw -X POST $PW/api/v1/agents/<agent-id>/revoke
# Agents not seen for 30 days (admin); try a dry run first.
pw -X POST $PW/api/v1/agents/cleanup-stale -d '{"older_than_days": 30, "dry_run": true}'
```

Find the agent ID with `pw "$PW/api/v1/agents?server_id=<id>"`.

Whatever happens on the host, the server always revokes the agent's
identity, closes its tunnel and removes `agent` from the server's
transports. If cleaning up the host failed, the job fails and tells you
to clean up by hand (below); the agent is already untrusted.

### On the machine

```sh
sudo patchwright-agent uninstall                     # follow install.json
sudo patchwright-agent uninstall --purge             # also /etc/patchwright-agent
sudo patchwright-agent uninstall --keep-account      # keep the account, drop its sudo rule
```

`uninstall` stops and removes the service, the sudo rule and shims, the
account (only if install created it) and the binary. If `install.json`
is missing it still removes everything except the account and tells you
to run:

```sh
sudo patchwright-agent cleanup [--purge] [--keep-account]
```

`cleanup` ignores `install.json` and removes everything at the default
names; it deletes the `patchwright` account only if its home is
`/var/lib/patchwright-agent` (so a same-named account someone else made is
safe).

Removing on the machine does **not** tell Patchwright. Afterwards remove
(`"mode": "force"`) or revoke the agent centrally too.

### Broken install without the binary

Use the standalone script from the repository,
`scripts/agent-cleanup/cleanup-linux.sh` (POSIX sh; the server runs the
same text over SSH). Copy it from a checkout of the release you run, read
it (you are about to run it as root), then:

```sh
sudo sh cleanup-linux.sh [--purge] [--keep-account]
```

### Verify the cleanup

```sh
systemctl status patchwright-agent 2>&1 | head -1     # "Unit patchwright-agent.service could not be found."
pgrep -a patchwright-agent                            # no output
getent passwd patchwright; getent group patchwright   # no output (unless --keep-account)
ls -d /usr/local/bin/patchwright-agent /etc/sudoers.d/patchwright \
      /usr/local/lib/patchwright-agent /etc/systemd/system/patchwright-agent.service \
      /var/lib/patchwright-agent 2>&1                 # all "No such file or directory"
ls -d /etc/patchwright-agent                          # gone only with --purge
```

In Patchwright: the agent's `status` is `removed` (or `revoked`), and the
server's transports no longer include `agent`. Re-add `ssh` if it was the
agent's only transport.

### Removing agentless access

```sh
sudo rm -f /etc/sudoers.d/pwremote
sudo userdel --remove pwremote
```

Then delete the credential in Patchwright if nothing else uses it.

## Gotchas

- **EOL releases** still scan, but nothing new arrives unless ESM is
  attached. The [compliance report](../api.md#reports) shows them by OS.
- **needrestart** on 22.04+ restarts services after library upgrades
  (Patchwright sets `NEEDRESTART_MODE=a`). A service restart during an
  install job is expected; plan installs in a window if that matters.
- **Kernel packages pile up** in `/boot`. Run `sudo apt-get autoremove`
  periodically (Patchwright does not remove packages); a full `/boot`
  fails kernel upgrades.
- **Snaps** are not managed by Patchwright; `snapd` refreshes them
  itself.
- **Ubuntu Core** (all-snap) is not supported.
- `dist-upgrade` may install *new* dependency packages (e.g. a new
  `linux-image-*`); it never removes packages you did not ask about
  unless apt must to resolve a conflict, which shows in the job output.
