# patchwright-agent: install, service account and elevation

The agent is one static executable that dials out to the Patchwright gateway
and runs the scripts the server sends (docs/architecture.md §6). This page
covers how it installs itself as a service, the account it runs as, and how
that account gets the extra rights patching needs.

## Install and uninstall

Run as root (Linux) or from an elevated prompt (Windows):

```sh
patchwright-agent install --server pw.example.com:8443 \
    --token pwe_... --ca-fingerprint SHA256:...
```

`install`:

1. enrolls with the gateway and writes the identity (key, certificate, CA)
   to `/etc/patchwright-agent` or `C:\ProgramData\Patchwright\agent`;
2. copies itself to `/usr/local/bin/patchwright-agent` or
   `C:\Program Files\Patchwright\patchwright-agent.exe`;
3. creates the service account and gives it a way to elevate (below);
4. registers and starts the systemd unit / Windows service;
5. writes `install.json` in the config directory, which records what it did.

Options:

| Flag | Values | Meaning |
|---|---|---|
| `--run-as` | `service` (default) | dedicated account |
| | `root` (Linux) | the old behaviour: the service runs as root |
| | `system` (Windows) | the old behaviour: LocalSystem |
| `--sudo-mode` | `full` (default), `restricted` | Linux: what the account may run through sudo |
| `--gmsa` | `DOMAIN\name$` | Windows: run as a group managed service account |
| `--no-service` | | only enroll |
| `--force` | | re-enroll and reinstall over an existing install |

`patchwright-agent uninstall` stops and removes the service, the sudo rules
and shims (Linux), the logon rights (Windows), the service account **if
install created it**, and the binary. `--purge` also deletes the identity.
Uninstall reads `install.json` to know what to undo. An account that
already existed before the first install, or a gMSA, is never deleted.

When the server deploys the agent over SSH/WinRM (the `deploy_agent` job,
`internal/agent/deploy`), it runs the same `install` with the same defaults.
`deploy.Params` has `RunAs`, `SudoMode` and `GMSA` to override them.

## Why a dedicated account at all

The agent is a long-running network service holding a certificate that lets
it act for the machine. As root/SYSTEM, any bug in its TLS, multiplexing or
JSON handling would be an immediate full compromise. With its own account:

- what the agent process can do *by itself* is limited to that account;
- every privileged action goes through a named door (sudo on Linux, which
  logs every command to syslog/journald; the service's own token on Windows),
  so audit logs say "patchwright" instead of "root" or "SYSTEM";
- there is one obvious thing to disable, monitor or restrict further.

It is honest to add: patching *is* a root activity. Elevation is required,
and in the default mode a compromised agent can still reach root by asking
sudo for it. The gain is defence in depth and accountability, not a sandbox.

## Linux

### The account

`patchwright` is a system account created with `groupadd -r` + `useradd -r`
(or `addgroup -S` + `adduser -S` on BusyBox systems). It has:

- no password (locked with `usermod -L`, `!` in `/etc/shadow`), so nobody can
  log in as it or `su` to it;
- shell `/usr/sbin/nologin`;
- home `/var/lib/patchwright-agent` (0750), which is also its working
  directory.

The config directory becomes `patchwright:patchwright` 0750 and the private
key stays 0600: the agent must be able to rewrite its certificate when it
renews it.

### The systemd unit

`/etc/systemd/system/patchwright-agent.service` runs the agent with
`User=patchwright`, `Restart=always` and `KillMode=process` (a restart of the
agent does not kill a package upgrade it started).

Most systemd sandboxing is deliberately **off**, and the unit says why in
comments. The short version: every restriction in a unit also applies to the
root processes that sudo starts from it.

- `NoNewPrivileges=yes` disables setuid, which is exactly how sudo works.
- `ProtectSystem=` makes `/usr`, `/boot`, `/etc` read-only: no package
  could be installed.
- `ProtectHome`, `PrivateTmp`, `ProtectKernelModules/Tunables` and
  `RestrictSUIDSGID` all break real package scripts (modprobe/depmod,
  `sysctl --system`, setuid binaries such as `passwd`).

`LockPersonality` and `RestrictRealtime` are kept because no package manager
needs them.

### Elevation: sudo

Each command the server sends carries a `Sudo` flag (the same flag the SSH
transport uses). Without it, the command runs as `patchwright`. With it, the
agent runs `sudo -n -- /bin/sh -c <wrapper> sh <script>`:

- `-n` means "never prompt": if the rules are missing, the command fails at
  once instead of hanging.
- The script is passed as one argument, never pasted into a command line, so
  no quoting can go wrong.
- The small wrapper shell exists for cancellation: the unprivileged agent
  cannot signal root processes, so on cancel it sends SIGTERM to sudo, sudo
  relays it to the wrapper, and the wrapper (as root) terminates everything
  the script started. Otherwise a cancelled `apt-get` could keep the dpkg lock.

File uploads (`Put`) always run as `patchwright`, like an SSH upload by a
non-root user. The server stages files in `/tmp/patchwright` and installs
them with a `Sudo` command.

### `--sudo-mode=full` (default)

`/etc/sudoers.d/patchwright`:

```
Defaults:patchwright !requiretty
patchwright ALL=(root) NOPASSWD: ALL
```

**Why everything:** the agent runs scripts the server sends for patching,
for checking a deployment, and for deploying artifacts with arbitrary install
commands. A list of allowed commands would break those features. The risk
is limited because the account has no password and no shell, so only the
agent service (or root) can use it.

`!requiretty` is there because old RHEL/CentOS sudo defaults to refusing
callers without a terminal, and a service has none.

The file is written as `/etc/sudoers.d/.patchwright.tmp` (sudo ignores names
containing a dot), checked with `visudo -cf`, and only then renamed into
place. A broken sudoers file would lock **everyone** out of sudo, so it is
never written to its final name before it passes the check. It takes effect
only if `/etc/sudoers` includes `/etc/sudoers.d`, which is the default on
every supported distro.

### `--sudo-mode=restricted`

For sites that do not accept "NOPASSWD: ALL". The rule lists only the
package and reboot tools found on the host:

```
patchwright ALL=(root) NOPASSWD: /usr/bin/apt-get, /usr/bin/dpkg, /usr/bin/dnf,
    /usr/bin/yum, /usr/bin/rpm, /usr/bin/zypper, /usr/bin/needs-restarting,
    /usr/bin/systemctl reboot, /usr/sbin/shutdown
```

plus `env_keep` for `DEBIAN_FRONTEND NEEDRESTART_MODE LC_ALL`, which the
OS drivers export. Without them, apt would ask debconf questions.

Because `sudo /bin/sh` is not allowed, the agent handles `Sudo` commands
differently in this mode. It runs the script **as `patchwright`** with
`/usr/local/lib/patchwright-agent/sudo-shims` first on `PATH`. That directory
holds one root-owned wrapper per allowed tool. A wrapper asks
`sudo -n -l <tool> <args>` whether that exact call is allowed. If it is,
the wrapper runs it through sudo. If not, it runs the tool unprivileged (for
example, `systemctl is-active` needs no root). The driver scripts call
`apt-get`, `dnf`, ... by name, so they work unchanged.

**What stops working in restricted mode:**

- Artifact deployments whose install command is not one of the tools above.
  `dpkg -i`/`rpm -U`/`dnf install ./x.rpm` still work; `./setup.sh`, `tar -C /opt`
  or `cp` into system paths do not.
- Validation or deploy scripts that need root for anything else (reading
  root-only logs, restarting a particular service with `systemctl restart`,
  editing files in `/etc`).
- Anything that calls a tool by absolute path (`/usr/bin/apt-get`), which
  skips the shims. The built-in drivers don't do this.
- Reboots through anything except `shutdown` or `systemctl reboot`.

**What it does not protect against:** a package manager running as root can
be told to run arbitrary code (apt `-o ...::Pre-Invoke`, `dpkg -i` of any
package, rpm scriptlets). An attacker who controls the agent can still reach
root. Restricted mode limits mistakes and narrows what an ordinary
operation can touch. It is not a security boundary against a compromised
agent or server.

### `--run-as=root`

This is the previous behaviour, for environments that want it: no account
and no sudo rules (it removes any left over from an earlier install). The
unit has no `User=`, and `Sudo` is ignored because the agent already runs as
root.

## Windows

### The account

`patchwright-svc` is a local user created with `NetUserAdd`. The password
never appears on a command line. It has:

- a 48-character random password that nobody ever sees. The Service Control
  Manager stores it as an LSA secret. A reinstall sets a new one, because
  the old one cannot be read back. *Password never expires* and *user cannot
  change password* are set, so the service never stops because a password
  expired;
- membership in the local **Administrators** group, which is found by its SID
  (`S-1-5-32-544`) so localized group names don't matter;
- **SeServiceLogonRight** ("Log on as a service"). Without it the service
  fails to start with error 1069;
- **SeDenyInteractiveLogonRight**, **SeDenyRemoteInteractiveLogonRight**,
  **SeDenyNetworkLogonRight**. A deny right always wins over an allow, so
  even with the password nobody can use the account at the console, over
  RDP, or over SMB/WinRM.

**Why Administrators:** installing Windows updates, running installers and
controlling services all require admin, and no narrower built-in group
grants them. A service gets a **full, unfiltered** admin token. UAC only
splits tokens for interactive logons, so there is no prompt and no "Run as
administrator" step. The Windows driver still runs Windows Update through a
one-shot scheduled task as SYSTEM (architecture.md §4.1). Registering that
task is one of the things admin rights are needed for.

What the dedicated account buys over LocalSystem on Windows is accountability
and containment rather than less privilege. Event logs and process lists
show `patchwright-svc`. The account cannot log on any other way. Its
network identity is not the computer account, so it cannot use the
machine's Active Directory identity. Deleting the account shuts everything
off.

### The service and its files

The service `PatchwrightAgent` runs as `.\patchwright-svc`. It starts
automatically (delayed) and restarts after a failure (5 s, 5 s, 30 s; the
failure count resets daily). `C:\ProgramData\Patchwright\agent` gets a
protected ACL: full control for SYSTEM, Administrators and patchwright-svc,
and nothing inherited, so ordinary users can't read the private key.

### `--run-as=system`

The service runs as LocalSystem, as before. No account is created.

### Domain controllers and gMSA

A domain controller has no local account database: a "local" user created
there is a domain account that replicates to every DC. Install will not do
that silently. On a DC (`ProductType == 2`) it **falls back to LocalSystem
with a warning**.

To keep a dedicated identity on DCs, or across a fleet of domain members,
use a group managed service account:

```powershell
# once, in AD (Windows Server 2012+ functional level, a KDS root key):
New-ADServiceAccount pwagent -DNSHostName pwagent.corp.example `
    -PrincipalsAllowedToRetrieveManagedPassword "Patchwright Hosts"
# on each host (in the group above):
Install-ADServiceAccount pwagent
patchwright-agent install ... --gmsa 'CORP\pwagent$'
```

Active Directory rotates a gMSA's password automatically, and Windows fetches
it, so install stores no password. Install adds the gMSA to the local
Administrators group (on a DC, that is the domain's built-in Administrators
group: think about whether you want that) and grants the same logon rights.
Uninstall removes those rights and the group membership but leaves the gMSA
itself, which belongs to AD.

## Upgrading existing installs

Agents installed before this change have no `install.json` and keep running
as root/SYSTEM. `install --force` (or redeploying from the server) moves them
to the dedicated account. `run` without `install.json` decides at startup:
it elevates with sudo if not root and does nothing extra if root.
