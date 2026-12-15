# patchwright-agent: install, service account and elevation

The agent is one static executable that dials out to the Patchwright gateway
and runs the scripts the server sends (docs/architecture.md §6). This page
covers how it installs itself as a service, the account it runs as, and how
that account gets the extra rights patching needs.

## Install and uninstall

The agent runs on 64-bit Linux (amd64, arm64) and on 64-bit Windows (amd64):
Windows Server 2016, Windows 10 version 1607 or later. On older Windows,
**Deploy agent** installs it anyway and writes a warning in the job log: the
agent is built with a Go version that does not support those Windows
versions, so it might work, with no guarantee.

Run as root (Linux) or from an elevated prompt (Windows):

```sh
patchwright-agent install --server pw.example.com:8443 \
    --token pwe_... --ca-fingerprint SHA256:...
```

Repeat `--server` for fallback addresses (primary first), and add
`--proxy` when the host can only reach the gateway through an HTTP proxy;
see [Connecting to the gateway](#connecting-to-the-gateway).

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
| | `root` (Linux) | the service runs as root |
| | `system` (Windows) | the service runs as LocalSystem |
| `--sudo-mode` | `full` (default), `restricted` | Linux: what the account may run through sudo |
| `--gmsa` | `DOMAIN\name$` | Windows: run as a group managed service account |
| `--server` | `host:port` | gateway address; repeat (or comma-separate) for fallbacks, primary first |
| `--proxy` | `http://[user:pass@]host:port`, `env` | reach the gateway through an HTTP CONNECT proxy ([Proxies](#http-proxies)) |
| `--no-service` | | only enroll |
| `--force` | | re-enroll and reinstall over an existing install |

`patchwright-agent uninstall` stops and removes the service, the sudo rules
and shims (Linux), the logon rights (Windows), the service account **if
install created it**, and the binary. `--purge` also deletes the identity.
Uninstall reads `install.json` to know what to undo. An account that
already existed before the first install, or a gMSA, is never deleted.
See [Removing the agent](#removing-the-agent) for every removal path.

When the server deploys the agent over SSH/WinRM (the `deploy_agent` job,
`internal/agent/deploy`), it runs the same `install` with the same defaults.
`deploy.Params` has `RunAs`, `SudoMode` and `GMSA` to override them.

## Connecting to the gateway

### The connection model

The agent always connects **out** to the gateway; nothing connects in to
the managed host. Everything goes over one TLS 1.3 port (default 8443):

1. **Enrollment** (once, at install): an HTTPS request carrying the
   one-time token. The agent has no certificate yet, so it trusts the
   gateway only if the gateway's chain contains the CA whose fingerprint
   was given with `--ca-fingerprint`. It gets back its own client
   certificate (its identity, the CN is the agent ID) and the CA, and
   writes `agent.json`, `agent.key`, `agent.crt` and `ca.crt` to the config
   directory.
2. **The tunnel** (always): a TLS connection with that client certificate
   (mutual TLS) and the ALPN protocol `patchwright-tunnel/1`. The agent
   sends a Hello (hostname, OS, version, its address list) and then the
   gateway opens one multiplexed stream per command. If the connection
   drops, the agent reconnects with exponential backoff and jitter.
3. **Renewal**: certificates last 90 days by default and are renewed
   automatically through the same port well before they expire.

The agent checks the gateway against the pinned CA, **not** against the
host name. So the gateway can be reached by any name or IP (NAT, a new DNS
name, a load balancer that passes TCP through) without new certificates.

`agent.json` holds the connection settings:

```json
{
  "servers": ["pw.example.com:8443", "10.0.0.5:8443"],
  "server": "pw.example.com:8443",
  "last_good": "pw.example.com:8443",
  "proxy": "",
  "agent_id": "agt_...",
  "ca_fingerprint": "SHA256:..."
}
```

`server` is always the first entry of `servers`. It is still written so an
older agent binary (which only knows `server`) keeps working after a
downgrade; a file written by an older agent, with only `server`, is read
as a one-entry list. An entry can also be `srv:<domain>` instead of a
`host:port` (see [DNS discovery](#dns-discovery)); `last_good` is then
the resolved `host:port` that worked and `last_good_via` the `srv:` entry
it came from.

### Fallback addresses

With more than one address the agent tries them in order:

- the address that worked last (`last_good`) first, then the list order;
- each address has **its own** backoff: when one fails, it waits
  (1 s, 2 s, 4 s … up to 2 minutes, with jitter) before it is tried again,
  while the next address is tried at once. A dead fallback therefore never
  slows down reconnecting to a primary that just restarted, and a dead
  primary costs only one failed dial before the agent fails over;
- enrollment and certificate renewal fall back the same way, but only on
  connection errors: a refusal from a real gateway (bad token, revoked) is
  final.

Typical lists: a DNS name plus the gateway's IP (DNS outage), an internal
and an external address (laptops that roam), or two gateway replicas.

### DNS discovery

There are two ways to let DNS decide where agents connect.

**The simple one: a host name.** An address like `pw.example.com:8443` is
resolved again on **every** dial, so moving the gateway is a DNS change
(A/AAAA or CNAME) and nothing else: agents follow at their next
reconnect, as soon as DNS caches (the record's TTL) allow. Nothing in
`agent.json` has to change. This is enough for one gateway, or for
several behind one name (round-robin A records, a TCP load balancer).

**SRV records: `srv:<domain>`.** For several gateways with their own
ports, priorities and weights, an entry of the form

```
srv:corp.example.com
```

makes the agent look up the DNS SRV records
`_patchwright._tcp.corp.example.com` and dial their targets
(`target:port`). It works everywhere a plain address does: `agent.json`
`servers`, the repeatable `--server` install flag, the comma-separated
`PATCHWRIGHT_GATEWAY_PUBLIC_ADDR`, the list saved on the Agents page,
`set_servers` and per-agent overrides. It can be mixed with plain
addresses:

```
patchwright-agent install --server srv:corp.example.com --server 10.0.0.11:8443 \
  --token ... --ca-fingerprint SHA256:...
```

How the agent uses it:

- **Order.** Records are used in [RFC 2782](https://www.rfc-editor.org/rfc/rfc2782)
  order: lowest priority first; among equal priorities, at random in
  proportion to the weights (each lookup shuffles anew, which spreads a
  fleet over equal-priority gateways). The targets take the place of the
  `srv:` entry in the list, so `--server srv:corp.example.com --server
  10.0.0.11:8443` tries every SRV target before `10.0.0.11:8443`. The
  target that last worked (`last_good`) is tried first while DNS still
  lists it.
- **Backoff** is per resolved `host:port`, exactly as for plain addresses.
- **Caching.** Go's resolver does not expose record TTLs, so an answer is
  reused for **5 minutes**. When every target of an entry has failed, the
  records are looked up again on the next pass (at most every 5 seconds),
  because they may just have changed.
- **Lookup failures never stop the agent.** A failed lookup is logged and
  retried after 30 seconds; meanwhile the previous answer stays in use
  (stale-on-error), and if there is none yet the agent tries the other
  entries of the list. An agent that restarts during a DNS outage still
  tries the `last_good` target it found through that entry. Targets of
  `.` ("no service here") and port 0 are skipped; at most 16 targets per
  entry are used.
- **Enrollment and renewal** resolve `srv:` entries the same way.
  `agent.json` keeps the `srv:` entry itself, never the resolved targets.
- **Proxies.** The agent resolves the SRV records itself; the proxy only
  ever sees `CONNECT target:port`. With `proxy: "env"`, `NO_PROXY` is
  matched against the target name.
- **TLS.** The agent connects to the SRV *target* and sends the target's
  name as TLS SNI, never the `srv:` domain (the standard behaviour, and
  the secure one: the domain is only an index into DNS). As for every
  address, the agent then checks the gateway's certificate against the
  pinned CA and not against a name, so the gateway certificate does
  **not** need to list the target names. A forged SRV answer can only
  point the agent at a host that cannot complete the handshake (it has no
  certificate from the Patchwright CA): a failed dial, the same as with a
  forged A record. The gateway issues its own certificate at startup for
  the plain host names in `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR` plus
  `localhost`; to have a target name in it for other TLS tools, add that
  `host:port` to the setting as a plain address too.
- **Server side.** The server never resolves `srv:` entries for agents: it
  stores and forwards them as text. A `srv:` entry is not a loopback
  address, so the localhost guard lets it through. At startup the gateway
  role looks the records up once and logs a warning if it cannot, or if a
  target is a loopback name (agents use their own DNS servers, so this is
  only a hint).
- **Agent versions.** Agents older than DNS discovery reject a list with
  a `srv:` entry (it shows under `failed` when pushed, and the gateway's
  sync logs a warning each time it retries). Upgrade them first, or give
  them a per-agent override without `srv:` entries.

The domain is a plain DNS name without a port (`srv:corp.example.com`,
optionally with a trailing dot); the prefix is lower case.

**BIND zone** (`corp.example.com`): two gateways in the main site sharing
the load 60/40, and a DR site used only when both are down:

```
$ORIGIN corp.example.com.
; name                TTL  class SRV priority weight port target
_patchwright._tcp     300  IN    SRV 10       60     8443 pw1.corp.example.com.
_patchwright._tcp     300  IN    SRV 10       40     8443 pw2.corp.example.com.
_patchwright._tcp     300  IN    SRV 20       0      443  pw-dr.corp.example.com.

pw1                   300  IN    A   10.0.0.11
pw2                   300  IN    A   10.0.0.12
pw-dr                 300  IN    A   10.20.0.11
```

Check it with `dig +short SRV _patchwright._tcp.corp.example.com`, or
`Resolve-DnsName -Type SRV _patchwright._tcp.corp.example.com` on
Windows.

**Windows DNS** (on the DNS server, or with the RSAT DNS module and
`-ComputerName`):

```powershell
Add-DnsServerResourceRecord -Srv -ZoneName "corp.example.com" -Name "_patchwright._tcp" `
    -DomainName "pw1.corp.example.com" -Priority 10 -Weight 60 -Port 8443
Add-DnsServerResourceRecord -Srv -ZoneName "corp.example.com" -Name "_patchwright._tcp" `
    -DomainName "pw2.corp.example.com" -Priority 10 -Weight 40 -Port 8443
Add-DnsServerResourceRecord -Srv -ZoneName "corp.example.com" -Name "_patchwright._tcp" `
    -DomainName "pw-dr.corp.example.com" -Priority 20 -Weight 0 -Port 443
```

Then set the address list to `srv:corp.example.com`, ideally with a plain
address behind it as a last resort (`srv:corp.example.com,10.0.0.11:8443`).
From then on, moving or adding gateways is a DNS change.

### Changing the address centrally

The fleet-wide list lives in the database once an admin has saved it on the
Agents page ("Gateway addresses…") or with
`PUT /api/v1/agents/gateway-addresses`; until then it comes from
`PATCHWRIGHT_GATEWAY_PUBLIC_ADDR` (a comma-separated list, primary first).
New install commands and deploys always use the current list.

Changing it updates agents that are already installed, through their
tunnel (protocol op `set_servers`):

- **Connected agents** get the new list pushed immediately (with
  `push: true`, the default). Each one validates it (`host:port` or
  `srv:<domain>`, no duplicates, at most 16), writes `agent.json` atomically, keeps its
  current connection, and uses the new list from its next reconnect. The
  response counts `pushed`, `failed` (connected but refused, e.g. an agent
  version without `set_servers`; the reasons are listed) and `offline`.
- **Offline agents** catch up when they next connect: every agent reports
  its list in its Hello, and the gateway sends `set_servers` right after
  the connect if it differs. The gateway also re-checks every few minutes,
  so a change made through an API process that does not run the gateway
  role still reaches connected agents.
- **One agent** can get its own list (`POST /api/v1/agents/{id}/set-servers`,
  or "Addresses…" on its row), e.g. a branch office behind its own relay.
  That override is stored, so the sync does not "correct" it; an empty list
  returns the agent to the fleet-wide list.

Every change is written to the audit log
(`agent.gateway_addresses.update` / `agent.gateway_addresses.set`, with
the old and new lists).

**Moving the gateway to a new address** without losing agents:

1. Make the gateway reachable at the new address too (DNS, firewall,
   port forward). Its certificate does not need the new name.
2. Save the list with the **new address first and the old one second**.
   Connected agents take it at once; offline ones when they come back.
3. Wait until every agent has the new list (`agent_servers` in
   `GET /api/v1/agents`, also shown in an agent's "Addresses…" dialog) or
   has been cleaned up as stale, then remove the old address.

If the old address is gone before an agent learned the new one, that agent
cannot connect any more and has to be re-installed (`install --force` with
a new token, or redeploy from the server page).

### Localhost addresses

An agent dials exactly the address it is given. `localhost` or
`127.0.0.1` therefore means "this machine" **on the agent's host**: the
agent connects to itself, finds nothing, and retries forever. This is the
most common reason for "the agent installs but never connects", usually
because `PATCHWRIGHT_PUBLIC_URL` was left at `https://localhost:8444` in a
lab. So:

- at startup, the gateway role logs a warning when
  `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR` (or the `PATCHWRIGHT_PUBLIC_URL` it is
  derived from) is unset, is a loopback address, or resolves only to
  loopback addresses;
- the install command, enrollment tokens, `deploy_agent` and the address
  APIs refuse (HTTP 400, naming the setting to change) a list that contains
  a loopback address (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`,
  `0.0.0.0`). Only the literal address counts here: a name that resolves
  to `127.0.1.1` on the server may resolve correctly on the agents;
- `allow_localhost: true` (a checkbox in the UI, `?allow_localhost=true`
  for the install command) lifts the refusal, for an agent installed **on
  the Patchwright machine itself**, e.g. a test lab on a laptop.

### HTTP proxies

Where hosts may only reach the outside through an HTTP proxy, install with

```sh
patchwright-agent install --server pw.example.com:8443 --proxy http://proxy.corp:3128 ...
patchwright-agent install ... --proxy http://user:pass@proxy.corp:3128   # proxy with basic auth
patchwright-agent install ... --proxy env    # use HTTPS_PROXY / NO_PROXY
```

The value is stored as `proxy` in `agent.json` and used for enrollment,
renewal and the tunnel alike. The agent sends `CONNECT host:port` to the
proxy (with `Proxy-Authorization: Basic …` when the URL has `user:pass`),
and once the proxy answers `200` it runs its own TLS handshake through
that pipe, end to end with the gateway. The proxy only sees the gateway's
host name and encrypted bytes. The gateway name is resolved by the proxy,
so it only has to resolve there.

- Only `http://` proxy URLs are supported (the traffic inside is TLS
  anyway). The password is never logged; the service logs the proxy as
  `http://user:xxxxx@host:port`. It is stored in `agent.json`, which only
  the agent's account and root/Administrators can read.
- `HTTPS_PROXY`, `NO_PROXY` and friends are **ignored unless the setting
  is `env`**, so a proxy configured for other software on the host never
  silently captures the agent. With `env`, set them in the service's
  environment (a systemd drop-in with `Environment=HTTPS_PROXY=…`, or the
  Windows service's `Environment` registry value).
- **SSL-inspecting proxies break the agent.** Such a proxy terminates TLS
  and re-signs traffic with its own CA; the agent refuses that certificate
  (it trusts only the Patchwright CA), and the proxy could not present the
  agent's client certificate to the gateway anyway. Add the gateway host
  to the proxy's TLS-inspection bypass list (the same applies to
  `PATCHWRIGHT_PUBLIC_URL` if the agent binary is downloaded through it).
  The agent's handshake error then mentions this.
- With `deploy_agent`, pass `"proxy"` in the job parameters. A password in
  it is redacted from the job log but stored with the job's parameters,
  so prefer `env` or a proxy that authenticates by source address.

### Certificate expiry and machines that were off for months

Client certificates last `PATCHWRIGHT_GATEWAY_AGENT_CERT_VALIDITY`
(default 90 days). A running agent renews when a third of the lifetime
(at most 30 days) is left, checking at every connect and twice a day, so a
machine that is on at least now and then never notices.

A machine that was **off for longer than the lifetime** (a laptop in a
drawer, a DR server) comes back with an expired certificate. TLS rejects an
expired client certificate during the handshake, before any Patchwright
code could look at it, so neither the tunnel nor the normal renewal works.
For that case the agent renews through a separate path that needs no valid
certificate:

1. it asks the gateway for a nonce (`/agent/v1/renew-expired/challenge`: a
   random value signed by the gateway, valid 5 minutes);
2. it sends its expired certificate, a CSR for the same key and a signature
   over nonce + CSR made with its private key
   (`/agent/v1/renew-expired`).

The gateway renews only if the certificate was issued by its CA, expired
no more than `PATCHWRIGHT_GATEWAY_EXPIRED_CERT_GRACE` ago (default 180
days), is the agent's most recent certificate, the signature proves
possession of the key, and the agent is neither revoked nor removed. The
certificate alone is not enough: it is not secret, the key is.

When the gateway refuses for good (expired beyond the grace window,
revoked, removed, unknown agent), the agent logs

```
agent stopped: re-enrollment required ... run `patchwright-agent install --force` with a new enrollment token
```

and exits with code **3** instead of retrying forever. The systemd unit
has `RestartPreventExitStatus=3`, and the Windows service stops with
service-specific exit code 3 (recovery actions only fire on crashes), so
the service stays stopped. (Units installed by older versions lack that
line and restart every few seconds, logging the same message, until the
agent is reinstalled.) To recover, re-install with a fresh token or
redeploy from the server page; the old identity is revoked as superseded.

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

`LockPersonality` and `RestrictRealtime` are set only when the agent runs as root.
With `User=patchwright`, systemd 252 and older (RHEL 9, Rocky 9) treat either one
as `NoNewPrivileges=yes`, even next to `NoNewPrivileges=no`, and sudo then fails
with *The "no new privileges" flag is set*.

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
non-root user. The server stages files in a new `/tmp/patchwright-<random>`
directory and installs them with a `Sudo` command.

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
callers without a terminal, and a service has none. sudo-rs (the default
sudo on newer Ubuntu releases) doesn't know that setting and rejects the
file, so when `visudo -cf` fails the installer retries without the line
and prints a warning.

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

Patchwright can also create the gMSA and its hosts group for you, add each
host as you deploy (`{"gmsa_id": 1}`) and take it out when you remove the
agent, using a delegated AD integration account:
[gmsa.md](gmsa.md).

## Agents that run as root or SYSTEM

An agent without an `install.json` runs as root/SYSTEM. `install --force` (or
redeploying from the server) moves it to the dedicated account. `run`
without `install.json` decides at startup: it elevates with sudo if not root
and does nothing extra if root.

## Central management (server side)

**Administration > Agents** lists every agent with its status, version and last
contact. **Get install command** creates an enrollment token and shows the
command to run on the machine; **Addresses...**, **Update...**, **Remove...**
and **Revoke** act on one agent ([Updating agents](#updating-agents)).

![The agent list](images/agents.png)

![The Install the agent by hand dialog](images/agent-install-command.png)

`internal/agentmgmt` keeps the agent registry in Postgres (tables
`agents`, `agent_enrollment_tokens`, `agent_revoked_certs`, `gateway_ca`;
migrations 00500+). The gateway's CA is created on first start and stored
with its private key sealed by the vault, so every replica and restart
uses the same CA and agents keep trusting it.

Each agent row has a `status`:

| Status | Meaning |
|---|---|
| `active` | enrolled; may connect |
| `revoked` | an admin revoked it; the host may still have the files |
| `stale` | revoked by "cleanup stale" (not seen for N days) |
| `removed` | revoked and removed (central removal or force) |

Revocation is one-way and covers both the agent ID and its current
certificate serial (`agent_revoked_certs`). The gateway refuses revoked
agents on connect and on certificate renewal, and re-checks every few
minutes, so a tunnel that was already open closes even when the API that
revoked it runs in another process.

### API (`/api/v1`)

| Endpoint | Role | What it does |
|---|---|---|
| `GET /agents` (`?server_id=`, `?include_removed=true`) | viewer | list agents you can see (by their server's groups) |
| `GET /agents/{id}` | viewer | one agent, with `connected` from the live gateway |
| `POST /agents/enrollment-tokens` `{server_id?, ttl?, allow_localhost?, proxy?}` | admin | one-time token (default `24h`, max `168h`); **shown once**, only its hash is stored. Includes ready-to-paste install commands |
| `GET /agents/install-command?os=linux\|windows` (`&allow_localhost=true`, `&proxy=`) | operator | the manual install one-liner with a `<ENROLLMENT_TOKEN>` placeholder |
| `POST /servers/{id}/deploy-agent` | operator on the server | queues `deploy_agent` |
| `POST /agents/{id}/remove` `{mode, purge, keep_account}` | operator on the agent's server | queues `remove_agent` |
| `POST /agents/{id}/update`, `POST /agents/update` | operator | push the current agent binary ([Updating agents](#updating-agents)) |
| `POST /agents/{id}/revoke` | admin | revoke now, touch nothing else |
| `POST /agents/cleanup-stale` `{older_than_days, dry_run}` | admin | revoke agents not seen for N days |
| `GET /agents/gateway-addresses` | viewer | `{servers, source: stored\|config, defaults, loopback}` |
| `PUT /agents/gateway-addresses` `{servers, push?, allow_localhost?}` | admin | store the fleet-wide list and push it to connected agents; returns `pushed/failed/offline/skipped` counts |
| `POST /agents/{id}/set-servers` `{servers, allow_localhost?}` | admin | give one agent its own list (empty = back to the fleet list) and push it if connected |

## Deploying the agent

### From the server (`deploy_agent` job)

`POST /api/v1/servers/{id}/deploy-agent` with optional parameters:

```json
{"gateway_servers": ["pw.example.com:8443", "10.0.0.5:8443"],
 "download_url": "https://pw.example.com",
 "ca_fingerprint": "SHA256:...", "run_as": "service", "sudo_mode": "full",
 "gmsa": "", "sha256": {"linux/amd64": "..."}, "wait_minutes": 5,
 "proxy": "", "allow_localhost": false}
```

Empty values use the server's configured defaults (the current gateway
address list) and the stored CA. `gateway_url` (one address) is still
accepted. A loopback gateway address is refused with HTTP 400 unless
`allow_localhost` is set ([Localhost addresses](#localhost-addresses)).

`gateway_servers`, `gateway_url`, `download_url`, `ca_fingerprint`, `sha256`
and `proxy` need the **global admin** role (HTTP 403 otherwise): they decide
what runs as root on the host and whom it obeys.

The job:

1. connects over **SSH or WinRM only**: `agent` is skipped in the
   transport list, because there is no agent yet (or it is being replaced);
2. detects Linux vs Windows (scan result, else `uname -s`);
3. creates a one-time token bound to the server (30-minute life);
4. runs the install script (`internal/agent/deploy`) with sudo on Linux.
   The token must not reach the host's logs: on Linux the script is fed to
   `sh` on standard input (`sudo` logs command lines), and on Windows the
   token is uploaded to `C:\Windows\Temp`, where the script reads and
   deletes it (script block logging records script text).
   The script text is never logged and every output line is filtered, so
   the token shows as `[REDACTED]` in the job log;
5. waits (default 5 minutes) until the agent that used the token has
   connected to the gateway;
6. links the agent to the server, revokes any older agent of the same
   server (a redeploy enrolls a fresh identity), and changes the
   server's transports to `agent` first, keeping SSH/WinRM as fallback,
   e.g. `["agent", "ssh"]`.

### By hand

Create a token (`POST /agents/enrollment-tokens`) and paste the command
it returns, as root or from an elevated PowerShell. On Linux:

```sh
A=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') && \
curl -fsSL -o /tmp/patchwright-agent https://pw.example.com/agent/v1/download/linux/$A && \
chmod 0755 /tmp/patchwright-agent && \
printf '%s' 'pwe_...' | sudo /tmp/patchwright-agent install --token-file - \
    --server 'pw.example.com:8443' --server '10.0.0.5:8443' --ca-fingerprint 'SHA256:...'
```

There is one `--server` per configured gateway address.

`sudo` logs every command line it runs, so the token is piped in and not
part of it (`--token-file` also takes a file name). On Windows the pasted
command is kept in your PowerShell history, and in the event log when
script block logging is on; the token works once.

Bind the token to a server (`server_id`) so the new agent is linked to it
automatically. Otherwise an admin links it later.

## Updating agents

Updating is always an operator's decision: Patchwright shows which agents are
outdated and updates the ones you choose; it never updates an agent by itself.
The agent keeps its identity, so nothing is re-enrolled and the server's
transports do not change.

**Administration > Agents** marks an agent whose version is older than the agent
binary this server carries with an **outdated** badge that names the latest
version. Three ways to update, all through the same dialog:

- **Update...** on a row updates that agent.
- Tick several rows and use **Update N selected...**.
- **Update agents...** with no ticks offers every outdated agent, or only the
  outdated agents on the servers of one group.

![Outdated agents and their Update buttons](images/agents.png)

The dialog lists each agent, its version now and the version it becomes, and
sends nothing until you press **Update ... now**. Agents that cannot update
right now (offline, or too old to know how) are listed with the reason and
left out.

![The Update agents dialog](images/agent-update.png)

After the push, the dialog shows one line per agent (started, skipped or
failed). A started agent restarts within a few seconds; its row says
**updating to ...** until it reconnects on the new version, then **updated
from ...** for a day.

![The result of an update](images/agent-update-result.png)

### What the agent does

1. The server sends the agent binary through the agent's own tunnel. The
   agent downloads nothing, so a host that can only reach the gateway can
   still update.
2. The agent checks that the byte count and the SHA-256 match what the server
   announced and that the Sigstore signature covers exactly those bytes
   ([Signed updates](#signed-updates)), then runs the new binary with `version` to prove it starts on
   this machine and is the announced version for this OS and architecture. A
   binary that fails any check is deleted and the update is refused; the old
   agent keeps running.
3. The agent starts a detached helper (the new binary, as
   `patchwright-agent apply-update`, as root or in a separate process on
   Windows). On Linux the helper runs from a temporary root-owned copy,
   `/usr/local/bin/patchwright-agent.update`, which it deletes when done:
   SELinux would not let a binary started from the config directory replace
   the installed one. SELinux stays enforcing. The helper stops the service, keeps the old binary next to the
   installed one as `patchwright-agent.old`, puts the new binary in place and
   starts the service.
4. The new agent confirms by reconnecting to the gateway. If it has not
   reconnected within 5 minutes, or the service does not start, the helper
   stops the service, puts `patchwright-agent.old` back, starts it and records
   `rolled_back`. The old agent reports that in its next connection and the row
   shows **update to ... rolled back** with the reason as a tooltip.

The helper writes its log and result to `update/apply.log` and
`update/result.json` in the config directory.

Linux agents older than this copy step cannot update themselves where
SELinux is enforcing (RHEL, Rocky, Fedora and the like): the row shows
**failed** with `move the old binary aside: ... permission denied`, and the
old agent keeps running. **Redeploy agent** once; later updates work.

If the helper itself cannot put the old binary back, it leaves the files
alone and says so in `apply.log`: copy `patchwright-agent.old` over the
installed binary and start the service.

### Signed updates

The agent installs an update only if the Patchwright release workflow on
GitHub signed it, so a taken-over Patchwright server cannot make agents run a
binary the project did not build. There is no key or certificate authority to
run:

- The workflow `image.yml` signs each `patchwright-agent-*` binary on `main`
  and on `v*` tags with Sigstore "keyless" signing: GitHub gives the run a
  short-lived identity, Sigstore's free public CA turns it into a certificate
  that names the workflow, and the signature is logged in the public Rekor log.
  The signature bundle is `<binary>.sigstore.json` next to the binary.
- The agent has the Sigstore public root and the signer's identity built in.
  It checks the bundle offline (certificate chain, log entry, issuer
  `https://token.actions.githubusercontent.com`, subject
  `.../patchwright/.github/workflows/image.yml` on `main` or a `v*` tag, and the
  signature over the received bytes) before it runs anything. A failed check
  deletes the file and the old agent keeps running.
- The server runs the same check before it pushes, and refuses a binary
  without a bundle.
- To check a binary by hand:
  `patchwright-agent verify-update <binary> <binary>.sigstore.json`.

Every binary knows its **build channel**. A push to `main` or a `v*` tag makes
a **production** build; everything else (branches, pull requests, local
`make`) is a **dev** build. The channel decides which signatures an agent
trusts:

| Agent built as | Trusts updates signed by |
|---|---|
| production | the release workflow on `main` or a `v*` tag, and nothing else |
| dev | the release workflow, and the `branch-agents` workflow on any branch |

So a branch build can be tested on dev agents, but can never update a
production agent. The `branch-agents` workflow runs on every push to a branch
other than `main`: it builds and signs the agents as dev builds and attaches
them, with their `.sigstore.json` bundles, to the workflow run as the artifact
`agents-<commit>`. Download it from the run's page on GitHub, put the files in
the server's agent download directory, and dev agents will accept them.

Pull-request image builds and local builds (`make agents`) are not signed. To
use them with your own agents:

1. Set `PATCHWRIGHT_ALLOW_UNSIGNED_AGENTS=true` on the server so it pushes
   binaries without a bundle. Agents deployed from the server, and the
   install commands it shows, then include `--allow-unsigned-updates`.
2. Agents you install another way need `install --allow-unsigned-updates`
   (it creates the file `allow-unsigned-updates` in the agent's config
   directory). A signature that is present must still verify.

A fork that signs with its own workflow changes the pinned identity when it
builds the agent: `-ldflags "-X
github.com/<you>/patchwright/internal/agent/updatesign.SANRegex=<regex>"`.

The embedded Sigstore root is `internal/agent/updatesign/trusted_root.json`.
Refresh it from
<https://github.com/sigstore/root-signing/blob/main/targets/trusted_root.json>
when Sigstore announces a root rotation; an agent updated by a binary that
carries the new root keeps working.

An agent installed before signing existed cannot check signatures; redeploy it
once from its server's page (or `install --force`).

### Which agents can update

| Agent | Update from the UI |
|---|---|
| Installed as a service, any run-as mode except Linux restricted sudo | yes |
| Linux with `--sudo-mode=restricted` | no: sudo does not allow replacing its own binary; redeploy instead |
| Started by hand (`run`, `--no-service`) | no: there is no installed service to restart |
| Older than self-update (it does not report the `update` feature) | no: **Redeploy agent** on the server's page, or `install --force` on the host |

An outdated row that cannot be updated shows the reason on its disabled
**Update...** button. Offline agents are updated after they reconnect.

### Which version counts as latest

The server pushes the binary from its agent download directory
(`PATCHWRIGHT_AGENT_DOWNLOAD_DIR`, the same files `GET
/agent/v1/download/{os}/{arch}` serves). Each binary has a `.sha256` file (the
server refuses to push a file that does not match it) and a `.version` file.
Without a `.version` file the server's own version is used. Versions of the
form `v1.2.3` compare numerically and an agent newer than the server's binary
is not outdated; any other text, such as `dev`, counts as outdated when it
differs. To roll the fleet to a new agent, put the new files in that
directory (new images do this) and update from the Agents page.

### API

| Endpoint | Role | What it does |
|---|---|---|
| `POST /agents/{id}/update` | operator on the agent's server | update one agent; answers with its result |
| `POST /agents/update` `{agent_ids?, group_id?}` | operator | update the listed agents and/or the agents on servers in the group; with neither, every outdated agent. Agents you may not operate are skipped |

Both answer `results` with one entry per agent (`agent_id`, `hostname`,
`status` of `started`, `skipped` or `failed`, `message`, `from`, `to`) and,
for the bulk call, the counts `started`, `skipped` and `failed`. Agents that
are already current are listed only when asked for by id. `GET /agents`
adds `latest_version`, `outdated`, `update_supported`, `update_unavailable`
and `update` (`status` `updating`, `updated`, `rolled_back` or `failed`,
`target`, `from`, `message`) to every agent. Each push is in the audit log
as `agent.update`. The gateway must run in the process that serves the API.

## Removing the agent

There are three ways to remove an agent: from the server, on the host,
and with a standalone script when nothing else works. All of them can be
run more than once safely.

### Central removal (`remove_agent` job)

`POST /api/v1/agents/{id}/remove`:

| Field | Default | Meaning |
|---|---|---|
| `mode` | `graceful` | `graceful`: clean up the host. `force`: don't touch the host, only revoke |
| `purge` | `false` | also delete the identity, `install.json` and logs on the host |
| `keep_account` | `false` | keep the service account (its sudo rules / logon rights are still removed) |

**Graceful** tries, in order:

1. **Through the tunnel.** The gateway sends the `uninstall` op. The
   agent replies "OK" first, then starts a separate process that waits 3
   seconds (so the reply gets out) and runs `patchwright-agent uninstall`:
   - Linux: through `systemd-run` (a transient unit, so stopping the agent
     service does not kill the uninstaller), elevated with `sudo -n` in
     full sudo mode. In `--sudo-mode=restricted` the agent cannot become
     root for this, so it refuses and the server uses step 2.
   - Windows: the agent copies its exe to `%SystemRoot%\Temp` and runs
     the copy detached, because Windows cannot delete a running exe. The
     copy waits up to 30 s for the service process to exit, deletes the
     installed binary, then schedules its own deletion (a delayed
     `cmd /c del` plus `MoveFileEx(..., DELAY_UNTIL_REBOOT)` as a backup).
2. **Over SSH/WinRM**, if the agent is offline, too old to know the op, or
   refused: the server runs the cleanup script below (the same text,
   embedded) with sudo / as an administrator.

The job succeeds as soon as the agent has accepted the request; the host
is clean a few seconds later. `patchwright-agent install` first stops an
uninstaller that is still waiting or running, so a redeploy made at once is
not removed by it.

Afterwards, **always** (also in `force` mode, and also when cleaning up
the host failed): the agent and its certificate serial are revoked, the
agent is marked `removed`, its tunnel is closed, `agent` is removed from
the server's transports, and an `agent.remove` audit entry is written. If
cleaning up the host failed, the job fails with a message telling you to
run the cleanup script by hand. The server already stopped trusting the
agent.

Agents not linked to any server are removed directly by the API (tunnel
only, since there is no host to SSH into).

**Revoke** (`POST /agents/{id}/revoke`) is the emergency brake: it only
revokes. Use it when a host is compromised. Remove the agent afterwards.

**Stale cleanup** (`POST /agents/cleanup-stale`) revokes active agents
whose last contact is older than `older_than_days`, marks them `stale` and
takes `agent` out of their servers' transports, so jobs go back to
SSH/WinRM. A connected agent is never stale. Try it with
`"dry_run": true` first.

### On the host

```sh
sudo patchwright-agent uninstall [--purge] [--keep-account]
```

(from an elevated prompt on Windows). Windows cannot delete a running exe, so
there the binary first moves itself to `%SystemRoot%\Temp` and is deleted a few
seconds after it exits. This follows `install.json`. If
that file is missing or unreadable, it still removes the service, sudo
rules, shims and binary, but **keeps** the account (it cannot tell whether
the account was created by install) and tells you to run:

```sh
sudo patchwright-agent cleanup [--purge] [--keep-account]
```

`cleanup` does not need `install.json`. It removes everything at the
default names and paths. It deletes the `patchwright` account only if its
home is `/var/lib/patchwright-agent`, which is what install sets. On
Windows it deletes `patchwright-svc`. Uninstalling on the host does not tell the
server: remove or revoke the agent there too, or let stale cleanup find it.

### Without the agent binary: `scripts/agent-cleanup/`

For broken or orphaned installs (binary gone, agent revoked, disk
restored from an old backup):

```sh
sudo sh cleanup-linux.sh [--purge] [--keep-account]           # POSIX sh
```
```powershell
powershell -ExecutionPolicy Bypass -File cleanup-windows.ps1 [-Purge] [-KeepAccount]   # PowerShell 4.0+
```

| | Linux | Windows |
|---|---|---|
| service | `systemctl disable --now`, unit file, `daemon-reload` | stop, `sc.exe delete PatchwrightAgent` |
| elevation | `/etc/sudoers.d/patchwright` (+ `.tmp`), shim dir | logon rights (LSA API), Administrators membership |
| account | `userdel`/`deluser` + group, home `/var/lib/patchwright-agent`, only if ours | `patchwright-svc` only if ours (`install.json` or its description). A gMSA is never deleted |
| binary | `/usr/local/bin/patchwright-agent` | `C:\Program Files\Patchwright\` |
| `--purge` | `/etc/patchwright-agent` | `C:\ProgramData\Patchwright\agent` (incl. `agent.log`) |

The server's SSH/WinRM fallback runs exactly these files (they are
embedded into the binary), so a script you test by hand behaves the same
when the server runs it.
