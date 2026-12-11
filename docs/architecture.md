# Patchwright architecture

Status: **draft for review** (Step 1 of the project plan)

Patchwright is a containerized patch management suite for Linux and Windows
servers. It inventories OS and application versions, finds available updates,
installs them, and coordinates reboots. Later phases add validation scripts,
update groups, scheduling, reboot dependencies, and hypervisor/cloud snapshots
with automatic revert.

It must run in an enterprise (a few thousand servers, SSO, audit) and in a
small lab (one `docker compose up`).

---

## 1. Goals and non-goals

### Goals

- Agentless by default: reach servers over **SSH** (Linux and Windows
  OpenSSH Server), **WinRM** (Windows) or **RPC over SMB** (Windows,
  TCP 445, for servers where WinRM is off or blocked).
- An optional **agent**: one static executable per OS, which dials *out* to
  Patchwright so servers behind NAT or firewalls can still be managed.
- Agent can be **deployed from the app** using supplied credentials.
- **Update and reboot are separate actions** from the first release.
- Supported OS families (tested): Windows Server 2012 R2 through 2025, Ubuntu,
  RHEL, CentOS, Amazon Linux 2 and 2023, Oracle Linux.
  Supported but untested: SUSE / openSUSE (zypper), Debian, Rocky, Alma.
- Authentication: **local accounts** and **OIDC** in Phase 1, **SAML** later.
  The IdP's claims decide each user's access level.
- Scale target: a few thousand servers on one Postgres database.

### Non-goals (for now)

- Desktop/workstation patching.
- Hosting our own package mirrors (servers use whatever repos/WSUS they already use).
- Third-party Windows application patching (e.g. Chrome, Java) beyond listing
  installed versions. Could come later through winget or Chocolatey drivers.

---

## 2. The big picture

```
                    ┌──────────────── Patchwright (containers) ─────────────────┐
 Browser ──HTTPS──▶ │  server: REST API + web UI + auth                         │
                    │     │                                                     │
                    │     ▼  jobs (rows in Postgres)                            │
                    │  worker(s): run jobs ─┬─ SSH transport ──────────────────▶│──▶ Linux / Windows (OpenSSH)
                    │                       ├─ WinRM transport ────────────────▶│──▶ Windows
                    │                       ├─ RPC (SMB 445) transport ────────▶│──▶ Windows
                    │                       └─ agent transport ◀──┐             │
                    │  agent gateway (mTLS) ◀─────────────────────┘◀────────────│◀── agent dials out
                    │                                                           │
                    │  Postgres: inventory, jobs, audit log, encrypted secrets  │
                    └───────────────────────────────────────────────────────────┘
```

There is **one Go binary** (`patchwright`) that can run in three roles:
`server`, `worker`, and `gateway`. In a lab, a single container runs all
three. In an enterprise you scale workers horizontally and put the gateway on
the edge where agents can reach it.

Why one binary? Shared code (transports, drivers, data access) with no
versioning drift between services, and a small lab deployment.

### 2.1 Jobs and the queue

Everything that touches a server is a **job**: `scan`, `install_updates`,
`reboot`, later `validate`, `snapshot`, `revert`, `deploy_agent`.

Jobs live in Postgres and workers claim them with `SELECT … FOR UPDATE SKIP
LOCKED`. We'll use the [River](https://riverqueue.com) library, which
implements exactly this for Go. A Postgres-backed queue means no Redis or
RabbitMQ to operate, and job state commits in the same transaction as the
data it changes.

Concurrency controls:
- global worker pool size,
- per-server lock (never two mutating jobs on one server at once),
- per-group limits in Phase 2 ("at most 2 of these 6 at a time").

Every job writes its full stdout/stderr and a structured result, and every
user action writes to an append-only **audit log** (who, what, when, target).

### 2.2 A deployment is a plan of jobs

Phase 1 is manual: a user clicks *Install updates* or *Reboot* on a server.

Phase 2 introduces a **deployment**: a saved plan over a group of servers with
stages, for example:

```
snapshot → install updates → (reboot window) → reboot → validate → (fail?) revert
```

Because install and reboot are separate jobs, a deployment can install during
business hours and reboot that night, or reboot only servers that report
"reboot required".

**Reboot dependencies** are a directed graph: an edge `A → B` means
"B may reboot only after A has rebooted *and* passed its health check".
The planner topologically sorts the graph (rejecting cycles at save time)
and releases reboot jobs wave by wave. The data model for edges ships in
Phase 1 so it can be entered early; the planner ships in Phase 2.

---

## 3. Transports: how we reach a server

```go
// internal/transport
type Transport interface {
    // Run executes a command and streams output. On Windows the command
    // is PowerShell; on Linux it is a POSIX sh script.
    Run(ctx context.Context, cmd Command) (Result, error)
    // Put copies a file to the target (used for scripts and agent deploys).
    Put(ctx context.Context, dst string, r io.Reader, mode fs.FileMode) error
    Close() error
}
```

| Transport | Targets | Library | Auth |
|-----------|---------|---------|------|
| SSH | Linux; Windows with OpenSSH Server | `golang.org/x/crypto/ssh` | key (preferred), password, SSH certificates |
| WinRM | Windows | `github.com/masterzen/winrm` | NTLM, Kerberos, HTTPS with cert validation |
| RPC | Windows (SMB 3) | `github.com/oiweiwei/go-msrpc` + its SMB 2/3 client | NTLM, Kerberos; SMB 3 signing + encryption required (decision 38) |
| Agent | anything running the agent | our own (see §6) | mTLS client cert issued at enrollment |

Transport is a **per-server setting with an ordered fallback list**, e.g.
`[agent, ssh, winrm]`, or `[winrm, rpc]` for Windows servers where WinRM
may be switched off.

Windows over SSH: the default OpenSSH shell on Windows is `cmd.exe`, so the
Windows driver always sends `powershell -NoProfile -EncodedCommand <base64>`.
Encoding the script avoids every quoting problem between Go, SSH, cmd, and
PowerShell.

Linux privilege: commands run as the connecting user with `sudo -n` when
needed. We document the minimal sudoers entry per distro.

---

## 4. OS drivers: what we run on a server

```go
// internal/osdriver
type Driver interface {
    Detect(ctx context.Context, t transport.Transport) (OSInfo, error)
    Inventory(ctx context.Context, t transport.Transport) ([]Package, error)
    AvailableUpdates(ctx context.Context, t transport.Transport) ([]Update, error)
    Install(ctx context.Context, t transport.Transport, sel Selection) (InstallResult, error)
    RebootRequired(ctx context.Context, t transport.Transport) (bool, []string, error)
    Reboot(ctx context.Context, t transport.Transport) error
}
```

Detection reads `/etc/os-release` on Linux, and `Win32_OperatingSystem` on
Windows, then picks a driver.

| Driver | Distros | Inventory | Updates | Reboot required |
|--------|---------|-----------|---------|-----------------|
| `apt` | Ubuntu, Debian | `dpkg-query -W` | `apt-get -s upgrade` (simulate) | `/var/run/reboot-required` |
| `dnf` | RHEL 8+, Oracle 8+, AL2023, Rocky, Alma | `rpm -qa --qf` | `dnf check-update` / `updateinfo` | `dnf needs-restarting -r` |
| `yum` | CentOS 7, RHEL 7, Oracle 7, Amazon Linux 2 | `rpm -qa --qf` | `yum check-update` | `needs-restarting -r` |
| `zypper` | SLES, openSUSE (untested) | `rpm -qa --qf` | `zypper -x list-updates` (XML) | `zypper needs-rebooting` |
| `windows` | Server 2012 R2 – 2025 | registry Uninstall keys + `Get-HotFix` | Windows Update Agent API | registry `RebootPending` / `RebootRequired` keys + pending file renames |

Security metadata (CVE, severity, KB, advisory id) is captured when the
package manager provides it (`updateinfo`, Windows Update categories,
Ubuntu USNs via `apt` changelogs later).

**Testing untested OSes.** Every driver parses command output with pure
functions. We store real captured output as test fixtures (`testdata/`), so
the SUSE parser is unit tested even without a SUSE box, and anyone can
contribute a fixture from their environment.

### 4.1 The Windows Update gotcha

The Windows Update Agent API refuses to *download or install* from a remote
logon session (WinRM and SSH both count), returning `E_ACCESSDENIED`. Scanning
works; installing doesn't. The standard workaround, also used by
PSWindowsUpdate, is to register a one-shot **scheduled task running as SYSTEM**
that performs the install and writes progress to a log file, then poll that
file. The Windows driver will do exactly this. The agent doesn't have the
problem because it already runs as a SYSTEM service.

Windows Server 2012 R2 ships PowerShell 4.0. All Windows driver scripts target
**PowerShell 4.0 syntax** so they run everywhere without installing WMF 5.1.

---

## 5. Snapshot providers (Phase 2)

```go
// internal/snapshot
type Provider interface {
    Locate(ctx context.Context, s Server) (VMRef, error)   // find the VM for a server
    Snapshot(ctx context.Context, vm VMRef, name string) (SnapshotRef, error)
    Revert(ctx context.Context, snap SnapshotRef) error
    Delete(ctx context.Context, snap SnapshotRef) error
}
```

| Provider | SDK | Notes |
|----------|-----|-------|
| VMware vSphere | `github.com/vmware/govmomi` | VM snapshot, optional memory/quiesce |
| Nutanix AHV | Nutanix v4 API (Go SDK or REST) | recovery points |
| AWS EC2 | `aws-sdk-go-v2` | EBS snapshots of all volumes; revert = replace root volume |
| Azure | `azure-sdk-for-go` | managed disk snapshots; revert = swap OS disk |

Cloud "revert" is not a single API call like on a hypervisor; each provider
documents its exact revert procedure and its time cost. Snapshots carry a
retention policy so they don't pile up and cost money.

---

## 6. The agent

A single static executable: `patchwright-agent` (Linux amd64/arm64,
Windows amd64). It runs as a systemd service or a Windows service (SYSTEM).

How it works:
1. **Enrollment.** The agent starts with a one-time enrollment token. It
   generates a key pair, sends a CSR, and receives a client certificate signed
   by Patchwright's internal CA.
2. **Connect out.** It opens a TLS connection to the gateway (mTLS, port 443
   friendly) and keeps it open with heartbeats, multiplexed with yamux
   (decision #8). It knows a list of gateway addresses (primary plus
   fallbacks; an entry may be `srv:<domain>`, resolved by the agent through
   DNS SRV records, decision #40), can reach them through an HTTP CONNECT proxy, and the server
   can push a new list through the tunnel; an expired certificate can be
   renewed within a grace window. See docs/agent.md, "Connecting to the
   gateway".
3. **Act as a transport.** The gateway exposes that stream to workers as an
   `agent` transport, so jobs run exactly the same code path as SSH/WinRM.
4. **Updates itself** when the server pushes a new version (signed binaries).

The agent contains **no patching logic**; it's a secure remote shell
plus file copy. All OS knowledge stays in the server's drivers, so upgrading
Patchwright doesn't require upgrading agents.

**Deploying the agent from the app.** A `deploy_agent` job uses SSH, WinRM or RPC
with supplied credentials to copy the binary, write the enrollment token, and
register the service. Credentials can be used **once and never stored**, or
saved to the vault (§7.3).

**Windows Server 2012 R2 caveat.** Go 1.21+ binaries require Windows 10 /
Server 2016 or later. Recommendation: manage 2012 R2 agentlessly (WinRM or
SSH). If an agent is truly needed there, we can publish a separate legacy
build with the Go 1.20 toolchain, clearly marked unsupported.

---

## 7. Security

### 7.1 Authentication

- **Local accounts**: argon2id password hashes, optional TOTP later. A
  bootstrap admin is created on first run from an env var or a printed
  one-time password.
- **OIDC** (Phase 1): authorization code flow with PKCE via
  `github.com/coreos/go-oidc`. Works with Entra ID, Okta, Keycloak, Authentik.
- **SAML** (later): `github.com/crewjam/saml`.
- Sessions: server-side session in Postgres, secure HTTP-only cookie.
  API tokens for automation, scoped and expiring.

### 7.2 Authorization from IdP claims

Roles: `viewer` (read), `operator` (scan, install, reboot), `admin`
(servers, credentials, settings, users). Phase 2 adds **scopes**: a role can be
limited to server groups ("operator on group `web-prod`").

A mapping table turns claims into roles at every login:

```yaml
auth:
  oidc:
    issuer: https://login.example.com
    role_claim: groups            # or "roles", or any custom attribute
    mappings:
      - claim_value: patch-admins
        role: admin
      - claim_value: patch-ops-web
        role: operator
        scope: group:web-prod
```

Local accounts get roles assigned in the UI.

### 7.3 Credential vault

Server credentials (SSH keys, passwords, WinRM accounts, cloud API keys) are
stored **encrypted** with envelope encryption:

- each secret is encrypted with its own data key (AES-256-GCM),
- data keys are encrypted with a **master key** that never touches the
  database: from a file/env var in a lab, or from an external KMS
  (HashiCorp Vault/OpenBao Transit, AWS KMS, Azure Key Vault / Managed
  HSM) in an enterprise (`PATCHWRIGHT_KMS`, decisions.md #32,
  docs/maintenance/keys-and-rotation.md).
- Secrets are **write-only** through the API and UI; they can be replaced but
  never read back.
- Only workers decrypt, only at job time, and every use is audit logged.
- "Use once, don't store" is always an option.

### 7.4 Other

- Host key / certificate pinning for SSH and WinRM-over-HTTPS (trust on first
  use, with an admin approval option).
- Validation scripts (Phase 2) are versioned and only admins can edit them,
  since they execute on servers.

---

## 8. Data model (first cut)

```
servers(id, hostname, address, os_family, os_version, transport_order[],
        credential_id, agent_id, last_scan_at, reboot_required, tags[])
packages(server_id, name, version, arch, source)
updates(server_id, name, current_version, new_version, severity, advisory, kb)
credentials(id, name, kind, ciphertext, wrapped_key, created_by)
agents(id, server_id, cert_fingerprint, version, last_seen_at)
jobs (River)  + job_results(job_id, server_id, status, output, result_json)
reboot_dependencies(before_server_id, after_server_id)   -- DAG edges
users(id, username, password_hash, source[local|oidc|saml])
role_bindings(user_id, role, scope)
audit_log(id, at, actor, action, target, details_json)
```

Migrations with `goose` or `golang-migrate`; queries generated with `sqlc`
(type-safe Go from plain SQL).

---

## 9. Web UI

React + TypeScript + Vite, built into static files embedded in the Go binary
(`embed`), so the server serves its own UI with no separate container.

Phase 1 screens: login, server list (filter by OS / reboot required / updates
pending), server detail (packages, available updates, job history), add/edit
server, credentials, users and role mappings, audit log.

---

## 10. Deployment

- **Lab:** `docker compose up` gives Postgres + one `patchwright` container
  running all roles.
- **Enterprise:** separate `server`, `worker` (N replicas) and `gateway`
  deployments; Helm chart later. External Postgres, external KMS.
- Config via a YAML file plus environment variable overrides.
- Container images published to GHCR from GitHub Actions.

---

## 11. Repository layout

```
cmd/patchwright/          main for server/worker/gateway roles
cmd/patchwright-agent/    the agent
internal/transport/       ssh, winrm, winrpc (RPC over SMB), agent
internal/osdriver/        apt, dnf, yum, zypper, windows (+ testdata fixtures)
internal/snapshot/        vmware, nutanix, aws, azure  (Phase 2)
internal/jobs/            job kinds and the River setup
internal/auth/            local, oidc, saml, role mapping
internal/vault/           credential encryption
internal/store/           SQL, migrations, sqlc output
web/                      React UI
deploy/                   compose file, Helm chart later
docs/                     this document and friends
```

---

## 12. Phases

| Phase | Scope |
|-------|-------|
| **1** | Server registry, SSH + WinRM transports, apt/dnf/yum/zypper/windows drivers, scan inventory and updates, manual *Install updates* and separate *Reboot*, job logs, audit log, local accounts + OIDC with claim-based roles, credential vault, reboot dependency data entry |
| **Agent** | Agent binary, enrollment, gateway, deploy-from-app |
| **2** | Server groups, deployments and scheduling, reboot dependency planner, validation scripts, snapshot providers with revert on failed validation, group-scoped roles, SAML |

## 13. Open questions

1. Should Phase 1 also manage which updates to install (e.g. "security only",
   exclude a package), or is "install all available" enough to start?
2. Windows: do your servers use WSUS, or Microsoft Update directly? (Affects
   whether we also read WSUS approvals.) *Answered: the device's own
   configuration by default, with a per-server/group bypass to Microsoft
   Update or Windows Update and Microsoft Update Catalog imports; see
   [windows-update-source.md](windows-update-source.md).*
3. Do you want a CLI (`patchwright servers list`, etc.) in Phase 1, or UI only?
