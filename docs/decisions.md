# Decision log

Decisions made while building, with the question, the options, and the pick.
Mike asked that open questions be documented and the recommended answer
chosen so work keeps moving. Anything here can be revisited.

| # | Question | Decision | Why |
|---|----------|----------|-----|
| 1 | Phase 1 install selection: all only, or selectable? | **All, a chosen package list, or security-only** (`InstallParams`) | Cheap to support in every package manager; "security only" is the most common enterprise ask |
| 2 | WSUS or Microsoft Update? | **Use whatever source the server is already configured for**; show the configured WSUS URL in inventory | WUA honors the server's policy automatically; no extra integration needed |
| 3 | CLI in Phase 1? | **No.** REST API with documented endpoints; CLI later | UI + API covers Phase 1; a CLI is a thin wrapper we can add any time |
| 4 | Database access: sqlc or hand-written? | **Hand-written SQL with pgx v5**, migrations with goose (embedded) | No code generator to install in CI; queries stay plain SQL |
| 5 | Job queue | **River** (Postgres-backed) | No extra broker; transactional enqueue |
| 6 | HTTP router | **stdlib `net/http` ServeMux** (Go 1.22 patterns) | No dependency, method + path params built in |
| 7 | Web UI stack | **React + TypeScript + Vite + TanStack Query + React Router, plain CSS** | Common, well documented, no heavy component library to fight |
| 8 | Agent protocol | **mTLS TCP connection multiplexed with yamux; JSON-framed exec/put requests per stream** | No protobuf code generation; streams map 1:1 to `Transport.Run` |
| 9 | Config | **YAML file + `PATCHWRIGHT_*` env overrides** | Works for Compose and Kubernetes |
| 10 | SSH host keys | **Trust on first use**, pin SHA256 fingerprint on the server record; mismatch fails the job | Safe default without manual key import; admin can reset the pin |
| 11 | WinRM default | **HTTPS on 5986 with NTLM**; HTTP 5985 allowed per server | Encrypted by default; Kerberos later |
| 12 | Master key for the vault (lab) | **32-byte key from `PATCHWRIGHT_MASTER_KEY` (base64) or a key file**; refuse to start without one | Never store the key in the database |
| 13 | Bootstrap admin | **`PATCHWRIGHT_ADMIN_PASSWORD` if set, otherwise generate one and log it once** when no users exist | Works unattended and interactively |
| 14 | Password hashing | **argon2id** (`golang.org/x/crypto/argon2`) | Current OWASP recommendation |
| 15 | Windows install on 2012 R2 | **PowerShell 4.0 compatible scripts, scheduled task as SYSTEM** | WUA blocks installs from remote sessions |
| 16 | Go dependency versions | **Pinned to releases that still support Go 1.24** (several latest releases require Go 1.25/1.26); build with `GOTOOLCHAIN=local` | Keeps one toolchain for server and agent |
| 17 | First scan of a server | **One "baseline" history row**, not one "installed" row per package | Keeps update history meaningful |
| 18 | Agent service account | **Linux: `patchwright` system user + sudoers (full by default, `--sudo-mode=restricted` optional). Windows: local `patchwright-svc` admin with interactive/RDP/network logon denied; LocalSystem fallback on domain controllers, gMSA optional** | Isolated identity that can still elevate for patching (see docs/agent.md) |
| 19 | Agent gateway | **One TLS 1.3 port (8443) split by ALPN** between enrollment HTTP and the yamux tunnel; agents pin the CA fingerprint, not the hostname | One firewall rule; survives NAT/DNS changes |
| 20 | Master key rotation | **Key ring**: wrapped keys carry an 8-byte key id; `patchwright_master_key_previous` is unwrap-only; `patchwright rewrap-secrets` moves everything to the current key | Zero-downtime rotation |
| 21 | Secret file permissions | **0644 files inside a 0700 `deploy/secrets/` directory** | Non-Swarm Docker keeps host ownership; containers run as uid 65532 / 999 |
| 22 | Imports | **Preview then apply; match by source id, then address, then name; ambiguous = conflict; never auto-delete** | Safe, idempotent re-syncs |
| 23 | Unsupported image-based OSes | **SLE Micro, Fedora CoreOS/Silverblue etc. return a clear error** until a transactional-update driver exists | Avoids half-working patching |
| 24 | Background loops | **Run in the worker role**; agent tunnels need worker and gateway in the same process | Simple scaling story; documented in docs/deployment/production.md |
| 25 | Snapshots for physical servers / VMs no hypervisor provider can identify | **OS-level provider (`kind: "os"`) that runs the host's own tools over the server's transport**: snapper, LVM, ZFS when the root file system allows it; otherwise package-level rollback (dnf history, recorded apt/zypper versions, Windows restore point or KB uninstall). Used only when the server has no hypervisor target; `snapshot_required` (default true) decides what happens when nothing can protect a server | Works everywhere Patchwright can already connect; each method reports `full_rollback` / `requires_reboot` so nobody mistakes a package rollback for a disk snapshot (docs/snapshots.md) |
| 26 | XFS roots in the OS-level provider (freeze, no-LVM layouts) | **No manual `fsfreeze`; `sync` then `lvcreate -s`** (device-mapper freezes and thaws during the snapshot). Thin root → thin snapshot, refused when the pool is ≥ 90 % full; classic root → sized snapshot as before. XFS without LVM → package-level only (`full_rollback: false`) with a note naming the cloud's snapshot target (DMI vendor), plus a best-effort **reflink copy of `/etc`** (manual recovery only, never restored automatically; `disable_reflink_backup`). Stratis root → detected and noted, not snapshotted. Capabilities endpoint adds target advice | `fsfreeze -f /` before `lvcreate` deadlocks (LVM writes `/etc/lvm/archive` on the frozen root) and fsfreeze(8) says it is unnecessary for dm devices; restoring `/usr` or the RPM database onto a running root is not a rollback, `dnf history rollback` is; Stratis root revert is too rare and new to support blind (docs/snapshots.md "XFS root file systems") |
