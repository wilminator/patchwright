# Snapshot providers (Phase 2)

Before patching a server Patchwright can snapshot the VM it runs on, and
revert to that snapshot if post-patch validation fails. Code:
[`internal/snapshot`](../internal/snapshot) (core, store, REST, service)
and one subpackage per provider kind.

## Concepts

| Term | Meaning |
|---|---|
| **Provider** | One vCenter / Prism Central / AWS account / Azure subscription (`snapshot_providers`). Settings are JSON; the secret is kind-specific JSON sealed by the vault. |
| **Target** | Per-server row (`server_snapshot_targets`) saying which provider owns the server's VM, plus optional explicit ids so the VM doesn't have to be guessed. |
| **Snapshot record** | Row in `snapshots` with status, the provider's `SnapshotRef` (JSON) and who asked. Kept after deletion for history. |

### Target fields

Generic fields whose meaning depends on the provider kind. Explicit ids
always win; without them `Locate` matches on the server's address/hostname
and **fails with "more than one vm matches" rather than guessing**.

| Field | vmware | nutanix | aws | azure |
|---|---|---|---|---|
| `vm_id` | MoRef (`vm-42`) | VM extId | instance id | VM resource id |
| `vm_name` | inventory name | VM name | `Name` tag | VM name (+`resource_group`, else subscription-wide) |
| `instance_uuid` | config.instanceUuid | | | |
| `region` | | | overrides provider region | |
| `resource_group` | | | | with `vm_name` |
| automatic match | guest IP → guest hostname → VM name (needs VMware Tools) | NIC IP → VM name | private IP → public IP → private DNS → `Name` tag | VM name / computer name (no IP match) |

### Snapshot lifecycle

```
creating ──ok──▶ ready ──revert──▶ reverting ──ok──▶ reverted
    │             │  ▲                 │ fail (Error set)   │
    ▼ fail        │  └─────────────────┘                    │
  failed          └──delete──▶ deleting ──▶ deleted ◀───────┘
```

A failed revert or delete goes back to the previous status with `error`
set, because the snapshot still exists. Status changes are guarded in SQL
(`SetSnapshotStatus`), so two reverts of the same snapshot can't race.

## Providers

| Kind | Snapshot | Revert | Typical revert time |
|---|---|---|---|
| `vmware` | `CreateSnapshot_Task` (disk only, optional quiesce) | `RevertToSnapshot_Task`, then power on if it was on | 1-2 min |
| `nutanix` | v4 recovery point (`CRASH_CONSISTENT` / `APPLICATION_CONSISTENT`) | vmm `$actions/revert`, then power on if it was on | 1-5 min |
| `aws` | `CreateSnapshots` (all EBS volumes, same instant) | data volumes: stop, new volume from snapshot, detach/attach, start; root: `CreateReplaceRootVolumeTask` | 5-20 min |
| `azure` | incremental snapshot per managed disk | deallocate, new disk per snapshot, swap OS + data disks on the VM, start | 5-15 min |

Each subpackage's package comment documents the exact procedure, settings,
secret and the minimum permissions.

### Settings and secrets

| Kind | Settings | Secret |
|---|---|---|
| `vmware` | `endpoint` (host or URL), `datacenter`, `insecure`, `quiesce` | `{"username","password"}` |
| `nutanix` | `endpoint` (Prism Central, port 9440 default), `insecure`, `quiesce` | `{"username","password"}` |
| `aws` | `region` (required), `endpoint`, `skip_data_volumes`, `delete_replaced_volumes` | optional `{"access_key_id","secret_access_key","session_token"}`; empty = default chain (instance role) |
| `azure` | `subscription_id` (required), `snapshot_resource_group`, `delete_replaced_disks` | optional `{"tenant_id","client_id","client_secret"}`; empty = DefaultAzureCredential |

Unknown settings keys are rejected (catches typos). The provider is built
once on save, so malformed settings/secrets fail at save time.

### Nutanix endpoints

Prism Central v4 (`/api/...`): `vmm/v4.0/ahv/config/vms` (list/get,
`$actions/revert`, `$actions/power-on`),
`dataprotection/v4.0/config/recovery-points` (create/get/delete),
`prism/v4.0/config/tasks/{id}` (poll). Mutations send `NTNX-Request-Id`
and `If-Match` with the entity's ETag. These follow the published v4.0 API
reference and are tested against a fake, not yet against a live cluster.

## Retention

`retention_hours` on the provider (0 = keep forever). The pruner
(`Service.Prune`, looped by `Service.RunPruner`) deletes every snapshot
whose age exceeds its provider's **current** retention, so shortening
retention applies to existing snapshots. Old snapshots cost money on
clouds and slow down vSphere VMs (delta disks keep growing).

## REST API (`/api/v1`)

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/snapshot-providers` | admin | `{"items": [ProviderConfig], "kinds": [...]}` |
| POST | `/snapshot-providers` | admin | `{"name","kind","settings","retention_hours","secret"}` → 201 |
| GET | `/snapshot-providers/{id}` | admin | |
| PATCH | `/snapshot-providers/{id}` | admin | any of name/settings/retention_hours/secret; kind is immutable; `"secret": {}` clears it (ambient credentials) |
| DELETE | `/snapshot-providers/{id}` | admin | 409 while targets or live snapshots use it |
| POST | `/snapshot-providers/{id}/test` | admin | `{"ok": true}` or `{"ok": false, "error"}` |
| GET/PUT/DELETE | `/servers/{id}/snapshot-target` | admin | `ServerTarget` |
| POST | `/servers/{id}/snapshot-target/locate` | admin | resolves the target now → `VMRef` |
| GET | `/servers/{id}/snapshots` | viewer (per server) | `{"items": [Record]}` |
| POST | `/servers/{id}/snapshots` | operator (per server) | `{"label"}` → 202 `Record` (`creating`); poll GET `/snapshots/{id}` |
| GET | `/snapshots/{id}` | viewer (per server) | |
| POST | `/snapshots/{id}/revert` | operator (per server) | 202, runs in background |
| DELETE | `/snapshots/{id}` | admin | 202, runs in background |

The secret is write-only: responses only carry `has_secret`.

## Orchestrator integration

```go
svc := &snapshot.Service{Store: snapshot.NewPG(pool), Servers: coreStore, Sealer: sealer, Auditor: coreStore}
rec, err := svc.TakeSnapshot(ctx, serverID, "pre-patch deployment 12") // waits; errors.Is(err, snapshot.ErrNoTarget) = not configured
...
err = svc.RevertSnapshot(ctx, rec.ID) // waits
```

Both are synchronous and safe to call from a River job. The binary must
`import _ ".../internal/snapshot/all"` to register the provider kinds and
run `snapshot.Migrations` (goose, 00300+) after the core migrations.

## Decisions

- **Secrets live on the provider row**, sealed with the vault, as
  kind-specific JSON — not in the `credentials` table, whose kinds are
  SSH/WinRM only. No change to `internal/model` was needed.
- **Generic target fields** instead of one column per vendor.
- **Disk-only snapshots** everywhere; memory snapshots are slow and
  pointless before a patch that reboots.
- **Revert keeps replaced cloud disks** by default
  (`delete_replaced_volumes` / `delete_replaced_disks` to opt in).
- **HTTP snapshot/revert/delete run in the background** (202 + polling);
  the service methods the orchestrator uses are synchronous.

## OS-level snapshots

Code: [`internal/snapshot/ossnap`](../internal/snapshot/ossnap).

Physical machines have no hypervisor, and some VMs run on a hypervisor
Patchwright cannot reach or cannot match to the server. For those, the
**`os` provider** runs the operating system's own snapshot or rollback
tools **on the server itself**, through the same transport (SSH, WinRM or
the agent) that patch jobs use. No credentials are needed beyond the
server's own.

### Turning it on

Create one provider of kind `os` (only one may exist; it has no secret):

```json
POST /api/v1/snapshot-providers
{"name": "os-level", "kind": "os", "retention_hours": 72,
 "settings": {"lvm_snapshot_percent": 20, "enable_system_protection": false}}
```

From then on, **every server without a `snapshot-target` uses it**: the
deployment snapshot step, and manual `POST /servers/{id}/snapshots`. A
server that has a hypervisor/cloud target always uses that target, even if
locating its VM fails (an admin chose it; silently downgrading would hide
a broken target). You can also point a server's target at the `os`
provider explicitly, e.g. a VM whose hypervisor you don't want used.

| Setting | Default | Meaning |
|---|---|---|
| `lvm_snapshot_percent` | 20 | LVM snapshot size as % of the root LV, capped by the VG's free space |
| `lvm_min_size_mb` | 1024 | below this much usable space, LVM is not offered |
| `enable_system_protection` | false | Windows clients: turn System Protection on for the system drive if it is off (reserves disk space) |
| `windows_vss` | false | Windows Server: also keep a VSS shadow copy for **manual** file recovery (never used by revert) |
| `disable_package_rollback` | false | refuse the package-level methods, so only hosts with a disk-level method count as protected |
| `reboot_timeout_minutes` | 45 | how long a revert waits for the host to come back after its restart |

Set `retention_hours`: LVM snapshots slow writes and fill up, btrfs/ZFS
snapshots pin disk space.

### Capability matrix

Each snapshot detects the host's best method and stores it in the ref
(`ref.extra.method`), so revert and delete use the same method later.

| Method | Host | Snapshot | Revert | `full_rollback` | `requires_reboot` |
|---|---|---|---|---|---|
| `snapper` | btrfs root with a snapper `root` config (SUSE default) | `snapper create --type single` | `snapper rollback N`, reboot | yes | yes |
| `lvm` | root on LVM, enough free VG space (or a thin LV) | `lvcreate -s` (sized by settings) | `lvconvert --merge` (happens at the next boot), reboot | yes | yes |
| `zfs` | ZFS root dataset | `zfs snapshot` | `zfs rollback` of the running root, immediate reboot | yes | yes |
| `dnf_history` | dnf / yum, no disk-level method | records the last transaction id | `dnf history rollback <id>` (undoes every later transaction) | no | no |
| `package_versions` | apt / zypper, no disk-level method | writes every installed version to `/var/lib/patchwright/ossnap/<name>.pkgs` | reinstalls the old version of every changed or removed package | no | no |
| `restore_point` | Windows client with System Protection on (or `enable_system_protection`) | `Checkpoint-Computer` | `Restore-Computer` in a SYSTEM scheduled task; Windows restarts; the result is checked after | yes* | yes |
| `kb_uninstall` | Windows Server, or a client without System Protection | records installed KBs (+ optional VSS shadow copy) | `wusa /uninstall /kb:N /quiet /norestart` for every KB added since, in a SYSTEM task; restart if any needs it | no | yes (if needed) |

\* System Restore restores system files, the registry and installed
programs, not user documents.

Probe a server without changing anything (operator on that server):

`GET /api/v1/servers/{id}/os-snapshot/capabilities` →
`{"os_family", "methods": [MethodInfo], "best": MethodInfo|null, "notes": [...], "provider_configured", "has_target"}`.
`notes` explains why a better method is missing (e.g. "volume group rhel
has 100 MiB free"). It works before the `os` provider exists (default
settings) so you can see what you would get. 502 means the server could
not be reached.

### Deployments

When a plan has `snapshot: true`, each server gets: its hypervisor/cloud
target if it has one → else the `os` provider if it is configured and finds
a method → else the plan's `snapshot_required` decides: `true` (default,
also for plans saved before this option existed) fails that server before
installing; `false` installs without a snapshot and sets the server's
`snapshot_note`. Errors other than "nothing can snapshot this server"
(an unreachable vCenter, a failed `lvcreate`) always fail the server.

Reverts that restart the host wait until it answers with a **new boot id**
(`/proc/sys/kernel/random/boot_id`, Windows `LastBootUpTime`), polling with
backoff like the reboot job, up to `reboot_timeout_minutes`.

### Limitations (read before relying on it)

- **Only the root file system is protected.** Separate `/var`, `/home`,
  `/opt`, database volumes etc. are not rolled back by `lvm`/`zfs`; on
  SUSE, the subvolumes snapper excludes (`/var`, `/home`, `/srv`, ...) are
  not rolled back either. Package databases live on root on current
  distributions, so packages and their files stay consistent.
- **`/boot` on its own partition** (usual with LVM) is outside the root
  snapshot but must match the kernel modules in it. Patchwright archives
  `/boot` (without nested mounts such as `/boot/efi`) before an `lvm`/`zfs`
  snapshot and restores it on revert, after scheduling the merge and
  before the restart. The EFI system partition is not touched (its
  bootloader serves every kernel). If the restore fails, the error says
  so; fix `/boot` before restarting.
- **LVM classic snapshots overflow.** If more data changes than the
  snapshot holds, LVM marks it invalid and it can no longer be merged;
  revert refuses with a clear error. Thin LVs avoid this but need free
  space in the thin pool. A snapshot also slows writes while it exists.
- **ZFS** rolls back the running root in place and restarts at once;
  processes briefly see files change underneath them. It refuses if newer
  snapshots of the dataset exist (it never destroys them). Boot-environment
  tools (zectl, bectl) are safer where installed; they are not used yet.
- **Package-level methods are not snapshots.** They undo package changes
  only (not configuration edits made by maintainer scripts, data
  migrations, or new packages pulled in as dependencies, which are left
  installed). They need the **old package versions to still be
  downloadable**: Ubuntu/Debian archives often drop superseded versions,
  so `package_versions` is best effort. `dnf history rollback` has the
  same requirement and may refuse transactions it cannot invert.
- **Windows restore points**: Windows makes at most one per 24 hours by
  default; Patchwright sets `SystemRestorePointCreationFrequency` to 0 for
  the call and restores the previous value. System Protection must be on
  for the system drive (or `enable_system_protection` set), and Group
  Policy can disable it. Detection uses the `RPSessionInterval` registry
  value, which says "on for some drive", not specifically the system
  drive; creation then verifies the point really exists. A restore can take
  a long time and is undone by Windows itself if it fails; Patchwright
  reads `SystemRestore.GetLastRestoreStatus()` after the restart.
- **Windows KB uninstall is best effort.** Servicing stack updates cannot be
  removed, and on Windows 10 / Server 2016 and later some combined
  cumulative updates refuse `wusa /uninstall` (exit 87 etc.); those KBs are
  listed in the error. Only updates `Get-HotFix` lists are seen (not
  Defender definitions or driver updates). `wusa` refuses to run in remote
  sessions, hence the SYSTEM scheduled task (same pattern as installs).
  The optional VSS shadow copy is for copying files back by hand; it is not
  a rollback.
- **Delete needs the server.** Deleting an OS-level snapshot runs on the
  host; if the host is gone, the pruner keeps retrying and logging. Restore
  points and dnf history leave nothing to delete (Windows ages restore
  points out itself).
- Every method is tested against recorded command output (fake transport),
  not yet against live hosts of every distribution.
