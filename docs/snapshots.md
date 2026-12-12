# Snapshot providers

Before patching a server Patchwright can snapshot the VM it runs on, and
revert to that snapshot if post-patch validation fails. Code:
[`internal/snapshot`](../internal/snapshot) (core, store, REST, service)
and one subpackage per provider kind.

## In the UI

**Administration > Snapshot providers** (admin) lists the providers; **Add**
opens the form for the kind you pick.

![The snapshot providers list](images/snapshot-providers.png)

![The Add snapshot provider dialog](images/snapshot-provider-add.png)

A server's **Snapshots** tab sets its target, shows which OS-level methods
it supports and lists its snapshots.

![The Snapshots tab of a server](images/server-snapshots.png)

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
| `kvm` | libvirt internal snapshot (all-qcow2 VMs) or ZFS/LVM snapshot of the VM's block devices | `snapshot-revert`, or power off + `zfs rollback` / `lvconvert --merge` + start | < 1 min + boot |
| `truenas` | `pool.snapshot.create` on each zvol | power off, `pool.snapshot.rollback` each zvol, start | < 1 min + boot |

Each subpackage's package comment documents the exact procedure, settings,
secret and the minimum permissions.

### Settings and secrets

| Kind | Settings | Secret |
|---|---|---|
| `vmware` | `endpoint` (host or URL), `datacenter`, `insecure`, `quiesce` | `{"username","password"}` |
| `nutanix` | `endpoint` (Prism Central, port 9440 default), `insecure`, `quiesce` | `{"username","password"}` |
| `aws` | `region` (required), `endpoint`, `skip_data_volumes`, `delete_replaced_volumes` | optional `{"access_key_id","secret_access_key","session_token"}`; empty = default chain (instance role) |
| `azure` | `subscription_id` (required), `snapshot_resource_group`, `delete_replaced_disks` | optional `{"tenant_id","client_id","client_secret"}`; empty = DefaultAzureCredential |
| `kvm` | see [KVM / libvirt](#kvm--libvirt-kvm) | direct SSH only: `{"username", "password" or "private_key" (+ "passphrase")}` |
| `truenas` | see [TrueNAS](#truenas-truenas) | `{"api_key"}` |

Unknown settings keys are rejected (catches typos). The provider is built
once on save, so malformed settings/secrets fail at save time.

### Nutanix endpoints

Prism Central v4 (`/api/...`): `vmm/v4.0/ahv/config/vms` (list/get,
`$actions/revert`, `$actions/power-on`),
`dataprotection/v4.0/config/recovery-points` (create/get/delete),
`prism/v4.0/config/tasks/{id}` (poll). Mutations send `NTNX-Request-Id`
and `If-Match` with the entity's ETag. These follow the published v4.0 API
reference and are tested against a fake, not against a live cluster.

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

## Snapshot policy

A **policy** says whether and how a server is snapshotted before patching.
Code: [`internal/snapshot/policy.go`](../internal/snapshot/policy.go).

| Mode | Before patching |
|---|---|
| `auto` (default) | the server's hypervisor/cloud target if it has one, else the [OS-level provider](#os-level-snapshots) if one exists |
| `none` | no snapshot; the server is patched unprotected on purpose |
| `hypervisor` | a hypervisor/cloud provider only, never the OS level. `provider_id` picks the provider; without it the server's own [target](#target-fields) is used |
| `os` | the OS-level provider only. `method` forces one [method](#capability-matrix); without it the best available is used |

Set a policy per server (Server → **Snapshots** tab → **Snapshot policy**)
or as a default for a group (**Groups** page, **Pre-patch snapshot**
column). A server's own policy wins over its groups'; with neither, the
mode is `auto`.

![A server's snapshot policy](images/snapshots/server-policy.png)

![Choosing a policy: inherit, automatic, none, hypervisor/cloud or OS level](images/snapshots/server-policy-edit.png)

![Group defaults in the Pre-patch snapshot column of the Groups page](images/groups-list.png)

- **Several groups.** A group whose default snapshots beats one that says
  `none` (a server in a protected group stays protected); among the rest,
  the lowest group id wins.
- **`hypervisor` with a provider** and no target row for the server: the
  VM is matched by address and name, like a target without explicit ids.
  If the server has a target on that same provider, its ids are used.
- **`os` with a forced method** the server does not offer fails the
  snapshot with the reason, instead of using another method.
- **`none` and deployments.** A deployment skips the snapshot step for
  that server and notes `installed without a snapshot: its snapshot policy
  is none` on its row. The plan's `snapshot_required` only governs servers
  that are *expected* to be snapshotted, so `none` is never a failure. A
  plan with `revert_on_failure` cannot revert such a server.
- **Manual snapshots** (`POST /servers/{id}/snapshots`) on a `none` server
  answer 409 `snapshots are turned off for this server`.
- A provider named by a policy cannot be deleted until the policy changes.

REST (admin): `GET|PUT|DELETE /servers/{id}/snapshot-policy` and
`GET|PUT|DELETE /groups/{id}/snapshot-policy`; the body is
`{"mode": "...", "provider_id": 0, "method": ""}`. `GET` on a server
returns `{"override": Policy|null, "effective": {mode, provider_id, method,
source: "server"|"group"|"default", group_id}}`; `GET` on a group is 404
when it has no default.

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

From then on, every server whose [policy](#snapshot-policy) is `auto` and
that has no `snapshot-target` uses it, as does every server whose policy
is `os`: the deployment snapshot step, and manual
`POST /servers/{id}/snapshots`. An `auto` server that has a hypervisor/cloud
target always uses that target, even if locating its VM fails (an admin
chose it; silently downgrading would hide a broken target). To keep a VM
off its hypervisor, give it policy `os`.

| Setting | Default | Meaning |
|---|---|---|
| `lvm_snapshot_percent` | 20 | LVM snapshot size as % of the root LV, capped by the VG's free space |
| `lvm_min_size_mb` | 1024 | below this much usable space, LVM is not offered |
| `enable_system_protection` | false | Windows clients: turn System Protection on for the system drive if it is off (reserves disk space) |
| `windows_vss` | false | Windows Server: also keep a VSS shadow copy for **manual** file recovery (never used by revert) |
| `disable_package_rollback` | false | refuse the package-level methods, so only hosts with a disk-level method count as protected |
| `disable_reflink_backup` | false | do not keep the copy-on-write copy of `/etc` that package-level snapshots make on a reflink-enabled XFS root ([XFS](#xfs-root-file-systems)) |
| `reboot_timeout_minutes` | 45 | how long a revert waits for the host to come back after its restart |

Set `retention_hours`: LVM snapshots slow writes and fill up, btrfs/ZFS
snapshots pin disk space.

### Capability matrix

Each snapshot detects the host's best method and stores it in the ref
(`ref.extra.method`), so revert and delete use the same method later.

| Method | Host | Snapshot | Revert | `full_rollback` | `requires_reboot` |
|---|---|---|---|---|---|
| `snapper` | btrfs root with a snapper `root` config (SUSE default) | `snapper create --type single` | `snapper rollback N`, reboot | yes | yes |
| `lvm` | root on LVM, enough free VG space (or a thin LV whose pool is below 90 %) | `sync`, then `lvcreate -s` (classic: sized by settings; thin: in the pool) | `lvconvert --merge` (happens at the next boot), reboot | yes | yes |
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

When a plan has `snapshot: true`, each server gets what its
[policy](#snapshot-policy) says: `none` → no snapshot (never a failure);
`auto` → its hypervisor/cloud target if it has one, else the `os` provider
if it is configured and finds a method; `hypervisor` / `os` → that kind
only. If the policy cannot be satisfied, the plan's `snapshot_required`
decides: `true` (default,
also for plans saved before this option existed) fails that server before
installing; `false` installs without a snapshot and sets the server's
`snapshot_note`. Errors other than "nothing can snapshot this server"
(an unreachable vCenter, a failed `lvcreate`) always fail the server.

#### Installs that cannot be undone

Without a snapshot of the whole system the only way back is to reinstall
the old package versions, and that works only while the repositories still
offer them (Ubuntu, for one, drops superseded versions quickly). Before a
deployment installs on a server, Patchwright works out two things:

1. **What snapshot the server would get.** *Full* (hypervisor/cloud
   snapshot, or an OS-level snapper, LVM, ZFS snapshot or Windows restore
   point) restores the whole system. *Package* (the `dnf_history`,
   `package_versions` and `kb_uninstall` methods) only restores package
   versions. *None* means nothing can snapshot the server.
2. **Whether the pending updates can be undone.** For every update that
   replaces an installed package, the package manager (`apt-cache madison`,
   `dnf`/`yum list --showduplicates`, `zypper search -s`) is asked whether
   the version that is installed now can still be downloaded. A check that
   cannot be done (no package manager found, the query failed) and every
   Windows server count as *cannot be undone*, because many Windows updates
   cannot be uninstalled.

A server is **blocked** when it has no *full* snapshot **and** its updates
cannot all be undone. A blocked server does not install unless the
deployment was started with an acknowledgment for that server; it fails
before anything is installed, with `blocked: ...` as its error. With an
acknowledgment it installs and its row's `snapshot_note` says `installed
although ... (acknowledged by <user>)`.

In the UI this is a second step after the usual **Start** confirmation. It
appears only when at least one server is blocked, lists those servers and why,
and offers the checkbox **Proceed without a snapshot on these servers**. With
the box ticked the blocked servers install; unticked, they are left out and the
rest of the deployment runs.

![The usual confirmation](images/deployment-start-confirm.png)

![The second step: servers whose updates cannot be undone](images/deployment-start-unprotected.png)

These cases never block, because the choice was made explicitly:

- the server's [snapshot policy](#snapshot-policy) is `none` (unless the plan
  says *Snapshot all servers*, which snapshots it and applies the check);
- the plan's snapshot mode is `skip`.

Plans started by a [schedule](deployments.md) cannot be acknowledged: a
blocked server in a scheduled run does not install. Fix its protection
(add a hypervisor/cloud target or an OS-level method), or start the plan by
hand and tick the box.

REST: `POST /api/v1/deployment-plans/{id}/preflight` (operator on every
target) returns `{"items": [{server_id, name, protection:
full|package|none|disabled|skipped, protection_detail, undo: {manager, total,
not_undoable, names, unknown, reason}, blocked, reason, error}]}`. It only
reads from the servers. `POST /api/v1/deployments` takes
`"acknowledge_unprotected_server_ids": [ids]` (each must be a target of the
plan); the run keeps them as `acknowledged_unprotected_server_ids`. The
check runs again when each server's turn comes, so a deployment started
through the API without a preflight is gated the same way.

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
  tools (zectl, bectl) are safer where installed; they are not used.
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
  not against live hosts of every distribution.

### XFS root file systems

XFS is the default root file system on RHEL, Rocky, Alma, Oracle Linux,
CentOS and Amazon Linux. XFS itself has **no snapshots**, so what can be
protected depends on what is underneath it:

| Layout | Typical on | Method | Full rollback |
|---|---|---|---|
| XFS on a classic LVM LV | RHEL/Rocky/Alma/OL default install | `lvm` (needs free VG space) | yes |
| XFS on a thin LV | installer's "LVM Thin Provisioning" | `lvm` (thin snapshot) | yes |
| XFS on a partition, reflink=1 | cloud images, AL2023 (check `xfs_info`) | `dnf_history` + reflink copy of `/etc` | no |
| XFS on a partition, reflink=0 | Amazon Linux 2, file systems made before RHEL 8 | `dnf_history` / `yum` history | no |
| Stratis | rare (Technology Preview in RHEL 8/9) | `dnf_history` | no |

**Consistency.** A snapshot of a mounted file system must not catch a
write half-done. Patchwright does **not** run `fsfreeze` (or
`xfs_freeze`): `lvcreate` suspends the origin through device-mapper, and a
dm suspend freezes the file system on it and thaws it on resume, for XFS
and every other type ("fsfreeze is unnecessary for device-mapper
devices", fsfreeze(8), util-linux). Freezing `/` by hand would be
harmful: `lvcreate` writes its metadata backup to `/etc/lvm/archive` and
`/etc/lvm/backup` on that frozen root and would block forever, and so
would sudo and journald, so the thaw step would never run; a frozen root
needs the console. Patchwright runs `sync` first instead, so the freeze
inside `lvcreate` has few dirty pages to flush and stays short (a long
flush is the usual cause of "`lvcreate -s` hangs").

**Thin vs classic.** A thin root (lv_attr starting with `V`) gets a thin
snapshot: no size, no free VG space needed, never invalid. But it
allocates from the thin pool as blocks change, and a full pool stops
writes on every LV in it, so Patchwright refuses when the pool's data
usage is 90 % or more. A classic root needs free extents in the VG
(`lvm_snapshot_percent`, `lvm_min_size_mb`) and becomes invalid if it
fills; revert then refuses.

**Revert** is the same for XFS as for ext4: `lvconvert --merge` on the
in-use root is deferred ("Merging of snapshot ... will occur on next
activation"), the reboot activates the VG in the initramfs, and the merge
runs there; the root is usable at once while blocks copy back in the
background. The snapshot was taken while the file system was frozen, so what
comes back is a clean, consistent image.

**Mounting a snapshot** (Patchwright never does; you might, to copy a
file out): an LVM snapshot of XFS has the same file system UUID as the
origin, and XFS refuses to mount a second file system with a UUID already
mounted. Use `mount -o ro,nouuid /dev/rhel/<snapshot> /mnt`.

**XFS without LVM** (Amazon Linux, most cloud images, "Standard
Partition" installs): there is no block layer to snapshot from inside the
OS. Patchwright reports `full_rollback: false`, uses the package-level
method, and the capabilities `notes` say how to get more: on EC2 (DMI
vendor "Amazon EC2") "add an aws snapshot target" (EBS), on Azure an
`azure` target, elsewhere a hypervisor target. Deployments always prefer a
server's target over the `os` provider, so adding one is all it takes.

**Reflink copy of `/etc`.** When such a root has `reflink=1` (`xfs_info /`;
the mkfs.xfs default since xfsprogs 5.1 upstream and RHEL 8; it cannot be
turned on later), the package-level snapshot also runs
`cp -a --reflink=always /etc /var/lib/patchwright/ossnap/<name>-etc`.
Reflink copies share data blocks until a file changes, so this is almost
free. It is for **manual** recovery of configuration files that package
scripts rewrote, which `dnf history rollback` does not undo; revert never
copies it back (restoring `/etc` wholesale would undo unrelated changes
such as password or certificate updates). Why not `/usr`, `/boot` or the
RPM database too: copying them back onto a running system is not a
rollback (running programs keep the old files, and the RPM database would
stop matching the disk); `dnf history rollback` restores packages
properly. If reflink fails (for example `/var` is a separate file system
from `/etc`) there is simply no copy; the snapshot itself still succeeds.
Delete removes the copy. Turn it off with `disable_reflink_backup`.

**Stratis** roots are detected and reported, not snapshotted: `stratis
filesystem snapshot` exists, but reverting the running root is not
supported by Patchwright.

**Recommendation for full rollback on XFS:** put the root on LVM with
free space in the VG (about 20 % of the root LV), or better on a thin LV,
or snapshot the VM through its hypervisor or cloud (a snapshot target).

## Hyper-V (`hyperv`)

Code: [`internal/snapshot/hyperv`](../internal/snapshot/hyperv). Works with
Hyper-V on Windows Server 2012 R2 and later and with client Hyper-V on
Windows 10/11 Pro/Enterprise; both use the same PowerShell module.

### How it works

Hyper-V has no REST API, so Patchwright runs small PowerShell scripts
(`internal/snapshot/hyperv/scripts/*.ps1`) **on the Hyper-V host** using
the Hyper-V module, the same way it runs Windows Update scripts on a
patched server: JSON between `===PW-BEGIN===` / `===PW-END===` markers,
PowerShell 4.0 syntax (checked by `internal/pslint`), parameters passed
as base64 JSON so no value can break the script.

| Step | Cmdlets |
|---|---|
| Locate | `Get-VM` (+ network adapters' `IPAddresses`), KVP data exchange via CIM `Msvm_KvpExchangeComponent` for the guest FQDN / OS name |
| Snapshot | `Checkpoint-VM -Passthru`; the VM state is recorded |
| Revert | `Stop-VM -TurnOff` (if running), `Restore-VMSnapshot`, `Start-VM` if it was running, then poll until `State=Running` and `Heartbeat=Ok*` |
| Delete | `Remove-VMSnapshot`, then wait (max 10 min) for `MergingDisks` to clear |
| Test | Hyper-V module present; account is Administrators, Hyper-V Administrators or SYSTEM |

### Settings and secret

Choose **one** way to reach the host:

| Setting | Meaning |
|---|---|
| `host_server_id` | **Recommended.** The id of a Patchwright server that *is* the Hyper-V host. Its own transport list and credential are used, including the **agent** tunnel, so no extra credential is stored and no WinRM port has to be open. The secret is ignored. |
| `address`, `port`, `use_http`, `insecure` | Direct WinRM to a host Patchwright does not manage (HTTPS/5986 by default; `use_http` = 5985). Secret: `{"username": "HV01\\svc-pw", "password": "..."}`. |
| `checkpoint_type` | `""` (default) = use the VM's own setting; `"standard"` or `"production"` (= ProductionOnly) forces one for Patchwright's checkpoint. |
| `heartbeat_timeout_seconds` | How long Revert waits for the guest heartbeat (default 300). |
| `skip_heartbeat` | Return right after the VM is started. |

Target fields: `vm_id` = the VM's **VMId** GUID (`(Get-VM name).Id`,
braces and case don't matter), `vm_name` = Hyper-V VM name (names need not
be unique on a host; duplicates are reported as ambiguous). Automatic
match: guest IP → guest FQDN (KVP) → VM name. IP and FQDN need the
integration services running in the guest (built into current Windows and
Linux kernels; Linux also needs the `hv_kvp_daemon`, package
`hyperv-daemons` / `linux-cloud-tools`).

### Setup on the Hyper-V host

1. The account Patchwright uses must be in the local **Hyper-V
   Administrators** group (or Administrators). Without it `Get-VM`
   silently returns no VMs; the provider's **Test** checks membership.
2. Reaching the host:
   - **agent** (simplest): install `patchwright-agent` on the host. Its
     service account is a local administrator, so nothing else is needed.
   - **WinRM**: `Enable-PSRemoting`, and a non-administrator account also
     needs **Remote Management Users**. Local (non-domain) admin accounts
     over WinRM are filtered by UAC unless
     `LocalAccountTokenFilterPolicy=1`; prefer Hyper-V Administrators +
     Remote Management Users.
3. The VM must allow checkpoints (Settings → Checkpoints → "Enable
   checkpoints").

### Checkpoint types

- **Production** (Hyper-V's default since 2016 / Windows 10): the guest's
  VSS (Windows) or file-system freeze (Linux) makes the checkpoint
  application-consistent; no memory is saved. If the guest cannot do it,
  Hyper-V falls back to a Standard checkpoint. Restoring one leaves the VM
  **off**.
- **ProductionOnly**: as Production, but fails instead of falling back.
  `checkpoint_type: "production"` uses this for Patchwright's checkpoint.
- **Standard**: saves memory and device state as well (crash-consistent
  disks plus the running state). Restoring leaves the VM **saved**.

Revert starts the VM again in both cases when it was running at snapshot
time, then waits for the heartbeat. A timeout returns an error (the
disks *are* reverted) so the deployment stops and a human looks.

### Limitations

- **Failover clusters are not supported.** Scripts only see VMs on the
  node they run on; a VM that live-migrated is "not found". Managing
  another node from inside a remote session needs credential delegation
  (Kerberos double hop: CredSSP or constrained delegation), so the
  `-ComputerName <owner node>` approach is not reliable. Workaround: one
  provider per node and explicit targets, and pin patch-window VMs to a
  node (preferred owners).
- Windows Server 2012 R2 has no checkpoint types: leave `checkpoint_type`
  empty there.
- Checkpoints are not backups and slow the VM's disk I/O while they exist
  (differencing `.avhdx` disks); keep `retention_hours` short.
- VMs with pass-through disks or shared VHDX cannot be checkpointed.
- Tested against fakes of the PowerShell output, not a live host.

### Try it on a Windows 11 laptop

Patchwright in Docker under WSL2, the agent on the laptop as the Hyper-V
host transport, and a test VM.

1. **Hyper-V**: Windows 11 Pro/Enterprise/Education, elevated PowerShell:
   `Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`,
   reboot. Create a test VM (Hyper-V Manager → Quick Create, e.g. an
   Ubuntu image) on the **Default Switch** and start it.
2. **Patchwright**: follow [the lab guide](deployment/lab.md) inside WSL2,
   with `PATCHWRIGHT_PUBLIC_URL=http://localhost:8080` and
   `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR=localhost:8443` in `deploy/.env`.
   WSL2 forwards `localhost` ports to Windows, and the gateway certificate
   always includes `localhost`.
3. **Log in** (from WSL; cookie + CSRF header as in [api.md](api.md)):
   ```sh
   PW=http://localhost:8080/api/v1
   H='X-Requested-With: patchwright'
   curl -s -c jar -H "$H" -d '{"username":"admin","password":"..."}' $PW/auth/login
   ```
4. **The laptop as a server**, reached only through the agent:
   ```sh
   curl -s -b jar -H "$H" -d '{"name":"laptop","address":"localhost","transports":["agent"]}' $PW/servers
   # -> {"id": 1, ...}
   curl -s -b jar -H "$H" -d '{"server_id":1}' $PW/agents/enrollment-tokens
   ```
   Run the returned **Windows** install command in an elevated PowerShell
   on the laptop. `GET $PW/agents?server_id=1` should show it connected.
5. **The provider**, then **Test**:
   ```sh
   curl -s -b jar -H "$H" -d '{"name":"laptop hyper-v","kind":"hyperv","settings":{"host_server_id":1},"retention_hours":24}' $PW/snapshot-providers
   curl -s -b jar -H "$H" -X POST $PW/snapshot-providers/1/test   # {"ok": true}
   ```
6. **The test VM as a server** with an explicit target (the address does
   not have to be reachable just to snapshot it):
   ```sh
   curl -s -b jar -H "$H" -d '{"name":"testvm","address":"testvm","transports":["ssh"]}' $PW/servers   # id 2
   curl -s -b jar -H "$H" -X PUT -d '{"provider_id":1,"vm_name":"Ubuntu 22.04 LTS"}' $PW/servers/2/snapshot-target
   curl -s -b jar -H "$H" -X POST $PW/servers/2/snapshot-target/locate
   ```
7. **Take, change, revert**:
   ```sh
   curl -s -b jar -H "$H" -d '{"label":"laptop test"}' $PW/servers/2/snapshots   # 202, status creating
   curl -s -b jar $PW/snapshots/1                                               # ready
   ```
   Create a file in the VM, then
   `curl -s -b jar -H "$H" -X POST $PW/snapshots/1/revert` and poll until
   `reverted`: the VM restarts and the file is gone. `Get-VMSnapshot
   -VMName *` on the laptop shows the checkpoint; delete it with
   `curl -s -b jar -H "$H" -X DELETE $PW/snapshots/1`.

Instead of steps 6-7 by hand, an **import source** of kind `hyperv` with
`provider_id: 1` lists the laptop's VMs and creates their targets
([importing-servers.md](importing-servers.md)).

**Networking gotchas**

- WSL2 (and the containers in it) and the Default Switch are two separate
  NAT networks on the laptop. The snapshot path doesn't care (it goes
  container → agent tunnel → laptop), but *patching* the test VM needs
  Patchwright to reach it or the VM's agent to reach Patchwright:
  - Easiest: install the agent **in the VM** too, with `--server
    <laptop's Default Switch IP>:8443` (`ipconfig` → "vEthernet (Default
    Switch)"). With plain Docker Engine in WSL2 that port is only on the
    laptop's `localhost`; forward it once with `netsh interface portproxy
    add v4tov4 listenaddress=<that IP> listenport=8443
    connectaddress=127.0.0.1 connectport=8443` and allow TCP 8443 in
    Windows Firewall (the Default Switch is a *Public* network). Docker
    Desktop publishes on all interfaces, so only the firewall rule is
    needed. The gateway certificate must then also name that IP: set
    `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR=<that IP>:8443` (the laptop's own
    agent keeps working via `localhost`, which is always included).
  - Or use WSL "mirrored" networking (`networkingMode=mirrored` in
    `%UserProfile%\.wslconfig`, Windows 11 22H2+), which puts WSL on the
    laptop's own interfaces.
- The Default Switch hands out a **new subnet after every reboot**, so a
  VM's IP changes: use `vm_name`/`vm_id` targets (or the agent), not IPs.
  An External or Internal switch with a fixed subnet avoids this.
- A laptop that sleeps drops the agent tunnel; it reconnects on wake.

## KVM / libvirt (`kvm`)

Code: [`internal/snapshot/kvm`](../internal/snapshot/kvm). For plain Linux
KVM hosts managed with libvirt (RHEL/Rocky/Alma, Debian/Ubuntu, Fedora,
SUSE ...: anything where `virsh list` shows your VMs). **Not** for Proxmox
VE (it runs QEMU with its own `qm` tool, not libvirt) and not recommended
for TrueNAS (use [`truenas`](#truenas-truenas)).

### How it works

There is no cgo in the Patchwright binary, so the libvirt C library (and
its Go binding) is out; libvirt's own wire protocol would mean a large
hand-written client. Instead, like the Hyper-V provider, Patchwright runs
small POSIX shell scripts **on the KVM host** that call `virsh`, `zfs` and
LVM tools, through a normal transport, as root (`sudo -n` when the
credential is not root).

| Step | Commands |
|---|---|
| Locate | one script per host: `virsh list --all --uuid`, then per domain `dominfo`, `dumpxml` (disks, MACs, guest-agent channel), and for running ones `domifaddr --source lease/arp/agent` and `domhostname --source agent` (falls back to `qemu-agent-command guest-get-host-name`) |
| Snapshot, all disks qcow2 files | `virsh snapshot-create-as --atomic` (an **internal** snapshot inside the qcow2 files) |
| Snapshot, all disks zvols / LVM LVs | freeze guest file systems (`virsh domfsfreeze`, needs the guest agent) or `virsh suspend` → `zfs snapshot ds1@n ds2@n` (atomic) / `lvcreate -s` → thaw/resume from an `EXIT` trap |
| Revert (internal) | `virsh snapshot-revert [--running]` |
| Revert (storage) | checks first (snapshot exists; no newer ZFS snapshot) → `virsh destroy` → `zfs rollback` / `lvconvert --merge` → `virsh start` if it was running |
| After revert | poll until `domstate` = running and, if the VM had a connected guest agent, until `guest-ping` answers |
| Delete | `snapshot-delete` / `zfs destroy` / `lvremove`, each only if it still exists |
| Test | `virsh` installed and `virsh -c <uri> list` works for the account |

**Why internal snapshots for qcow2, and not external ones?** libvirt's
recommended *external* snapshots (overlay files) cannot be reverted with
one command: you repoint each disk at the base image and block-commit or
discard the overlay by hand, which is exactly the step that must be
boring and reliable when a patch has failed. Internal snapshots revert
with `snapshot-revert`. The cost: for a **running** VM QEMU only supports
internal snapshots that include RAM, so the VM pauses while its memory is
written into the qcow2 (a few seconds per GB) and a revert resumes it in
the running state at that moment (its clock jumps; NTP fixes that).

**Why the storage layer for zvols and LVM?** Internal snapshots need
qcow2; raw block devices have no place to keep one. ZFS and LVM snapshots
are instant and revert reliably with the VM off.

**Refused** (`ErrUnsupported`, so `snapshot_required` decides): raw image
files (`.img`), network disks (Ceph RBD, iSCSI), libvirt `volume` disks,
and VMs that mix qcow2 files with block devices. CD-ROMs and read-only
disks are ignored.

### Settings and secret

| Setting | Meaning |
|---|---|
| `host_server_id` | **Recommended.** A Patchwright server that *is* the KVM host; its transports/credential are used (including the agent). |
| `address`, `port`, `host_key_fingerprint`, `sudo` | Direct SSH to a host Patchwright does not manage. The fingerprint (`SHA256:...`, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) is required: there is no server record to pin a first-use key to. `sudo`: the user is not root but has passwordless sudo. Secret `{"username": "...", "private_key": "..."}` or `"password"`. |
| `uri` | libvirt URI on the host, default `qemu:///system`. |
| `consistency` | Storage snapshots of a running VM: `auto` (default: freeze via guest agent, else suspend for the instant of the snapshot), `freeze` (fail without an agent), `suspend`, `none` (crash-consistent). `quiesce` on a snapshot request means `freeze`. |
| `lvm_snapshot_size` | Copy-on-write space for **thick** LVM snapshots, default `20%ORIGIN` (`-l`), or a size like `10G` (`-L`). If the VM writes more than this before the snapshot is deleted, LVM invalidates the snapshot. Thin LVs need no size. |
| `force_rollback` | Allow `zfs rollback -r`, which **destroys snapshots newer than ours** (e.g. from a snapshot schedule). Off: the revert is refused before the VM is touched. |
| `agent_timeout_seconds`, `skip_agent_wait` | Wait after revert (default 300 s). |

Target fields: `vm_id` = the domain **UUID** (`virsh domuuid name`), or
the domain name, or a NIC **MAC address**; `vm_name` = domain name.
Automatic match: server address against guest IPs (guest agent, DHCP
leases of libvirt networks, host ARP table), then hostname against the
guest's hostname (agent), then the domain name.

### Setup on the KVM host

1. Patchwright's account must reach `qemu:///system` as root: root
   itself, passwordless sudo, or the Patchwright agent (whose Linux
   account has sudo by default). Membership in the `libvirt` group is
   enough for virsh but **not** for `zfs`/`lvcreate`.
2. Install **qemu-guest-agent** in each guest and make sure the domain
   has the agent channel (virt-install / virt-manager add it by default):
   it gives IPs and hostnames to Locate, `domfsfreeze` for consistent
   storage snapshots, and `guest-ping` for the post-revert wait.
3. UEFI guests: many libvirt/QEMU versions refuse *internal* snapshots
   of VMs whose firmware variables live in a raw NVRAM file ("internal
   snapshots of a VM with pflash based firmware are not supported"). The
   error is passed through. Use a zvol/LVM-backed disk for such VMs, or a
   libvirt that supports qcow2 NVRAM.

### Limitations

- Internal qcow2 snapshots slow down writes a little while they exist and
  include RAM for running VMs; keep `retention_hours` short.
- An LVM snapshot is **used up by a revert** (`lvconvert --merge` merges
  it into the volume and removes it): a second revert to the same
  snapshot is impossible. A thick snapshot that runs out of space is
  invalid and cannot be reverted.
- A ZFS revert refuses when newer snapshots of the zvol exist (see
  `force_rollback`).
- Live migration between hosts: a VM that moved is "not found" on the
  old host. One provider per host.
- Tested against fakes of virsh/zfs/lvs output, not a live host.

## TrueNAS (`truenas`)

Code: [`internal/snapshot/truenas`](../internal/snapshot/truenas).
Targets **TrueNAS Community Edition / SCALE 25.04.2 and later, 25.10
"Goldeye" and 26** (the current releases as of December 2026).

### Which TrueNAS virtualization this covers

TrueNAS has changed its VM stack twice recently:

| Release | VMs | API |
|---|---|---|
| 24.10 and earlier | libvirt/QEMU "classic" VMs | `vm.*` (REST and WebSocket) |
| 25.04.0 / 25.04.1 | VMs moved to **Incus** ("Instances") | `virt.instance.*` |
| 25.04.2 | classic libvirt VMs **restored**; Incus VMs still shown as "legacy" | `vm.*` again |
| 25.10 | classic VMs; Incus limited to LXC **Containers** | `vm.*`, `container.*` |
| 26 | Incus VMs from 25.04.0/.1 **removed** (disks kept, re-create the VM) | `vm.*`; REST API removed |

So the provider drives **classic VMs through `vm.*`**. Incus VMs from
25.04.0/.1 are not supported (they have to be re-created as VMs before
upgrading to 26 anyway); LXC containers are not VMs.

### Why the API and not virsh

TrueNAS VMs are libvirt domains, so the `kvm` provider could reach them
(`uri: qemu+unix:///system?socket=/run/truenas_libvirt/libvirt-sock` over
SSH as root). But TrueNAS is an appliance: its middleware owns the VM
definitions, and changes behind its back are unsupported and may be
undone. The API needs only an API key, no shell account, and has
everything required: `vm.query/poweroff/start/status/suspend/resume`
and `pool.snapshot.create/query/rollback/delete`.

The API is **JSON-RPC 2.0 over a WebSocket** at
`wss://<nas>/api/current`. The old REST API (`/api/v2.0`) was deprecated
in 25.04 and is **removed in 26**, so it is not used. Login uses
`auth.login_ex` with mechanism `API_KEY_PLAIN` (the older
`auth.login_with_api_key` is deprecated in 26, removed in 27). Only
`wss://` is offered: TrueNAS **revokes** a user-linked API key that is
sent over plain HTTP.

### How it works

| Step | API calls |
|---|---|
| Locate | `vm.query`: match `vm_id` (numeric VM id, UUID, or NIC MAC), `vm_name`, else the server's hostname against VM names (first label; `-`/`_` ignored since VM names are alphanumeric). The API knows no guest IPs. |
| Snapshot | each DISK device's `/dev/zvol/<dataset>` → `pool.snapshot.create {dataset, name}`; with `suspend_vm` (or `quiesce`), `vm.suspend` before and `vm.resume` after |
| Revert | for every zvol: the snapshot exists (`pool.snapshot.query`) and no newer snapshot of that zvol exists (compares `createtxg`); then `vm.poweroff`, wait for STOPPED, `pool.snapshot.rollback`, `vm.start` if it was running, wait for RUNNING |
| Delete | `pool.snapshot.delete` for each snapshot that still exists |
| Test | log in and `vm.query` |

Snapshots are **crash-consistent** by default (like pulling the plug,
which journaling file systems handle; the same guarantee EBS snapshots
give). `suspend_vm` pauses the VM for the second the snapshots take,
which also makes a multi-disk VM consistent *across* its disks. TrueNAS
does not expose the QEMU guest agent's fsfreeze through its API.

RAW devices (disk image files on a dataset) are refused: snapshotting
the dataset would also capture, and a rollback would also undo,
everything else stored in it.

**Newer snapshots block a revert.** ZFS can only roll back to the
*latest* snapshot; going further back destroys the newer ones. On a NAS
those are often a **periodic snapshot task's** backups, so by default
the revert is refused (before the VM is touched) with the names of the
newer snapshots. `force_rollback: true` allows destroying them
(`recursive: true`). Exclude VM zvols from frequent periodic tasks or
keep patch windows short if this gets in the way.

### Settings and secret

| Setting | Meaning |
|---|---|
| `address` | Host or `host:port` of the TrueNAS web UI (HTTPS). |
| `username` | The TrueNAS user the API key belongs to (`truenas_admin` on 24.10+ installs, `root` on older ones). |
| `insecure` | Skip TLS certificate verification (TrueNAS ships a self-signed certificate). Better: give the NAS a real certificate. |
| `api_version` | `current` (default) or a pinned version like `v25.10.0`. |
| `suspend_vm` | Pause the VM while its zvols are snapshotted. |
| `force_rollback` | Allow a revert to destroy newer snapshots of the zvols. |
| `start_timeout_seconds` | Wait for RUNNING after revert (default 300). |

Secret: `{"api_key": "..."}`.

The key's user needs to read and control VMs and create/roll back/delete
snapshots. A full admin works; on Enterprise/role-based setups the roles
are `VM_READ`, `VM_WRITE` and `SNAPSHOT_READ`, `SNAPSHOT_WRITE`.

### Test it on your TrueNAS

You need a TrueNAS 25.04.2+ (25.10 or 26 recommended) with one VM whose
disk is a zvol (the VM wizard's default), and Patchwright running
somewhere that can reach the NAS on HTTPS (e.g. [the lab
guide](deployment/lab.md); Patchwright can even run as a custom app on
the same NAS).

1. **API key**: TrueNAS web UI → user menu (top right) → **API Keys** →
   **Add**. Name it `patchwright`, user `truenas_admin` (or your admin
   user), no expiry for a test. Copy the key; it is shown once.
2. **Log in to Patchwright** (cookie + CSRF header as in [api.md](api.md)):
   ```sh
   PW=http://localhost:8080/api/v1
   H='X-Requested-With: patchwright'
   curl -s -c jar -H "$H" -d '{"username":"admin","password":"..."}' $PW/auth/login
   ```
3. **The provider**, then **Test**:
   ```sh
   curl -s -b jar -H "$H" -d '{"name":"truenas","kind":"truenas",
     "settings":{"address":"truenas.lan","username":"truenas_admin","insecure":true},
     "secret":{"api_key":"PASTE-KEY"},"retention_hours":24}' $PW/snapshot-providers
   curl -s -b jar -H "$H" -X POST $PW/snapshot-providers/1/test   # {"ok": true}
   ```
   `AUTH_ERR` = wrong key or wrong `username` for that key.
4. **The VM as a server** with an explicit target (the VM name as shown
   under **Virtualization**; the address need not be reachable just to
   snapshot):
   ```sh
   curl -s -b jar -H "$H" -d '{"name":"testvm","address":"testvm.lan","transports":["ssh"]}' $PW/servers   # id 2
   curl -s -b jar -H "$H" -X PUT -d '{"provider_id":1,"vm_name":"testvm"}' $PW/servers/2/snapshot-target
   curl -s -b jar -H "$H" -X POST $PW/servers/2/snapshot-target/locate
   ```
5. **Take, change, revert**:
   ```sh
   curl -s -b jar -H "$H" -d '{"label":"nas test"}' $PW/servers/2/snapshots   # 202, creating
   curl -s -b jar $PW/snapshots/1                                            # ready
   ```
   The snapshot shows up under **Datasets → the zvol → Snapshots** as
   `pw-1-testvm-nas-test-...`. Create a file in the VM, then
   `curl -s -b jar -H "$H" -X POST $PW/snapshots/1/revert` and poll until
   `reverted`: the VM is powered off, rolled back and started; the file
   is gone. Finally `curl -s -b jar -H "$H" -X DELETE $PW/snapshots/1`.
6. If the revert says *newer snapshots exist*: a periodic snapshot task
   ran in between. Delete those snapshots, or set `force_rollback`.

Instead of step 4, an **import source** of kind `truenas` lists the
NAS's VMs and creates their targets
([importing-servers.md](importing-servers.md)).

### Limitations

- Only zvol disks; RAW file disks are refused.
- No guest IPs in the API: Locate matches names, so use `vm_name`/`vm_id`
  targets (the import source sets them).
- Multi-disk VMs are snapshotted one zvol at a time; use `suspend_vm` for
  cross-disk consistency.
- Tested against a fake of the JSON-RPC API, not a live NAS.
