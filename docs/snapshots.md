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
