# Deployments

A **deployment plan** is a saved recipe ("security updates for the web
group, reboot Saturday night, check nginx afterwards"). Starting a plan
creates a **deployment**, which drives every target server through:

```
pending → snapshot → install → waiting_window → reboot → validate → done
                                                          └─ fail → revert → failed
```

Code: [`internal/deploy`](../internal/deploy). Architecture background:
[architecture.md §2.2](architecture.md).

**Patching > Deployments** lists the plans (with **Start**, **Edit**, **Delete**)
and the runs. **New plan** opens the form; the fields are described under
[DeploymentPlan fields](#deploymentplan-fields). A new plan starts from the
values on the [Settings](using-patchwright.md#settings) page.

In the form, **Groups** and **Individual servers** are native multi-select
lists: Ctrl/Cmd-click picks several, Shift-click a range. Both lists are
combined. Below them, **Maintenance windows for the selected servers** lists
the schedules that have a maintenance window and would run on at least one of
the selected servers, and how many of them each covers. The **Snapshots** menu
overrides the per-server and per-group snapshot policies for this plan:
*Use defaults*, *Snapshot all servers* (including servers set to no snapshot)
or *Skip snapshots*.

![Deployment plans and runs](images/deployments.png)

![The New deployment plan dialog](images/deployment-plan-new.png)

**Start** asks for confirmation, then checks every server. If the plan
requires a snapshot and the updates could not be undone on some server, a
second step names those servers and the reason. Nothing starts until you tick
**Proceed without a snapshot on these servers**. The step does not appear when
every server is protected.

![The second step, naming a server whose updates cannot be undone](images/deployment-undo-step.png)

## How a deployment runs

1. **Start.** Groups are resolved to servers, the reboot dependency graph is
   planned into waves (a cycle is rejected with 409), "latest" validation
   scripts are pinned to their current version, and a frozen copy of the plan
   is stored with the run. Editing the plan later does not change a run in
   flight.
2. **Install phase.** Every server is snapshotted (if `snapshot`) and gets
   an `install` job, at most `max_parallel` at a time. With
   `reboot: if_required` a `scan` job follows so we know whether the server
   now needs a reboot. This phase finishes for *all* servers before any
   reboot, so installs can run during the day and reboots at night
   (update/reboot decoupling).
3. **Reboot phase.** Waves run one after another. Before a server reboots
   the orchestrator waits for the plan's `reboot_window`. After the
   `reboot` job, the server must answer within `health_check_timeout_sec`
   (default 10 min), then validation runs. With the opt-in
   [reboot callback](reboot-callback.md) the server can report back itself,
   which ends the wait early. A server whose reboot
   prerequisite did not end `done` is `skipped`, not rebooted.
   Servers that need no reboot go straight to validation.
   The `reboot` job scans the server once it is back. If that scan fails, the
   job connects again and retries, up to five scans and for at least five
   minutes, before the reboot counts as failed.
4. **Failures.** If validation (or the post-reboot health check) fails and
   `revert_on_failure` is set, the snapshot is reverted, then the server is
   marked `failed`. Once `max_failures` servers failed (0 = no limit), no
   new server starts; the rest are `skipped`.
   An install that ends `incomplete` (some updates went in, some did not)
   does not fail the server: it is rebooted and validated like any other, and
   its Error column names the updates that did not install. If the package
   manager itself broke off, the server is marked `failed` and not rebooted.
5. **Finish.** `succeeded` if every update went in everywhere, `incomplete`
   if no server failed but some updates did not install, `failed` if a
   server failed, or `cancelled`.

### Applying everything

In the **New deployment plan** dialog:

- **Apply updates until none remain (up to 5 rounds)** installs again after
  the reboot, and reboots again when asked, until no update is left. With
  reboot **never** it repeats only while no reboot is needed. A server with
  updates left ends `incomplete`.
- **Move to the newest OS release where updates are gated by release (Amazon
  Linux 2023)** moves such servers to the newest release and installs all its
  updates, ignoring the package list and **Security updates only**. Other
  servers install as usual. See
  [Servers held on an older release](using-patchwright.md#servers-held-on-an-older-release).

### Reboot waves

An edge `A → B` (a `RebootDependency`) means "B reboots only after A
rebooted and passed validation". The planner uses Kahn's algorithm level by
level, so servers without dependencies go in the first wave. Each level is
split into chunks of `max_parallel`. Edges through servers that are *not*
in the deployment still carry order (`A → X → B` keeps A before B).

### Following a run

![A deployment while two servers are installing](images/deployment-progress.png)

Each server has a row with its stage (snapshot, install, reboot, validate,
revert, then done, failed or skipped). A row that is working also shows how
long the server has been in that stage and, for an install or reboot, the
live progress of its job: the phase, the update number, the percentage where
the OS reports one and the update's name. A server that failed, was
reverted or was skipped shows the reason in the Error column. The page
header shows the run's total time. The page refreshes every two seconds
while the run is active; the Jobs links open each server's job with its full
output.

### Crash safety and multiple replicas

Every stage change is written to `deployment_servers` before the next
action. Job ids are recorded right after enqueueing, so a restarted
orchestrator waits for the existing job instead of installing twice.

Each deployment is owned by one replica through a Postgres **session
advisory lock**. If that replica dies its connection closes, Postgres drops
the lock, and another replica claims and resumes the run on its next poll.

Cancel lets in-flight jobs finish (an interrupted package install is worse
than a finished one) and skips everything not started.

## Validation

![The validation scripts list](images/validation-scripts.png)

Two kinds of checks, all of which run even if one fails (output is captured
per server, capped at 64 KiB):

| Built-in check | `arg` | Runs |
|---|---|---|
| `host_reachable` | | `echo` over the server's transport |
| `service_running` | service name, the same on every server in the plan (SSH is `ssh` on Ubuntu and `sshd` on Rocky Linux) | `systemctl is-active` / `Get-Service` on the server |
| `tcp_port` | port | TCP connect *from the Patchwright server* |
| `http_200` | URL; `{host}` = server address | HTTP GET *from the Patchwright server* |

**Validation scripts** are POSIX sh or PowerShell scripts, either admin-authored
or [built-in](builtin-scripts.md) (read-only, copy to change);
exit code 0 = pass. Scripts are **versioned**: `PUT` stores a new version
instead of editing, so the code a plan runs is always the code that was
reviewed. A plan references `{"script_id": 3, "version": 2}` to pin, or
`"version": 0` for "latest when the deployment starts". Deleting a script
hides it, but pinned versions stay readable for old plans and runs.

## Schedules

**Patching > Schedules** lists them; **New schedule** creates one. The fields
below are the same in the UI and the API.

![The schedule list](images/schedules.png)

![The New schedule dialog](images/schedule-new.png)

```json
{"plan_id": 1, "name": "weekend", "cron": "0 22 * * 6", "tz": "Europe/Berlin",
 "maintenance_window": {"weekdays": [6, 0], "start": "21:00", "end": "05:00", "tz": "Europe/Berlin"}}
```

- `target_group_ids` and `target_server_ids`, when either is not empty,
  replace the plan's targets for the runs this schedule starts. Empty means
  the plan's own targets. In the UI both are native multi-select lists.
- A window's `tz` can be an IANA name, or `"server"` for each server's own
  local time zone. The zone comes from the server's last scan; a server that
  was never scanned counts as UTC. In the UI the window editor has the
  checkboxes **Use each server's local time zone** and **Use my local time
  zone** (the browser's zone). With `"server"` on a schedule, each firing
  includes only the servers whose local window is open at that moment; on a
  plan's `reboot_window` each server waits for its own window.
- `cron` is the standard 5-field syntax, evaluated in `tz` (default UTC).
- Firings outside the `maintenance_window` are skipped. Windows that end
  before they start cross midnight; `weekdays` (0 = Sunday) name the day the
  window opens.
- Each replica runs the scheduler, but every tick takes a Postgres advisory
  lock first, so only one replica fires schedules.
- An overdue schedule fires **once** (no replay of every missed firing).
  A firing is skipped if the plan already has an active deployment.

## API

Base `/api/v1`; minimum role in brackets. Errors follow
[api.md](api.md).

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/deployment-plans` [viewer] | | `{"items": [DeploymentPlan]}` |
| POST | `/deployment-plans` [admin] | `DeploymentPlan` | 201; 409 on dependency cycle or duplicate name |
| GET | `/deployment-plans/{id}` [viewer] | | `DeploymentPlan` |
| PATCH | `/deployment-plans/{id}` [admin] | any plan fields | `DeploymentPlan` |
| DELETE | `/deployment-plans/{id}` [admin] | | 204 (schedules deleted, past runs kept) |
| POST | `/deployment-plans/{id}/undo-check` [operator] | | `{"problems": [{"server_id","reason","packages"}], "unchecked": [server id]}`: servers the plan would refuse because the updates cannot be undone there (empty if the plan does not require a snapshot). Asks every server; can take a minute |
| GET | `/deployments` [viewer] | `?limit=100` | `{"items": [Deployment]}` (no `servers`) |
| POST | `/deployments` [operator] | `{"plan_id","accept_no_snapshot"}`; `accept_no_snapshot` lists server ids to patch even if the updates cannot be undone there | `Deployment` 202 |
| GET | `/deployments/{id}` [viewer] | | `Deployment` with `servers` stages; a server in `install` or `reboot` also has `progress` (the job's `JobProgress`) |
| POST | `/deployments/{id}/cancel` [operator] | | `Deployment`; 409 if finished |
| GET | `/schedules` [viewer] | | `{"items": [Schedule]}` |
| POST | `/schedules` [admin] | `{"plan_id","name","cron","tz","enabled","maintenance_window","target_group_ids","target_server_ids"}` | 201 |
| GET | `/schedules/{id}` [viewer] | | `Schedule` |
| PATCH | `/schedules/{id}` [admin] | any of the above, `"clear_maintenance_window": true` | `Schedule` |
| DELETE | `/schedules/{id}` [admin] | | 204 |
| GET | `/validation-scripts` [viewer] | | latest version of each |
| POST | `/validation-scripts/{id}/copy` [admin] | `{"name"}` | editable copy, 201 |
| POST | `/validation-scripts` [admin] | `{"name","os_family","shell","script","timeout_sec"}` | version 1, 201 |
| GET | `/validation-scripts/{id}` [viewer] | | latest + `versions` (newest first) |
| PUT | `/validation-scripts/{id}` [admin] | same as POST | new version |
| DELETE | `/validation-scripts/{id}` [admin] | | 204 |

Settings values, Test on host and Pick from host have their own endpoints, listed in [builtin-scripts.md](builtin-scripts.md#api).

Group-scoped operators may start or cancel a deployment only if **every**
target server is in one of their groups.

### DeploymentPlan fields

| Field | Meaning |
|---|---|
| `target_group_ids`, `target_server_ids` | union of both |
| `snapshot_mode` | `default` (each server's or group's [snapshot policy](snapshots.md#snapshot-policy) applies), `all` (snapshot every server, also those whose policy is `none`) or `skip`. `snapshot` follows it: `true` unless `skip` |
| `snapshot` | take a snapshot before installing, as each server's [snapshot policy](snapshots.md#snapshot-policy) says (servers whose policy is `none` are not snapshotted) |
| `snapshot_required` | default `true`: a server with no snapshot source (no hypervisor/cloud target and no usable [OS-level method](snapshots.md#os-level-snapshots)) fails before installing. So does one whose only method reinstalls old package versions, if the repositories no longer offer the installed version of an update ([details](snapshots.md#can-the-updates-be-undone)), unless that was accepted at the start. `false`: install anyway and record why in the server's `snapshot_note`. Servers whose policy is `none` are never failed by this option |
| `install` | `InstallParams`: `packages`, `security_only`, `until_caught_up`, `new_release` |
| `apply_baselines` | install exactly the versions of the [baselines](baselines.md) assigned to each server; a blocked entry fails the server before anything changes. Holds apply with or without it |
| `baseline_pins` | set when a deployment starts, read-only: per server, the revision of each baseline that reaches it |
| `reboot` | `never` \| `if_required` (default) \| `always` |
| `reboot_window` | `TimeWindow`; reboots wait for it, installs don't |
| `checks` | built-in checks `[{"kind","arg"}]` |
| `validations` | `[{"script_id","version"}]`, version 0 = latest |
| `captures` | same shape; run before the install on servers that will reboot, see [built-in scripts](builtin-scripts.md) |
| `revert_on_failure` | revert the snapshot when validation fails (requires `snapshot`) |
| `max_parallel` | servers at once, per phase and per wave (0 = unlimited) |
| `max_failures` | stop starting servers after N failures (0 = no limit) |
| `health_check_timeout_sec` | wait for the server after reboot (0 = 600) |

## Wiring (for `cmd/patchwright`)

```go
repo := deploy.NewPG(pool)               // also the Locker
orch := &deploy.Orchestrator{Repo: repo, Locker: repo, Jobs: jobsRunner,
    Snapshots: snapshotAdapter, Inventory: store,
    Validator: &deploy.Validator{Connector: connector, Scripts: repo}}
go orch.Run(ctx)
go (&deploy.Scheduler{Repo: repo, Starter: orch, Locker: repo}).Run(ctx)
(&deploy.Handler{Repo: repo, Orch: orch, Inventory: store, Audit: store}).Routes(mux)
```

Migrations: `deploy.Migrations` (`migrations/00200_*.sql`).

## Groups, dependencies and HA clusters

Groups can be either end of a reboot dependency, and a group can be marked
an HA cluster with a redundancy rule such as N+1, Majority or a minimum online. The full
operator guide is [groups.md](groups.md).

## Seeing the dependency graph

![The Servers view of the reboot dependency graph](images/dependencies.png)

**Patching → Dependencies** draws every reboot dependency as a left-to-right
graph: an arrow A → B means B reboots only after A is back and healthy, and
each server shows the wave the planner would put it in.

- **Servers** tab: servers boxed by group (untick *Box by group* to drop the
  boxes), or focus one group to see its servers plus anything one arrow away.
  Click a server to highlight what must reboot before it (blue) and what waits
  for it (orange). Servers whose last scan failed are outlined red; anything
  downstream of them, or of a cycle, is dashed amber ("blocked").
- **Groups** tab: one box per group; an arrow's number is how many server
  dependencies run between the two groups.
- Either end of a dependency can be a server or a group box (a group means
  every member). Group rules are drawn in blue; HA clusters have a double
  border and show their redundancy rule.
- Admins can add dependencies with *Draw dependency* (click the server or
  group that reboots first, then the one that waits), from the side panel, or
  remove one by clicking an arrow and pressing Delete. The UI refuses a cycle
  before asking the server, which refuses it too.

