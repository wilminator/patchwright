# Built-in drain, capture, validation and resume scripts

Patchwright ships ready-made scripts for the steps around a reboot, so a
cluster or a deployment plan can use them without writing any shell.
They appear on **Validation scripts** with a *built-in* badge.

![The validation scripts list with the built-in scripts](images/validation-scripts.png)

## The four roles

| Role | When it runs | What it does | Where you pick it |
|---|---|---|---|
| **drain** | right before a node's reboot | takes the node out of service (move roles, stop services, tell the load balancer) | HA cluster group, *Drain script* |
| **capture** | on each server that will reboot, after its snapshot and before the install | records the active services and listening ports | deployment plan, *Validation > capture* |
| **validation** | after the reboot | decides pass or fail; a failure can revert the snapshot | deployment plan, *Validation*; HA cluster group, *Cluster validation script* |
| **resume** | after validation passed | puts the node back into service | HA cluster group, *Resume script* |

Validation and resume are separate on purpose: validation decides whether the
patch run worked, resume only re-adds the node.

## The scripts

| Script | OS | What it checks or does |
|---|---|---|
| Linux - capture state before reboot | Linux | saves the active systemd services, failed units and listening TCP/UDP ports on the host |
| Linux - validate against captured state | Linux | after the reboot every captured service is active (except run-once tasks that this start did not need), every captured port listens, and no new unit has failed; waits up to 5 minutes |
| Linux - validate expected services and ports | Linux | every service and port **you list** is active and listening; no capture needed |
| Linux - drain (generic) / resume (generic) | Linux | marker file, load balancer command and service stop / start; a no-op until you fill in a setting |
| Linux - drain (Pacemaker standby) / resume (Pacemaker unstandby) | Linux | `pcs` (or `crm`) standby, waits until the resources have moved |
| Windows - capture state before reboot | Windows | saves the running Automatic services and listening TCP/UDP ports |
| Windows - validate after reboot | Windows | every Automatic-start service is Running (waits up to 10 minutes for delayed-start ones; services that Windows starts on demand may have stopped without an error); if state was captured, every earlier service and TCP port is back |
| Windows - validate expected services and ports | Windows | every service and port **you list** is running and listening; no capture needed |
| Windows - drain (generic) / resume (generic) | Windows | marker file, PowerShell hook and service stop / start; a no-op until configured |
| Windows - drain / resume (Failover Cluster node) | Windows | `Suspend-ClusterNode -Drain -Wait` and `Resume-ClusterNode -Failback Immediate` |

Linux scripts are POSIX `sh` and need `systemctl` and `ss` (or `netstat`).
Windows scripts run on PowerShell 4.0, so Windows Server 2012 R2 works.
Scripts that change state run with `sudo -n` when the login is not root.

## Change a setting: copy first

Built-in scripts are read-only, because a plan must run exactly the code that
was reviewed. Their settings (service lists, ports, wait times, the load
balancer command) are variables at the top of the script. To change them,
click **Copy**, give the copy a name, then **New version** on the copy.

![Copying a built-in script](images/validation-script-copy.png)

**View** shows the script text and every version.

![Viewing a built-in script](images/validation-script-view.png)

For example, to require `sshd` and `nginx` and ports 22 and 443 on Linux, copy
*Linux - validate expected services and ports* and edit the first lines:

```sh
SERVICES="sshd nginx"
TCP_PORTS="22 443"
UDP_PORTS=""
WAIT=300
```

If something is missing after the wait, the script exits 1 and lists exactly
what: `service nginx.service is not active`, `tcp port 443 is not listening`.

## Capture and compare

Add a *capture* script to a deployment plan (it is only run on servers that
will reboot) and a *validation* script that reads what it captured:

1. Plan: capture **Linux - capture state before reboot**, validation **Linux -
   validate against captured state**.
2. For each server the capture runs first and its output is shown on the
   deployment page under *Validation output*. If the capture fails, the server
   is not patched.
3. After the reboot, the validation compares the host with the capture.

The baseline lives on the host, not in Patchwright:
`/var/lib/patchwright/baseline` on Linux (`/var/tmp/patchwright-<uid>` when that
is not writable) and `C:\ProgramData\Patchwright\baseline.json` on Windows. The
next capture replaces it. Without a baseline the validation scripts still run:
the Linux one only waits for systemd to finish booting, the Windows one only
checks the Automatic services.

## Versions

A Patchwright release that changes a built-in adds a new version of it. A plan
or cluster that pinned version *N* keeps running version *N*; one that uses
"latest" picks up the new one at its next deployment start.

## API

| Method | Path | |
|---|---|---|
| GET | `/validation-scripts` | every script with `role`, `description`, `builtin` |
| POST | `/validation-scripts/{id}/copy` [admin] | `{"name"}`: an editable copy of the latest version |
| PUT, DELETE | `/validation-scripts/{id}` [admin] | 409 for built-ins |

Plans take `"captures": [{"script_id", "version"}]` next to `validations`.
