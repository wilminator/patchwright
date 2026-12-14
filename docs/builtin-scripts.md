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

## Settings

Every built-in script that has something to configure shows it as a form
field. You do not edit the script. A blank field leaves the script's own
value in place; the placeholder shows what that is.

| Script | Settings |
|---|---|
| Linux / Windows - validate expected services and ports | services, TCP ports, UDP ports, seconds to wait |
| Linux - validate against captured state | seconds to wait, ports to ignore, ephemeral port limit |
| Windows - validate after reboot | seconds to wait, ports to ignore, dynamic port limit |
| Linux / Windows - drain (generic) and resume (generic) | services to stop or start, load balancer command or hook, marker file |
| Linux - drain (Pacemaker standby) | seconds to wait |

Where you set the values depends on where the script is used:

- **Deployment plan**: choose the script under *Validation* (or *capture*),
  then open **Settings** under the checkbox. The values apply to every server
  of the plan.

  ![Settings of a validation script in the plan dialog, with services picked from a host](images/deployment-script-settings.png)

- **HA group**: choose the drain, validation or resume script in the group
  dialog and open **Settings** under it.

  ![Settings of the cluster validation script in the group dialog](images/group-script-settings.png)

- **Server**: the **Script settings** tab of the server page holds values for
  that one server (admins only). A web server and a database server can use
  the same plan and each be checked against its own services.

  ![The Script settings tab of a server](images/server-script-settings.png)

When a script runs, the server's own values win over the group's or the
plan's, and those win over the script's own. The job output starts with
`settings in effect:` and the values used.

### Field types

| Type | Accepts |
|---|---|
| services | service names separated by spaces or commas (letters, digits and `_ . @ : $ -`; no `.service` needed on Linux) |
| ports | port numbers from 1 to 65535 separated by spaces or commas |
| number | a whole number from 0 to 1000000 |
| text | one line, up to 2048 characters (a command, a path) |
| bool | yes or no |

A value that does not fit its type is refused when you save it, and a run
stops before anything is sent to the server. Patchwright writes the values into
the script as quoted assignments, so text such as `'; reboot; '` stays text.

### Pick from host

**Pick from host** next to a services or ports field asks a server what it
runs right now and lists the running services or the listening ports. Tick
the ones you want; they are added to the field. Choose the server in the
list at the bottom of the form first. Nothing changes on the host.

### Test on host

**Test on host** runs the script once on the chosen server with the values in
the form and shows whether it passed and its output. It is the same run a
deployment makes, so a pass means the check accepts the host as it is now.
Scripts for drain and resume change the server, so the button reads **Show
values** and only lists the values that would be used. Operators with rights
on the server can use Pick from host and Test on host; both are recorded in
the audit log.

![A failed test of the expected-services check](images/deployment-script-test.png)

### Settings in your own scripts

Built-in scripts are read-only, because a plan must run exactly the code that
was reviewed. Click **Copy**, give the copy a name, then **New version** on the
copy to change its code.

![Copying a built-in script](images/validation-script-copy.png)

A script you write gets the same
form when you declare each setting in a comment line, naming the variable
the script uses:

```sh
# @param SERVICES services "Services that must be active" default="sshd"
# @param WAIT number "Seconds to wait" default="300"
SERVICES="sshd"
WAIT=300
```

The form is `# @param NAME type "label" default="value"` (`default` is
optional). When the script runs, the first line that assigns `NAME` is
replaced by the value; without such a line the assignment is added at the
top. In PowerShell the variable is `$NAME`, and lists become arrays:
`$Services = @('W3SVC', 'MSSQLSERVER')`. The script view lists a script's
settings.

![Viewing a built-in script](images/validation-script-view.png)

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

Plans take `"captures": [{"script_id", "version", "params"}]` next to `validations`; `params` is `{"NAME": "value"}`.

| Method | Path | |
|---|---|---|
| GET | `/script-settings/{group\|server}/{id}` [viewer] | the values set there, per `script_id` |
| PUT | `/script-settings/{group\|server}/{id}/{script_id}` [admin] | `{"params": {...}}`: replaces the values; `{}` removes them; 400 for a name the script does not declare or a value of the wrong type |
| POST | `/validation-scripts/{id}/test` [operator] | `{"server_id", "version", "params"}`: runs the script once; `{ran, passed, output, error}` |
| POST | `/servers/{id}/host-state` [operator] | `{services: [{name, description}], tcp_ports, udp_ports}` |

`GET /validation-scripts` also returns `params`, the declared settings
(`name`, `type`, `label`, `default`).
