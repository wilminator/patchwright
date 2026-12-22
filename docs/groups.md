# Groups: operator guide

A **group** is a named set of servers. Patchwright has one kind of group,
and the same group can do up to four jobs. The **Groups** page shows which
jobs each group does in its *Used for* column, so you can see what changing
or deleting it affects.

| Job | What the group does | Where you set it |
|---|---|---|
| **Shared settings** | Members without a credential of their own connect with the group's default credential | Group dialog, *Shared settings* |
| **HA cluster** | Members are nodes of one highly available service and reboot only as fast as their redundancy rule allows | Group dialog, *HA cluster* |
| **Dependencies** | The group is one end of a reboot dependency ("web servers reboot after database servers") | Dependencies page, or the *Dependencies* graph |
| **Targets and access** | A deployment plan patches the group's servers; a user can hold a role scoped to the group | Deployments, Users |

You do not have to use all four. A group made only to hold a credential is
fine, and so is a group that only exists as a deployment target.

Only global admins create, change and delete groups. Group-scoped users see
the groups they hold a role on.

## Create a group

1. **Groups → Add group**.
2. Give it a name (unique) and a description.
3. Tick the member servers. A server can be in any number of groups.
4. Optionally set a default credential and the HA cluster options below.
5. **Save**.

A group is either a **fixed list** (you tick the servers) or **by rule**
(see [Dynamic groups](#dynamic-groups)).

![The Groups page: each group with its Used-for badges](images/groups-list.png)

![The Add group dialog](images/new-group.png)

Plan the groups around how you patch, not around how you draw your
network. Typical sets: `web-prod`, `db-prod` (an HA cluster), `domain-controllers`,
`lab`. Keep a group's meaning narrow: if two sets of servers need different
HA rules, make two groups.

## Dynamic groups

Choose **By rule** in the dialog and type a search expression instead of
ticking servers. The members are the servers the rule matches, and the
dialog shows who matches right now.

![A group defined by the rule tag:prod](images/group-dynamic.png)

- The rule uses the [Servers search syntax](using-patchwright.md#search-syntax)
  (`name`, `addr`, `tag`, `os`, AND, OR, NOT, parentheses), except `group:`.
- Servers join and leave on their own when they are added, retagged or
  rescanned. A change that comes from a scan can take up to a minute to show.
- A dynamic group works everywhere a group does: reboot dependencies,
  HA clusters, default credentials, role scopes and deployment targets.
- Its member list cannot be edited by hand. Bulk **Edit selected** does not offer it, and
  saving a server never adds it to or removes it from the group; change the
  rule instead.
- Switch to **Fixed list** to freeze the group at its current members.

## Shared settings: the default credential

![Shared settings in the group dialog](images/group-shared-settings.png)

Pick a **Default credential** and every member that has no credential of
its own uses it. A server's own credential always wins. Setting the default
on a group is the easy way to give a hundred servers one service account.

A server in several groups that each set a default uses the **first group by
name** (alphabetical). The server's page shows `inherited from group <name>`
so there is no guessing. If that is not what you want, give the server its
own credential, or remove the default from one of the groups.

To rotate the credential for a whole group, edit the credential itself
(Credentials page). Changing which credential a group uses is a group edit.

## HA cluster

Patchwright does not detect clusters. You declare which servers are the
nodes of one service and how much redundancy they have, and Patchwright
makes sure a deployment never takes down more of them than that allows.
It does not matter what provides the clustering (Windows failover
clustering, Pacemaker, a load balancer in front of a web pool, a database
replica set).

### The redundancy rule

![HA cluster section: Majority, with the five steps for each node](images/group-ha-cluster.png)

The same dialog with *Minimum online* and its dial:

![HA cluster section: Minimum online with a dial](images/group-ha-minimum.png)

In the group dialog pick a mode from the **Redundancy** dropdown. Two of the
modes have a number box (the dial):

| Mode | Dial | Meaning | 3 members | 4 members | 5 members |
|---|---|---|---|---|---|
| **N+** | spare members (default 1) | that many members may be down at once. N+0 allows none | N+1: 1 down | N+1: 1 down | N+2: 2 down |
| **Majority** | none | a strict majority must stay online (quorum): 2 of 3, 3 of 4, 3 of 5 | 1 down | 1 down | 2 down |
| **Minimum online** | members | at least that many must stay online, however many there are | 2: 1 down | 2: 2 down | 3: 2 down |

The count always includes **all** members in the group, not only the ones in
the deployment. The dialog shows, as you change it, how many of the
current members may go down at once. Through the API the rule is a string:
`N+1`, `Majority`, or a plain number for Minimum.

A member that is already offline counts against the allowance. A member
whose last scan failed is treated as offline. With `N+1` and one node
already down, a deployment will not reboot another one: those members are
skipped, with a reason that says why, and the deployment ends *failed*
(nothing was rebooted that should not have been).

### When does a node count as online?

After a reboot, a node counts as **online** only when both are true:

1. It has stayed up and answering for **5 minutes** (the *minutes up*
   setting, per group, default 5). A node that comes back and falls over a
   minute later is not online.
2. The validation script and checks of the deployment plan, if it has any,
   report the server fully operational.

Until then it still counts as down, so the next member of the cluster waits.
Raise the minutes for services that take long to resynchronize (database
replicas, storage clusters).

### What a deployment does with a cluster

Installs run as usual: updating packages never reboots, so they can run in
parallel. Reboots are different. Each node goes through these steps, and the
group dialog lists them in this order:

1. **Drain** (optional script): runs on the node right before its reboot.
   Use it to move roles away or enter standby, for example
   `Suspend-ClusterNode -Drain -Wait` or `pcs node standby`. If it fails the
   node is not rebooted.
2. **Reboot** the node.
3. **Settle**: the node must stay up for the *minutes up* setting (default 5).
4. **Validate**: the deployment plan's own checks and scripts run, and then
   the group's optional **cluster validation script**, for example "the node
   is Up and the cluster has resynchronized". All of it must pass.
5. **Resume** (optional script): rejoins the cluster, for example
   `Resume-ClusterNode -Failback Immediate` or `pcs node unstandby`. If it
   fails the node is marked failed and stays out of the cluster.

Only after step 5 does the node count as online, and only then may the next
node start. All three scripts are picked from *Validation scripts* and pass
by exiting 0. Ready-made ones for Failover Clusters, Pacemaker, services and
load balancer hooks are listed in [built-in scripts](builtin-scripts.md).

More rules:

- Members reboot **a few at a time, in no fixed order**: as many as the
  redundancy rule allows, whichever is ready first.
- If one member **fails** (reboot, health check, validation, or a script),
  the members that have not started are **skipped**. A bad patch must not
  take down the rest. The failed node is left as it is so you can look at it.
- A server in two clusters needs room in both.
- The settings are frozen when the deployment starts, so editing the group
  mid-run does not change a rollout in flight.

HA clusters combine with dependencies. "Web group after database cluster"
means no web server reboots until every database node has finished.

## Dependencies on groups

![The Groups view of the dependency graph: Databases reboot before Web tier](images/graph-groups.png)

A reboot dependency has two ends, and each end is a **server or a group**:

- *group → group*: every member of the first group reboots before any
  member of the second ("patch the web servers after the database servers").
- *server → group* and *group → server* work the same way.

A group end means **every current member**, including servers you add to
the group later. Create them on the **Dependencies** page: **Draw
dependency**, click the first server or group box, then the one that must
wait. Or select a group and use *Add a prerequisite / Add a dependent*.

Order passes through groups: `A → group G → B` means A before every member
of G, and every member of G before B.

Patchwright refuses a rule that would create a cycle, including a server
that sits on both ends of one rule (a server in both the database and the
web groups cannot reboot before and after itself). If you change group
membership so that a loop appears, the next deployment refuses to start
(409) and the graph marks the loop in red: remove one of the rules or fix
the membership.

Only global admins can create or remove rules that have a group end,
because the rule applies to every member. The reboot-dependency tab on a
server page lists server-to-server rules; the graph shows all rules.

## Deployment targets and access

- A **deployment plan** targets servers and/or groups. A server in several
  targeted groups is patched once.
- A **role scoped to a group** (Users page) gives a user a role on only
  that group's servers.

## Change a group

- **Membership:** *Edit*, tick or untick servers, or edit the rule of a dynamic group. Dependencies on the group
  and its HA limits apply to the new membership from the next deployment
  on. A deployment already running keeps the membership it started with.
- **Rename:** names are only labels; rules, plans and roles follow the group.
- **Turn HA on or off, change the redundancy:** *Edit*. Check the preview
  line in the dialog. Turning HA off lets members reboot together again.

## Delete a group

![The delete confirmation lists what will change](images/group-delete.png)

*Delete* asks first and lists what will change. Deleting a group:

- keeps the servers;
- **deletes the reboot dependencies** that have the group as an end;
- makes deployment plans that target it fail to start until you edit them;
- removes the access of users whose role was scoped to the group;
- removes the shared credential from members that relied on it;
- ends HA treatment of its members.

Before deleting, check the badges in *Used for* and decide whether the
group should be emptied or edited instead.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| A deployment skipped all nodes of a cluster: "leaves no room to reboot" | The rule allows no more nodes down (for example N+1 with one node already offline, or Majority on a 2-node group). Bring the offline node back, or loosen the rule if the cluster really tolerates it |
| Cluster nodes skipped: "node X failed; not taking down more nodes" | One node failed. Fix it, then run the deployment again |
| Reboots seem slow in a cluster | The *minutes up* setting makes each node wait 5 minutes before the next may go; lower it if your service recovers faster |
| 409 when starting a deployment: reboot dependencies contain a cycle | A rule, or a server in two groups on both ends of a group rule, creates a loop. The Dependencies graph shows it in red |
| Server connects with the wrong credential | It is in several groups with a default; the first by name wins. The server page names the group. Set the server's own credential to override |
