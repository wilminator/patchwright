# Using Patchwright

A tour of the web UI for the people who patch: sign in, see what needs
updating, install, reboot, check the result. Add your machines first
([Lab deployment, step 5](deployment/lab.md#5-add-your-first-machines)
and the guide for each OS under [Managing clients](clients/README.md)).

The screenshots show demo data: a small fleet of Linux and Windows
servers, two groups of servers that depend on each other, one saved
deployment plan and a few finished jobs.

## Roles

Every account has one or more roles, either for everything (global) or
only for the servers in certain groups.

| Role | Can |
|---|---|
| `viewer` | Read servers, updates, jobs, reports |
| `operator` | Everything a viewer can, plus scan, install, reboot, cancel jobs, start deployments |
| `admin` | Everything an operator can, plus add and change servers, credentials, groups, users, snapshot providers and the audit log |

Pages you may not use are not shown in the sidebar.

## Sign in

![The sign-in page](images/login.png)

Enter your user name and password. If your organization has configured
single sign-on, a **Sign in with ...** button appears under the form
([Single sign-on](deployment/sso-oidc.md)). **Sign out** is at the bottom
of the sidebar.

## The server list

**Patching > Servers** is the home page.

![The server list](images/servers.png)

- Search by name, address or tag (a space between words means both; see [Search syntax](#search-syntax) below), and narrow the list by OS family, **Reboot
  required** or **Has updates**. The OS family menu offers **All Linux**,
  **Windows** and each Linux distribution present in your inventory (Ubuntu,
  Debian, RHEL, Rocky Linux and so on). Once a family is chosen, a second menu
  narrows to a release found in that family, such as `24.04 (noble)` for
  Ubuntu or `Windows Server 2022`.

  ![Servers filtered to Ubuntu 24.04](images/servers-os-filter.png)
- **Saved searches:** next to the search box, the menu runs a saved search.
  **Save search** names the expression in the box; **Delete saved search**
  appears while a saved one is open. Saved searches are shared by everyone who
  signs in.

  ![A saved search opened on the Servers page](images/servers-saved-search.png)
- **Pending** is the number of updates found by the last scan, **Security**
  how many of them are security fixes, **Reboot** shows a server that
  needs a restart.
- Tick servers and click **Scan selected** to check several at once.
- With servers ticked, **Edit selected** opens a smaller version of the server edit form. Connection (global admins): transport order, credential, WinRM HTTPS and certificate checking, each with "Leave as it is". Organization: tags to add and remove, and (global admins) pick a group from a dropdown and choose Add or Remove (another dropdown appears while more groups are left, so tens of groups stay manageable), or **New group from the selection** (with an optional default credential that its members use when they have none of their own). The dialog says how many servers would change before you save, and lists any that failed. Group admins can edit tags only, on servers in their groups.
- **Add server** opens the form described in
  [Lab deployment](deployment/lab.md#5-add-your-first-machines).


### Search syntax

The search box on the Servers page understands a small expression language:

| You type | It finds |
|---|---|
| `web` | servers whose name, address or a tag contains `web` |
| `prod dc` | both words (a space, `&` or `AND`) |
| `web \| db` | either (`\|` or `OR`) |
| `-test` | not (`-`, `!` or `NOT`) |
| `(web \| db) prod -test` | web or db, and prod, and not test |
| `tag:prod` `name:web` `addr:10.1` `os:windows` `group:dc` | one field only |
| `"web server"` | a phrase with spaces; `name:"my host"` works too |

To keep a search as a group that updates itself, see [Dynamic groups](groups.md#dynamic-groups). NOT is evaluated first, then AND, then OR; parentheses change the order. Matching ignores case and finds the text anywhere in the field. An expression with a missing parenthesis or quote shows an error instead of an empty list.

Every place where you pick servers has the same filter box and understands the same syntax: the group editor, schedules, deployments, discovery, baselines, reports, dependencies, agent enrollment and the rest. In a list of checkboxes, **Select the N shown** ticks every server the filter matches and **Clear the shown** unticks them, so `tag:prod os:linux` followed by one click picks a whole slice of the fleet. Servers you ticked earlier stay ticked when you change the filter.

## One server: scan, install, reboot

Click a server's name.

![A server with four pending updates](images/server-updates.png)

The top card shows the address, the package manager (driver), the last
scan, and the transports Patchwright tries, in order. The buttons:

| Button | Does |
|---|---|
| **Scan now** | Reads the installed packages and the pending updates |
| **Reboot...** | Restarts the server after you confirm. Installing never reboots by itself |
| **Deploy agent** / **Redeploy agent** | Installs or reinstalls the [agent](agent.md) |
| **Edit**, **Delete** | Change the server's settings, or remove it from Patchwright (admins) |

On the **Updates** tab:

1. Tick the updates you want and click **Install selected**, or click
   **Install all**, or **Security only** to install just the security fixes.
   These three never reboot the server.
   To apply everything, including updates that only appear after others are
   installed, click **Install until caught up (reboots)** and confirm. It
   installs, reboots when the server asks for it, scans, and repeats until
   nothing is left (at most 5 rounds). It stops early if a round installs
   nothing, and the job ends `incomplete` if updates remain.
2. Follow the job: the server page shows a banner while a job runs, and the
   **Jobs** tab lists it with its progress. Each job keeps its full output.

   ![A running install on a server's page](images/server-install-progress.png)

   The banner says what the server is doing (checking for updates,
   downloading, installing, re-scanning, rebooting), which update it is on
   ("update 7 of 12"), the percentage where the operating system reports one,
   and two clocks: how long the job has run in total, and how long it has
   been in the current phase.
3. When the server shows **reboot required**, click **Reboot...** at a time
   that suits you. Install and reboot are separate on purpose.
4. Patchwright scans again after an install and after a reboot, so the page
   shows the new state without another click. A reboot counts as finished
   when the server answers **and** its updates can be listed again, within 15
   minutes on Linux and 60 on Windows
   ([settings](deployment/configuration.md)). If the scan after a reboot
   fails, the reboot job connects again and retries it, up to five scans in
   total: a server that is finishing its updates can drop the connection or
   restart once more. The job fails only if none of them works.

Only one install or reboot runs on a server at a time; a second request is
refused until the first finishes.

### Servers held on an older release

Some servers are offered only the updates of one release of their operating
system, so an empty update list does not mean they are current. The
**Updates** tab says so when a scan finds:

| Server | What holds it | What Patchwright offers |
|---|---|---|
| Amazon Linux 2023, 2027 | the server is locked to one repository version | a **Move to** button for the newest release |
| RHEL | `subscription-manager release --set` | the notice; change the lock on the server |
| Windows | the target release version policy | the notice; change the policy |

![An Amazon Linux server with a newer release available](images/server-release-notice.png)

To move an Amazon Linux 2023 or 2027 server, click **Move to** *version* and confirm.
Patchwright installs all updates of that release, and the server stays locked
to it. Nothing moves a server to a new release unless you choose it.

The other tabs:

![The installed packages of a server](images/server-packages.png)

- **Packages**: everything installed, with versions. Search by name.
- **Third-party apps**: applications from the [app catalog](third-party-apps.md)
  and whether a newer version exists.
- **Discovered apps**: programs found by walking the server's file systems,
  including ones no package manager or installer owns. See
  [discovery.md](discovery.md).
- **Jobs**: every scan, install and reboot on this server.

  ![The jobs of one server](images/server-jobs.png)

- **Reboot dependencies**: which servers must be rebooted before this one
  (see [Reboot order](#reboot-order)).

  ![The reboot dependencies of one server](images/server-reboot-dependencies.png)

- **Snapshots**: the snapshot target and snapshots of this server
  ([Snapshots](snapshots.md)).
- **Reboot callback**: whether reboots of this server use the one-time
  "I'm back" script ([Reboot callback](reboot-callback.md)).

  ![The reboot callback choice of one server](images/server-reboot-callback.png)

- **WinRM HTTPS** (Windows servers): [check and set up WinRM over HTTPS](clients/winrm-https.md).

### Jobs

Every action is a job. **Patching > Jobs** lists them for all servers you
may see; filter by status at the top.

![The job list with a failed scan](images/jobs.png)

The **Progress** column shows what a running job is doing and **Total time**
how long it has run (or took). Click a job number to read its output and
result. A failed job shows the error in the list as well. Operators can
cancel a queued or running job from its page.

| Status | Meaning |
|---|---|
| `queued`, `running` | Waiting for a free worker, or at work |
| `succeeded` | Everything the job was asked to do is done |
| `incomplete` | An install in which some updates went in and some did not. The job names the ones that did not install |
| `failed` | The job did not do what it was asked. An install in which no update went in is `failed` too |
| `cancelled` | Somebody cancelled it |

![An incomplete install: two updates went in, one did not](images/job-incomplete.png)

After an `incomplete` install, read the output to see why an update did not
go in, then install it again from the server's **Updates** tab.

![A running install on the job page](images/job-progress.png)

A running job's page shows, next to its start time, the **Total time** and
the **Progress**: the phase and how long it has lasted, the update number
("update 2 of 5"), a progress bar when the update's download or install
reports a percentage, and the name of the update. The page refreshes every
two seconds, and the output below it is live.

| Server type | What reports progress |
|-------------|-----------------------|
| Ubuntu, Debian (apt) | update count and percentage of the download or install |
| RHEL family, Amazon Linux, Fedora (dnf, yum), SUSE (zypper) | update count; no percentage, because these tools print none |
| Windows (any transport) | update count and the percentage of each download and install |

Progress works the same whether the server is reached over SSH, WinRM, RPC
or the agent.

### Windows servers

A scan that cannot list updates fails with one of two errors:

- **the Windows Update service is not working on this server**: Windows is not
  ready. Patchwright tries 4 times, 30 seconds apart (not when the service is
  disabled). Check the service on the server.
- **Windows Update could not retrieve updates**: the service works but the
  search failed. The error carries the Windows result code, and it is not
  retried. See [troubleshooting](maintenance/troubleshooting.md).

A Windows server has a **Windows update source** card: whether it asks its
own WSUS or Microsoft Update. See
[Windows update source](windows-update-source.md).

![A Windows server's page](images/server-windows.png)

### A changed SSH host key

When a server presents a different SSH host key than the one Patchwright
pinned, the page shows a red banner and blocks SSH jobs until an admin
decides. See [SSH host keys](maintenance/ssh-host-keys.md).

![The host key changed banner](images/server-host-key-changed.png)

## Reboot order

A server that others depend on (a database, say) must be rebooted before
the servers that use it. **Patching > Dependencies** draws these rules.

![The reboot dependency graph](images/dependencies.png)

An arrow A to B means B reboots only after A is back and healthy.
[Deployments](deployments.md#seeing-the-dependency-graph) explains how to
read and edit the graph.

## Deployments and schedules

A **deployment plan** patches many servers in one go: install, reboot in
dependency order, validate, and optionally snapshot first and revert on
failure.

![Plans and runs](images/deployments.png)

The full description, including every plan option, is in
[Deployments](deployments.md).

## Reports

**Insight > Reports** answers "what is installed where", "what changed",
"what is still pending" and "who did what".

![The report overview](images/reports.png)

Each report can be filtered and downloaded as CSV.

![Available updates per server](images/report-available-updates.png)

### Misconfigurations

**Insight > Reports > Misconfigurations** lists settings that cannot work or
do nothing, so they can be fixed before they cause a failed run. Each row says
what is wrong and how to fix it. *Cannot work* rows need a change; *check* rows
work but are probably not what was meant.

![Misconfigurations](images/report-misconfigurations.png)

| Problem | Severity | What it means |
|---|---|---|
| Baseline outside the server's OS scope | check | A server follows a baseline scoped to another OS family or release, so the baseline is not applied. |
| Baseline versions built for another release | check | A baseline without a release scope has versions for another release than the server runs. |
| Baseline fits none of its servers | cannot work | Every server the baseline is assigned to is outside its scope. |
| Baseline without a release scope | check | The versions name a release, but the baseline is not limited to it. |
| Baseline without an approved revision | check | It is assigned but changes nothing until a revision is approved. |
| Pin to an unapproved revision | cannot work | An assignment pins a revision that is missing or not approved. |
| HA cluster that cannot reboot a node | cannot work | The cluster has no members, an unreadable redundancy rule, or a rule that keeps every node online. |
| Server without a credential | cannot work | The server connects over SSH, WinRM or RPC, but has no credential and no group supplies a default. |

Filter by group, severity or problem, and download the rows as CSV. A viewer
who only has access to some groups sees the rows about those groups and their
servers.

## Credentials

Patchwright logs in to servers with the accounts stored under
**Administration > Credentials** (admins). The secret of a credential is
write-only: **Replace secret** sets a new one, nothing shows it again.

![The credential list](images/credentials.png)

A credential is one **account**, whatever transport uses it. You choose where
the account lives, type its login name once, and say how SSH signs in:

| Account type | Login name | Used on |
|---|---|---|
| **Directory account** (Active Directory) | `svc-patch@corp.example.com` | Windows (Kerberos by default, or NTLM), and Linux hosts joined to the same directory |
| **Local Windows account** | `Administrator` | Windows servers: NTLM over WinRM or SMB, or SSH where OpenSSH is on |
| **Local Linux account** | `patchwright` | Linux servers over SSH |

**SSH signs in with** a *password*, a *private key* or a *Patchwright
certificate* (a short-lived certificate signed by Patchwright's own CA, with
nothing stored: [SSH certificates](ssh-certificates.md)). The same account
can also store a password for WinRM and SMB sign-in, for sudo and for
rotation, so one directory account can use its password on Windows and a
certificate on Linux. **Replace secret** changes only the fields you fill in;
the others stay.

Patchwright writes the name each sign-in needs from the one you typed: SSH
drops the `.\` of a local Windows account, and a directory account's SSH login
name can be overridden when a Linux host wants `CORP\svc-patch` instead of the
UPN. Windows over WinRM or SMB signs in with the name as typed.

A credential for a domain account can have its password rotated
automatically, without anyone knowing it:
[Rotating domain passwords](credential-rotation.md).

## People and access

Admins manage accounts under **Administration**.

![Local users](images/users.png)

- **Users**: local accounts and everyone who signed in with SSO. **Add local
  user** asks for a name, e-mail, password, the global roles and optional
  group-scoped roles (a role that applies only to the servers in a group).
  Only a service admin can give or remove the `service_admin` role. Changing a
  user's password signs them out everywhere.

  ![The Add local user dialog](images/user-add.png)

- **Settings**: defaults for new deployment plans, see [Settings](#settings).
- **Role mappings**: for SSO, which value of the login token's role claim
  grants which role ([Single sign-on](deployment/sso-oidc.md)).
- **Audit log**: every change and every job started, with who and when.

![Role mappings for SSO](images/role-mappings.png)

![The audit log](images/audit.png)

## Settings

**Administration > Settings** holds the defaults a new deployment plan starts
with: maximum servers in parallel, stop after N failures, the post-reboot
health timeout, the snapshot choice, whether a snapshot is required, the
reboot mode and security-updates-only. Everyone can read them; administrators
change them and press **Save settings**. Plans that already exist are not
changed.

The **Reboot callback** box turns the one-time "I'm back" script on for all
servers ([Reboot callback](reboot-callback.md)). It is off until an
administrator ticks it.

![Settings](images/settings.png)
