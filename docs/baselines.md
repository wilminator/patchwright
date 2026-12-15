# Baselines and holds: operator guide

A **baseline** is a named list of package versions ("web-prod: openssl
3.0.13-0ubuntu3.5, curl 8.5.0-2ubuntu10.5, ..."). You assign it to groups and
servers. A deployment plan that applies baselines installs exactly those
versions and nothing else, so the version you tested in the lab is the version
that reaches production. A **hold** keeps one package where it is.

There are four kinds of baseline:

| Kind | Entries | Meaning |
|---|---|---|
| **Standard** | exact versions | install exactly these |
| **Minimum** | the lowest acceptable version | never below this; a plan installs the version the repositories offer when it meets the floor |
| **Do not install** | version patterns or ranges | never let these in, and alert when one is installed |
| **Tracking** | exact versions, taken from source servers | keep other servers at what the sources run; see [Tracking baselines](#tracking-baselines) |

When several rules reach one package, the order is **do not install, then
minimum, then hold, then standard**: a denied version is never installed (even
if a standard baseline names it), a minimum overrides a hold when the server is
below the floor, and a hold keeps the package behind a standard baseline.

Only global admins create and change baselines and holds. Everyone with access
to a server can see which baselines and holds apply to it.

## Concepts

- **Revisions.** Saving a change to a baseline adds the next numbered
  revision. A revision never changes afterwards, so "web-prod rev 7" always
  means the same list.
- **Follow or pin.** An assignment either *follows the newest revision* or is
  *pinned* to one. A new revision therefore reaches every follower the next
  time a plan runs, while a pinned server stays on the revision you chose.
- **Names.** An entry is a package name (Linux), or a KB number such as
  `KB5034441` (Windows), with an exact version and optionally an
  architecture. A Windows update has no version of its own, so write the KB
  number in both places (`KB5034441 KB5034441`), as a drafted baseline
  does. Baselines can be limited to Linux or Windows servers; a
  baseline for the other OS is shown as not applied.
- **Several baselines on one server** are combined. Two baselines that name
  different versions of one package conflict, and the server is not patched
  until you resolve it.
- **Server settings beat group settings.** A pin on the server overrides what
  its group says.

## Create a baseline

1. **Baselines → New baseline**.
2. Name it, choose its kind, say which OS it applies to, and list the
   versions: one entry per line, `package version [architecture]`, for example
   `curl 8.6.0-1 amd64`.
3. **Create**.

Standard and minimum entries take an exact version. A do-not-install entry
takes a pattern (`1.24.*`, `*` for every version) or a range of comparisons
joined by commas (`>=3.0.0,<3.0.5`), and a package may appear on the list
more than once.

![The Baselines page](images/baselines.png)

![The New baseline dialog](images/baseline-new.png)

![A do-not-install baseline](images/baseline-new-deny.png)

You can also create a baseline from what a deployment installed: see
[Save a deployment as a baseline](#save-a-deployment-as-a-baseline).

### Start from servers, a rule or a file

Instead of typing the versions, choose a source under **Start from** in the
New baseline dialog, then **Propose versions**. The proposal fills the
versions box, where you can still edit it before you create the baseline.

| Source | What it proposes |
|--------|------------------|
| Servers as they are now | The versions installed on the servers and groups you pick, from their last scan. When servers differ, the highest version of each package is used. List package names (wildcards allowed) to leave everything else out. |
| A rule against available updates | The updates the servers are offered, frozen into exact versions: the newest offered version of every package with an update, security updates only, or only the packages you list (`nginx` takes the newest offered version, `nginx=1.26.0-1` takes exactly that one when it is offered). Packages that cannot be resolved are listed as left out. |
| Screen hosts for a minimum | A **Minimum** baseline whose floors are the highest installed version of each package across the servers you pick. The report lists every host that is below a floor, so you see which hosts a floor would catch before you assign it. The kind switches to Minimum. |
| Import CSV or JSON | Entries from pasted text: CSV lines `name,version,arch` (the architecture and a `name,version` header line are optional, `#` starts a comment), or a JSON list of `{"name", "version", "arch"}` objects. |

![Screening the Web tier for a minimum](images/baseline-new-screen.png)

The proposal only fills the dialog. Nothing is saved until you choose
**Create**, and servers must have been scanned for the first three sources to
find anything.

## Tracking baselines

A tracking baseline follows a set of **source servers**, normally your test
servers, and nobody types or edits its versions. The usual round:

1. **Baselines → New baseline**, kind **Tracking**, and pick the source
   servers, source groups, or both. Revision 1 is what they have now. The
   sources must have been scanned.
2. Assign it to the servers that should follow (normally production). A
   follower that matches the sources has nothing to report; the baseline shows
   "4 of 4 at revision 1".
3. Patch the test servers with a deployment.
4. When that deployment succeeds, the baseline publishes the next revision
   from the sources' new scans and followers that are behind start
   downloading what they need.
5. Patch production with **Apply version baselines** turned on. Versions the
   repositories no longer offer come from the patch cache.

**Sources are chosen once.** A source group counts with the members it has at
that moment; servers that join the group later are not sources. You can remove
a source (on the **Sources** tab), and deleting a server removes it too, but
none can be added: create a new baseline instead. With no source left the
baseline stays at its last revision.

**When it publishes.** After every deployment that succeeds and patched at
least one source, however the deployment named it. A failed, incomplete or
cancelled deployment publishes nothing, and neither does a level identical to
the newest revision. Changes made outside a deployment (a person running `apt`
on a source) are picked up by the next such deployment. You can require
approval for each later revision; it is off unless you turn it on.

**What a revision holds.** Every package the sources have installed, the
highest version per release. Each entry records the release it was taken from
(`@ubuntu-24.04`, `@ol-9`), and a follower only gets the entries of its own
release. A follower whose release no source runs gets nothing and is reported
as a mismatch. On Windows the level is the installed updates (KB numbers), not
other software, and leaves out Microsoft Defender's definition updates, which
change several times a day and cannot be installed to reach a level.

**What a follower is held to.**

- A package the follower does not have, and is not offered at that version, is
  ignored: it is not installed, does not block a plan and is not a finding.
- A follower with a newer version is shown as *newer* (and as *ahead* on the
  **Servers** tab). Plans never downgrade, and it is not a finding.
- A follower with an older version installs the tracked one. If neither its
  repositories nor the patch cache can supply that version, the plan fails that
  server before changing anything, as with a standard baseline.
- Holds, minimum and do-not-install baselines work as usual.

Only what a follower is behind on, or is offered and lacks, is downloaded, not
the whole level.

Windows does not list every update as installed (some definition and component
updates are missing). Those a deployment installed on a source are added to the
level; ones installed before the baseline was created, or outside a deployment,
may be missing.

A standard baseline's [source group](#publish-revisions-automatically) is a
different thing: it saves only what one deployment installed, and you can edit
it.

## Change a baseline

Open a baseline from the list. **Versions** shows the newest revision as
text. Change it, add a note about what changed, and **Save as revision N**.

![A baseline's versions](images/baseline-versions.png)

**Revisions** lists every revision with who saved it, when, the note, the
deployment it came from (if any), and its status. Select the entry count to
see that revision's list. A revision that is waiting for approval is marked
and is not used by anything until an administrator approves it; **Reject**
discards it. Approved revisions are never changed or deleted.

![The revisions of a baseline](images/baseline-revisions.png)

## Assign a baseline

Assignments can be made from either side, and both show the same list.

- **From the baseline:** open it, **Assigned to**, choose a group or server,
  choose *Follow newest* or *Pinned to revision N*, **Assign**. Change the
  revision of an existing assignment in its row; **Remove** ends it.
- **From a group:** open the group (**Groups → Edit**) and use *Baselines and
  holds*.
- **From a server:** the server's **Baselines and holds** tab.

![A baseline's assignments](images/baseline-assigned.png)

### Warnings when you assign

Patchwright saves the assignment and then warns when the baseline does not fit
what it was assigned to: the server runs another OS family or release than the
baseline's scope, the baseline has no release scope but its versions are built
for another release (a `.el9` or `ubuntu…24.04` version on a server running
something else), or the baseline has no approved revision yet. For a group the
warning counts the members that do not fit and names the first few. The
warning stays on the page until you dismiss it.

![The warning after assigning a baseline that fits none of a group's servers](images/baseline-assign-warning.png)

The server's tab also shows **what applies to this server**: every
baseline's revision, and for each package what the baseline wants, what is
installed, what the repositories offer, and the result.

![A server's baselines and holds](images/server-baselines.png)

| Result | Meaning |
|---|---|
| install | The version the baseline names is the one on offer; a plan will install it. |
| ok | The server already has that version. |
| held | A hold keeps the package where it is. The server is behind its baseline, and the reason says why. |
| denied | A version on a do-not-install list is installed. Patchwright cannot remove a package for you; the finding stays until the version changes. |
| newer | The server has a newer version. Plans never downgrade, so it is left alone. |
| blocked | The version cannot be installed: the repositories offer a different version, one below the minimum or on a do-not-install list, the package is not installed, or two baselines disagree. A plan fails the server before changing anything. |

A *notice* under a result calls out something to look at even when the result
is fine: a denied version is installed, or a minimum lifted a hold (the
package is installed although a hold exists, because the server was below the
floor).

The table is computed from the server's last scan. Scan the server after the
repositories change.

## Staging and the patch cache

**Staging** downloads the packages of a standard baseline's newest revision
onto the servers that follow it, without installing anything, so the install
window only has to install. It runs automatically when a revision is saved,
and **Staging and cache → Stage newest revision now** runs it again. Each
server shows how many of its packages are staged (for example `12/14`) and
what failed. A server that already has every version is recorded as complete
and gets no job.

![Staging status and the patch cache](images/baseline-staging.png)

How a package is staged depends on the OS:

| OS | What happens |
|---|---|
| Debian and Ubuntu | `apt-get --download-only` into `/var/lib/patchwright/stage` |
| RHEL family, Fedora, Amazon Linux | `dnf` or `yum install --downloadonly` into `/var/lib/patchwright/stage` (CentOS 7 / RHEL 7 need the `yum-plugin-downloadonly` package) |
| SUSE | `zypper install --download-only`; the files are copied into the stage directory |
| Windows | The Windows Update Agent downloads the update; nothing is installed |

**The patch cache** keeps a copy of every Linux package file a baseline
revision references. Staging copies each downloaded file (and the
dependencies that came with it) from the first server that has it to the
Patchwright server, checks its size and SHA-256 checksum on arrival, and
stores it once however many revisions use it. Package signatures are not
checked by Patchwright; the host's package manager checks them again when the
file is installed.

- **Where installs come from** (per baseline, on the *Staging and cache* tab):
  *Repositories first* installs a version the repositories offer, and uses the
  cache for a version they no longer offer (so "install exactly rev 7" still
  works after the repositories moved on). *Always from the patch cache*
  installs only from cached files. The preflight table marks these results
  *from patch cache*; a version that is neither offered nor cached is
  *blocked*.
- **Limits and cleanup.** The cache is limited to
  `PATCHWRIGHT_PATCH_CACHE_MAX_MB` and keeps the files of each baseline's
  newest `PATCHWRIGHT_PATCH_CACHE_KEEP_REVISIONS` revisions
  ([configuration](deployment/configuration.md)). **Clean up unused files**
  removes the rest; deleting a baseline cleans up too. Files that would take the
  cache over its limit are not cached and the staging row says so.
- **Installing from the cache** copies the files to the server, checks their
  checksums, and installs them with the package manager (`apt-get install`,
  `dnf install`, `zypper install` on the local files). Dependencies still come
  from the server's repositories, and plans never downgrade.
- The cache lives in `PATCHWRIGHT_ARTIFACT_DIR` and is part of its
  [backup](maintenance/backup-restore.md); losing it only means files are
  downloaded again on the next staging run.

Windows updates are staged but not cached.

## Findings that need attention

The Baselines page shows, per baseline, how many servers need attention. A
finding is any of: a denied version installed, a floor that cannot be met (the
repositories offer nothing at or above it, or only a denied version), a hold
that a minimum lifted, an entry that blocks a plan, or a server that follows
the baseline although it does not fit it (*mismatch*: wrong OS family, outside
the release scope, or versions built for another release). Open the baseline's
**Needs attention** tab for the list.

![The findings of a do-not-install baseline](images/baseline-findings.png)

Findings are computed from each server's last scan whenever the page is opened.

## Apply baselines in a plan

In a deployment plan, tick **Apply version baselines** (under *Install*).

![The plan dialog with Apply version baselines](images/deployment-plan-new.png)

When the deployment starts it records the revision each server will use, so a
revision saved while the run is in progress does not change that run. For each
server, the install step then:

1. Compares the server's baselines with its last scan.
2. Fails the server, before anything is installed, if any entry is *blocked*;
   the error lists each entry and why.
3. Installs exactly the packages marked *install* (versions on a
   do-not-install list are never among them). The plan's *Only these
   packages* and *Security updates only* options do not apply, because the
   baseline decides.
4. Skips the install and goes on with the reboot step when the server is
   already at the baseline.

The deployment page lists, per server, the revisions used and the table above
as it was decided.

![A deployment that applied a baseline](images/deployment-baselines.png)

## Save a deployment as a baseline

On a finished deployment, **Save as baseline** stores the package versions
that deployment installed, either as a new baseline or as the next revision of
an existing one. Run a plan against a test group first, then save the result
and assign it to production.

![Saving a deployment as a baseline](images/deployment-save-baseline.png)

If servers installed different versions of one package, the highest is saved.

### Publish revisions automatically

A standard baseline can name a **source group**, normally the test group.
Whenever a deployment that targets that group finishes successfully, what it
installed is saved as the next revision of the baseline, and the servers that
follow the baseline start downloading the new versions (see
[Staging and the patch cache](#staging-and-the-patch-cache)). A deployment
that installed nothing publishes nothing, and a failed deployment never
publishes.

1. Open the baseline and choose **Publishing**.
2. Pick the **Source group**.
3. Tick **Require approval before a published revision is used** if someone
   should look at each revision first.
4. **Save publishing settings**.

With approval required, each published revision waits on the same tab (and
under **Revisions**) until an administrator chooses **Approve**, which makes
it the newest revision and stages it, or **Reject**, which discards it. The
Baselines list shows how many revisions are waiting. Servers that follow the
baseline keep using the previous revision until then, and an assignment cannot
be pinned to a revision that has not been approved.

![Publishing settings with a revision waiting for approval](images/baseline-publishing.png)

## Which servers are at the newest revision

For standard and tracking baselines, the Baselines list shows **Servers at
newest revision** ("3 of 5 at revision 4"), and a baseline's **Servers** tab
lists each follower as *current*, *ahead*, *behind*, *unscanned* or *not
applicable*, with the number of packages behind and ahead. It compares the
newest approved revision with each server's last scan; holds and other
baselines are not considered, and servers outside the baseline's scope or
release are not counted.

## Holds

A hold keeps a package out of every plan for a server or a group's servers,
whether or not the plan applies baselines. Do-not-install baselines work the
same way for plans that do not apply baselines: a version on the list is left
out of "install everything" plans.

1. Open the server's **Baselines and holds** tab, or the group's dialog.
2. Under *Holds*, enter the package (or KB), optionally a version pattern such
   as `1.24.*`, and a reason. **Hold package**.
3. **Release** removes it.

With a version pattern the hold applies while the installed or offered version
matches it. A plan that would install everything available installs the list
of available updates minus the held ones. A hold overrides a baseline: the
package is reported as *held*, behind its baseline, and skipped.

Holds are enforced by Patchwright's plans. To keep the package manager
itself from changing a held package, tick **Also lock it in the package
manager** when you add the hold: see
[Lock versions in the package manager](#lock-versions-in-the-package-manager).

## Lock versions in the package manager

Patchwright's plans respect holds and do-not-install baselines, but a person
running `apt`, `dnf` or Windows Update by hand does not go through Patchwright.
Two switches, both off until you turn them on, set the server's own lock too:

- **Also lock it in the package manager** on a hold keeps the installed
  version of each matching package where it is.
- **Also block these versions in the servers' package managers** on a
  do-not-install baseline keeps its versions from being installed at all.

| Host | A hold | A do-not-install entry |
|------|--------|------------------------|
| apt (Debian, Ubuntu) | `apt-mark hold` | A preferences file `/etc/apt/preferences.d/patchwright-<package>-<id>.pref` that pins the version to priority -1. Patterns such as `1.24.*` work. |
| dnf (RHEL, Rocky, Oracle, Amazon Linux 2023, Fedora) | `dnf versionlock add` (the versionlock plugin is installed when it is missing) | `dnf versionlock exclude package-version`. Patterns work. |
| yum (CentOS 7, Amazon Linux 2) | `yum versionlock add` | Not available; the entry is listed as not enforced natively. |
| zypper (SUSE) | `zypper addlock` | `zypper addlock package=version` for one exact version; patterns are not available. |
| Windows | The update is hidden (KB numbers only) | The update is hidden (KB numbers only). |

Version ranges such as `>=3.0,<3.1` cannot be written into any of these, so
those entries stay enforced by Patchwright's plans only. Patchwright records
every lock it sets and removes only those: locks you set yourself are never
touched. Locks are set and removed automatically when you add or release a
hold, assign or unassign a baseline, save a new revision, or change the
switch. A change in a group's members is picked up the next time you choose
**Sync locks now**.

Open a server's **Baselines and holds** tab to see the locks Patchwright has
set, what the next sync would change, and the entries that cannot be enforced
natively. **Sync locks now** applies the differences as a *lock* job, which
shows in the Jobs list; a lock the host refuses fails the job and names the
package.

![Native locks on a server](images/server-baselines.png)

## Limit a baseline to releases

Open a baseline's **Scope** tab (or fill in **Releases** when
you create it) to limit it to certain OS releases. Enter comma-separated
patterns; each is matched against the server's OS id and version
(`ubuntu 24.04`, `rhel 9*`) and against its OS name (`*Server 2019*`). A
server on another release is listed as *not applicable* for that baseline, and
the baseline is not applied, staged or enforced there. Leave the box empty to
cover every release. A server that has not been scanned yet is covered.

![A baseline's scope and enforcement](images/baseline-scope.png)

## Pin an Amazon Linux 2023 or 2027 release

Amazon Linux 2023 and 2027 servers see only the updates of the release they are on;
newer packages appear only after the server moves to a newer release. To hold
a fleet on a chosen release, add one line to a standard baseline:

```
@release 2023.6.20241010
```

When a plan applies the baseline, a server on Amazon Linux 2023 or 2027 (of the pinned release's own version) that can move
to a newer release is moved to exactly the pinned one and installs everything
that release offers; the baseline's package lines are not checked beforehand,
and the scan afterwards shows where the versions ended up. Servers on other
systems are shown a notice and left alone, and a server with no newer release
available is left as it is. Moves go forward only. The pin is blocked, before
anything changes, when:

- it is newer than the newest release the server can move to,
- another baseline that reaches the server pins a different release, or
- the server has a hold or a do-not-install list, because installing a whole
  release would ignore them.

A pin shows as a *release* line in the server's effective view and in a
deployment's baseline record. A revision that pins a release is not staged.
Pin Amazon Linux releases only here; the *Move to the newest OS release*
option of a plan (see [Deployments](deployments.md)) moves to the newest
instead.

![A baseline that pins a release](images/baseline-release-pin.png)

## Remove a baseline

Open it and **Delete baseline**. Its revisions and assignments go with it.
Servers and groups simply stop following it.

## API

See [api.md](api.md#baselines-and-holds).
