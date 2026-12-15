# Hypervisor snapshot test kit

Checks Patchwright's snapshot provider against **your** hypervisor or cloud:
one script takes and deletes one real snapshot of one disposable VM, through a
running Patchwright.

VMware, Nutanix, AWS and Azure support has only been tested against
simulators and mocks, never against a real environment. If you run the kit
against one, please report what it says.

## You need

- A running Patchwright that can reach the hypervisor or cloud, and a local
  **admin** account on it. No guest or server credentials: the kit's server
  record has none and is never connected to.
- Windows PowerShell 5.1 or PowerShell 7 on the computer running the kit.
- **A disposable VM**, and an account allowed to snapshot it
  ([permissions per provider](../../../docs/snapshots.md#providers) are in
  each provider's package comment under `internal/snapshot`).

## Run it

1. Make a settings folder **outside any repository**, readable only by you.
   The default is `%USERPROFILE%\.patchwright-kit\hypervisors`.
2. Copy the templates you want from [templates](templates) into it, drop the
   `.example` (`vmware.txt`, `aws.txt`, ...) and fill them in. A provider
   without a file is skipped.
3. Run:

   ```powershell
   .\Test-HypervisorSnapshots.ps1 -Url https://patchwright.example.com
   ```

| Parameter | Meaning |
|---|---|
| `-Url` | Patchwright (default `https://localhost:8444`) |
| `-Username`, `-PasswordFile` | admin account; without a password file it asks |
| `-SettingsDir` | the settings folder |
| `-Provider vmware,aws` | only these |
| `-SkipCertificateCheck` | Patchwright has a self-signed certificate |
| `-TimeoutMinutes` | longest wait for a snapshot, revert or delete (30) |
| `-CleanupOnly` | only remove what an earlier run left |

Exit code 0 means nothing failed.

## What it does

For each settings file: removes leftovers of a cut-off run; creates a
provider and a server named `pwkit-<kind>`; tests the connection; finds the
named VM (and stops if the one found has another name); takes a snapshot;
deletes exactly that snapshot; removes the provider and server again. Audit
log entries stay.

**Revert is off.** `REVERT=yes` in a settings file also rolls the VM back,
which restarts it and discards what was written since. On AWS and Azure a
revert leaves the replaced disks behind, billed until you delete them (see
the templates).

**It only touches its own things.** Names starting with `pwkit-` are reserved
for it. It deletes only snapshots it took through Patchwright; if it finds
anything else on its server record, it keeps it and says so. Run one copy at
a time against one Patchwright.

**If a run is cut off**, run it again or use `-CleanupOnly`. The kit's
provider also keeps snapshots for 24 hours only, so Patchwright deletes a
forgotten one itself. If a snapshot cannot be deleted, the kit keeps its
provider and server and names the snapshot so you can remove it by hand.

## "Asked directly"

Patchwright reporting success is what the kit checks first. Where it can, it
also asks the hypervisor or cloud itself, from your computer, whether the
snapshot is there and later gone. When it cannot, the row says `WARN`.

| Provider | Direct check needs |
|---|---|
| VMware | reach vCenter from this computer (`CHECK_ENDPOINT` if under another name) |
| Nutanix | reach Prism Central from this computer |
| AWS | access keys in the file and the AWS CLI installed |
| Azure | a service principal in the file |
| Hyper-V | PowerShell remoting to the host (`CHECK_*`, or the direct WinRM settings) |
| KVM, TrueNAS | none: not checked |

## How far the kit itself is tested

The whole flow, including revert and the direct check, has been run against
VMware's `vcsim` simulator. The other providers' settings are accepted by
Patchwright, but their snapshot and direct checks have not been run through
this kit against a real system, except Hyper-V in the
[Hyper-V lab](../../../docs/testing/hyperv-lab.md).
