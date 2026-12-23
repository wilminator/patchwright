# Roadmap and history

The other pages describe what Patchwright does **today**. This page keeps
what is planned, what was verified only against fakes, and how the project
was built, so the other pages can stay free of "later", "not yet" and phase
names. Why a thing works the way it does is in [decisions.md](decisions.md).

## Planned

| Area | Item | Notes |
|---|---|---|
| Agent | Downgrade protection and signature checks on the first download (the install script) | Updates are signed and verified (decision 138); an older signed agent could still be replayed, and the installer trusts the server it downloads from |
| Agent | Updating agents on a schedule or by group policy; an update path for Linux restricted sudo mode | Updates are started by an operator and need a way to replace the installed binary (decisions 125, 129) |
| Authentication | A narrower passwordless sudo rule for SSH certificate sign-in | Jobs run as `sudo -n sh -c`, so the rule allows a root shell (decision 168); a root-owned runner that checks a signature on each script would allow only that runner |
| Authentication | SAML 2.0 sign-in | OIDC and local accounts exist; the claim-to-role mapping is reusable for SAML |
| Authentication | TOTP second factor for local accounts | |
| Deployment | Helm chart for the split-role (server, worker, gateway) setup | Compose files exist ([production.md](deployment/production.md)) |
| Key storage | GCP KMS and PKCS#11 providers | Vault/OpenBao, AWS KMS and Azure Key Vault exist (decision 32) |
| OS support | Image-based Linux: SLE Micro, openSUSE MicroOS / Leap Micro, Fedora CoreOS / Silverblue / IoT | Refused with `ErrImageBased` ([supported-platforms.md](supported-platforms.md)) |
| Snapshots | `zectl` / `bectl` for ZFS boot environments | Plain ZFS commands are used |
| Baselines | A rule for general-availability or channel releases (scan data does not say whether an update is a preview); release pins for RHEL minor releases and Windows feature releases (only Amazon Linux 2023 can be pinned); a pin that shows where a server's current release is; installing a version older than the repository's candidate (exact-version install per driver); native blocks for version ranges, and yum blocks of versions | Plans install only offered versions and holds are enforced by plans ([baselines.md](baselines.md), decision 72) |
| Baselines | Serving the patch cache as a package repository; caching Windows updates (`.msu`, via the Microsoft Update Catalog import); staging and cache copies of the Linux and Windows paths verified against real hosts | Staging, the cache, installs from it and native locks (apt, dnf, zypper, hidden KBs) are tested against fakes only; a change to a group's members does not sync native locks by itself |
| Discovery | Scheduled discovery scans; finding libraries bundled inside fat jars; per-user installs on Windows (HKU) | Scans are started by hand ([discovery.md](discovery.md)) |

## Verified only against fakes

These work against recorded or simulated output; nobody has run them on a
real system yet. Reports from a real run, good or bad, are welcome.

- Every OS driver, against fixtures in `internal/osdriver/testdata`
  ([supported-platforms.md](supported-platforms.md)).
- Snapshot providers for VMware, Nutanix, AWS, Azure, KVM/libvirt and
  TrueNAS, and the OS-level LVM, ZFS and Btrfs methods, against fakes
  ([snapshots.md](snapshots.md)).
- The PowerShell setup scripts for a Windows Docker host
  ([windows-docker.md](deployment/windows-docker.md)).
- Discovery on Windows ([discovery.md](discovery.md)): the PowerShell 4
  walk and inspection scripts only pass the PS 4 lint. The Linux scripts run
  against a real shell and file tree in the tests.
- Agent self-update ([agent.md](agent.md#updating-agents)): the push, the
  checks and the swap-with-rollback logic run against real files and a fake
  service manager; replacing the binary under a real systemd unit and a real
  Windows service, and the rollback after a new agent that cannot reconnect,
  have not been run on a real host.
- Credential password rotation ([credential-rotation.md](credential-rotation.md)):
  the rotation steps, retries and policy checks run against a fake domain
  controller and a real database; the LDAP calls (the delete-and-add
  `unicodePwd` change, reading the minimum age and the "cannot change
  password" permission, and the change from an unauthenticated connection for
  an account that must change its password) have not been run against a real
  Active Directory.

The Hyper-V lab scripts in the project's shared files are how the Windows
parts are meant to be checked end to end.

## How it was built

Early design documents split the work into phases. The names survive in
commit messages and in [decisions.md](decisions.md).

| Phase | Scope |
|---|---|
| 1 | Server registry, SSH and WinRM transports, apt / dnf / yum / zypper / Windows drivers, scan, manual install and separate reboot, job logs, audit log, local accounts and OIDC with claim-based roles, credential vault, reboot dependency entry |
| Agent | Agent binary, enrollment, gateway, deploy from the app |
| 2 | Server groups, deployments and scheduling, reboot dependency planner, validation scripts, snapshot providers with revert on failed validation, group-scoped roles |
| Later additions | RPC over SMB transport, OS-level snapshots, Hyper-V and KVM, device import, gMSA, WinRM HTTPS tool, Windows update source and Microsoft Update Catalog import, reports, third-party app catalog, artifacts, groups as dependency endpoints |

Questions that were open during the design, and their answers:

1. *Should the first release manage which updates to install?* Yes:
   install all, security only, or named packages.
2. *WSUS or Microsoft Update?* The device's own configuration by default,
   with a per-server or per-group override
   ([windows-update-source.md](windows-update-source.md)).
3. *A CLI (`patchwright servers list`)?* Not decided. Today the REST API and
   the web UI are the interfaces; the binary has only operational
   subcommands ([configuration.md](deployment/configuration.md)).
