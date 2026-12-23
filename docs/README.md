# Patchwright documentation

*Patchwright: because someone has to do it wright.*

Patchwright is an open-source (Apache 2.0) patch management suite for
Linux and Windows servers and clients. It runs as containers (a Go binary
plus Postgres) and reaches machines over SSH, WinRM, RPC over SMB or its own optional
agent.

Start with **Deploying Patchwright**, then add machines with the guide
for their OS under **Managing clients**. Day to day, see
[Using Patchwright](using-patchwright.md): a tour of the web UI.

## Deploying Patchwright

| Page | What it covers |
|---|---|
| [Lab deployment](deployment/lab.md) | One host, Docker Compose, all roles in one container. Start here. |
| [Windows host (Docker Desktop, PowerShell)](deployment/windows-docker.md) | The lab setup on Windows 10/11 with Docker Desktop (WSL2): `setup.ps1` and the other PowerShell scripts, firewall, LAN access, scheduled backups, why not Windows Server |
| [Automatic certificate renewal](deployment/certificates.md) | CA tools (certbot, win-acme, vendor agents) keeping the web UI certificate current without restarts |
| [Production install, step by step](deployment/production-install.md) | One server, Docker Compose, your certificate, pinned version |
| [Production deployment](deployment/production.md) | TLS and reverse proxy, external Postgres, split roles, scaling workers, HA, firewall ports |
| [Configuration reference](deployment/configuration.md) | Every `PATCHWRIGHT_*` setting, secrets, `_FILE` variants, subcommands |
| [Using the API (service accounts)](api-access.md) | Service accounts and scoped API keys for scripts, calling the REST API with curl |
| [Single sign-on (OIDC)](deployment/sso-oidc.md) | Entra ID, Okta and Keycloak, role claim mapping |
| [SSH certificates](ssh-certificates.md) | Signing in to Linux with short-lived certificates from Patchwright's own CA: no stored password, passwordless sudo, CA rotation, guided server script |
| [Kerberos for WinRM](deployment/kerberos.md) | How Kerberos works from a container, DNS/clock/SPN needs, Kerberos credentials |
| [Hyper-V lab and end-to-end tests](testing/hyperv-lab.md) | Real VMs on a Windows laptop (Linux, Windows, AD, nested Hyper-V) and a suite that tests every transport and feature |
| [Contributing and releases](contributing.md) | Branches (`staging`, `main`), how changes land, how a release is cut |
| [Upgrading](deployment/upgrading.md) | Moving to a new release, migrations, rollback |

## Maintaining Patchwright

| Page | What it covers |
|---|---|
| [Backup and restore](maintenance/backup-restore.md) | What to back up (and what a backup is useless without), `backup.sh` / `restore.sh` (PowerShell: `backup.ps1` / `restore.ps1`) |
| [Keys and rotation](maintenance/keys-and-rotation.md) | Master key ring and rewrap, cookie key, DB and admin passwords, gateway CA and agent certificates |
| [Monitoring, health and logs](maintenance/monitoring-and-logs.md) | Health checks, what to alert on, where every log lives |
| [Database maintenance](maintenance/database.md) | Growth, retention of jobs / audit / package history, vacuum |
| [SSH host keys](maintenance/ssh-host-keys.md) | Pinning, what happens when a key rotates, verifying and accepting the new key, planned rotation, audit trail |
| [Error bundles](error-bundles.md) | Post-mortem data for failed jobs: what is in a bundle, downloading from the UI, the `patchwright-forensics` tool, retention |
| [Troubleshooting](maintenance/troubleshooting.md) | Host key mismatch, WinRM auth, `sudo -n`, WUA access denied, agent not connecting |

## Managing clients (one guide per OS)

Each guide covers prerequisites, agentless setup, agent deployment, daily
patching, agent removal (central and on the machine) and OS gotchas.
[clients/README.md](clients/README.md) explains the concepts they share.

| Linux | Windows |
|---|---|
| [Ubuntu](clients/ubuntu.md) | [Windows Server](clients/windows-server.md) |
| [Debian](clients/debian.md) | [Windows 10 / 11](clients/windows-client.md) |
| [RHEL, Rocky, Alma, Oracle Linux, CentOS](clients/rhel.md) | [WinRM over HTTPS: setup and check tool](clients/winrm-https.md) |
| [Fedora](clients/fedora.md) | [Windows remote access: install WinRM or OpenSSH](clients/windows-remote-access.md) |
| [Amazon Linux](clients/amazon-linux.md) | |
| [SLES and openSUSE](clients/suse.md) | |

## Reference and design

| Page | What it covers |
|---|---|
| [Supported platforms](supported-platforms.md) | Every OS version, driver, security metadata and support status |
| [Reboot callback](reboot-callback.md) | The opt-in one-time script that tells Patchwright a rebooted server is back: turning it on, how it installs and removes itself, security |
| [The agent](agent.md) | Agent internals: install, service account, elevation, central management, removal |
| [Agent as a managed gMSA](gmsa.md) | Patchwright creates the gMSA and its hosts group; least-privilege AD delegation |
| [REST API](api.md) | Endpoints, auth, roles, errors |
| [Importing servers](importing-servers.md) | The Import servers page: CSV, Active Directory, AWS, Azure, VMware, Nutanix |
| [Rotating domain passwords](credential-rotation.md) | The account changes its own AD password on a schedule or right after an admin resets it; checks, retries, audit |
| [Groups](groups.md) | Operator guide: shared credential, HA clusters, dependencies, deployment targets and access; create, maintain, remove, use |
| [Baselines and holds](baselines.md) | Operator guide: exact-version baselines with numbered revisions, assignment to groups and servers, applying them in a plan, holds |
| [Deployments](deployments.md) | Deployment plans, reboot waves, validation, schedules |
| [Built-in scripts](builtin-scripts.md) | Ready-made drain, capture, validation and resume scripts |
| [Snapshots](snapshots.md) | Snapshot providers and revert on failure |
| [Third-party apps](third-party-apps.md) | App catalog and uploaded packages |
| [Discover apps](discovery.md) | Find programs no installer or package manager owns (a JDK unzipped into /opt, portable PuTTY, stray jars) and read their versions |
| [Direct updates and CVEs](patch-downloader.md) | Find Ubuntu updates and known CVEs from the vendor's own repository and advisories, without the server's updater |
| [Windows update source](windows-update-source.md) | WSUS vs Microsoft Update per server/group, importing a KB from the Microsoft Update Catalog |
| [Architecture](architecture.md) | How the pieces fit together |
| [Using Patchwright](using-patchwright.md) | The web UI: servers, install and reboot, jobs, reports, users |
| [Decision log](decisions.md) | Why things are the way they are |
| [Security review](security-review.md) | Findings of the 2026-12-14 code review and what was fixed |
| [Writing the documentation](writing-docs.md) | Rules for the docs and how the screenshots are regenerated |
| [Roadmap and history](roadmap.md) | What is planned, what has only been tested against fakes, how the project was built |
