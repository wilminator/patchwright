# Windows host: Docker Desktop and PowerShell

This page runs the [lab deployment](lab.md) on a Windows 10 or 11 machine
with Docker Desktop, using the PowerShell scripts in `scripts\*.ps1`
instead of the bash ones. Everything else (what the containers do, the
settings in `deploy\.env`, adding machines) is the same as in the lab
guide, so read that too.

> **Status:** the PowerShell scripts were written to mirror the bash
> scripts step by step and have been checked statically only (syntax,
> ASCII, Windows PowerShell 5.1 compatibility). They have **not yet been
> run** against a real deployment. Try them on a lab first, start every
> run with `-WhatIf`, and report problems.

Patchwright's images are **Linux** images. On Windows they run inside the
Linux VM that Docker Desktop manages through WSL2, not as Windows
containers. See [Windows Server](#windows-server) before you plan a
deployment on a server edition of Windows.

## What you need

- Windows 10 22H2 (build 19045) or Windows 11 23H2 (build 22631) or later,
  64-bit, with hardware virtualization turned on in the firmware. These
  are Docker Desktop's current minimums ([Docker docs][dd-install]).
- WSL 2.1.5 or later: in an administrator PowerShell, `wsl --install` on a
  new machine, `wsl --update` otherwise. `wsl --version` shows it.
- [Docker Desktop][dd-install] with the **WSL 2 based engine** (the
  default) and **Linux containers** (the default; the tray menu offers
  "Switch to Windows containers..." when you are in Linux mode). Check:

  ```powershell
  docker version              # Server: OS/Arch must say linux/amd64 (or arm64)
  docker compose version      # Compose v2
  ```

  Docker Desktop needs a paid subscription for commercial use in larger
  organizations; check Docker's licence terms.
- `git` ([Git for Windows](https://git-scm.com/download/win), or
  `winget install Git.Git`).
- Windows PowerShell 5.1 (built in) or PowerShell 7+. No openssl, WSL
  shell or bash needed: the scripts make keys with .NET's
  `RandomNumberGenerator`.
- 4 GB of RAM to spare for the WSL2 VM (Docker Desktop > Settings >
  Resources, or `memory=` in `%UserProfile%\.wslconfig`).
- Network reachability from this machine to the machines you patch: TCP 22
  (SSH) to Linux, TCP 5986 (WinRM over HTTPS) to Windows. Agents, if you
  use them, connect *in* to this machine on TCP 8443.

## 1. Get the files

```powershell
git clone https://github.com/wilminator/patchwright.git
cd patchwright
```

Clone to a local NTFS path such as `C:\patchwright`, not a network share
or a OneDrive-synced folder: the secret files are bind-mounted into the
containers, and synchronization tools can lock or rewrite them.

## 2. Allow the scripts to run

Windows blocks unsigned scripts by default, and marks files from the
internet as blocked. Pick one:

```powershell
# For this PowerShell window only (nothing is changed permanently):
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# Or, if your policy is RemoteSigned and the files came from a ZIP download:
Get-ChildItem .\scripts\*.ps1 | Unblock-File
```

Files from `git clone` are not marked as downloaded, so with
`RemoteSigned` they run without `Unblock-File`.

## 3. Create secrets and settings

```powershell
.\scripts\setup.ps1 -WhatIf                         # see what it would do
.\scripts\setup.ps1                                 # http://localhost:8080
.\scripts\setup.ps1 -PublicUrl http://patchwright.lab.example:8080   # reachable from the LAN
```

It creates exactly what `setup.sh` creates (see the table in the
[lab guide](lab.md#2-create-secrets-and-settings)): five files in
`deploy\secrets\` and `deploy\.env`. The differences on Windows:

- **Permissions.** `deploy\secrets\` gets an access list with only your
  account, SYSTEM and Administrators, and no inherited entries (the
  equivalent of `chmod 700`). Files inside inherit it. `deploy\.env` gets
  the same. Check with `icacls deploy\secrets`. Inside the Linux VM the
  bind-mounted files are readable by the container users (uid 65532 and
  999), so the `chmod 644` step of the Linux guide does not apply.
- **Encoding.** Secret files are written with no byte order mark and no
  trailing newline. **Do not open and save them in Notepad or another
  editor**: a BOM or a CRLF would become part of the key or password.
  To read one, use `Get-Content deploy\secrets\patchwright_admin_password`.
- **Refuses to overwrite.** As with `setup.sh`, an existing setup is left
  alone unless you pass `-Force`, which saves the old files in
  `deploy\secrets\backup\<time>\` and then **makes every stored credential
  unreadable**. Use it only on a fresh install.

**Back up `deploy\secrets\patchwright_master_key` now**, somewhere other
than this machine (a password manager is fine). See
[Backup and restore](../maintenance/backup-restore.md).

## 4. Start it

The compose file can either pull the published image or build it from
your clone.

**Build locally** (works without any registry login; the first build
takes several minutes):

```powershell
docker compose -f deploy/compose.yaml up -d --build
```

**Or pull from GHCR.** While the repository is private, the image is too,
so log in first with a GitHub personal access token (classic) that has the
`read:packages` scope:

```powershell
docker login ghcr.io -u <your-github-user>     # paste the token as password
docker compose -f deploy/compose.yaml pull
docker compose -f deploy/compose.yaml up -d
```

Then:

```powershell
docker compose -f deploy/compose.yaml ps       # both services become "healthy"
docker compose -f deploy/compose.yaml logs -f patchwright
Invoke-RestMethod http://localhost:8080/healthz
Get-Content deploy\secrets\patchwright_admin_password   # log in as "admin"
```

Run `docker compose` from the repository root with `-f deploy/compose.yaml`
as above, or `cd deploy` and leave out `-f`. Forward slashes work in
PowerShell paths.

Docker Desktop must be running for the stack to run. To have Patchwright
come back after a reboot: Docker Desktop > Settings > General > **Start
Docker Desktop when you sign in**. The containers have
`restart: unless-stopped`, so they start with Docker. Docker Desktop is a
per-user application: it starts when that user signs in, not at boot.

## 5. Firewall and reaching the LAN

Docker Desktop publishes container ports on the Windows host itself, so
`http://<windows-host>:8080` and `<windows-host>:8443` work from other
machines once Windows Defender Firewall lets them in. In an administrator
PowerShell:

```powershell
New-NetFirewallRule -DisplayName 'Patchwright web UI (TCP 8080)' `
  -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow -Profile Domain,Private
New-NetFirewallRule -DisplayName 'Patchwright agent gateway (TCP 8443)' `
  -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow -Profile Domain,Private
```

Add `-RemoteAddress 10.0.0.0/8` (your management subnet) to narrow them.
Leave out port 8080 if only people on this machine use the UI. If you
changed `PATCHWRIGHT_HTTP_PORT` or `PATCHWRIGHT_GATEWAY_PORT` in
`deploy\.env`, open those ports instead.

Then make the addresses in `deploy\.env` point at a name or IP the other
machines can reach (not `localhost`), and recreate the app container:

```text
PATCHWRIGHT_PUBLIC_URL=http://patchwright.lab.example:8080
PATCHWRIGHT_GATEWAY_PUBLIC_ADDR=patchwright.lab.example:8443
```

```powershell
docker compose -f deploy/compose.yaml up -d
```

Outbound connections from the containers (SSH and WinRM to the machines
you patch) go through Docker Desktop's network and appear to come from
the Windows host's IP address. Allow that address on the targets.

### WSL2 networking modes

- **NAT (default).** Works as described above: Docker Desktop forwards
  the published ports from the Windows host. Nothing else to set.
- **Mirrored** (`networkingMode=mirrored` under `[wsl2]` in
  `%UserProfile%\.wslconfig`, Windows 11 22H2+, supported by Docker
  Desktop since 4.26 ([Docker blog][dd-mirrored])). The WSL VM shares the
  host's network interfaces. Inbound traffic is then also filtered by the
  Hyper-V firewall, which blocks it by default; allow the two ports for
  the WSL VM ([Microsoft docs][wsl-net]):

  ```powershell
  New-NetFirewallHyperVRule -Name PatchwrightPorts -DisplayName 'Patchwright (WSL)' `
    -Direction Inbound -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' `
    -Protocol TCP -LocalPorts 8080,8443
  ```

  Run `wsl --shutdown` and restart Docker Desktop after editing
  `.wslconfig`.
- **Docker Engine inside a WSL distro instead of Docker Desktop.** In NAT
  mode, ports published there are reachable from Windows as `localhost`
  but not from the LAN; you would need
  `netsh interface portproxy` rules to the distro's changing IP address,
  or mirrored mode. This setup is not covered here; use Docker Desktop or
  a Linux VM.

## Rotating keys

```powershell
.\scripts\rotate-keys.ps1 master -WhatIf     # show the steps first
.\scripts\rotate-keys.ps1 master
.\scripts\rotate-keys.ps1 cookie
.\scripts\rotate-keys.ps1 db-password
.\scripts\rotate-keys.ps1 admin-password
```

The steps are the same as `rotate-keys.sh` and are explained in
[Keys and rotation](../maintenance/keys-and-rotation.md). For the master
key: take a backup first; the script saves the old key files in
`deploy\secrets\backup\<time>\`, moves the current key to
`patchwright_master_key_previous`, writes a new key, restarts the app, runs
`docker compose run --rm --no-deps patchwright rewrap-secrets`, empties
`patchwright_master_key_previous` and restarts again. If `rewrap-secrets`
fails it stops with both keys in place, so nothing is lost; run the
printed command again once the cause is fixed. `-Yes` skips the
confirmation prompts.

## Backups

```powershell
.\scripts\backup.ps1                            # -> backups\<time>\
.\scripts\backup.ps1 D:\patchwright-backups\$(Get-Date -Format yyyyMMdd)
.\scripts\restore.ps1 backups\20261211T023000Z -WhatIf
.\scripts\restore.ps1 backups\20261211T023000Z
```

A backup directory has the same three files as one made by `backup.sh`
(`db.dump`, `artifacts.tar.gz`, `manifest.txt`), and the master key
fingerprint in the manifest is computed the same way, so a backup made on
Windows restores on Linux and the other way round. As with the bash
scripts, backups do **not** contain `deploy\secrets\`, and `restore.ps1`
refuses to run when neither the current nor the previous master key
matches the backup's fingerprint.

The PowerShell scripts move the dump with `docker cp` and the artifacts
tarball through a bind mount of the backup directory, instead of piping
them through stdin/stdout like the bash scripts, because Windows
PowerShell 5.1 corrupts binary data piped to or from native programs.

### Scheduling backups with Task Scheduler

Docker Desktop only runs while its user is signed in, so run the task as
that user, only when signed in. In a PowerShell window of that user:

```powershell
$repo = 'C:\patchwright'
$cmd  = "& '$repo\scripts\backup.ps1' *>> '$repo\backups\backup.log'"
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
  -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"$cmd`""
$trigger   = New-ScheduledTaskTrigger -Daily -At 2:30am
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive
$settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)
New-Item -ItemType Directory -Force "$repo\backups" | Out-Null
Register-ScheduledTask -TaskName 'Patchwright backup' -Action $action -Trigger $trigger `
  -Principal $principal -Settings $settings
```

`-StartWhenAvailable` runs a missed backup at the next sign-in. Check the
result with `Get-ScheduledTaskInfo 'Patchwright backup'` (a
`LastTaskResult` of 0 is success) and in `backups\backup.log`. Then copy
backups off the machine and prune old ones to your policy, for example:

```powershell
Get-ChildItem C:\patchwright\backups -Directory |
  Where-Object LastWriteTime -lt (Get-Date).AddDays(-30) | Remove-Item -Recurse
```

## Upgrading

Follow [Upgrading](upgrading.md); only the commands differ. Back up first
(`.\scripts\backup.ps1`), then:

**Pulled image:** set the new tag in `deploy\.env` and pull. To edit the
file from PowerShell while keeping its LF line endings and no BOM:

```powershell
$f = (Resolve-Path deploy\.env).Path
$t = [IO.File]::ReadAllText($f) -replace '(?m)^PATCHWRIGHT_IMAGE_TAG=.*$', 'PATCHWRIGHT_IMAGE_TAG=1.4.2'
[IO.File]::WriteAllText($f, $t)
docker compose -f deploy/compose.yaml pull
docker compose -f deploy/compose.yaml up -d
docker compose -f deploy/compose.yaml run --rm patchwright version
```

**Built locally:** update the clone and rebuild:

```powershell
git fetch --tags
git checkout v1.4.2          # or: git pull on main
docker compose -f deploy/compose.yaml up -d --build
```

Updating Docker Desktop restarts its VM and with it the containers.

## Bash and PowerShell scripts side by side

| bash (Linux, WSL) | PowerShell (Windows, or pwsh on Linux) |
|---|---|
| `scripts/setup.sh` | `.\scripts\setup.ps1` |
| `--public-url URL` | `-PublicUrl URL` |
| `--gateway-addr H:P` | `-GatewayAddr H:P` |
| `--image-tag TAG` | `-ImageTag TAG` |
| `--force` | `-Force` |
| `--ci` | `-CI` |
| `--skip-docker-check` | `-SkipDockerCheck` |
| `scripts/rotate-keys.sh master\|cookie\|db-password\|admin-password` | `.\scripts\rotate-keys.ps1 master\|cookie\|db-password\|admin-password` |
| `scripts/backup.sh [DIR]` | `.\scripts\backup.ps1 [DIR]` |
| `scripts/restore.sh DIR` | `.\scripts\restore.ps1 DIR` |
| `--dry-run` | `-WhatIf` |
| `--yes`, `-y` | `-Yes`, `-y` |
| `--help` | `Get-Help .\scripts\setup.ps1 -Detailed` (or `-?`) |
| `PW_COMPOSE_FILES`, `PW_ARTIFACT_DIR`, `PW_HELPER_IMAGE` | same environment variables (`$env:PW_HELPER_IMAGE = '...'`) |
| `PW_SECRET_MODE` | only used when PowerShell runs on Linux; on Windows the access list applies |
| sourced helpers: `scripts/lib.sh` | dot-sourced helpers: `scripts/lib.ps1` |

Both sets read and write the same files, so you can switch between them
(for example, set up with PowerShell and later move the deployment to a
Linux host). If you run the bash scripts under WSL from a Windows
checkout, make sure git checked them out with LF line endings
(`git config core.autocrlf input` before cloning).

## Windows Server

Patchwright's images are Linux images, and **Windows Server cannot run
them with the Docker engine Microsoft supports there**:

- Docker Desktop "is not supported on server versions of Windows, such as
  Windows Server 2019 or Windows Server 2022" ([Docker docs][dd-install]).
- On Windows Server the supported runtimes are Moby (Docker CE), the
  Mirantis Container Runtime and containerd ([Microsoft docs][ms-setup]),
  and they run **Windows containers only**: Docker Engine on Windows has
  no Linux mode, and switching modes is a Docker Desktop feature
  ([Docker forums, 2025][forum-2025]). The old experimental "Linux
  containers on Windows" (LCOW) path is not available in current
  releases; a Microsoft engineer summed it up as "Windows Server doesn't
  support Linux containers" ([Docker forums][forum-lcow]).

So on a Windows Server host, use one of these:

1. **A Linux VM** (Hyper-V or your hypervisor) running Docker Engine, and
   follow the normal [lab](lab.md) or [production](production.md) guide
   inside it. This is the recommended, supported option.
2. Docker Engine inside WSL2 on Windows Server 2022 or later. It works, but
   WSL is meant for interactive use (it does not start at boot by
   default, and NAT networking needs port forwarding), so it is not
   recommended for production.

Docker Desktop on a Windows 10/11 machine, as on this page, is fine for a
lab, a demo or a small site. For anything you depend on, prefer a Linux
host or VM ([Production deployment](production.md)).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `...ps1 cannot be loaded because running scripts is disabled` | Execution policy: see [step 2](#2-allow-the-scripts-to-run). |
| `Cannot talk to the Docker daemon` | Docker Desktop is not running, or still starting. Wait for "Engine running" in its window. |
| `no matching manifest for windows/amd64` | Docker Desktop is in Windows containers mode. Tray icon > **Switch to Linux containers**. |
| `denied` / `unauthorized` pulling `ghcr.io/wilminator/patchwright` | The image is private: `docker login ghcr.io`, or build locally with `--build`. |
| Postgres: `password authentication failed`, or app cannot decrypt after you edited a secret file | The file gained a BOM or a newline. Rewrite it from PowerShell (or rerun the rotation); never save secrets from Notepad. |
| Containers cannot read `/run/secrets/...` (`permission denied`) | Check `icacls deploy\secrets`: your user must have full control. Re-run `setup.ps1` only on a fresh install; otherwise fix the access list with `icacls`. |
| UI works on the host but not from other machines | Firewall rules (step 5); in mirrored mode also the Hyper-V firewall rule. Check `PATCHWRIGHT_PUBLIC_URL` is not `localhost`. |
| Agents cannot connect | Port 8443 blocked, or `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR` is `localhost` or a name the agents cannot resolve. |
| Everything stops at night | Docker Desktop stops when its user signs out, and Windows may sleep. Keep the user signed in, turn off sleep, or use a Linux host. |

[dd-install]: https://docs.docker.com/desktop/setup/install/windows-install/
[dd-mirrored]: https://dev.to/docker/wsl-mirrored-mode-networking-in-docker-desktop-4260-4b86
[wsl-net]: https://learn.microsoft.com/en-us/windows/wsl/networking
[ms-setup]: https://learn.microsoft.com/en-us/virtualization/windowscontainers/quick-start/set-up-environment
[forum-2025]: https://forums.docker.com/t/windows-container-mode-for-windows-servers/150346
[forum-lcow]: https://forums.docker.com/t/linux-container-support-on-windows-servers/55293
