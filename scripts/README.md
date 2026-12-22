# Deployment scripts and CI workflows

The deployment scripts come in two sets that do the same things to the
same files:

- **bash** (`*.sh`): Linux and WSL. Every script has `--help`.
- **PowerShell** (`*.ps1`): Windows PowerShell 5.1 and PowerShell 7+, for
  Windows with Docker Desktop. See
  [docs/deployment/windows-docker.md](../docs/deployment/windows-docker.md)
  and the [PowerShell section](#powershell-scripts) below.

Both need Docker with the Compose v2 plugin (`docker compose`). Run them
from anywhere; they find the repository themselves.

## Server-side script: SSH certificates

`setup-ssh-ca.sh` is the one script that runs on a **managed Linux server**,
not on the Patchwright host. Patchwright serves it, with its own address
filled in, at `/api/v1/ssh-ca/setup.sh` (the source is
`internal/sshca/host/setup-ssh-ca.sh`). See
[docs/ssh-certificates.md](../docs/ssh-certificates.md).

## First deployment

```sh
git clone https://github.com/wilminator/patchwright && cd patchwright
scripts/setup.sh --public-url https://patchwright.example.com
docker compose -f deploy/compose.yaml up -d
cat deploy/secrets/patchwright_admin_password   # log in as "admin"
```

`setup.sh` creates `deploy/secrets/` (one file per Docker secret: master
key, previous master key (empty), cookie key, admin password, database
password) and `deploy/.env` (non-secret settings, copied from
`deploy/.env.example`). Both are git-ignored. It refuses to overwrite an
existing setup unless you pass `--force` (only do that on a system with no
data: a new master key makes stored credentials unreadable).

The secrets directory is mode 0700. The files in it are 0644 because the
containers (uid 65532 for Patchwright, 999 for Postgres) must read the
bind-mounted files; nobody else on the host can reach them through the 0700
directory. **Back up `deploy/secrets/` separately from database backups.**

## Rotating keys and passwords

```sh
scripts/rotate-keys.sh [--dry-run] [--yes] master|cookie|db-password|admin-password|rewrap
```

| What | Effect |
|---|---|
| `master` | Run `scripts/backup.sh` first. New key becomes current, old key becomes `..._previous`, app restarts, `patchwright rewrap-secrets` re-wraps every data key, then previous is emptied and the app restarts again. The old key is kept in `deploy/secrets/backup/<time>/`: keep it with pre-rotation backups or destroy it. |
| `cookie` | SSO logins in progress at that moment fail (click Sign in again). Logged-in sessions are not affected. |
| `db-password` | `ALTER ROLE` in Postgres, then the secret file, then app restart. |
| `admin-password` | New random password in the secret file, applied with `patchwright reset-admin-password --username admin` (also the fix for a lost admin password). |

## Backup and restore

```sh
scripts/backup.sh                 # -> backups/<time>/{db.dump,artifacts.tar.gz,manifest.txt}
scripts/restore.sh backups/<time> # stops the app, pg_restore --clean, artifacts, start
```

Backups do not contain the keys. `restore.sh` checks that the current (or
previous) master key matches the one recorded (as a fingerprint) in the
backup's manifest.

## PowerShell scripts

> **Not yet run.** `setup.ps1`, `rotate-keys.ps1`, `backup.ps1`,
> `restore.ps1` and `lib.ps1` mirror the bash scripts step by step but have
> only been checked statically (syntax, ASCII only, no PowerShell 6+
> syntax). They have not been executed against a real deployment yet.
> Start with `-WhatIf` and try them on a lab first.

```powershell
Set-ExecutionPolicy -Scope Process Bypass   # or: Get-ChildItem .\scripts\*.ps1 | Unblock-File
.\scripts\setup.ps1 [-PublicUrl URL] [-GatewayAddr H:P] [-ImageTag TAG] [-Force] [-CI] [-SkipDockerCheck] [-WhatIf]
.\scripts\rotate-keys.ps1 master|cookie|db-password|admin-password [-Yes] [-WhatIf]
.\scripts\backup.ps1 [OUTPUT_DIR] [-WhatIf]
.\scripts\restore.ps1 BACKUP_DIR [-Yes] [-WhatIf]
Get-Help .\scripts\setup.ps1 -Detailed
```

`-WhatIf` is the dry run (`--dry-run`), `-Yes` is `--yes`; the other
flags map one to one (`--public-url` is `-PublicUrl` and so on).

Differences from the bash scripts, all because of Windows:

- Keys and passwords come from .NET's `RandomNumberGenerator` (no
  openssl). Same formats: 32 bytes base64 for keys, 32 letters and digits
  for passwords.
- Secret files are written with no byte order mark and no trailing
  newline; never save them from Notepad. `deploy\.env` is written with LF
  line endings.
- `deploy\secrets\` and `deploy\.env` get an access list with only the
  current user, SYSTEM and Administrators (inheritance removed) instead of
  `chmod 700` / `0600`. When PowerShell 7 runs on Linux, the scripts use
  chmod with the same modes as the bash scripts.
- `backup.ps1` / `restore.ps1` move the database dump with `docker cp`
  and the artifacts tarball through a bind mount of the backup directory,
  instead of stdin/stdout pipes, which corrupt binary data in Windows
  PowerShell 5.1. The backup layout and the master key fingerprint in
  `manifest.txt` are identical, so backups restore with either set.

The files are pure ASCII on purpose: Windows PowerShell 5.1 reads a UTF-8
file without a BOM in the ANSI code page. Keep them that way when editing.

## CI workflows (`.github/workflows/`)

| Workflow | When | What |
|---|---|---|
| `ci.yml` | PRs into `main`, manual | `go vet`, `go test -race -p 1` with a Postgres service, web `npm ci` + `tsc` + build, agent cross-compiles |
| `image.yml` | PRs into `main`, pushes to `main`, `v*` tags, manual | Builds the image with buildx. PRs: saved as artifact `patchwright-image` (not pushed). `main`: pushed to `ghcr.io/wilminator/patchwright` as `:main` and `:sha-xxxxxxx`. Tags: amd64 + arm64, `:1.2.3`, `:1.2`, `:1` |
| `e2e.yml` | after a successful `image` run, manual | Loads the PR artifact or pulls from GHCR, runs `setup.sh --ci`, starts the stack plus Ubuntu 24.04, AlmaLinux 9 and openSUSE Leap 16.0 SSH targets, runs `test/e2e/e2e.sh` |

Run the end-to-end test locally (needs curl, jq, ssh-keygen):

```sh
docker build -t ghcr.io/wilminator/patchwright:e2e .
test/e2e/run.sh            # KEEP_STACK=1 leaves the containers running
```

It logs in, adds an SSH key credential and both targets, scans them, and
checks OS detection (ubuntu/apt, almalinux/dnf, opensuse-leap/zypper), packages, updates and the
software report. Reboots are not tested (containers cannot reboot).
It uses its own compose project (`patchwright-e2e`) and deletes its
containers and volumes afterwards. It reuses `deploy/secrets/` and the ports
from `deploy/.env` if they exist, so next to a real deployment run it from a
separate clone.
