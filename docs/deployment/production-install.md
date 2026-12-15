# Production install on one server (step by step)

This walks through installing Patchwright for real use on **one Linux
server** (or a WSL2 distribution with Docker): Postgres and Patchwright
run as one Docker Compose stack, with your TLS certificate, a pinned
version, and the firewall opened. For several servers, an external
database or high availability, continue with [Production deployment](production.md).

## Before you start

| You need | Why |
|---|---|
| A Linux server with Docker Engine 24+ and the Compose plugin (`docker compose version`) | Runs the stack |
| `git` and `openssl` | The installer clones the repository and checks the certificate |
| A DNS name for the server, for example `patchwright.example.com` | Users and agents use it; the certificate must cover it |
| A PEM certificate (full chain) and private key for that name | Optional but recommended; without them Patchwright makes a self-signed certificate and browsers warn |
| An image tag to run | See step 2 |
| Network paths from the server to the machines you patch | SSH 22 to Linux, WinRM 5986 to Windows |

## 1. Get the files

```sh
git clone https://github.com/wilminator/patchwright.git
cd patchwright
```

The application itself is the container image
`ghcr.io/wilminator/patchwright:<tag>`; the clone only supplies the
`deploy/` and `scripts/` folders.

## 2. Choose the image tag

Open the repository's **Packages** page on GitHub and pick a version tag
(for example `0.0.0`, the image tag a `v0.0.0` git tag produces). If there are no version tags, use a
`sha-<7 characters>` tag of a commit on `main` that passed CI. Do not use
`main` or `latest` in production: they change with every build.

Check that the server can pull it:

```sh
docker pull ghcr.io/wilminator/patchwright:<tag>
```

`unauthorized` means the package is private: make it public in the
package settings, or run `docker login ghcr.io` with a token that has
`read:packages`.

## 3. Run the installer

```sh
scripts/install-production.sh
```

It asks for the server's DNS name, the image tag and (optionally) the
certificate and key. To skip the questions, give them as options:

```sh
scripts/install-production.sh \
  --hostname patchwright.example.com \
  --image-tag <tag> \
  --tls-cert /path/to/fullchain.pem \
  --tls-key  /path/to/privkey.pem
```

It does four things and starts nothing:

1. Runs `scripts/setup.sh`, which creates `deploy/secrets/` (master key,
   cookie key, admin password, database password) and `deploy/.env`.
2. Copies your certificate and key into `deploy/secrets/`.
3. Writes `deploy/compose.production.yaml` (the TLS mounts and log
   rotation, layered over `deploy/compose.yaml`) and sets `COMPOSE_FILE` in
   `deploy/.env`, so every `docker compose` command run in `deploy/` uses
   both files.
4. Prints the next commands.

At the end it offers the guided single sign-on setup (`--sso` runs it,
`--no-sso` skips the offer); see [SSO](sso-oidc.md#turn-it-on). It refuses to
run over an existing setup. Run it with `--help` for all options.

On Windows with Docker Desktop, run the PowerShell version from the clone
(see [Windows host](windows-docker.md) for prerequisites):

```powershell
.\scripts\install-production.ps1
```
(options `-Hostname`, `-ImageTag`, `-TlsCert`, `-TlsKey` skip the questions)

It writes the same files and prints the same start commands. Allow ports
8444 and 8443 inbound in Windows Defender Firewall in step 5.

## 4. Back up the secrets

Copy `deploy/secrets/` to a place that is **not this server** (a password
manager, an encrypted USB drive). The `patchwright_master_key` file
encrypts every stored credential; a database backup without it cannot be
decrypted. See [Backup and restore](../maintenance/backup-restore.md).

## 5. Open the firewall

| Port | From | Purpose |
|---|---|---|
| 8444/tcp | your users | web UI and API (HTTPS) |
| 8443/tcp | machines running an agent | agent gateway (mutual TLS) |

Port 5432 (Postgres) is not published by the stack and must stay closed.
On Ubuntu with ufw, for example: `sudo ufw allow 8444/tcp && sudo ufw allow 8443/tcp`.

## 6. Start it

```sh
cd deploy
docker compose up -d
docker compose ps
```

Both services should become `healthy` within a minute. On first start
Patchwright applies its database migrations, creates the agent gateway CA
and creates the `admin` user. Follow the log with `docker compose ... logs -f patchwright`.

## 7. Sign in

Open `https://<hostname>:8444` and sign in as `admin`; the password is in
`deploy/secrets/patchwright_admin_password`.

![The sign-in page](../images/login.png)

Then change the admin password (or set up [SSO](sso-oidc.md) and keep
`admin` as a break-glass account).

## 8. Add machines

Follow [Add your first machines](lab.md#5-add-your-first-machines).

## 9. Schedule backups and prove a restore

Run `scripts/backup.sh` from cron or a systemd timer, copy the output off
the server, and do one test restore on another machine
([Backup and restore](../maintenance/backup-restore.md)). Add the health
check from [Monitoring](../maintenance/monitoring-and-logs.md).

## Upgrading

Run `scripts/upgrade.sh` (PowerShell: `.\scripts\upgrade.ps1`). It asks for
the new tag, backs up, pulls, restarts and waits until Patchwright is healthy
([Upgrading](upgrading.md)).
