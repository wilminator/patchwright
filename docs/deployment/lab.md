# Lab deployment (single host, Docker Compose)

This sets up Patchwright on one Linux machine with Docker: one Postgres
container and one `patchwright` container running every role (web UI and
API, job workers, agent gateway). It is the right setup for trying
Patchwright, for a home lab, and for small sites with up to a few hundred
machines. [Production deployment](production.md) builds on it.

On a Windows 10/11 machine with Docker Desktop, follow
[Windows host: Docker Desktop and PowerShell](windows-docker.md) instead:
same stack, PowerShell versions of the scripts.

## What you need

- A Linux host (2 vCPU, 4 GB RAM, 20 GB disk is plenty for a lab) with
  Docker Engine 24+ and the Compose plugin (`docker compose version`).
- `git` and `openssl` (used by `scripts/setup.sh` to make random keys).
- Network reachability from this host to the machines you want to patch:
  TCP 22 (SSH) to Linux, TCP 5986 (WinRM over HTTPS) to Windows. Agents,
  if you use them, connect *in* to this host on TCP 8443.

## 1. Get the files

```sh
git clone https://github.com/wilminator/patchwright.git
cd patchwright
```

Only `deploy/` and `scripts/` are needed on the host; the application
itself comes as the container image `ghcr.io/wilminator/patchwright:<tag>`.

## 2. Create secrets and settings

```sh
./scripts/setup.sh
```

It asks for the DNS name of this server and the image tag to run; give them as
`--public-url https://patchwright.lab.example:8444` and `--image-tag <tag>`
to skip the questions.

This creates:

| File | What it is |
|---|---|
| `deploy/secrets/patchwright_master_key` | 32 random bytes (base64). Encrypts every stored credential. |
| `deploy/secrets/patchwright_master_key_previous` | Empty. Only used while rotating the master key. |
| `deploy/secrets/patchwright_cookie_key` | 32 random bytes. Protects the short-lived SSO login cookie. |
| `deploy/secrets/patchwright_admin_password` | The first `admin` user's password. |
| `deploy/secrets/patchwright_db_password` | The Postgres password. |
| `deploy/.env` | Non-secret settings, copied from `deploy/.env.example`. |

`setup.sh` refuses to overwrite existing files. `--force` regenerates them,
which **makes every stored credential unreadable** (the master key
changes) and breaks the database login: use it only on a fresh install.

Why files and not environment variables: environment variables show up
in `docker inspect`, in crash dumps and in the environment of every child
process. Docker secrets are mounted as files under `/run/secrets/` that
only the container sees. Every `PATCHWRIGHT_X` setting also accepts
`PATCHWRIGHT_X_FILE` pointing at such a file.

Protect the directory (`setup.sh` already does this). The files stay 0644
because plain Docker Compose mounts secrets with their host owner, and the
containers run as other users (uid 65532 and 999); the 0700 directory is
what keeps other host users out:

```sh
chmod 700 deploy/secrets && chmod 644 deploy/secrets/*
```

**Back up `patchwright_master_key` now**, somewhere other than this host
(a password manager is fine). Without it, a database backup cannot be used
to recover credentials. See [Backup and restore](../maintenance/backup-restore.md).

## 3. Check the settings

`setup.sh` wrote the public URL (`PATCHWRIGHT_PUBLIC_URL`) and the agent
gateway address (`PATCHWRIGHT_GATEWAY_PUBLIC_ADDR`, host:port agents dial,
reachable from the machines you patch) into `deploy/.env` from your answers.
To change them later, run `scripts/setup.sh --force` on a fresh install,
or see the [configuration reference](configuration.md) for every setting.

## 4. Start it

```sh
cd deploy
docker compose pull
docker compose up -d
docker compose ps          # both services should become "healthy"
docker compose logs -f patchwright
```

On first start Patchwright runs its database migrations, creates the
gateway CA (stored encrypted in the database) and creates the `admin`
user with the password from `deploy/secrets/patchwright_admin_password`.

Open `PATCHWRIGHT_PUBLIC_URL` in a browser and log in as `admin`.

![The sign-in page](../images/login.png)

> **HTTPS only.** The UI is served over HTTPS on port 8444 with a
> self-signed certificate that Patchwright creates on first start, so your
> browser shows a warning once. For real use give it your own certificate
> ([Production deployment](production.md#tls)). The agent gateway on 8443
> is always TLS too.

## 5. Add your first machines

1. **Administration > Credentials > Add credential**: give it a name,
   choose the kind (SSH private key, SSH password or Windows password),
   and enter the account Patchwright logs in with. Secrets are write-only:
   you can replace them with **Replace secret**, never read them back.

   ![The Add credential dialog](../images/credential-add.png)

2. **Patching > Servers > Add server**: name, address, the transports to
   try in order (`ssh`, `winrm`, `rpc`, `agent`), the credential, tags and
   groups. Or import a list ([Importing servers](../importing-servers.md)).

   ![The Add server form](../images/server-add.png)

3. Open the server and click **Scan now**. The first scan detects the OS and
   lists installed packages and pending updates.

   ![A scanned server with its pending updates](../images/server-updates.png)

[Using Patchwright](../using-patchwright.md) shows what to do next:
installing, rebooting and reading the results.

The per-OS guides in [clients/](../clients/README.md) show exactly how to
prepare each kind of machine.

## Everyday commands

Run these from `deploy/`. The image is distroless (no shell inside), so
use the `patchwright` subcommands rather than `docker exec ... sh`.

| Task | Command |
|---|---|
| Status | `docker compose ps` |
| Logs | `docker compose logs -f patchwright` |
| Stop / start | `docker compose stop` / `docker compose up -d` |
| Version | `docker compose run --rm patchwright version` |
| Reset the admin password | `docker compose run --rm patchwright reset-admin-password --username admin` |
| Back up | `../scripts/backup.sh` ([details](../maintenance/backup-restore.md)) |

## Removing the lab

```sh
cd deploy
docker compose down          # keeps the database volume
docker compose down -v       # also deletes the database: everything is gone
```

Before tearing down, remove agents you deployed (see the client guides),
otherwise they keep trying to reach the gateway.
