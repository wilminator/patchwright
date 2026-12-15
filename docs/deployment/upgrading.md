# Upgrading Patchwright

Patchwright is distributed as the container image
`ghcr.io/wilminator/patchwright:<tag>`. Upgrading means: back up, change the
tag, pull, restart. Database migrations run automatically.

## Which tag to run

Tags `latest`-style builds come from two branches. `:main` and the
version tags (`1.4.2`) are releases, with signed agents: use these for
production. `:staging` is the newest merged work, not yet released and
with unsigned agents: use it only in a test environment.

## The short way

```sh
scripts/upgrade.sh                 # asks for the new tag
scripts/upgrade.sh --image-tag 0.1.1   # unattended (add --yes)
```

On Windows: `.\scripts\upgrade.ps1`. The script backs up, sets the tag, pulls
the image, restarts Patchwright, waits until it is healthy and tells you how to
go back. Read the release notes first (below).

## Before you start

1. **Read the release notes** for every version between yours and the
   target. Look for "breaking", new required settings, and agent changes.
2. **Pin versions.** Use a version tag (for example `1.4.2`) instead of
   `latest`, so you upgrade when you decide to and every role runs the
   same version. The tag is `PATCHWRIGHT_IMAGE_TAG` in `deploy/.env`;
   `scripts/upgrade.sh` sets it for you.
3. **Back up** the database and secrets: `scripts/backup.sh`
   ([details](../maintenance/backup-restore.md)). Migrations change the
   schema; the only way back from a bad migration is a restore.
4. **Pick a quiet moment.** Running jobs are interrupted when a worker
   stops. Check **Jobs** for anything `running`, and do not upgrade in the
   middle of a deployment's install phase. (Deployments resume after the
   restart, but an interrupted package install may need a re-run.)

## Single host (lab)

```sh
cd deploy
sed -i 's/^PATCHWRIGHT_IMAGE_TAG=.*/PATCHWRIGHT_IMAGE_TAG=1.4.2/' .env
docker compose pull
docker compose up -d
docker compose logs -f patchwright     # watch migrations and startup
docker compose run --rm patchwright version
```

## Split roles (production)

The simplest safe order is:

1. Back up.
2. Run migrations once, explicitly:
   `docker compose run --rm patchwright migrate`
3. Restart **workers** first, then **gateways**, then **servers**.
   Agents reconnect to the gateway on their own within a minute or two.
4. Check `/healthz` on every server replica reports the new version.

Do not run different versions side by side for longer than the rollout.

## Agents

Agents do not need to be upgraded with the server: they contain no
patching logic, only a secure remote shell and file copy, so a new server
version works with older agents. When a release notes an agent change:

- **From the UI/API:** re-run **Deploy agent** on the server
  (`POST /api/v1/servers/{id}/deploy-agent`). It reinstalls with
  `--force`, enrolls a fresh identity and revokes the old one.
- **On the machine:** run the new manual install command with a new
  enrollment token and `--force`.

Agents without an `install.json` run as root/SYSTEM until they are
reinstalled; see
[agent.md](../agent.md#agents-that-run-as-root-or-system).

## Rolling back

Rolling back the **image** is only safe if no migration ran. If the new
version migrated the database:

1. Stop all Patchwright containers.
2. Restore the backup you took before the upgrade
   (`scripts/restore.sh`, [details](../maintenance/backup-restore.md)).
3. Set the old tag and start.

Anything done between the upgrade and the restore (new servers, job
history) is lost; agents enrolled in between must be re-enrolled.
