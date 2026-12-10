# Backup and restore

## What makes up a Patchwright installation

| Item | Where | Can you recreate it? |
|---|---|---|
| Database: servers, credentials (encrypted), jobs, audit log, gateway CA (encrypted), users, plans | Postgres | no |
| **Master key** | `deploy/secrets/patchwright_master_key` | **no** |
| Other secrets (cookie key, DB password, admin password) | `deploy/secrets/` | yes, by rotating |
| Settings | `deploy/.env` | yes, but tedious |
| Uploaded packages | `PATCHWRIGHT_ARTIFACT_DIR` volume | re-upload |
| Agents on machines | each machine | redeploy |

### Why the master key matters most

Every stored secret (SSH keys, Windows passwords, cloud API keys) and the
gateway CA's private key is encrypted with a per-secret key, which is
encrypted ("wrapped") with the master key. The master key is never in the
database. So:

- A database backup **without** the master key restores servers and
  history, but every credential is unreadable and every agent must be
  re-enrolled (the gateway CA cannot be unsealed). You would have to
  re-enter all credentials.
- A database backup **with** the master key in the same place is as
  sensitive as the credentials themselves: anyone who gets both can
  decrypt everything.

Therefore: **store the master key separately** from database backups, for
example in a password manager or a sealed envelope in a safe, and keep a
copy of every key that is still in use (during rotation, the previous
key too). Store database backups encrypted.

## Taking a backup

```sh
./scripts/backup.sh
```

The script dumps the database with `pg_dump` into a timestamped backup.
Read the comment at the top of the script for exactly which other files
it includes, where it writes and which options it takes; make sure
`deploy/.env` and the artifact volume are covered by it or by your host
backup. Run it from cron or a systemd timer, for example daily:

```cron
30 2 * * *  cd /opt/patchwright && ./scripts/backup.sh >>/var/log/patchwright-backup.log 2>&1
```

Then copy the result off the host, and prune old backups to your policy.

### Doing the same by hand

Useful with an external database, or to understand what the script does:

```sh
# Database (custom format: compressed, restorable table by table)
docker compose exec -T postgres pg_dump -U patchwright -Fc patchwright > patchwright-$(date +%F).dump
# External database:
PGPASSWORD="$(cat deploy/secrets/patchwright_db_password)" \
  pg_dump -h db.example.com -U patchwright -Fc patchwright > patchwright-$(date +%F).dump
```

With a managed database (RDS, Azure Database, Cloud SQL), also turn on the
provider's automated backups and point-in-time recovery.

## Restoring

```sh
./scripts/restore.sh <backup>
```

The script restores the database from a `backup.sh` backup (see its
header for options and for what else it puts back). You provide the
**master key** that was in use when the backup was taken (and the
previous key if a rotation was in progress).

By hand:

```sh
cd deploy
docker compose stop patchwright
docker compose exec -T postgres dropdb -U patchwright patchwright
docker compose exec -T postgres createdb -U patchwright patchwright
docker compose exec -T postgres pg_restore -U patchwright -d patchwright --no-owner < patchwright-2026-12-01.dump
docker compose up -d
```

`serve` runs migrations on start, so a backup from an older version is
brought up to date automatically. Do not restore a backup from a
**newer** version into an older image.

### After a restore

- Log in and run a scan on a few servers: this proves credentials
  decrypt (wrong master key shows as "decrypt" errors in the job).
- Agents enrolled after the backup was taken are unknown to the restored
  database: they fail to connect with a certificate error. Redeploy them.
- Agents removed or revoked after the backup are active again in the
  database: revoke them again.
- SSH host key pins are as they were at backup time.

### Disaster recovery on a new host

1. Install Docker, clone the repository.
2. Put the **old** `patchwright_master_key` into `deploy/secrets/` (do not
   run `setup.sh` for it), recreate the other secret files, restore
   `deploy/.env`.
3. Keep the same `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR` (update DNS to the new
   host): agents dial that name and verify the gateway certificate
   against the CA from the database.
4. Restore the database and start.

## Test your restores

A backup you have never restored is a hope, not a backup. At least twice
a year, restore the latest backup into a scratch Compose project on
another host and run a scan.
