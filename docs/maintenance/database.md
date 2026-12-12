# Database maintenance

Postgres holds everything Patchwright knows. It needs little care, but a
few tables grow without limit, and **Patchwright does not prune them
automatically**. This page shows how to keep them in check.

Run SQL with:

```sh
cd deploy
docker compose exec postgres psql -U patchwright patchwright
```

Always take a backup first ([Backup and restore](backup-restore.md)).

## What grows

| Table | Grows with | Pruned automatically? |
|---|---|---|
| `jobs` | every scan, install, reboot; `output` holds the full log text | no |
| `package_history` | every package change seen between scans | no |
| `audit_log` | every user action | no, and protected against deletion (see below) |
| `import_runs` | every import preview/apply (with all candidates) | no |
| `deployments`, `deployment_servers` | every deployment run | no |
| `sessions` | logins | expired rows can always be deleted: `DELETE FROM sessions WHERE expires_at <= now()` |
| River queue tables (`river_*`) | job queue bookkeeping | yes, by River |
| snapshots | VM snapshots | yes, per provider `retention_hours` ([snapshots.md](../snapshots.md)) |

See what is big:

```sql
SELECT relname AS table, pg_size_pretty(pg_total_relation_size(relid)) AS size
FROM pg_catalog.pg_statio_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 10;
```

## Suggested retention

Pick numbers that fit your audit and compliance requirements. A common
starting point:

| Data | Keep |
|---|---|
| Job output text | 90 days |
| Job records | 1 year |
| Package history | 2 years |
| Import runs | 90 days |
| Audit log | as long as your policy requires (often 1-7 years); archive, then prune |

## Jobs

Job output is most of the size. Trimming the text keeps the job record
(who, what, when, result) for reports:

```sql
UPDATE jobs SET output = '[pruned]'
WHERE finished_at < now() - interval '90 days' AND output <> '[pruned]';
```

Deleting old jobs entirely:

```sql
DELETE FROM jobs
WHERE finished_at < now() - interval '365 days'
  AND status IN ('succeeded', 'incomplete', 'failed', 'cancelled');
```

Never delete `queued` or `running` jobs. `package_history.job_id` is set to
NULL automatically, so package history survives. Old deployment runs keep
their job ids, which then show as "not found".

## Package history

```sql
DELETE FROM package_history WHERE detected_at < now() - interval '2 years';
```

The update-history report then starts at the cut-off date. A server's
`baseline` row disappears with it; that only affects the report.

## Import runs

```sql
DELETE FROM import_runs WHERE finished_at < now() - interval '90 days';
```

Links between servers and import sources are in `import_links` and are not
affected.

## Audit log

`audit_log` is **append-only** on purpose: a database trigger refuses
every `UPDATE` and `DELETE`, so no bug (and no casual SQL) can rewrite
history. Pruning it is therefore a deliberate, visible act:

1. **Archive first.** Export the range you are about to delete:

   ```sh
   curl -b cookies -o audit-2024.csv \
     'https://patchwright.example.com/api/v1/reports/user-activity?format=csv&since=2024-01-01&until=2025-01-01'
   ```

   or `\copy (SELECT * FROM audit_log WHERE at < '2025-01-01') TO 'audit-2024.csv' CSV HEADER`
   in psql. Store the archive where your auditors expect it.
2. **Delete inside one transaction**, so the protection is off only for
   that statement:

   ```sql
   BEGIN;
   ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only;
   DELETE FROM audit_log WHERE at < '2025-01-01';
   ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only;
   COMMIT;
   ```

Write down who pruned what and when (a change ticket), because the
database itself no longer can.

## Vacuum and statistics

Autovacuum (on by default) reclaims space from deleted rows for reuse and
keeps planner statistics current. After a large prune, run:

```sql
VACUUM (ANALYZE, VERBOSE) jobs;
VACUUM (ANALYZE) package_history;
```

This makes the space reusable but does not shrink the files. To return
space to the operating system use `VACUUM FULL jobs;`, which **locks the
table** for the duration (stop Patchwright first), or the `pg_repack`
extension, which does not.

## Automating it

Put the statements you chose in a file and run it monthly from cron on
the Docker host:

```cron
0 4 1 * *  cd /opt/patchwright/deploy && docker compose exec -T postgres psql -U patchwright -v ON_ERROR_STOP=1 patchwright < /opt/patchwright/retention.sql
```

Leave the audit log out of automation unless your policy explicitly
allows unattended deletion.

## Upgrades of Postgres itself

Minor versions (17.1 to 17.2): pull the new image and restart. Major
versions (16 to 17) change the on-disk format: dump with the old version
and restore into the new one (see [Backup and restore](backup-restore.md)),
or use your provider's upgrade tool.
