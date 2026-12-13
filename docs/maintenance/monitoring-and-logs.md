# Monitoring, health and logs

## Health checks

| Check | How | Healthy |
|---|---|---|
| Container | Compose / Docker health status (runs `patchwright healthcheck`) | `healthy` |
| HTTPS | `GET /healthz` on port 8444 (no login needed; `curl -k` with the self-signed certificate) | `200 {"status":"ok","version":"..."}` |
| Gateway | TCP connect to 8443 from an agent's network | connects |
| Database | `pg_isready`, or your provider's monitoring | accepting connections |

```sh
curl -fsS https://patchwright.example.com/healthz
docker compose ps
```

Point your uptime monitor at `/healthz` through the same URL users use,
so a broken proxy or certificate is noticed too.

## What to alert on

Health endpoints say Patchwright is *running*. These say it is *doing its
job*:

| Signal | Where to look | Why |
|---|---|---|
| Failed jobs | **Jobs** filtered by `failed`, or `GET /api/v1/reports/jobs/summary` | Credentials expired, hosts unreachable, broken package managers |
| Jobs stuck in `queued` | `GET /api/v1/reports/jobs?status=queued` (`wait_seconds`) | No worker running, or workers saturated |
| Servers not scanned recently | `GET /api/v1/reports/compliance?max_scan_age_hours=48&compliant=false` | Silent loss of reachability |
| Agents not seen, certificates near expiry | **Agents** list (`last_seen_at`, `connected`, `cert_not_after`), or `POST /api/v1/agents/cleanup-stale` with `"dry_run": true` | Agent stopped, host gone, certificate expired |
| Deployments failed | `GET /api/v1/reports/deployments?status=failed` | Validation failures, reverts |
| Disk on the DB volume | host / provider monitoring | Job output and history grow ([Database](database.md)) |
| Certificate expiry | your TLS monitor on 443; IdP client secret expiry | SSO and UI outages |

Every report accepts `format=csv`, so a nightly cron job can mail them.

## Log locations

### Patchwright server, worker, gateway

All roles write **structured JSON logs to stdout**, which Docker
collects.

```sh
docker compose logs -f patchwright            # follow
docker compose logs --since 1h patchwright    # last hour
docker compose logs patchwright | jq 'select(.level=="ERROR")'
```

Set `PATCHWRIGHT_LOG_LEVEL=debug` temporarily for more detail. To keep
logs, configure Docker's logging driver (`json-file` with `max-size` /
`max-file` for rotation, or `journald`, `syslog`, `fluentd`, ...) or ship
stdout to your log platform.

### Inside Patchwright (database)

| What | Where |
|---|---|
| Full output of every job (scan, install, reboot, deploy_agent, remove_agent) | **Jobs > job**, or `GET /api/v1/jobs/{id}` (`output`). Enrollment tokens are shown as `[REDACTED]`. |
| Who did what | **Audit log**, `GET /api/v1/audit` (global admin). Append-only. |
| Package changes per server | `GET /api/v1/reports/update-history` |
| Import runs | `GET /api/v1/import-runs` |

### On Linux machines

| What | Where |
|---|---|
| Agent | `journalctl -u patchwright-agent` (add `-f` to follow, `--since today`) |
| Every privileged command (agent or agentless SSH) | sudo logs: `journalctl _COMM=sudo`, or `/var/log/auth.log` (Debian/Ubuntu), `/var/log/secure` (RHEL family) |
| SSH logins by Patchwright | same files as above, `sshd` entries |
| apt / dpkg | `/var/log/apt/history.log`, `/var/log/apt/term.log`, `/var/log/dpkg.log` |
| dnf / yum | `/var/log/dnf.log`, `/var/log/dnf.rpm.log` (dnf 4), `/var/log/yum.log` (EL7), `dnf history` |
| zypper | `/var/log/zypp/history`, `/var/log/zypper.log` |

### On Windows machines

| What | Where |
|---|---|
| Agent | `C:\ProgramData\Patchwright\agent\agent.log` (readable by Administrators only) |
| Agent service start / stop / crash | Event Viewer > Windows Logs > System, source *Service Control Manager*, service `PatchwrightAgent` |
| Update installs | `C:\ProgramData\Patchwright\install-<id>\progress.log` and `result.json`. The folder is deleted after a successful run and kept after a failure. |
| Windows Update Agent | `Get-WindowsUpdateLog` (Server 2016+ / Windows 10+, writes `WindowsUpdate.log` to the desktop), `C:\Windows\WindowsUpdate.log` (2012 R2), Event Viewer > Applications and Services > Microsoft > Windows > WindowsUpdateClient |
| WinRM | Event Viewer > Applications and Services > Microsoft > Windows > Windows Remote Management |
| OpenSSH | Event Viewer > Applications and Services > OpenSSH > Operational |
| Logons by Patchwright's account | Security log, event 4624 (logon type 3 = network) |
