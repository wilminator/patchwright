# Production deployment

This page turns the [lab setup](lab.md) into something you can rely on:
TLS everywhere, an external Postgres you back up and monitor, roles split
across containers so each can scale and fail independently, and a
firewall that only opens what is needed.

For a single server, use the [step-by-step install](production-install.md).

Read the lab page first; everything there (secrets, `.env`, subcommands)
still applies.

## Checklist

- [ ] TLS on the UI/API (reverse proxy or built-in), `PATCHWRIGHT_PUBLIC_URL` is `https://`
- [ ] Gateway port 8443 reachable by agents, **not** TLS-terminated by a proxy
- [ ] External, backed-up Postgres 15+ with TLS (`sslmode=verify-full`)
- [ ] Master key backed up offline, separately from database backups, **or** an enterprise KMS configured (`PATCHWRIGHT_KMS`, [Keys and rotation](../maintenance/keys-and-rotation.md#lab-key-or-enterprise-kms))
- [ ] Bootstrap admin password changed, or SSO configured and local admin kept as break-glass
- [ ] Firewall rules below applied
- [ ] Health checks and alerts ([Monitoring](../maintenance/monitoring-and-logs.md))
- [ ] Backups scheduled and a restore tested ([Backup and restore](../maintenance/backup-restore.md))
- [ ] Image pinned to a version tag, not `latest` ([Upgrading](upgrading.md))

## The three roles

One binary, `patchwright serve`, runs any combination of three roles:

| Role | Does | Needs |
|---|---|---|
| `server` | web UI, REST API, login, schedules, deployment orchestration | Postgres, master key (it seals credentials as they are saved), cookie key |
| `worker` | claims jobs from the Postgres queue and runs them over SSH / WinRM / agent | Postgres, master key (it decrypts credentials at job time), **outbound** SSH 22 / WinRM 5986 to every managed machine |
| `gateway` | accepts agent connections (mutual TLS), enrollment and certificate renewal | Postgres, master key (the gateway CA's private key is stored sealed), inbound 8443 from agents |

`serve` with no `--roles` runs all three (the lab). In production run them
as separate services, for example:

```yaml
# deploy/compose.override.yaml (sketch; adapt to the compose file you have)
services:
  patchwright:                     # server role
    command: ["serve", "--roles", "server"]
  patchwright-worker:
    image: ghcr.io/wilminator/patchwright:${PATCHWRIGHT_IMAGE_TAG}
    command: ["serve", "--roles", "worker"]
    env_file: .env
    secrets: [patchwright_master_key, patchwright_master_key_previous, patchwright_db_password]
    deploy: { replicas: 2 }
  patchwright-gateway:
    image: ghcr.io/wilminator/patchwright:${PATCHWRIGHT_IMAGE_TAG}
    command: ["serve", "--roles", "gateway"]
    env_file: .env
    secrets: [patchwright_master_key, patchwright_master_key_previous, patchwright_db_password]
    ports: ["8443:8443"]
```

Why split:

- **Blast radius.** Only workers hold decrypted credentials in memory and
  open connections to your servers. The UI, which faces users, does not
  need network paths to every machine.
- **Scale.** Job throughput scales with workers. The UI barely needs any
  resources.
- **Placement.** Put workers in the network zone that can reach the
  servers, and the gateway in a DMZ that agents can reach.

All roles must run the **same version** and share the same database and
master key ring.

## TLS

### UI and API (port 8444): HTTPS only

Patchwright serves the UI and API over HTTPS only. There is no plain HTTP
listener, and `PATCHWRIGHT_PUBLIC_URL` must start with `https://` or
Patchwright refuses to start. Session cookies always carry the `Secure`
flag.

**A. Your own certificate (recommended).** Put the PEM certificate (full
chain) and its private key where the container can read them, for example
`deploy/secrets/tls.crt` and `deploy/secrets/tls.key`, mount them (see the
commented lines under `volumes:` in `deploy/compose.yaml`) and set:

```sh
PATCHWRIGHT_TLS_CERT_FILE=/etc/patchwright/tls/tls.crt
PATCHWRIGHT_TLS_KEY_FILE=/etc/patchwright/tls/tls.key
PATCHWRIGHT_PUBLIC_URL=https://patchwright.example.com:8444
```

Patchwright reloads the files when they change, so a renewed certificate
needs no restart. Machines that receive the agent must trust the issuing
CA. To renew automatically with certbot, win-acme, a vendor CA tool or any
other client without restarting, see
[Automatic certificate renewal](certificates.md).

**B. The built-in self-signed certificate (labs).** With no certificate
configured, Patchwright creates one on first start in
`PATCHWRIGHT_TLS_DIR` (`/var/lib/patchwright/tls`, on the data volume). It
covers the host in `PATCHWRIGHT_PUBLIC_URL`, `localhost` and the loopback
addresses, lasts about 27 months and is replaced automatically 30 days
before it expires or when the public URL's host changes. Browsers warn
about it once. The agent install commands and scripts that Patchwright
generates pin this exact certificate, so downloading the agent works on
machines that do not trust it.

**C. Behind a reverse proxy.** If you want a public certificate on port 443,
let nginx, Traefik, Caddy or a cloud load balancer terminate TLS and
forward to `https://patchwright:8444` (the proxy must accept the
backend's certificate, or you give the backend a certificate it trusts).
Set `PATCHWRIGHT_PUBLIC_URL` to the proxy's `https://` address. The proxy
must pass `Host` and allow request bodies large enough for package
uploads.

```nginx
server {
    listen 443 ssl;
    server_name patchwright.example.com;
    ssl_certificate     /etc/ssl/patchwright.crt;
    ssl_certificate_key /etc/ssl/patchwright.key;
    client_max_body_size 2g;          # uploaded packages (third-party apps)
    location / {
        proxy_pass https://127.0.0.1:8444;
        proxy_ssl_verify off;         # or point proxy_ssl_trusted_certificate at the backend certificate
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 300s;
    }
}
```

Then bind 8444 to localhost only (`ports: ["127.0.0.1:8444:8444"]`) so
nobody can bypass the proxy.

### Agent gateway (port 8443): do not terminate

The gateway uses **mutual TLS**: agents prove who they are with a client
certificate issued by Patchwright's own CA, and they trust the gateway
only because its certificate chains to that CA, whose fingerprint they
pinned at install time. A proxy that terminates TLS breaks both. Expose
8443 directly, or through a **layer-4 (TCP) passthrough** load balancer
(nginx `stream {}`, HAProxy `mode tcp`, AWS NLB with a TCP listener).

The gateway's server certificate is issued automatically from the
gateway CA for the host in `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR`, so agents
must dial exactly that name. See
[Keys and rotation](../maintenance/keys-and-rotation.md#gateway-ca-and-agent-certificates).

## External Postgres

Use a managed or separately run Postgres 15 or newer (the lab uses 17).

```sql
CREATE ROLE patchwright LOGIN PASSWORD '...';
CREATE DATABASE patchwright OWNER patchwright;
```

```sh
PATCHWRIGHT_DATABASE_URL=postgres://patchwright@db.example.com:5432/patchwright?sslmode=verify-full&sslrootcert=/run/secrets/db_ca.pem
```

Put the password in `deploy/secrets/patchwright_db_password` rather than in
the URL, so the URL can live in `.env`.

- `sslmode=verify-full` checks the server certificate *and* its hostname.
  `require` encrypts but would talk to an impostor.
- The role needs to own the database: migrations create tables, indexes,
  functions and triggers.
- Size: a few GB for thousands of servers; job output and package history
  are the big tables ([Database maintenance](../maintenance/database.md)).
- Connections: every Patchwright process keeps its own connection pool.
  Check `max_connections` when you add worker or server replicas.
- Remove the `postgres` service from the compose file when you use an
  external database.

Run migrations explicitly before starting a new version if you prefer
controlled changes: `docker compose run --rm patchwright migrate`. `serve`
also migrates on start.

## Reboot timeout

A reboot job waits for the server to come back with a new boot time: **15
minutes for Linux, 60 for Windows**, which can spend most of an hour applying
updates during a restart. To change it, set `PATCHWRIGHT_REBOOT_TIMEOUT`
(Linux) and `PATCHWRIGHT_REBOOT_TIMEOUT_WINDOWS` on the workers, for example
`90m`. Setting only the first applies it to both.

## Scaling workers

- `PATCHWRIGHT_WORKERS` sets how many jobs one worker process runs at once
  (see the [configuration reference](configuration.md)). Most jobs wait on
  the network and on package managers, so this can be well above the CPU
  count. Raise it until the database or the network is the bottleneck.
- Add worker containers for more throughput or for different network
  zones. Workers coordinate through the database queue; there is nothing
  else to configure.
- Rule of thumb: a scan takes 10-60 s, an install several minutes.
  Throughput is roughly (worker processes x `PATCHWRIGHT_WORKERS`) jobs
  in flight at once.
- Deployment plans have their own `max_parallel`; use it to limit how
  many servers patch at once rather than starving workers.

## High availability

| Component | HA approach |
|---|---|
| Postgres | The single source of truth. Use a managed service or a primary with a streaming replica and automated failover. Everything else is stateless. |
| server | Run 2+ replicas behind the load balancer. Sessions live in Postgres, so any replica can serve any user. All replicas need the **same cookie key** (`patchwright_cookie_key`), or an SSO login that starts on one replica fails on another. |
| worker | Run 2+. A job claimed by a worker that dies is retried by another. |
| gateway | Agents reconnect automatically (with backoff) after a gateway restart, and every gateway uses the same CA from the database. Run it with a restart policy; check the release notes before running several gateway replicas behind one address. |
| orchestrator / scheduler | Built into the server role. Each deployment run is owned by one replica through a Postgres advisory lock; if that replica dies another resumes it. Only one replica fires schedules. |

Patching keeps working during a short Patchwright outage in the sense
that nothing on your servers depends on Patchwright being up; jobs and
scheduled deployments simply wait.

## Firewall

| From | To | Port | Why |
|---|---|---|---|
| Users' browsers, API clients | reverse proxy / server role | 443 (proxy) or **8444/tcp** | UI and API (HTTPS) |
| Agents (managed machines) | gateway | **8443/tcp** | agent tunnel, enrollment, certificate renewal |
| Machines being given an agent | server role (via `PATCHWRIGHT_PUBLIC_URL`) | 443 or 8444 | agent binary download (`/agent/v1/download/...`) |
| Workers | Linux machines, Windows with OpenSSH | **22/tcp** | SSH transport |
| Workers | Windows machines | **5986/tcp** | WinRM over HTTPS (5985 only if you chose plain HTTP per server) |
| Workers | snapshot / import providers | 443 | vCenter, Nutanix Prism (9440), AWS / Azure APIs |
| Server | Active Directory | 636 (LDAPS) or 389+StartTLS | AD import |
| Server | IdP | 443 | OIDC discovery and token exchange |
| Server, workers | internet | 443 | third-party app version checks (GitHub API, vendor pages), cloud APIs |
| All roles | Postgres | 5432 | database |

Machines with an agent need **no inbound port at all** from Patchwright:
the agent dials out. That is the main reason to use agents for machines
behind NAT or strict firewalls.

## Hardening notes

- The image runs as a non-root user on a distroless base (no shell).
- Keep `deploy/secrets` mode 700 and owned by root; consider a secrets
  manager in Kubernetes or Swarm.
- Change the bootstrap admin password after first login, or configure
  SSO and keep `admin` as a break-glass account with a long password
  stored offline.
- Use group-scoped roles so teams only see their servers.
- Review the audit log (**Administration > Audit log**, or `/api/v1/audit`) regularly.
