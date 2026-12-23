# Configuration reference

Patchwright is configured with environment variables. In the Compose
setup, non-secret values go in `deploy/.env` (start from
`deploy/.env.example`) and secrets go in files under `deploy/secrets/`,
mounted as Docker secrets.

## The `_FILE` rule

**Every** variable `PATCHWRIGHT_X` can instead be given as
`PATCHWRIGHT_X_FILE=/path/to/file`; Patchwright reads the value from that
file (a trailing newline is ignored). Use `_FILE` for anything secret:
environment variables leak into `docker inspect`, process listings and
crash reports, files under `/run/secrets` do not. If both are set, the
setting is ambiguous: set only one.

## Secrets

| Docker secret (file in `deploy/secrets/`) | Variable it feeds | Notes |
|---|---|---|
| `patchwright_master_key` | `PATCHWRIGHT_MASTER_KEY_FILE` | 32 bytes, base64. Wraps the per-secret data keys of every stored credential and the gateway CA key. Required unless a KMS is configured (`PATCHWRIGHT_KMS`, below); Patchwright refuses to start with neither. Generate with `patchwright gen-key`. |
| `patchwright_master_key_previous` | `PATCHWRIGHT_MASTER_KEY_PREVIOUS_FILE` | Optional, normally empty. During rotation it holds the old key, used **only to unwrap**; everything new is wrapped with the current key. |
| `patchwright_kms_transit_token`, `patchwright_kms_transit_secret_id`, `patchwright_kms_azure_client_secret` | `PATCHWRIGHT_KMS_TRANSIT_TOKEN_FILE`, `..._SECRET_ID_FILE`, `PATCHWRIGHT_KMS_AZURE_CLIENT_SECRET_FILE` | Only with an enterprise KMS (`deploy/compose.kms.yaml`); empty when unused. |
| `patchwright_cert_deploy_token` | `PATCHWRIGHT_CERT_DEPLOY_TOKEN_FILE` | Optional, 32+ characters. Turns on `POST /api/v1/tls/certificate` so a CA tool can install the web certificate without a restart; added with `deploy/compose.certdeploy.yaml` ([Automatic certificate renewal](certificates.md)). |
| `patchwright_cookie_key` | `PATCHWRIGHT_COOKIE_KEY_FILE` | 32 bytes, base64. Encrypts the short-lived SSO login state cookie. Must be identical on all server replicas. If unset a random key is made at startup (fine for one replica). |
| `patchwright_admin_password` | `PATCHWRIGHT_ADMIN_PASSWORD_FILE` | Password of the bootstrap `admin` account. Used **only** when the database has no users yet; changing the file later does nothing (use `reset-admin-password`). If unset on first start, a random password is generated and logged once. |
| `patchwright_db_password` | `PATCHWRIGHT_DATABASE_PASSWORD_FILE` | Postgres password, used together with a `PATCHWRIGHT_DATABASE_URL` that contains no password. The bundled Postgres container reads the same file. |

## Settings

| Variable | Default | Roles | Meaning |
|---|---|---|---|
| `PATCHWRIGHT_DATABASE_URL` | (required) | all | Postgres URL, e.g. `postgres://patchwright@postgres:5432/patchwright?sslmode=disable` (lab) or `...?sslmode=verify-full` (production). |
| `PATCHWRIGHT_LISTEN` | `:8444` | server | Address the UI/API listens on inside the container (HTTPS only). |
| `PATCHWRIGHT_PUBLIC_URL` | | server | The URL users reach, e.g. `https://patchwright.example.com`. Used for the SSO redirect URL (`<public URL>/api/v1/auth/oidc/callback`), for the agent download URL in install commands, Must start with `https://`: Patchwright serves HTTPS only and refuses to start with an `http://` URL. |
| `PATCHWRIGHT_TLS_CERT_FILE` | | server | PEM certificate (full chain) the UI/API serves. Set together with the key, or leave both unset to use the generated self-signed certificate. Reloaded when the file changes. |
| `PATCHWRIGHT_TLS_KEY_FILE` | | server | Matching PEM private key. |
| `PATCHWRIGHT_TLS_DIR` | `/var/lib/patchwright/tls` | server | Where the generated self-signed certificate (`tls.crt`, `tls.key`) is kept. |
| `PATCHWRIGHT_GATEWAY_LISTEN` | `:8443` | gateway | Address the agent gateway listens on. |
| `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR` | `<PUBLIC_URL host>:<gateway listen port>` | gateway, server, worker | `host:port` agents dial, e.g. `patchwright.example.com:8443`, or a comma-separated list, primary first, the rest fallbacks: `patchwright.example.com:8443,10.0.0.5:8443`. An entry may also be `srv:<domain>` (no port), e.g. `srv:corp.example.com,10.0.0.5:8443`: agents then look up the DNS SRV records `_patchwright._tcp.corp.example.com` and dial their targets ([DNS discovery](../agent.md#dns-discovery)); the server stores and forwards such an entry as text and leaves it out of its certificate. Goes into install commands and deploys (one `--server` flag each) and into the gateway's TLS certificate. It must be an address the **managed machines** can reach: at startup the gateway logs a warning when it is unset or points at localhost, and install commands / `deploy_agent` refuse a loopback address unless `allow_localhost` is set (an agent on the Patchwright machine itself). Once an admin saves a list on the Agents page (`PUT /api/v1/agents/gateway-addresses`), the saved list wins over this setting. See [docs/agent.md](../agent.md#connecting-to-the-gateway). |
| `PATCHWRIGHT_GATEWAY_AGENT_CERT_VALIDITY` | `90d` | gateway | Lifetime of agent client certificates, as days (`30d`) or a Go duration (`720h`); at least `1h`. Agents renew automatically when a third of the lifetime (at most 30 days) is left. |
| `PATCHWRIGHT_GATEWAY_EXPIRED_CERT_GRACE` | `180d` | gateway | How long after its certificate **expired** an agent may still renew it by proving it holds the private key (machines switched off for months). `0` or `off` disables it: such agents must be re-enrolled. Revoked/removed agents are always refused. |
| `PATCHWRIGHT_WORKERS` | (see `serve --help`) | worker | Jobs one worker process runs concurrently. |
| `PATCHWRIGHT_REBOOT_TIMEOUT` | `15m` | worker | How long a reboot job waits for a Linux server to answer and list its updates again. |
| `PATCHWRIGHT_REBOOT_TIMEOUT_WINDOWS` | `60m` | worker | The same for Windows, which can take long to apply updates during a reboot. |
| `PATCHWRIGHT_ARTIFACT_DIR` | `/var/lib/patchwright/artifacts` | server, worker | Storage for uploaded packages ([third-party apps](../third-party-apps.md)). Mount a persistent volume; with several replicas it must be shared storage. |
| `PATCHWRIGHT_PATCH_CACHE_MAX_MB` | `20480` | server, worker | Size limit of the [patch cache](../baselines.md#staging-and-the-patch-cache) (package files that baselines reference). It lives in `PATCHWRIGHT_ARTIFACT_DIR`; a file that would exceed the limit is not cached. |
| `PATCHWRIGHT_PATCH_CACHE_KEEP_REVISIONS` | `5` | server, worker | How many of each baseline's newest revisions keep their cached files; older revisions' files are removed when the cache is cleaned. |
| `PATCHWRIGHT_ALLOW_UNSIGNED_AGENTS` | `false` | server | Push agent binaries that have no `<name>.sigstore.json` signature bundle. Needed only for local builds (`make agents`); official images are signed. Agents refuse unsigned updates anyway unless installed with `--allow-unsigned-updates` ([Signed updates](../agent.md#signed-updates)). |
| `PATCHWRIGHT_AGENT_DOWNLOAD_DIR` | (bundled in the image) | server, gateway | Directory with `patchwright-agent-linux-amd64`, `patchwright-agent-linux-arm64`, `patchwright-agent-windows-amd64.exe`, each with a `.sha256` file. Served at `/agent/v1/download/{os}/{arch}`. |
| `PATCHWRIGHT_OIDC_ISSUER` | | server | OIDC issuer URL. SSO is disabled when empty. See [SSO](sso-oidc.md). |
| `PATCHWRIGHT_OIDC_CLIENT_ID` | | server | Client (application) ID registered at the IdP. |
| `PATCHWRIGHT_OIDC_CLIENT_SECRET` | | server | Client secret. Secret: use `PATCHWRIGHT_OIDC_CLIENT_SECRET_FILE`. |
| `PATCHWRIGHT_OIDC_ROLE_CLAIM` | `groups` | server | ID-token claim whose values are matched against role mappings. Dots walk into nested objects (`realm_access.roles`). |
| `PATCHWRIGHT_OIDC_DISPLAY_NAME` | `SSO` | server | Text on the login button, e.g. `Okta`. |
| `PATCHWRIGHT_KRB5_CONF` | `/etc/krb5.conf` if present, else generated | worker | krb5.conf for credentials that sign in with Kerberos. Not secret. When unset and no `/etc/krb5.conf` exists, one is generated per realm that finds domain controllers through DNS SRV records. See [Kerberos](kerberos.md). |
| `PATCHWRIGHT_KMS` | | all | Enterprise key storage: `transit` (HashiCorp Vault / OpenBao), `awskms` or `azurekv`. When set, a KMS key wraps every data key and the master key file becomes optional. Provider settings (`PATCHWRIGHT_KMS_TRANSIT_*`, `PATCHWRIGHT_KMS_AWS_*`, `PATCHWRIGHT_KMS_AZURE_*`) are listed in [Keys and rotation](../maintenance/keys-and-rotation.md#settings). |
| `PATCHWRIGHT_KMS_PREVIOUS` | | all | A second provider used only to unwrap, while moving between KMSs or back to a key file. |
| `PATCHWRIGHT_LOG_LEVEL` | `info` | all | `debug`, `info`, `warn`, `error`. `debug` is verbose; do not leave it on. |
| `PATCHWRIGHT_MICROSOFT_CATALOG_URL` | `https://www.catalog.update.microsoft.com` | server | Microsoft Update Catalog used to search for and import Windows updates as artifacts. Downloads also need outbound HTTPS to `*.download.windowsupdate.com` and `*.dl.delivery.mp.microsoft.com`. See [Windows update source](../windows-update-source.md). |
| `PATCHWRIGHT_NVD_API_KEY` | | server | Optional NVD API key (also as `_FILE`) for the [CVE feed](../discovery.md#cve-feed); raises NVD's limit from 5 to 50 requests per 30 seconds. |
| `PATCHWRIGHT_NVD_URL` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | server | NVD API 2.0 endpoint; point it at an internal mirror. |
| `PATCHWRIGHT_KEV_URL` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | server | CISA Known Exploited Vulnerabilities catalog. |
| `GITHUB_TOKEN` | | worker | Optional GitHub token (no scopes needed) for app version checks; raises the GitHub API limit from 60 to 5,000 requests per hour. |

Agent-side: `PATCHWRIGHT_ENROLL_TOKEN` is read by `patchwright-agent
install` on a managed machine (instead of `--token`), not by the server.

## Subcommands

The container's entrypoint is the `patchwright` binary. With Compose, run
a subcommand with `docker compose run --rm patchwright <subcommand>`.

| Subcommand | Does |
|---|---|
| `serve [--roles server,worker,gateway]` | Default. Runs migrations, then the given roles (all three if omitted). |
| `migrate` | Applies database migrations and exits. Safe to run repeatedly. |
| `gen-key` | Prints a new random 32-byte key (base64) for the master or cookie key. |
| `rewrap-secrets` | Re-wraps every stored data key with the current master key. Run after rotating the master key; see [Keys and rotation](../maintenance/keys-and-rotation.md). |
| `reset-admin-password --username admin` | Sets a new password for a local user. For lockouts and forgotten passwords; `--help` shows how the new password is supplied. |
| `version` | Prints the version. |
| `healthcheck` | Calls the local `/healthz` and exits 0 when healthy. Used by the container health check, since the distroless image has no `curl`. |

## Ports

| Port | Service | Protocol |
|---|---|---|
| 8444 | UI and REST API (`PATCHWRIGHT_LISTEN`) | HTTPS (your certificate, or a self-signed one Patchwright generates) |
| 8443 | Agent gateway (`PATCHWRIGHT_GATEWAY_LISTEN`) | TLS with client certificates (never terminate at a proxy) |

## Helper scripts

| Script | Does |
|---|---|
| `scripts/setup.sh [--force]` | Creates `deploy/secrets/*` and `deploy/.env`. Refuses to overwrite unless `--force`. |
| `scripts/rotate-keys.sh {master\|cookie\|db-password\|admin-password\|rewrap} [--dry-run]` | Rotates one secret end to end. `--dry-run` prints the steps. |
| `scripts/backup.sh` | Database dump plus the files you need to restore. |
| `scripts/restore.sh` | Restores a backup made by `backup.sh`. |
