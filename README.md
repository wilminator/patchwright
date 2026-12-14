# Patchwright

Containerized patch management for Linux and Windows servers.

Patchwright inventories OS and application versions, finds available updates,
installs them, and coordinates reboots, agentlessly over SSH or WinRM, or
through a small optional agent that dials out. It also handles update
groups, scheduling, reboot dependencies, validation scripts, and
VMware / Nutanix / AWS / Azure / Hyper-V / KVM snapshots with automatic revert.

**VMware, Nutanix, AWS and Azure snapshot support is tested only against
simulators and mocks, not against real environments.** Check it against yours
with a disposable VM and the
[hypervisor test kit](test/kit/hypervisors/README.md) before relying on it.

Start with [docs/README.md](docs/README.md): deployment, using the web UI,
and one guide per operating system.

## Quick start (lab)

Postgres plus one container running every role. Secrets are Docker secret
files in `deploy/secrets/` (the setup script in `scripts/` creates them; see
[docs/deployments.md](docs/deployments.md)). By hand:

```sh
cd deploy && mkdir -p secrets && chmod 700 secrets
gen() { docker run --rm ghcr.io/wilminator/patchwright gen-key; }
gen > secrets/patchwright_master_key        # back this up: it decrypts stored credentials
gen > secrets/patchwright_cookie_key
gen > secrets/patchwright_db_password
gen > secrets/patchwright_admin_password    # first login: user "admin"
: > secrets/patchwright_master_key_previous # empty unless rotating keys
chmod 644 secrets/*                         # containers run as non-root
docker compose up -d
```

Open https://localhost:8444 (accept the self-signed certificate warning) and sign in as `admin` with the password in
`secrets/patchwright_admin_password`. Agents connect to port 8443.

On Windows with Docker Desktop (WSL2), from PowerShell in the repository
root ([full guide](docs/deployment/windows-docker.md)):

```powershell
Set-ExecutionPolicy -Scope Process Bypass    # this window only
.\scripts\setup.ps1                          # creates deploy\secrets\ and deploy\.env
docker compose -f deploy/compose.yaml up -d --build
Get-Content deploy\secrets\patchwright_admin_password
```

Useful commands (inside the container: `docker compose exec patchwright patchwright <cmd>`):

| Command | What it does |
|---|---|
| `serve [--roles server,worker,gateway]` | run (the default) |
| `migrate` | update the database schema and exit |
| `gen-key` | print a new random key |
| `rewrap-secrets` | after a master key rotation, re-wrap stored secrets with the new key |
| `reset-admin-password [--username admin]` | print a new password for a local user |
| `healthcheck` / `version` | container health check / version |

## Development

Requires Go 1.24+.

```sh
make test     # vet + unit tests
make test-db PATCHWRIGHT_TEST_DATABASE_URL=postgres://...   # full suite with Postgres
make web      # build the UI (embedded into the server binary)
make build    # bin/patchwright
make agents   # cross-compile the agent for Linux and Windows (+ .sha256)
make image    # container image
```

## License

[Apache 2.0](LICENSE)
