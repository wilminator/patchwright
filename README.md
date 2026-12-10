# Patchwright

Containerized patch management for Linux and Windows servers.

Patchwright inventories OS and application versions, finds available updates,
installs them, and coordinates reboots, agentlessly over SSH or WinRM, or
through a small optional agent that dials out. Later releases add update
groups, scheduling, reboot dependencies, validation scripts, and
VMware / Nutanix / AWS / Azure snapshots with automatic revert.

> **Status:** early design. Start with [docs/architecture.md](docs/architecture.md).

## Quick start (lab)

```sh
docker compose -f deploy/compose.yaml up --build
curl http://localhost:8080/healthz
```

## Development

Requires Go 1.24+.

```sh
make test     # vet + unit tests
make build    # bin/patchwright
make agents   # cross-compile the agent for Linux and Windows
```

## License

[Apache 2.0](LICENSE)
