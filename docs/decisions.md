# Decision log

Decisions made while building, with the question, the options, and the pick.
Mike asked that open questions be documented and the recommended answer
chosen so work keeps moving. Anything here can be revisited.

| # | Question | Decision | Why |
|---|----------|----------|-----|
| 1 | Phase 1 install selection: all only, or selectable? | **All, a chosen package list, or security-only** (`InstallParams`) | Cheap to support in every package manager; "security only" is the most common enterprise ask |
| 2 | WSUS or Microsoft Update? | **Use whatever source the server is already configured for**; show the configured WSUS URL in inventory | WUA honors the server's policy automatically; no extra integration needed |
| 3 | CLI in Phase 1? | **No.** REST API with documented endpoints; CLI later | UI + API covers Phase 1; a CLI is a thin wrapper we can add any time |
| 4 | Database access: sqlc or hand-written? | **Hand-written SQL with pgx v5**, migrations with goose (embedded) | No code generator to install in CI; queries stay plain SQL |
| 5 | Job queue | **River** (Postgres-backed) | No extra broker; transactional enqueue |
| 6 | HTTP router | **stdlib `net/http` ServeMux** (Go 1.22 patterns) | No dependency, method + path params built in |
| 7 | Web UI stack | **React + TypeScript + Vite + TanStack Query + React Router, plain CSS** | Common, well documented, no heavy component library to fight |
| 8 | Agent protocol | **mTLS TCP connection multiplexed with yamux; JSON-framed exec/put requests per stream** | No protobuf code generation; streams map 1:1 to `Transport.Run` |
| 9 | Config | **YAML file + `PATCHWRIGHT_*` env overrides** | Works for Compose and Kubernetes |
| 10 | SSH host keys | **Trust on first use**, pin SHA256 fingerprint on the server record; mismatch fails the job | Safe default without manual key import; admin can reset the pin |
| 11 | WinRM default | **HTTPS on 5986 with NTLM**; HTTP 5985 allowed per server | Encrypted by default; Kerberos later |
| 12 | Master key for the vault (lab) | **32-byte key from `PATCHWRIGHT_MASTER_KEY` (base64) or a key file**; refuse to start without one | Never store the key in the database |
| 13 | Bootstrap admin | **`PATCHWRIGHT_ADMIN_PASSWORD` if set, otherwise generate one and log it once** when no users exist | Works unattended and interactively |
| 14 | Password hashing | **argon2id** (`golang.org/x/crypto/argon2`) | Current OWASP recommendation |
| 15 | Windows install on 2012 R2 | **PowerShell 4.0 compatible scripts, scheduled task as SYSTEM** | WUA blocks installs from remote sessions |
