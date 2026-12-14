# Security review of Patchwright (2026-12-14)

Scope: `main` at 4d69fb0 (includes PR 55). Method: reading the code for every
place a user-supplied or host-supplied value reaches a shell, PowerShell, SQL
or file path, then for the login, role, credential, agent, upload, outbound
request and CI paths. Nothing was run against a real Windows host; the items
marked "needs lab" should be re-checked there. This is a code review, not a
penetration test.

Severity: **High** = crosses a trust boundary an administrator relies on
(steals a credential, gains a role). **Medium** = needs an unusual position
(a local user on a managed host, a second weak control) or leaks data across
scopes. **Low** = hardening.

"Fixed" means fixed in the change that adds this file; the decision rows are
134 to 137 in [decisions.md](decisions.md).

## Summary

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High | A group-scoped admin could redirect a server to their own machine and collect its credential | Fixed |
| 2 | Medium | Reboot-callback setting ignored the caller's group scope | Fixed |
| 3 | Medium | A plain admin could grant themselves `service_admin` | Fixed |
| 4 | Medium | Linux install staging in `/tmp` could be pre-empted by another local user | Fixed |
| 5 | Medium | Password spraying: the login limit was per account only | Fixed |
| 6 | Medium | A password change did not end existing sessions | Fixed |
| 7 | Low | Cached package names were put into a shell command before validation | Fixed |
| 8 | Low | No `Content-Security-Policy` or HSTS header | Fixed (CSP limited to framing, base, form, object) |
| 9 | Low | Bundle download filename built from the server name | Fixed |
| 10 | Medium | Agent binaries and updates are unsigned (decisions 127, 138) | Fixed for updates (signed in CI, checked by the agent); downgrade replay open |
| 11 | Low | Group-scoped viewers can read some server-bound baseline data of other groups | Open |
| 12 | Low | Admin-configured outbound URLs (SSRF) | Open, accepted |
| 13 | Low | Vault ciphertext is not bound to its row | Open |
| 14 | Low | Several 500 responses return the raw error text | Open |
| 15 | Low | CI actions pinned by tag, not by commit | Open |
| 16 | High | An operator could deploy the agent from a download URL or gateway of their own and get root | Fixed afterwards |
| 17 | Medium | The fix for 4 left a shared directory that blocked other login accounts, the agent, or everyone | Fixed afterwards |

## Findings, in plain words

### 1. High: group admin could steal a credential (fixed)

`PATCH /api/v1/servers/{id}` only needed the admin role **on that server**.
It let the caller change `address`, `port`, `transports`, `credential_id` and
`winrm_insecure`. Credentials themselves are global-admin only, which is the
point of the design, but a server also uses its group's default credential.

Exploit: Alice is admin of group "web". She edits a web server to point at her
laptop, where she runs an SSH server that logs passwords, and starts a scan
(she may). Patchwright connects to the laptop and sends the credential (an SSH
password, or a WinRM login with certificate checking turned off through
`winrm_insecure`). She can also set `credential_id` to any id from 1 upward to
try credentials she was never given.

Where: `internal/api/servers.go`, `updateServer`.

Fix: those fields now need a global admin (`connectionChanged`). Group admins
keep name, tags and the SSH host key pin. Test:
`TestServerCRUD` in `internal/api/api_test.go`.

### 2. Medium: reboot-callback ignored scope (fixed)

`GET` and `PUT /servers/{id}/reboot-callback` used the "any group" wrapper and
never looked at the server. An admin of one group could switch the callback
script on or off for any server. Where: `internal/callback/api.go`. Fix: the
handlers load the server and check the role on it (404 outside your scope, 403
without the role). Test: `internal/callback/api_test.go`.

### 3. Medium: `service_admin` self-grant (fixed)

`service_admin` is meant to be separate from admin, because it manages service
accounts and their API keys. `POST /users` and `PATCH /users/{id}` accepted it
from any admin. Where: `internal/auth/handlers.go`. Fix: only a service admin
may grant or remove it. Tests in `internal/auth/http_test.go`.

### 4. Medium: `/tmp` staging race on Linux hosts (fixed)

An uploaded package is copied to `/tmp/patchwright/<hash>/` on the managed
host, its SHA-256 is checked, then it is installed as root. `/tmp` is writable
by every local user. Another user on that host could create `/tmp/patchwright`
beforehand (world-writable, or a symlink) and replace the file in the window
between the check and the install, getting root code execution on that host.
Where: `internal/artifacts/deploy.go`. First fix: `linuxStageScript` refused
unless each level was a real directory owned by the login user, mode 700. That
was replaced, see 17. Test: `internal/artifacts/stage_script_test.go`.

Related, still open: the patch-cache install in `internal/jobs/stage.go`
uploads to a predictable `/tmp/patchwright-<hash>-<name>` first. It checks the
hash and moves the file in one command, so the window is tiny, but a
per-host private directory would be better.

### 5. Medium: password spraying (fixed)

The limiter allowed 5 failures per account and address. One address could try
one common password on every account without ever hitting 5 on any of them.
Where: `internal/auth/handlers.go`. Fix: a second limiter per address (50
failures in 15 minutes across all accounts; success does not reset it). The
address is still the TCP peer, not `X-Forwarded-For`, so behind a reverse
proxy all users share one counter; put the proxy's address on the
roadmap if that matters for you.

### 6. Medium: sessions survive a password change (fixed)

Resetting a password after a suspected theft did not end the thief's session or
command-line token. Fix: `DeleteUserSessions` runs after a password change.
It only exists in the Postgres store, so a store without it skips the step
(the test fakes). Disabling a user already took effect at once.

### 7 to 9. Low (fixed)

- 7: `installFromCache` put a cached file name into `sh` single quotes before the
  later check that the name is a plain `.deb` or `.rpm`. Names come from our own
  cache, but the check now happens first (`osdriver.ValidStageFile`).
- 8: the server now sends `Content-Security-Policy: frame-ancestors 'none';
  base-uri 'none'; form-action 'self'; object-src 'none'`, and HSTS over HTTPS.
  A script-source policy would be stronger, but needs the web app checked for
  inline code first.
- 9: the `Content-Disposition` filename for an error bundle comes from the
  server name; quotes, semicolons and newlines are now replaced.

### 10. Medium, fixed for updates: unsigned agents (decisions 127, 138)

A SHA-256 announced by the Patchwright server proves transfer integrity, not
origin: anyone who took over the server could run code as the agent on every
managed host. The release workflow signs every agent binary with
Sigstore (GitHub identity, no stored key) and the agent refuses an update that
is not signed by that workflow, checked before the file is ever run. The
server checks the same signature before it pushes. See "Signed updates" in
`docs/agent.md`.

What remains: the first install of an agent still downloads the binary over
HTTPS from the server and pins only the server's certificate (the install
script cannot verify Sigstore bundles); and a server that is taken over can
replay an older, correctly signed agent version (no downgrade protection).

### 11. Low, open: scoped viewers see more baseline data

`GET /servers/{id}/baselines`, `/holds`, `/native-locks` and the baseline lists
use "any group" viewer and do not filter by server. A viewer of group A can read
baseline and hold data for a server in group B (not packages or credentials).
Fix by loading the server and checking `CanOnServer(viewer)` as the other
packages do.

### 12. Low, open, accepted: outbound URLs set by admins

Snapshot providers, import sources, catalog definitions, CVE feeds and the
HTTP validation check let a global admin make the server call an address they
choose. Only status codes or error text come back, and the caller is already a
global admin, but on a cloud host this could reach the metadata address
(169.254.169.254). A deny list for link-local addresses on these clients is a
cheap hardening step.

### 13. Low, open: vault blobs are not tied to their row

Credential ciphertext and its wrapped key are sealed without the credential id
as authenticated data. Someone who can already write the database could swap
the ciphertext of two credentials. Adding the id as AAD (with a format
version bump) closes it.

### 14 and 15. Low, open

Some 500 responses (`snapshot`, `certdeploy`) return `err.Error()`, which may
show database or path text; return a generic message and log the detail. In CI,
third-party actions are pinned to major tags (`@v4`); pin to commit hashes.

## Checked and found sound

- **PowerShell and shell quoting.** Every value that reaches PowerShell goes
  through `transport.QuotePowerShell` (which doubles the typographic quotes
  too) or travels as base64 JSON (`winBuildScript`, snapshot, WinRM HTTPS
  scripts). Linux package names go through `linuxQuote` after a name check.
  Script settings are typed and validated (`deploy/params.go`).
- **Credentials**: write-only, never in a response, sealed per secret with
  AES-256-GCM and a wrapped data key. Master key must be supplied.
- **Sessions**: random 256-bit cookie, only the hash stored, HttpOnly, SameSite
  Lax, CSRF header on cookie-authenticated writes, `Secure` configurable.
- **OIDC**: state, nonce and PKCE, state cookie sealed and single use,
  `return_to` limited to local paths, SSO users are never merged into local
  accounts by name.
- **API keys**: scope list per area, new areas closed by default, key cannot
  manage service accounts, user tokens need a current account.
- **Agent gateway**: TLS 1.3, certificates signed by our CA with the subject set
  by us (the CSR's own subject is ignored), revocation checked on connect and
  periodically, expired-certificate renewal needs a fresh nonce, a signature
  with the old key and the newest serial.
- **Cert deploy endpoint**: separate token (at least 32 characters, constant-time
  compare), off by default, validates the pair and the host name.
- **Reboot callback**: one-time hashed token, valid once, short life.
- **Catalog downloads**: host allow list including redirects, mandatory hash.
- **Uploads**: name and version patterns, size cap, streamed hash, file names
  reduced to a safe base name.
- **CSV export**: leading `= + - @` neutralised.
- **CI**: least-privilege tokens, no secrets exposed to fork pull requests,
  workflow inputs passed through environment variables.

## Found while writing the lab checks

### 16. High: an operator could get root through deploy-agent (fixed)

`POST /servers/{id}/deploy-agent` needs only the operator role on the server,
and accepted `download_url`, `gateway_url`, `gateway_servers`,
`ca_fingerprint`, `sha256` and `proxy`. The host downloads the program from
that URL and runs it as root, and obeys that gateway afterwards. Where:
`internal/agentmgmt/http.go`. Fix: those parameters need a global admin. The
web UI never sent them. Test: `TestHTTP` in
`internal/agentmgmt/http_test.go` (needs a database).

### 17. Medium: the shared staging parent blocked deployments (fixed)

The first fix for 4 kept a shared `/tmp/patchwright`, owned by whoever
deployed first, mode 700. Deployments by any other login account (a changed
credential, or the agent's `patchwright` user) were then refused, and any local
user could block all deployments by creating that name. Fix: each deployment
makes its own `/tmp/patchwright-<random>` with `mkdir` without `-p`. Tests:
`internal/artifacts/stage_script_test.go`.

## Needs lab verification

- The staging directory on real Linux hosts (dash, bash, busybox), a
  deployment over SSH, a second local user trying to tamper with it, and a
  second login account deploying to the same host. **No lab stage covers this
  yet**: the virus scanner on the lab machine quarantined it.
- Group admin edits and the web UI (`group-admin` stage). The UI does not offer
  the edit form to group admins at all, so it shows no 403: they cannot rename
  or tag a server there, although the API allows it.
- A password change signing the user out, and an API key continuing to work
  (`password-logout` stage).
