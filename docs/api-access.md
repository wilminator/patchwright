# Using the API

Everything the web UI does is a call to the REST API under `/api/v1`
([api.md](api.md) lists every endpoint). There are two ways in:

- **People** use `pwctl` and get a renewable **user token** that acts as
  them, with all of their roles ([Calling the API as yourself](#calling-the-api-as-yourself)).
- **Scripts and other programs** use an **API key** that belongs to a
  **service account**, limited by scopes.

## Service accounts

A service account is an identity for a script. It has roles like a user:
viewer, operator or admin, globally or on chosen groups, so it reaches only
the servers its roles allow. It cannot log in.

Only users with the **service_admin** role manage service accounts. The
built-in `admin` user has it; another user gets it on the Users page (global
roles) or through a role mapping. A service admin can give an account only
roles they hold themselves.

### Create a service account

Open **Service accounts** in the menu (Administration).

![The service accounts page](images/service-accounts.png)

Choose **Add service account**, enter a name, a description, the roles and
any group-scoped roles, and save. A name has lower-case letters, digits, `.`,
`_` and `-` and cannot change later.

![Adding a service account](images/service-account-new.png)

### Create a key

Choose **Keys** on the account, name the key, set how many days it lasts
(90 by default, at most 365) and choose what the script may do: for each area
of the API, none, read or write. Write includes read. **All areas** applies to
every area. Choose **Create key** and copy the key at once: it is shown only
then, and Patchwright stores only a hash.

![Keys of a service account](images/service-account-keys.png)

A key can do only what **both** the account's roles and the key's scopes
allow. Give a script the narrowest scopes it needs. **Revoke** ends a key at
once; disabling or deleting the account ends all its keys. Make a new key
before an old one expires and revoke the old one afterwards: an account can
have several keys.

### Scopes

A scope is `<area>:read` or `<area>:write`. The area is the first part of the
path after `/api/v1`: `servers`, `jobs`, `baselines`, `deployments`,
`error-bundles` and so on; `all:read` and `all:write` cover them all.
`GET /api/v1/api-scopes` lists every scope. The pages that manage people and
login (`/auth`, `/users`, `/role-mappings`, `/service-accounts`, `/tls`) are
in no area, so no key can reach them.

## Calling the API with a key

Send the key as a Bearer token. Use `https` and the web address of
Patchwright.

```sh
export PATCHWRIGHT_URL=https://patchwright.example:8444
export KEY=pwk_...

# Read: servers with pending updates
curl -H "Authorization: Bearer $KEY" "$PATCHWRIGHT_URL/api/v1/servers?has_updates=true"

# Write: scan a server (needs the servers:write scope and the operator role)
curl -X POST -H "Authorization: Bearer $KEY" "$PATCHWRIGHT_URL/api/v1/servers/12/scan"

# Follow the job (needs jobs:read)
curl -H "Authorization: Bearer $KEY" "$PATCHWRIGHT_URL/api/v1/jobs/345"
```

Keys need no `X-Requested-With` header. With a self-signed certificate add
`--cacert ca.pem` (or `-k` in a lab). Answers:

| Status | Meaning |
|---|---|
| 401 | The key is unknown, expired or revoked, or the account is disabled |
| 403 | The key's scopes or the account's roles do not allow this |
| 404 | The server, group or job does not exist or is outside the account's groups |

Every action by a key is in the audit log under the account's name
(`svc:<name>`).

## Calling the API as yourself

A user token acts as you, with every role you hold and no scopes. You get one
by signing in through the browser, so single sign-on works. Build the tool
with `make pwctl` (output `bin/pwctl`).

```sh
export PATCHWRIGHT_URL=https://patchwright.example:8444

# 1. Sign in. The tool prints a code and a web address on stderr.
#    The token goes only to the file descriptor you name (here 3).
TOKEN=$(pwctl login --fd 3 3>&1 >&2)
```

Open the address and sign in if asked. Enter the code the tool shows, check
the tool name on the next screen and choose **Approve**.

![Enter the code from the command-line tool](images/device-approve.png)

The token lasts 15 minutes. `pwctl` keeps a refresh token in your user
configuration directory (`session.json`, readable only by you) so that later
calls get a fresh token without a browser:

```sh
# Run one command with PATCHWRIGHT_URL and PATCHWRIGHT_TOKEN set
pwctl exec -- patchwright-forensics fetch-new -o ./bundles

# Or capture a fresh token for curl
TOKEN=$(pwctl token --fd 3 3>&1 >&2)
curl -H "Authorization: Bearer $TOKEN" "$PATCHWRIGHT_URL/api/v1/servers"
```

`pwctl login` and `pwctl token` never write to stdout or stderr: give
`--fd N` (not on Windows) or `--file PATH`. On Windows use `--file`. Add
`--ca-file ca.pem` for a private certificate authority, or `--insecure` in a
lab, and `--no-store` to keep no refresh token on disk. `pwctl logout` ends
the session and deletes the stored token.

A session ends after 30 days without use (the refresh token slides) and in
any case after 90 days. Using an old refresh token a second time ends the
session, which protects against a copied token.

### My sessions

The **My sessions** link at the bottom of the sidebar lists your command-line
sessions with when each was last used and when it ends. **End** revokes one
at once.

![My sessions](images/my-sessions.png)

### Endpoints

| Endpoint | Use |
|---|---|
| `POST /auth/device/code` | Start a sign-in (no login needed); returns the user code and address |
| `POST /auth/device/token` | Poll for the tokens; answers `authorization_pending`, `slow_down`, `access_denied` or `expired_token` |
| `POST /auth/token/refresh` | Trade a refresh token for a new pair |
| `POST /auth/token/revoke` | End the session of a refresh token |
| `GET /auth/sessions`, `DELETE /auth/sessions/{id}` | My sessions (browser login only) |

Approving a code is possible only from a browser login, never with a token.
Every sign-in, approval, denial and revocation is in the audit log.
