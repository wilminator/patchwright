# REST API (v1)

Base path: `/api/v1`. JSON in and out. Types are the JSON forms of the
structs in [`internal/model`](../internal/model/model.go).

Auth: a session cookie (`pw_session`, HttpOnly, Secure when TLS, SameSite=Lax)
from login, or `Authorization: Bearer <api token>` (later). State-changing
requests with a cookie must send header `X-Requested-With: patchwright`
(cheap CSRF protection; browsers can't add it cross-site without CORS).

Errors: HTTP status plus `{"error": {"code": "not_found", "message": "..."}}`.
Codes: `bad_request`, `unauthorized`, `forbidden`, `not_found`, `conflict`, `internal`.

Lists return `{"items": [...]}`; paged lists add `"next_cursor"`.

Minimum role per endpoint is in brackets.

### Global vs group-scoped roles
A role can be global or scoped to server groups (`User.group_roles`).
Server-bound endpoints (servers, packages, updates, scan/install/reboot,
jobs, reboot dependencies) accept a group-scoped role and then check the
specific server: lists only contain servers (and their jobs and edges) in
the caller's groups. Reading a server you cannot see returns 404 (so ids
outside your scope can't be probed); changing one you can see but lack the
role for returns 403. `POST /servers`, credentials, group changes and the
audit log need a **global** role (marked "global").

Request bodies are limited to 1 MiB (413) and unknown fields are rejected
with 400.

## Auth
| Method | Path | Body / query | Response |
|---|---|---|---|
| POST | `/auth/login` [none] | `{"username","password"}` | `User`, sets cookie |
| POST | `/auth/logout` [any] | | 204 |
| GET | `/auth/me` [any] | | `User` |
| GET | `/auth/providers` [none] | | `{"local": true, "oidc": {"enabled": true, "name": "Okta"}}` |
| GET | `/auth/oidc/login` [none] | `?return_to=/path` | 302 to IdP |
| GET | `/auth/oidc/callback` [none] | IdP params | 302 to `return_to`, sets cookie |

## Servers
| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/servers` [viewer] | `?q=&os_family=&reboot_required=true&has_updates=true` | `{"items": [Server]}` |
| POST | `/servers` [global admin] | `{"name","address","port","transports","credential_id","winrm_https","winrm_insecure","tags"}` | `Server` 201 |
| GET | `/servers/{id}` [viewer] | | `Server` |
| PATCH | `/servers/{id}` [admin] | any POST fields; `"host_key_fingerprint": ""` resets the pin (group membership is changed via `/groups`) | `Server` |
| DELETE | `/servers/{id}` [admin] | | 204 |
| GET | `/servers/{id}/packages` [viewer] | `?q=` | `{"items": [Package]}` |
| GET | `/servers/{id}/updates` [viewer] | | `{"items": [Update]}` |
| POST | `/servers/{id}/scan` [operator] | | `Job` 202 |
| POST | `/servers/{id}/install` [operator] | `InstallParams` (optional; empty = install everything; `packages` and `security_only` are exclusive) | `Job` 202 |
| POST | `/servers/{id}/reboot` [operator] | | `Job` 202 |
| POST | `/servers/scan` [operator] | `{"server_ids": [..]}` (empty = every server you may scan; any refused id fails the whole request before jobs are created) | `{"items": [Job]}` 202 |

Install and reboot are separate on purpose (update/reboot decoupling).
A mutating job on a server that already has a queued/running mutating job
returns 409 `conflict`.

## Reboot dependencies
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/reboot-dependencies` [viewer] | `?server_id=` | `{"items": [RebootDependency]}` |
| POST | `/reboot-dependencies` [admin on both servers] | `RebootDependency` | `RebootDependency` 201; 409 if it creates a cycle |
| DELETE | `/reboot-dependencies` [admin on both servers] | `RebootDependency` | 204 |

## Jobs
| Method | Path | Query | Response |
|---|---|---|---|
| GET | `/jobs` [viewer] | `?server_id=&status=&limit=50&cursor=` | `{"items": [Job], "next_cursor"}` (no `output`) |
| GET | `/jobs/{id}` [viewer] | | `Job` with `output` |
| POST | `/jobs/{id}/cancel` [operator] | | `Job`; 409 if already finished |

For group-scoped users `/jobs` is filtered after paging, so a page may hold
fewer than `limit` items; keep following `next_cursor` until it is empty.
Job results: scan -> `{"os","driver","packages","updates","security_updates","reboot_required","reboot_reasons"}`;
install -> `{"install": InstallResult, "after": <scan result>}`;
reboot -> `{"boot_before","boot_after","downtime","after": <scan result>}`.

## Credentials (secrets are write-only)
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/credentials` [global admin] | | `{"items": [Credential]}` |
| POST | `/credentials` [global admin] | `{"name","kind","username","sudo","secret": Secret}` | `Credential` 201 |
| PATCH | `/credentials/{id}` [global admin] | metadata fields and/or `"secret"` (replaces; required when `kind` changes) | `Credential` |
| DELETE | `/credentials/{id}` [global admin] | | 204; 409 if in use |

## Users and role mappings
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/users` [admin] | | `{"items": [User]}` |
| POST | `/users` [admin] | `{"username","display_name","email","password","roles"}` (local) | `User` 201 |
| PATCH | `/users/{id}` [admin] | `{"display_name","email","password","roles","disabled"}` | `User` |
| DELETE | `/users/{id}` [admin] | | 204 |
| GET | `/role-mappings` [admin] | | `{"items": [RoleMapping]}` |
| PUT | `/role-mappings` [admin] | `{"items": [RoleMapping]}` (replace all) | `{"items": [RoleMapping]}` |

OIDC users' roles are recomputed from claims at each login; config-file
mappings and DB mappings are both applied (union).

`Secret` is `{"password"}` for `ssh_password` / `winrm_password` and
`{"private_key","passphrase"}` for `ssh_key`. It is sealed by the vault on
arrival and never returned.

## Groups
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/groups` [viewer] | | `{"items": [Group]}` (group-scoped users see only their groups) |
| GET | `/groups/{id}` [viewer] | | `Group`; 404 if not one of yours |
| POST | `/groups` [global admin] | `{"name","description","server_ids"}` | `Group` 201; 409 on duplicate name |
| PATCH | `/groups/{id}` [global admin] | any of the POST fields; `server_ids` replaces membership | `Group` |
| DELETE | `/groups/{id}` [global admin] | | 204 |

Only global admins change groups: a group admin who could edit membership
could pull any server into their own scope.

## Audit
| Method | Path | Query | Response |
|---|---|---|---|
| GET | `/audit` [global admin] | `?limit=100&cursor=&actor=&target=` | `{"items": [AuditEntry], "next_cursor"}` |

## Misc
`GET /healthz` (no auth) → `{"status":"ok","version":"..."}`
