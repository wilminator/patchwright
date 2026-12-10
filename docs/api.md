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
| POST | `/servers` [admin] | `{"name","address","port","transports","credential_id","winrm_https","winrm_insecure","tags"}` | `Server` 201 |
| GET | `/servers/{id}` [viewer] | | `Server` |
| PATCH | `/servers/{id}` [admin] | any POST fields; `"host_key_fingerprint": ""` resets the pin | `Server` |
| DELETE | `/servers/{id}` [admin] | | 204 |
| GET | `/servers/{id}/packages` [viewer] | `?q=` | `{"items": [Package]}` |
| GET | `/servers/{id}/updates` [viewer] | | `{"items": [Update]}` |
| POST | `/servers/{id}/scan` [operator] | | `Job` 202 |
| POST | `/servers/{id}/install` [operator] | `InstallParams` | `Job` 202 |
| POST | `/servers/{id}/reboot` [operator] | | `Job` 202 |
| POST | `/servers/scan` [operator] | `{"server_ids": [..]}` (empty = all) | `{"items": [Job]}` 202 |

Install and reboot are separate on purpose (update/reboot decoupling).
A mutating job on a server that already has a queued/running mutating job
returns 409 `conflict`.

## Reboot dependencies
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/reboot-dependencies` [viewer] | `?server_id=` | `{"items": [RebootDependency]}` |
| POST | `/reboot-dependencies` [admin] | `RebootDependency` | 201; 409 if it creates a cycle |
| DELETE | `/reboot-dependencies` [admin] | `RebootDependency` | 204 |

## Jobs
| Method | Path | Query | Response |
|---|---|---|---|
| GET | `/jobs` [viewer] | `?server_id=&status=&limit=50&cursor=` | `{"items": [Job], "next_cursor"}` (no `output`) |
| GET | `/jobs/{id}` [viewer] | | `Job` with `output` |
| POST | `/jobs/{id}/cancel` [operator] | | `Job` |

## Credentials (secrets are write-only)
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/credentials` [admin] | | `{"items": [Credential]}` |
| POST | `/credentials` [admin] | `{"name","kind","username","sudo","secret": Secret}` | `Credential` 201 |
| PATCH | `/credentials/{id}` [admin] | metadata fields and/or `"secret"` (replaces) | `Credential` |
| DELETE | `/credentials/{id}` [admin] | | 204; 409 if in use |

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

## Audit
| Method | Path | Query | Response |
|---|---|---|---|
| GET | `/audit` [admin] | `?limit=100&cursor=&actor=&target=` | `{"items": [AuditEntry], "next_cursor"}` |

## Misc
`GET /healthz` (no auth) → `{"status":"ok","version":"..."}`
