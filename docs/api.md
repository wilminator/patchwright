# REST API (v1)

Base path: `/api/v1`. JSON in and out. Types are the JSON forms of the
structs in [`internal/model`](../internal/model/model.go).

Auth: a session cookie (`pw_session`, HttpOnly, Secure when TLS, SameSite=Lax)
from login, or for scripts an API key in `Authorization: Bearer pwk_...`
(a key of a [service account](api-access.md), limited to its scopes). State-changing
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
| POST | `/auth/login` [none] | `{"username","password"}`. After 5 failures for one account from one address, or 50 failures from one address across all accounts, in 15 minutes, further logins from there get 429 | `User`, sets cookie |
| POST | `/auth/logout` [any] | | 204 |
| GET | `/auth/me` [any] | | `User` |
| GET | `/auth/providers` [none] | | `{"local": true, "oidc": {"enabled": true, "name": "Okta"}}` |
| POST | `/auth/device/code` [none] | `{"client_name"}` | `{device_code, user_code, verification_uri, interval, expires_in}` |
| POST | `/auth/device/token` [none] | `{"device_code"}` | `{access_token, refresh_token, expires_in}` or error `authorization_pending` / `slow_down` / `access_denied` / `expired_token` |
| GET | `/auth/device/{user_code}` [browser login] | | `{client_name, expires_at}` |
| POST | `/auth/device/approve` [browser login] | `{"user_code","approve"}` | `{client_name, approved}` |
| POST | `/auth/token/refresh` [none] | `{"refresh_token"}` | new token pair |
| POST | `/auth/token/revoke` [none] | `{"refresh_token"}` | 204 |
| GET | `/auth/sessions` [browser login] | | `CliSession[]` |
| DELETE | `/auth/sessions/{id}` [browser login] | | 204 |
| GET | `/auth/oidc/login` [none] | `?return_to=/path` | 302 to IdP |
| GET | `/auth/oidc/callback` [none] | IdP params | 302 to `return_to`, sets cookie |

## Servers
| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/servers` [viewer] | `?q=&os_family=&reboot_required=true&has_updates=true` | `{"items": [Server]}` |
| POST | `/servers` [global admin] | `{"name","address","port","transports","credential_id","winrm_https","winrm_insecure","tags"}` | `Server` 201 |
| GET | `/servers/{id}` [viewer] | | `Server` |
| PATCH | `/servers/{id}` [admin] | any POST fields (group membership is changed via `/groups`). A group-scoped admin may edit name, tags and the host key pin; changing `address`, `port`, `transports`, `credential_id`, `winrm_https` or `winrm_insecure` needs a **global** admin (403 otherwise), because those decide where a stored credential is sent. `host_key_fingerprint`: `""` = reset, a value = accept; prefer the endpoints below | `Server` |
| POST | `/servers/{id}/host-key/accept` [admin] | `{"fingerprint": "SHA256:..." (or a whole ssh-keygen -lf line), "previous": "SHA256:..." (optional; 409 if the pin changed since)}` pins that key, clears a recorded mismatch, audited `server.host_key_accept` | `Server` |
| DELETE | `/servers/{id}/host-key` [admin] | forget the pin; next connection trusts on first use; audited `server.host_key_reset` | `Server` |
| GET | `/servers/{id}/winrm-https` [operator] | `?port=`; runs the WinRM HTTPS check on the server (read only), probes TLS and tries an HTTPS login ([details](clients/winrm-https.md#api)) | WinRM HTTPS result |
| POST | `/servers/{id}/winrm-https/configure` [admin] | `{"thumbprint","create_self_signed","open_firewall","firewall_remote_address","harden_auth","install_renewal_task","remove_renewal_task","what_if","port"}`; audited `server.winrm_https.configure` unless `what_if` | WinRM HTTPS result |
| GET | `/winrm-https/script` [viewer] | | `winrm-https.ps1` |
| GET | `/settings` [viewer] | | `{"error_bundles": {"enabled", "retention_days"}, "plan_defaults": {"max_parallel","max_failures","health_check_timeout_sec","snapshot_mode","snapshot_required","reboot","security_only"}, "reboot_callback": {"enabled"}}`; built-in defaults until saved (the reboot callback is off) |
| PUT | `/settings` [admin] | the same document; audited `settings.update` | the saved document |
| DELETE | `/servers/{id}` [admin] | | 204 |
| GET | `/servers/{id}/packages` [viewer] | `?q=` | `{"items": [Package]}` |
| GET | `/servers/{id}/updates` [viewer] | | `{"items": [Update]}` |
| POST | `/servers/{id}/scan` [operator] | | `Job` 202 |
| POST | `/servers/{id}/install` [operator] | `InstallParams` (optional; empty = install everything; `packages` and `security_only` are exclusive; `until_caught_up` repeats with reboots until nothing is left, `no_reboot` stops it from rebooting; `new_release` moves an Amazon Linux 2023 server to `release_target` and installs everything there; `release` moves it to exactly that releasever instead, as a baseline's `@release` pin does). A server's `release_notice` says what holds it on an older OS release and `release_target` the release it can move to, both `""` when none | `Job` 202 |
| POST | `/servers/{id}/reboot` [operator] | | `Job` 202 |
| GET | `/servers/{id}/reboot-callback` [viewer] | | `{"mode": "default"\|"on"\|"off", "effective", "available"}`; see [reboot-callback.md](reboot-callback.md) |
| PUT | `/servers/{id}/reboot-callback` [admin] | `{"mode": "default"\|"on"\|"off"}`; audited `server.reboot_callback` | the same document |
| POST | `/callbacks/reboot/{token}` [no login: the one-time token is the credential] | `{"boot_time", "reboot_needed"}`, sent by the callback script | 204; 403 for an unknown, used or expired token |
| POST | `/servers/scan` [operator] | `{"server_ids": [..]}` (empty = every server you may scan; any refused id fails the whole request before jobs are created) | `{"items": [Job]}` 202 |

Install and reboot are separate on purpose (update/reboot decoupling).
A mutating job on a server that already has a queued/running mutating job
returns 409 `conflict`.

## Reboot dependencies
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/reboot-dependencies` [viewer] | `?server_id=` (also returns rules that reach the server through its groups) | `{"items": [RebootDependency]}` |
| POST | `/reboot-dependencies` [admin on both servers; global admin if an end is a group] | `RebootDependency`: `before_server_id` **or** `before_group_id`, and `after_server_id` **or** `after_group_id`. A group end means every current member | `RebootDependency` 201; 409 if it creates a cycle (a server on both ends counts) or duplicates a rule |
| DELETE | `/reboot-dependencies` [same] | `RebootDependency` | 204 |

## Jobs
| Method | Path | Query | Response |
|---|---|---|---|
| GET | `/jobs` [viewer] | `?server_id=&status=&limit=50&cursor=` | `{"items": [Job], "next_cursor"}` (no `output`; `progress` included) |
| GET | `/jobs/{id}` [viewer] | | `Job` with `output` |
| POST | `/jobs/{id}/cancel` [operator] | | `Job`; 409 if already finished |

A `Job` has `progress` once its handler reports something:
`{"phase", "current", "total", "item", "percent", "phase_since", "updated_at"}`.
`phase` is `preparing`, `scanning`, `downloading`, `installing`, `verifying`,
`rebooting` or `waiting_for_boot`; `current` of `total` counts updates;
`percent` (0-100, current step) is omitted when the OS reports none. Total
time is `finished_at` (or now) minus `started_at`.

`status` is `queued`, `running`, `succeeded`, `incomplete`, `failed` or
`cancelled`. `incomplete` is an `install` in which some updates went in and some
did not; `error` names the ones that did not, `result` lists both. An
install in which nothing went in is `failed`. A requested update the server
does not need counts as neither.

For group-scoped users `/jobs` is filtered after paging, so a page may hold
fewer than `limit` items; keep following `next_cursor` until it is empty.
Job results: scan -> `{"os","driver","packages","updates","security_updates","reboot_required","reboot_reasons"}`;
install -> `{"install": InstallResult, "after": <scan result>}`;
reboot -> `{"boot_before","boot_after","downtime","after": <scan result>}`.

## Error bundles
A bundle is a zip for one failed or incomplete job ([error-bundles.md](error-bundles.md)).
| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/error-bundles` [operator] | `?since=<RFC 3339>&server_id=&limit=50&cursor=` | `{"items": [{"job_id","kind","status","server_id","server_name","error","finished_at","expires_at","download_url"}], "next_cursor"}`, newest first; only jobs finished within the retention setting; group-scoped operators see their servers' jobs |
| GET | `/error-bundles/{job_id}` [operator on the server] | `?refresh=true` reads the server's logs again first | `application/zip`; 409 for a job that is not failed or incomplete; 410 after the retention period; audited `job.bundle_download` |

## Service accounts and API keys
All need the **service_admin** role and a login: an API key can never reach
them. How to use them: [api-access.md](api-access.md).
| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/service-accounts` [service_admin] | | `{"items": [{"id","name","description","disabled","roles","group_roles","created_at","keys": [{"id","name","last_chars","scopes","created_by","created_at","expires_at","last_used_at"}]}]}` |
| POST | `/service-accounts` [service_admin] | `{"name", "description", "roles": ["viewer"], "group_roles": [{"group_id","role"}]}`; the name is 2-63 characters of `a-z 0-9 . _ -`; 403 for a role you do not hold yourself; `service_admin` cannot be given to an account; 409 if the name is taken; audited `service_account.create` | `ServiceAccount` 201 |
| PATCH | `/service-accounts/{id}` [service_admin] | `description`, `disabled`, `roles`, `group_roles` (same rules; a name cannot change); audited `service_account.update` | `ServiceAccount` |
| DELETE | `/service-accounts/{id}` [service_admin] | its keys go with it; audited `service_account.delete` | 204 |
| POST | `/service-accounts/{id}/keys` [service_admin] | `{"name", "scopes": ["servers:read"], "expiry_days": 90}`; scopes are required, expiry is 1-365 days; audited `api_key.create` | the key with its `key` secret (`pwk_...`), shown only here; 201 |
| DELETE | `/service-accounts/{id}/keys/{key_id}` [service_admin] | audited `api_key.delete` | 204 |
| GET | `/api-scopes` [service_admin] | | `{"items": ["all:read", "all:write", "baselines:read", ...]}` every scope a key can have |

Scopes are `<area>:read` (GET) and `<area>:write` (every method; includes
read), where the area is the first path segment after `/api/v1`; `all:read`
and `all:write` cover every area. Identity and login endpoints (`/auth`,
`/users`, `/role-mappings`, `/service-accounts`, `/tls`) are in no area, so no
key reaches them. A request outside the key's scopes gets 403; an unknown,
expired or revoked key, or a disabled account, gets 401.

## Credentials (secrets are write-only)
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/credentials` [global admin] | | `{"items": [Credential]}` |
| POST | `/credentials` [global admin] | `{"name","kind","username","sudo","secret": Secret}` | `Credential` 201 |
| PATCH | `/credentials/{id}` [global admin] | metadata fields and/or `"secret"` (replaces; required when `kind` changes) | `Credential`; when the credential has rotation and a secret was sent, plus `"rotation"` (the outcome) |
| DELETE | `/credentials/{id}` [global admin] | | 204; 409 if in use |
| GET | `/credential-rotation` [global admin] | | `{"items": [Rotation]}`: settings and state of every credential with rotation; never a password |
| GET, PUT, DELETE | `/credentials/{id}/rotation` [global admin] | PUT: `{"auto_rotate","interval_days","rotate_on_submit","ldap":{"url","ca_cert_pem","start_tls","insecure"},"user_dn","rotate_now"}` | `Rotation`; with `rotate_now`, plus `"result"` |
| POST | `/credentials/{id}/rotation/check` [global admin] | | Outcome (`status`, `message`, `findings`, `next_attempt_at`); changes nothing |
| POST | `/credentials/{id}/rotation/rotate` [global admin] | | Outcome; rotates now |
| GET | `/ssh-ca` [global admin] | | SSH certificate authority: public keys with their state, settings, setup command; never a private key |
| PUT | `/ssh-ca/settings` [global admin] | `{"auto_rotate","rotate_days","overlap_days","cert_minutes","source_address"}` | the same as GET |
| POST | `/ssh-ca/rotate` [global admin] | `{"immediately": false}` | the same as GET |
| GET | `/ssh-ca/trusted-keys`, `/ssh-ca/setup.sh` | public | the keys for `TrustedUserCAKeys`; the guided server script (see [SSH certificates](ssh-certificates.md)) |

Rotation: [credential-rotation.md](credential-rotation.md).

## Users and role mappings
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/users` [admin] | | `{"items": [User]}` |
| POST | `/users` [admin] | `{"username","display_name","email","password","roles"}` (local) | `User` 201 |
| PATCH | `/users/{id}` [admin] | `{"display_name","email","password","roles","disabled"}`. Granting or removing `service_admin` needs a service admin; a password change ends all of that user's sessions and command-line tokens | `User` |
| DELETE | `/users/{id}` [admin] | | 204 |
| GET | `/role-mappings` [admin] | | `{"items": [RoleMapping]}` |
| PUT | `/role-mappings` [admin] | `{"items": [RoleMapping]}` (replace all) | `{"items": [RoleMapping]}` |

OIDC users' roles are recomputed from claims at each login; config-file
mappings and DB mappings are both applied (union).

A credential is `{"name", "account_type", "username", "ssh_auth", "windows_auth",
"sudo", "sudo_password", "ssh_username", "secret"}`. `account_type` is
`directory` (username `user@domain`), `windows_local` or `linux_local` (the bare
account name). `ssh_auth` is `password` (default), `key` or `cert` (a
certificate signed per connection; nothing stored). `windows_auth` is
`kerberos` (default for a directory account, needs a host name) or `ntlm`.
`ssh_username` (directory accounts only) is the SSH login name when it differs.
`Secret` is `{"password","private_key","passphrase","sudo_password"}`: set what
the sign-ins need. On an update only the fields sent are replaced, so a new
password keeps the stored key. It is sealed by the vault on arrival and never
returned; the response adds the read-only `ssh_login`.

## Groups
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/groups` [viewer] | | `{"items": [Group]}` (group-scoped users see only their groups) |
| GET | `/groups/{id}` [viewer] | | `Group`; 404 if not one of yours |
| POST | `/groups` [global admin] | `{"name","description","server_ids","rule", "default_credential_id", "ha_cluster", "redundancy", "settle_seconds", "drain_script_id", "validation_script_id", "resume_script_id"}`. `redundancy` is `N+k`, `Majority` or a plain minimum number online (default `N+1`; percent forms like `66%` also parse); `settle_seconds` defaults to 300 | `Group` 201; 409 on duplicate name; 400 on an unparsable redundancy |
| PATCH | `/groups/{id}` [global admin] | any of the POST fields; `server_ids` replaces membership; `rule` (a search expression, not using `group:`) makes the group dynamic and cannot be combined with `server_ids`, `""` makes it fixed again; a script id or `default_credential_id` set to `null` clears it | `Group` |
| DELETE | `/groups/{id}` [global admin] | | 204 |
| GET / POST / DELETE | `/saved-searches`, `/saved-searches/{id}` [viewer] | POST `{name, query}` (query must parse; duplicate name 409) | `{"items": [{id, name, query, created_by}]}` |

Only global admins change groups: a group admin who could edit membership
could pull any server into their own scope.

## Baselines and holds

See [baselines.md](baselines.md). Reads need viewer; changes need admin.

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/baselines` | | `{"items": [Baseline]}` with `latest_rev` and `assigned` |
| POST | `/baselines` | `{"name","description","os_family","kind":"standard"\|"minimum"\|"deny"\|"tracking","cache_mode":"repo_first"\|"cache_only","entries":[{"name","arch","version"}]}`; a `deny` version is a glob or a range such as `>=1.2,<1.5` | `Baseline` 201 with revision 1; 409 on duplicate name; 400 on an empty list or a pattern in a version. A `tracking` baseline takes no `entries` but `"source_server_ids"` and/or `"source_group_ids"` (expanded now, never added to later) and an optional `"require_approval"`; 400 when the sources have nothing to capture. An entry may carry `"os"` (such as `"ubuntu-24.04"`), limiting it to that release |
| POST | `/baselines/from-deployment` | `{"deployment_id","baseline_id"}` for a new revision, or `{"deployment_id","name","os_family"}` for a new baseline; optional `note` | `Baseline` 201; 409 when the deployment installed nothing |
| GET | `/baselines/alerts`, `/baselines/{id}/alerts` | | `{"items": [{"server_id","baseline","decision"}]}`: decisions that need attention (denied version installed, floor not met, hold lifted, blocked) |
| GET | `/baselines/{id}` | | `Baseline` (`sources` counts a tracking baseline's source servers) |
| GET | `/baselines/{id}/sources` | | `{"items": [server ids]}` of a tracking baseline |
| DELETE | `/baselines/{id}/sources/{server}` [admin] | | 204: stop taking versions from that server; there is no way to add one |
| GET | `/baselines/levels` | | `{"items": [Level]}` for assigned standard and tracking baselines |
| GET | `/baselines/{id}/levels` | | `{"rev","current","ahead","behind","total","servers":[{"server_id","state","pinned","behind","ahead"}]}`: followers compared with the newest approved revision; `state` is `current`, `ahead`, `behind`, `unscanned` or `not_applicable` |
| POST | `/baselines/draft` | `{"mode":"capture"\|"rule"\|"screen"\|"import","server_ids","group_ids","names"}`; `rule` adds `"rule":"latest"\|"security"\|"packages"` and `"packages"`; `screen` adds `"baseline_ids"`; `import` takes `"format":"csv"\|"json"` and `"data"` | `{"kind","entries","os_family","servers","shortfalls","skipped"}`: a proposal only, nothing is saved; 400 when nothing matches |
| PATCH | `/baselines/{id}` | `{"name","description","cache_mode","os_release","native_enforce","auto_publish":{"source_group_id","require_approval"}}`; a null `source_group_id` turns publishing off. A tracking baseline refuses `auto_publish` and takes `"require_approval"` instead | `Baseline` (with `pending_revs`, `source_group_id`, `require_approval`) |
| DELETE | `/baselines/{id}` | | 204 |
| GET | `/baselines/{id}/revisions` | | `{"items": [Revision]}`, newest first |
| POST | `/baselines/{id}/revisions` | `{"entries","note"}` | `Revision` 201 (the next number); 409 for a tracking baseline |
| GET | `/baselines/{id}/revisions/{rev}` | | `Revision` (with `approved`, `approved_by`) |
| POST | `/baselines/{id}/revisions/{rev}/approve` | | `Revision`; 404 when it is not waiting for approval |
| DELETE | `/baselines/{id}/revisions/{rev}` | | 204: discards a revision that is waiting for approval; 404 for an approved one |
| GET | `/baselines/{id}/assignments` | | `{"items": [Assignment]}` |
| PUT | `/baselines/{id}/assignments` | `{"group_id"` or `"server_id","pinned_rev"}`; `pinned_rev` null follows the newest | `Assignment` plus `warnings` (strings; empty when the baseline fits every server it reaches); 404 for a revision that does not exist |
| DELETE | `/baseline-assignments/{id}` | | 204 |
| GET | `/servers/{id}/baselines` | | `{"assignments": [...], "effective": {"baselines","holds","decisions"}}` |
| GET | `/groups/{id}/baselines` | | `{"assignments": [...]}` |
| GET, POST | `/servers/{id}/holds`, `/groups/{id}/holds` | `{"name","version_glob","reason","native"}`; `native` also locks the installed version in the host's package manager | hold list / `Hold` 201 |
| GET | `/servers/{id}/native-locks` | | `{"applied": [lock], "plan": {"set","clear","unsupported"}}`: the locks Patchwright has set and what a sync would change |
| POST | `/servers/{id}/native-locks/sync` [admin] | | 202 `{"queued": [server ids]}`: a `lock` job when the locks differ, none otherwise |
| DELETE | `/holds/{id}` | | 204 |
| POST | `/baselines/{id}/stage` [admin] | `{"server_ids"}` optional | 202 `{"queued":[server ids],"skipped":[...]}`: download-only jobs for the servers that follow the newest revision |
| GET | `/baselines/{id}/staging` | | `{"items":[{"server_id","rev","total","done","failures"}],"latest_rev"}` |
| GET | `/patch-cache` | | `{"enabled","files","bytes","max_bytes","keep_revisions"}` |
| POST | `/patch-cache/gc` [admin] | | `{"files","bytes"}` removed |
| GET | `/deployments/{id}/baselines` | | `{"items": [{"server_id","revisions","decisions"}]}` |

## Windows update source and Microsoft Update Catalog

See [windows-update-source.md](windows-update-source.md). `UpdateSource` is
`"inherit"`, `"device"`, `"microsoft_update"` or `"windows_update"`.

| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/servers/{id}/windows-update` [viewer] | | `{"server_id","source","detected","detected_at","groups":[{"group_id","group_name","source"}],"effective","effective_reason","warning"}` |
| PUT | `/servers/{id}/windows-update` [admin on the server] | `{"source"}` | same as GET |
| GET | `/windows-update/groups` [viewer] | | `{"items": [{"group_id","name","source"}]}` (your groups only, if group-scoped) |
| GET | `/groups/{id}/windows-update` [viewer] | | `{"group_id","name","source"}` |
| PUT | `/groups/{id}/windows-update` [global admin] | `{"source"}` | `{"group_id","name","source"}` |
| GET | `/microsoft-catalog/search` [operator] | `?q=KB5048661&server_id=12` (`server_id` optional: marks each row `applies` true/false for that server's Windows, omitted when unknown; needs viewer on that server) | `{"items": [{"id","title","products","classification","last_updated","version","size","kb"}]}`; 502 `upstream` if the catalog is unreachable |
| GET | `/microsoft-catalog/updates/{update_guid}` [operator] | | `{"id","title","files":[{"url","file_name","sha256","sha1","suggested":{"name","version","install_command","notes"}}]}` |
| POST | `/microsoft-catalog/imports` [global admin] | `{"update_id", "file_url"?, "name"?, "version"?, "install_command"?, "notes"?}` (empty fields take the suggestion; `file_url` is required when the update has several files) | `Import` 202; 409 if the artifact name+version exists |
| GET | `/microsoft-catalog/imports` [viewer] | | `{"items": [Import]}`, newest first |
| GET | `/microsoft-catalog/imports/{id}` [viewer] | | `Import`: `{"id","update_id","title","file_name","status"(queued/downloading/succeeded/failed),"bytes_done","bytes_total","artifact_name","artifact_version","artifact_id","error",...}` |

## Audit
| Method | Path | Query | Response |
|---|---|---|---|
| GET | `/audit` [global admin] | `?limit=100&cursor=&actor=&target=` | `{"items": [AuditEntry], "next_cursor"}` |

## Misc
`GET /healthz` (no auth) → `{"status":"ok","version":"..."}`

## Reports
Read-only reports under `/reports` (package `internal/reports`). Every
report returns `{"items": [...], "next_cursor"}` (plus extra fields noted
below) and accepts:

- `format=csv`: the whole result (no paging, at most 200,000 rows; a cut
  export has header `X-Patchwright-Truncated: true`) as a download
  (`Content-Disposition: attachment; filename="<report>-YYYYMMDD.csv"`),
  header row first. Cells starting with `= + - @` are prefixed with `'` so
  spreadsheets do not run them as formulas.
- `limit` (1-5000, default 100) and `cursor` (opaque; an offset, so it
  works with every sort order).
- `group_id`: only servers in that group (404 if it is not one of yours).
- `since` / `until`: RFC 3339 or `YYYY-MM-DD` (UTC midnight); `since` is
  inclusive, `until` exclusive.

Group-scoped users see only rows for servers in their groups.

| Path | Role | Extra query | Rows |
|---|---|---|---|
| `/reports/software` | viewer | `server_id, q, os_family, kind=package\|app` | installed packages and detected third-party apps per server, with `available_version` |
| `/reports/software/summary` | viewer | `q, os_family, kind` | per name+version: `servers` running it, `versions` = distinct versions of that name |
| `/reports/discovery` | viewer | `server_id, definition_id, q, os_family, managed=none\|managed\|<owner>, risk=cve\|kev` | files found by [discovery](discovery.md), with path, version, SHA-256 and what manages them |
| `/reports/discovery/summary` | viewer | same filters | per program and version: servers, files and files nothing manages |
| `/reports/update-history` | viewer | `server_id, q, change` | `package_history`: `installed`, `upgraded`, `downgraded`, `removed`, `os_changed`, `baseline` |
| `/reports/available-updates` | viewer | `server_id, security_only, severity, q` | pending OS updates and newer apps; adds `"totals"` per server (total, security, critical, important, moderate, low, apps) |
| `/reports/jobs` | viewer | `kind, status, server_id, requested_by` | jobs with `wait_seconds` (queued) and `duration_seconds` (running) |
| `/reports/jobs/summary` | viewer | same as `/reports/jobs` | count, avg and max duration per UTC day, kind, status |
| `/reports/deployments` | viewer | `status, started_by` | runs with per-server outcome counts (done, failed, skipped, in_progress, rebooted, reverted); for group-scoped users only runs touching their servers, counting only those |
| `/reports/user-activity` | global admin | `actor, action, target` (`action=job.*` matches a prefix) | audit log entries |
| `/reports/user-activity/summary` | global admin | same | count, first and last time per actor and action |
| `/reports/compliance` | viewer | `max_scan_age_hours` (24), `max_security` (0), `max_pending` (-1 = any), `allow_reboot_pending` (false), `compliant`, `os_family`, `q` | per server: scan age, pending and security updates, reboot required, `compliant`, `reasons`; adds `"rules"` and `"summary"` (servers, compliant, noncompliant) |
| `/reports/misconfigurations` | viewer | `severity=error\|warning`, `kind`, `group_id`, `q` | one row per configuration problem: `kind` (`baseline_not_applicable`, `baseline_entries_foreign`, `baseline_applies_to_nobody`, `baseline_unscoped`, `baseline_no_revision`, `baseline_pin_unapproved`, `ha_redundancy`, `server_no_credential`), `severity`, the server, group and baseline concerned, `message`, `fix`; adds `"summary"` (errors, warnings). Rows about a baseline alone are visible to global viewers only |

Update history is derived by Patchwright, not read from the package
manager: each successful scan is compared with the previous inventory in
the same transaction. A server's first scan records one `baseline` row
(`new_version` = package count) instead of an `installed` row per package.
A package with several versions side by side (kernels) is compared as a
set, so a new kernel next to the old one is `installed`, not `upgraded`.
`job_id` is the job whose scan saw the change (the running install/reboot
job is preferred over a plain scan).

## Discovery (device import)
Import servers from a CSV file, Active Directory or a cloud / hypervisor
inventory (package `internal/importer`, guide: `docs/importing-servers.md`).
All endpoints require the **global admin** role. Every import is two steps:
a **preview** (stored as an import run, nothing changes) and an **apply** of
the candidate keys the admin picked.

| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/import-sources` | | `{"items": [source...], "kinds": ["ad","aws",...]}`; each source has `last_run` (summary, no items) |
| POST | `/import-sources` | `{name, kind, settings, credential_id?, provider_id?, defaults?, interval_minutes?, auto_add?}` | 201 source |
| GET | `/import-sources/{id}` | | source |
| PATCH | `/import-sources/{id}` | any of the POST fields except `kind`; `credential_id`/`provider_id` may be `null` | source |
| DELETE | `/import-sources/{id}` | | 204; imported servers are kept |
| POST | `/import-sources/{id}/preview` | | run (`mode: "preview"`); 502 `source_error` if AD / the cloud API failed |
| POST | `/import-sources/{id}/apply` | `{run_id?, candidates: [key...], options?}` | run (`mode: "apply"`); without `run_id` the source is enumerated again |
| POST | `/import/csv/preview` | multipart field `file`, or a raw `text/csv` body (max 5 MiB, 10,000 rows) | run; 400 for an unreadable file |
| POST | `/import/csv/apply` | `{run_id, candidates: [key...], options?}` | run |
| GET | `/import/csv/template` | | `text/csv` attachment |
| GET | `/import-runs` | `source_id?, limit?` (1-500, default 50) | `{"items": [run...]}` newest first, without items |
| GET | `/import-runs/{id}` | | run with `items` and `missing` |

- `kind`: `ad` (needs `credential_id`, the bind account) or `aws`, `azure`,
  `vmware`, `nutanix` (need `provider_id`, a snapshot provider of the same
  kind whose endpoint and sealed secret are reused). `settings` per kind are
  in `docs/importing-servers.md`; unknown fields are a 400.
- `interval_minutes`: 0 = manual, else >= 5. Scheduled runs preview; with
  `auto_add` they also apply the `new` candidates with the source `defaults`.
- **options** / `defaults`: `{credential_id?, transports?, group_id?, tags?,
  create_groups?, snapshot_targets?}`. `credential_id` and `transports`
  apply to newly created servers only.
- **run**: `{id, source_id, origin, mode, trigger (manual|schedule), status
  (ok|error), summary, items?, missing?, error, requested_by, started_at,
  finished_at}`. `summary` = `{total, new, update, unchanged, conflict,
  invalid, missing, created, updated, linked, skipped, failed}`.
- **item**: a candidate `{key, origin, source_id, name, address, port,
  os_family, os_name, transports, tags, groups, credential, snapshot_target,
  row, errors}` plus `status` (`new|update|unchanged|conflict|invalid`),
  `server_id`, `matched_by` (`source_id|address|name`), `changes`
  (`[{field, from, to}]`), `reason`, `warnings`, and on apply runs
  `applied` (`created|updated|unchanged|skipped|failed`).
- **missing**: `[{server_id, name, address, origin, source_id}]`: servers
  linked to this source that it no longer reports. They are never deleted.
- A preview can be applied for 24 hours. Conflicts and invalid items are
  skipped (`applied: "skipped"`). Applying the same keys twice is a no-op.
- Audit actions: `import_source.create|update|delete`, `import.apply`
  (summary), and per server `server.create` / `server.update` /
  `group.create` / `snapshot_target.put` with `"via": "import"`.

## gMSA profiles
A group managed service account for the Windows agent that Patchwright
creates and manages through a delegated AD integration account (package
`internal/gmsa`, guide: `docs/gmsa.md`). Writes need the **global admin**
role, reads the global viewer role.

| Method | Path | Body / notes |
|---|---|---|
| GET | `/api/v1/gmsa` | `{"items": [...]}` |
| POST | `/api/v1/gmsa` | `{name, credential_id, ldap: {url, ...}, account_ou, group_ou, group_name?, dns_host_name?, password_interval_days?, encryption_types?, adopt_existing?, allow_domain_controllers?}` → 201 |
| GET / PUT / DELETE | `/api/v1/gmsa/{id}` | GET adds `principal` and `hosts`; PUT of a frozen field on a provisioned profile → 409; DELETE of a provisioned profile → 409 |
| POST | `/api/v1/gmsa/{id}/check` | preflight, stored as `last_check: {ok, checks: [{name, status: ok\|warn\|fail, detail}]}` |
| POST | `/api/v1/gmsa/{id}/provision` | create or adopt the gMSA and hosts group; AD errors → 502 `ad_error` |
| POST | `/api/v1/gmsa/{id}/teardown` | `{"force": false}`; 409 while hosts are recorded unless forced |
| POST | `/api/v1/gmsa/{id}/hosts` | `{"server_id": n}` → `{principal, computer_dn, added}`; DCs → 400 unless `allow_domain_controllers` |
| DELETE | `/api/v1/gmsa/{id}/hosts/{server_id}` | `{"removed": n}` |

`POST /api/v1/servers/{id}/deploy-agent` accepts `"gmsa_id"`: the job adds
the host to the profile's hosts group and installs with that gMSA.
`remove_agent` takes the host out again (`gmsa_groups_left` in the result).
Audit actions: `gmsa.create|update|delete|provision|teardown|add_host|remove_host`.
