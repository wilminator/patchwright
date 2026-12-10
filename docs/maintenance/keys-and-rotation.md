# Keys, secrets and rotation

This page lists every key and password Patchwright depends on, what each
protects, and how to replace it. `scripts/rotate-keys.sh` automates the
common rotations:

```sh
./scripts/rotate-keys.sh master          --dry-run   # show the steps first
./scripts/rotate-keys.sh master
./scripts/rotate-keys.sh cookie
./scripts/rotate-keys.sh db-password
./scripts/rotate-keys.sh admin-password
```

Always run with `--dry-run` first, and take a backup
([Backup and restore](backup-restore.md)) before rotating the master key
or the database password.

**When to rotate:** on a schedule your policy sets (yearly is common),
immediately when a key file or backup may have leaked, and when someone
who had access to `deploy/secrets/` leaves.

## Overview

| Secret | Protects | Lifetime | Effect of rotating |
|---|---|---|---|
| Master key | all stored credentials and the gateway CA key | until you rotate | none for users, if done as below |
| Cookie key | SSO login state (10-minute cookie) | until you rotate | SSO logins in progress fail once; sessions survive |
| DB password | database access | until you rotate | short restart |
| Admin password | bootstrap `admin` account | until you change it | none |
| Gateway CA | trust between agents and gateway | 10 years | not rotatable in place (see below) |
| Gateway server certificate | gateway TLS | 1 year, reissued at every gateway start | none |
| Agent certificates | each agent's identity | 90 days, renewed automatically | none |
| Enrollment tokens | first agent enrollment | single use, 24 h default (max 7 days) | n/a |
| Managed-server credentials | SSH keys, Windows passwords | your policy | update in Patchwright first |

## Master key (key ring and rewrap)

### How it works

Patchwright uses *envelope encryption*. Each secret is encrypted with its
own random data key (AES-256-GCM); the data key is then encrypted
("wrapped") with the master key and stored next to the ciphertext. The
master key itself is never written to the database.

This is what makes rotation cheap: changing the master key only means
re-wrapping the small data keys, not re-encrypting every secret. During
the change Patchwright holds a **key ring** of two keys:

- `patchwright_master_key`: the **current** key. Used to wrap anything new
  and to unwrap.
- `patchwright_master_key_previous`: the **previous** key. Used **only to
  unwrap** data keys not yet re-wrapped. Empty outside a rotation.

### Steps (what `rotate-keys.sh master` does)

1. Back up the database and **both** keys.
2. Move the current key into `patchwright_master_key_previous`.
3. Generate a new current key:
   `docker compose run --rm patchwright gen-key > deploy/secrets/patchwright_master_key`
4. Restart **all** Patchwright roles so every process has the new ring.
   (A process with only the old key could not read secrets wrapped with
   the new one.)
5. Re-wrap every data key with the new key:
   `docker compose run --rm patchwright rewrap-secrets`
6. Check: scan a few servers (credentials decrypt), check an agent is
   connected (gateway CA unsealed).
7. Empty `patchwright_master_key_previous`
   (`: > deploy/secrets/patchwright_master_key_previous`) and restart.
   Until you do, the old key still decrypts everything.
8. Store the new key offline, and destroy the old copy once no backup you
   might restore still needs it. **A backup taken before the rotation
   needs the old key.**

If `rewrap-secrets` is interrupted, run it again before emptying the
previous key.

## Cookie key

The cookie key encrypts the short-lived cookie that carries SSO state
(state, nonce, PKCE verifier) between "Log in with SSO" and the IdP's
redirect back. User sessions are stored in Postgres and are **not**
affected.

1. `docker compose run --rm patchwright gen-key > deploy/secrets/patchwright_cookie_key`
2. Restart all server-role replicas at the same time (they must agree).

Anyone in the middle of an SSO login at that moment has to click the
button again.

## Database password

The Postgres image applies `POSTGRES_PASSWORD` only when it creates a
new, empty database; changing the secret file later does not change the
real password. So rotation is two changes that must happen together:

1. Generate a password, then change it in Postgres:
   ```sh
   docker compose exec postgres psql -U patchwright -c "ALTER ROLE patchwright PASSWORD '<new>'"
   ```
2. Write the same value to `deploy/secrets/patchwright_db_password`.
3. Restart the Patchwright roles. Existing connections stay open until
   then; new ones use the new password.

With an external database, change the password with your provider's tools
in step 1.

## Admin password

`patchwright_admin_password` is read **only** when the database has no
users, to create the first `admin`. After that, change passwords in the UI
(**Users**) or, if you are locked out:

```sh
docker compose run --rm patchwright reset-admin-password --username admin
```

`rotate-keys.sh admin-password` generates a new password and applies it
this way; `--dry-run` shows where it records the new value. Every
password change is in the audit log.

## Gateway CA and agent certificates

### The gateway CA

On first start the gateway creates a CA (10-year validity) and stores it
in the `gateway_ca` table, its private key sealed with the master key.
Every gateway replica and restart uses the same CA. Agents pin its
**fingerprint** (`--ca-fingerprint SHA256:...`) at install, which is how
an agent knows it is talking to *your* gateway and not an impostor.

The CA is not rotated automatically, and there is no in-place rotation:
a new CA has a new fingerprint, so every agent would need to be
re-enrolled. If the CA key may have been exposed (master key and database
both leaked), treat it as a full re-enrollment: revoke all agents and
redeploy them.

### The gateway's server certificate

Issued from the CA for the host in `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR` each
time the gateway starts, valid one year. Any restart (including upgrades)
renews it. If a gateway runs for a year without restarting, restart it.

### Agent certificates

- Issued at enrollment, valid **90 days**.
- The agent checks every 12 hours and renews automatically when fewer
  than **30 days** remain, by contacting the gateway on 8443. Nothing to do.
- Revoked agents cannot renew.
- An agent that was offline long enough for its certificate to **expire**
  cannot renew; reinstall it with a new enrollment token
  (`patchwright-agent install --force ...` or **Deploy agent**).

Agent logs say `certificate renewed` or `certificate renewal failed`.

### Enrollment tokens

One-time tokens from `POST /api/v1/agents/enrollment-tokens`
(default life `24h`, maximum `168h`). Only a hash is stored and the token
is shown once. Tokens made by **Deploy agent** live 30 minutes. A token
that leaked but is unused can simply be left to expire; prefer short TTLs
and server-bound tokens (`server_id`).

## Credentials of managed servers

When you rotate an SSH key or a Windows password used by Patchwright:

1. Add the new key to `authorized_keys` (or set the new password) on the
   machines, keeping the old one for now.
2. Update the credential: **Settings > Credentials > Replace secret**, or
   `PATCH /api/v1/credentials/{id}` with a new `"secret"`.
3. Scan a few servers to confirm.
4. Remove the old key / password from the machines.

## OIDC client secret

Create a new secret at the IdP (Entra and Okta allow two at once),
write it to the secret file, restart the server role, test a login, then
delete the old secret at the IdP. Put the expiry date in your calendar.
