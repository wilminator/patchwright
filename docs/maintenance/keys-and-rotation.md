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
| Master key (or KMS key) | all stored credentials and the gateway CA key | until you rotate | none for users, if done as below; two brief restarts with a key file |
| Cookie key | SSO login state (10-minute cookie) | until you rotate | SSO logins in progress fail once; sessions survive |
| DB password | database access | until you rotate | short restart |
| Admin password | bootstrap `admin` account | until you change it | none |
| Gateway CA | trust between agents and gateway | 10 years | not rotatable in place (see below) |
| Gateway server certificate | gateway TLS | 1 year, reissued at every gateway start | none |
| Agent certificates | each agent's identity | 90 days, renewed automatically | none |
| Enrollment tokens | first agent enrollment | single use, 24 h default (max 7 days) | n/a |
| SSH certificate authority | certificates Patchwright signs for Linux sign-in | 90 days, rotated automatically with an overlap | none, if servers refresh their CA keys ([SSH certificates](../ssh-certificates.md)) |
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

### What a rotation costs

- **Nothing is unreadable at any moment**: until `rewrap-secrets` has
  finished, both keys are in the ring.
- **Two short restarts** with the single-container Compose install (steps
  4 and 7). Jobs already running finish; new requests wait a few seconds.
  With several replicas behind a load balancer, restart them one at a time
  and nothing is interrupted.
- **Old backups need the old key.** Keep it with those backups.

## Lab key or enterprise KMS?

The master key can live in one of two places.

| | Key file (Docker secret) | KMS / HSM (`PATCHWRIGHT_KMS`) |
|---|---|---|
| Where the key is | a file on the Docker host, loaded into Patchwright's memory | inside HashiCorp Vault / OpenBao, AWS KMS or Azure Key Vault; it never leaves |
| Who can decrypt stored credentials | anyone with the key file **and** a database copy | only an identity the KMS allows (IAM role, managed identity, AppRole) |
| Audit trail of key use | none | every wrap/unwrap is logged (CloudTrail, Azure Monitor, Vault audit device) |
| Emergency stop | rotate and hope no copy leaked | disable the key: every stored secret is unreadable at once |
| Rotation | `rotate-keys.sh master` (two restarts) | rotate in the KMS, run `rewrap-secrets`; no restart |
| Extra infrastructure | none | a KMS you already run or rent |

The key file is the **lab** option because it keeps the key on the same
host, and usually in the same backups, as the data it protects: a stolen
VM snapshot or host backup contains both. It is still sound cryptography
(AES-256-GCM envelope encryption), and it is the right choice when there
is no KMS around. For production, and for any compliance regime that asks
for keys in an HSM, use a KMS.

### How the KMS mode works

Nothing about the data changes: each secret still has its own data key.
Only the *wrapping* of that data key moves into the KMS:

1. **Seal:** Patchwright makes a random data key, encrypts the secret with
   it locally, and asks the KMS to wrap the data key. It stores the
   ciphertext plus the wrapped data key. The secret itself never goes to
   the KMS.
2. **Open (at job time):** Patchwright sends the wrapped data key to the
   KMS, gets the data key back, and decrypts locally.

A wrapped key records **which KMS key and key version** produced it
(format v3, `transit:transit/patchwright` + `vault:v3:…`, the AWS key ARN,
or the versioned Azure key id), so old data always finds the right key
after a rotation. At start Patchwright does a test wrap and unwrap and
refuses to start if it fails, naming the permission that is missing.

### Settings

Set `PATCHWRIGHT_KMS` to the provider. Non-secret settings may also go in
`config.yaml` under `kms:`; secrets only come from the environment or
secret files.

**HashiCorp Vault or OpenBao (`transit`)** — on-premises, or HCP Vault.

| Variable | Meaning |
|---|---|
| `PATCHWRIGHT_KMS_TRANSIT_ADDR` | `https://vault.example.com:8200` |
| `PATCHWRIGHT_KMS_TRANSIT_MOUNT` | Transit mount, default `transit` |
| `PATCHWRIGHT_KMS_TRANSIT_KEY` | key name, default `patchwright` |
| `PATCHWRIGHT_KMS_TRANSIT_NAMESPACE` | Vault Enterprise / OpenBao namespace, optional |
| `PATCHWRIGHT_KMS_TRANSIT_CACERT` | PEM file to trust for Vault's TLS, optional |
| `PATCHWRIGHT_KMS_TRANSIT_ROLE_ID` + secret `patchwright_kms_transit_secret_id` | AppRole login (recommended; re-login is automatic) |
| secret `patchwright_kms_transit_token` | or a token (make it a periodic token so it does not expire) |
| `PATCHWRIGHT_KMS_TRANSIT_AUTH_MOUNT` | AppRole mount, default `approle` |

Vault setup, once:

```sh
vault secrets enable transit
vault write -f transit/keys/patchwright type=aes256-gcm96
vault policy write patchwright - <<'POL'
path "transit/encrypt/patchwright" { capabilities = ["update"] }
path "transit/decrypt/patchwright" { capabilities = ["update"] }
POL
vault auth enable approle
vault write auth/approle/role/patchwright token_policies=patchwright token_ttl=1h
vault read  auth/approle/role/patchwright/role-id
vault write -f auth/approle/role/patchwright/secret-id   # -> deploy/secrets/patchwright_kms_transit_secret_id
```

**AWS KMS (`awskms`)**

| Variable | Meaning |
|---|---|
| `PATCHWRIGHT_KMS_AWS_KEY_ID` | key ARN, key id or `alias/patchwright` (symmetric key) |
| `PATCHWRIGHT_KMS_AWS_REGION` | optional; taken from an ARN or the AWS environment |
| `PATCHWRIGHT_KMS_AWS_ENDPOINT` | optional VPC endpoint |

Credentials come from the normal AWS chain: an EC2 instance profile, ECS
task role, EKS IRSA / Pod Identity, `AWS_*` variables, or
`AWS_SHARED_CREDENTIALS_FILE` pointing at a Docker secret. The role needs
`kms:Encrypt` and `kms:Decrypt` on the key. Every call carries the
encryption context `app=patchwright, purpose=vault-data-key`; you can
require it in the key policy with a `kms:EncryptionContext:app`
condition, and it shows in CloudTrail.

**Azure Key Vault or Managed HSM (`azurekv`)**

| Variable | Meaning |
|---|---|
| `PATCHWRIGHT_KMS_AZURE_KEY_URL` | `https://<vault>.vault.azure.net/keys/<name>` (or `.managedhsm.azure.net`; sovereign clouds work too) |
| `PATCHWRIGHT_KMS_AZURE_ALGORITHM` | `RSA-OAEP-256` (default, RSA key) or `A256KW` (AES key, Managed HSM only) |
| `PATCHWRIGHT_KMS_AZURE_TENANT_ID`, `_CLIENT_ID` + secret `patchwright_kms_azure_client_secret` | optional service principal; without them managed identity / workload identity / `AZURE_*` variables are used |

Give the identity the built-in role **Key Vault Crypto Service Encryption
User** on the key (get, wrapKey, unwrapKey). Use an RSA key of 3072 bits or
more; a Premium vault or Managed HSM keeps it in an HSM.

### Moving an existing install onto a KMS

1. Back up the database and `deploy/secrets/`.
2. Add the KMS settings and `PATCHWRIGHT_KMS`, **keep**
   `patchwright_master_key` as it is, and restart. New secrets are wrapped
   by the KMS; old ones still open with the key file, which is now
   unwrap-only.
3. `docker compose run --rm patchwright rewrap-secrets` re-wraps every
   stored data key with the KMS.
4. Empty `patchwright_master_key` and restart. From now on the key file
   decrypts nothing new; keep a copy only for backups taken before step 3.

Moving between two KMSs, or from a KMS back to a key file, is the same
with `PATCHWRIGHT_KMS_PREVIOUS=<old provider>` (and that provider's
settings) kept until `rewrap-secrets` has run.

### Rotating a KMS key

- **Vault/OpenBao:** `vault write -f transit/keys/patchwright/rotate`.
  New wraps use the new version immediately. Run `rewrap-secrets` to move
  stored data to it, then you may raise `min_decryption_version` to retire
  old versions.
- **AWS KMS:** turn on automatic rotation (yearly or a custom period). The
  ARN stays the same and AWS keeps old key material for decryption, so
  nothing else is needed. To switch to a different key, point
  `PATCHWRIGHT_KMS_AWS_KEY_ID` (or the alias) at it, restart, and run
  `rewrap-secrets`; keep the old key enabled until that finishes.
- **Azure:** rotate the key (manually or with a rotation policy).
  Patchwright looks up the newest version at start and hourly. Run
  `rewrap-secrets`, then you may disable the old version.

`rewrap-secrets` prints `rewrapped` / `already current` per table and is
safe to run again at any time.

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
   machines, keeping the old one in place until step 3 succeeds.
2. Update the credential: **Administration > Credentials > Replace secret**, or
   `PATCH /api/v1/credentials/{id}` with a new `"secret"`.
3. Scan a few servers to confirm.
4. Remove the old key / password from the machines.

## OIDC client secret

Create a new secret at the IdP (Entra and Okta allow two at once),
write it to the secret file, restart the server role, test a login, then
delete the old secret at the IdP. Put the expiry date in your calendar.
