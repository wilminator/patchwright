# Automatic certificate renewal (ACME and CA tools)

Many CAs now require their own tool to fetch and deploy certificates
(certbot, win-acme, a vendor agent, a pipeline job). Patchwright does not
need to know about any of them: the tool, running **outside** the Docker
stack, hands the new certificate to Patchwright, which starts serving it on
the next connection. **No container restart, no downtime.**

There are two ways to hand it over. Use whichever fits the tool:

| | How | Use it when |
|---|---|---|
| **Deploy endpoint** (recommended) | the tool runs `scripts/deploy-cert.sh` or `.ps1`, which calls `POST /api/v1/tls/certificate` over HTTPS with a deploy token | the tool can run a command after it gets a certificate; works from any machine that can reach Patchwright |
| **Files** | the tool writes a PEM pair into a folder that is mounted into the container; Patchwright reloads when the files change | the tool can only write files on the Docker host |

Either way a certificate from your CA counts as "your own certificate":
machines are expected to trust the CA, and the agent install scripts do not
pin it. The agent gateway (port 8443) has its own private CA and is **not**
part of this: agent certificates renew by themselves (see
[Keys and rotation](../maintenance/keys-and-rotation.md#gateway-ca-and-agent-certificates)).

## Deploy endpoint

### One-time setup

1. Create the deploy token (32 or more random characters) as a Docker
   secret, and add the override file to the stack:

   ```sh
   docker run --rm ghcr.io/wilminator/patchwright:latest gen-key > deploy/secrets/patchwright_cert_deploy_token
   chmod 644 deploy/secrets/patchwright_cert_deploy_token
   docker compose -f deploy/compose.yaml -f deploy/compose.certdeploy.yaml up -d
   ```

   Without that secret the endpoint is off (it answers 404).
2. Copy the token to the machine that runs the CA tool and keep it as
   private as a password (`chmod 600`).

### Installing a certificate

```sh
scripts/deploy-cert.sh --url https://patchwright.example.com:8444 \
  --cert fullchain.pem --key privkey.pem --token-file /etc/patchwright/deploy-token
```

```powershell
.\scripts\deploy-cert.ps1 -Url https://patchwright.example.com:8444 `
  -CertFile C:\certs\fullchain.pem -KeyFile C:\certs\key.pem -TokenFile C:\certs\deploy-token.txt
```

Add `--cacert ca.pem` (or `-k`/`--insecure`, `-Insecure` in PowerShell) for
the very first installation, while Patchwright still serves its generated
self-signed certificate. The scripts need `curl` and `jq` on Linux and
nothing extra on Windows.

Patchwright checks that the certificate and key belong together, that the
certificate is valid now, and that it covers the host in
`PATCHWRIGHT_PUBLIC_URL` before it switches; otherwise the call fails with
`422` and the old certificate keeps serving. The installed pair is stored on
the data volume, so it survives restarts, and takes precedence over the
generated one. Each install is recorded in the audit log.

`GET /api/v1/tls/certificate` with the same token shows what is being
served (subject, names, expiry, and whether it is `installed`, from `files`
or `self-signed`).

If you set `PATCHWRIGHT_TLS_CERT_FILE`, the certificate comes from those
files and the endpoint answers `409`.

### certbot (Linux)

Run it as a deploy hook, `/etc/letsencrypt/renewal-hooks/deploy/patchwright.sh`
(mode 0755); certbot sets `RENEWED_LINEAGE`, which the script uses by default:

```sh
#!/bin/sh
exec /opt/patchwright/scripts/deploy-cert.sh --url https://patchwright.example.com:8444 \
  --token-file /etc/patchwright/deploy-token
```

### win-acme (Windows)

Use the script installation step; win-acme can pass the certificate files:

```powershell
wacs.exe --target manual --host patchwright.example.com --store pemfiles --pemfilespath C:\certs `
  --installation script --script "C:\patchwright\scripts\deploy-cert.ps1" `
  --scriptparameters "-Url https://patchwright.example.com:8444 -CertFile C:\certs\patchwright.example.com-chain.pem -KeyFile C:\certs\patchwright.example.com-key.pem -TokenFile C:\certs\deploy-token.txt"
```

### Any other tool

Call the endpoint yourself: `POST /api/v1/tls/certificate` with
`Authorization: Bearer <token>` and the JSON body
`{"certificate_pem": "...", "private_key_pem": "..."}` (certificate first,
then intermediates).

## Files

Patchwright checks the files named by `PATCHWRIGHT_TLS_CERT_FILE` and
`PATCHWRIGHT_TLS_KEY_FILE` on every new connection and switches as soon as
they change. If the new pair cannot be read or does not match (renewal
replaced the certificate a moment before the key), it keeps serving the
previous one and tries again on the next connection. Mount the **folder**
that holds the files, not the individual files: tools replace a file by
renaming a new one over it, and a single-file bind mount keeps pointing at
the old file.

### certbot with files

certbot's private keys are readable by root only, and the container runs
as uid 65532, so copy the pair on every renewal with a deploy hook.
Obtain the first certificate with whatever challenge suits your network,
for example `certbot certonly --standalone -d patchwright.example.com`, or
a DNS plug-in when Patchwright is not reachable from the internet. Then
create `/etc/letsencrypt/renewal-hooks/deploy/patchwright.sh` (mode 0755):

```sh
#!/bin/sh
set -e
dst=/opt/patchwright/tls                       # mounted into the container
install -d -m 0750 -g 65532 "$dst"
install -m 0640 -g 65532 "$RENEWED_LINEAGE/privkey.pem"   "$dst/tls.key.new"
install -m 0644          "$RENEWED_LINEAGE/fullchain.pem" "$dst/tls.crt.new"
mv "$dst/tls.key.new" "$dst/tls.key"            # key first, then certificate
mv "$dst/tls.crt.new" "$dst/tls.crt"
```

Run it once by hand with `RENEWED_LINEAGE=/etc/letsencrypt/live/patchwright.example.com`,
then mount the folder and point Patchwright at it (in `deploy/compose.yaml`
add the volume and the two variables to the `patchwright` service):

```yaml
    environment:
      PATCHWRIGHT_TLS_CERT_FILE: /etc/patchwright/tls/tls.crt
      PATCHWRIGHT_TLS_KEY_FILE: /etc/patchwright/tls/tls.key
    volumes:
      - /opt/patchwright/tls:/etc/patchwright/tls:ro
```

certbot's timer renews the certificate and runs the hook; Patchwright
follows without a restart.

### win-acme with files

1. Request the certificate with the **PEM encoded files** store option and
   a folder inside the repository, for example
   `C:\patchwright\deploy\secrets\tls`:

   ```powershell
   wacs.exe --target manual --host patchwright.example.com `
     --store pemfiles --pemfilespath C:\patchwright\deploy\secrets\tls `
     --installation none --accepttos --emailaddress ops@example.com
   ```

   win-acme writes `patchwright.example.com-crt.pem`,
   `-chain.pem`, `-key.pem` and `-chain-only.pem` and rewrites them on
   every renewal. Patchwright wants the certificate **with its chain**, so
   use the `-chain.pem` file. If the validation needs port 80 or a DNS
   plug-in is easier, pick the matching `--validation` option.
2. Mount the folder (`./secrets/tls:/etc/patchwright/tls:ro`) and set
   `PATCHWRIGHT_TLS_CERT_FILE=/etc/patchwright/tls/patchwright.example.com-chain.pem`
   and `PATCHWRIGHT_TLS_KEY_FILE=/etc/patchwright/tls/patchwright.example.com-key.pem`.

win-acme's scheduled task renews it and Patchwright follows.

### Other clients with files

Anything that leaves a PEM certificate chain and key in a folder works the
same way. Internal CAs that speak ACME (step-ca, Smallstep, Vault PKI,
Active Directory Certificate Services with an ACME front end) use the same
files.

## Checking the result

```sh
echo | openssl s_client -connect patchwright.example.com:8444 -servername patchwright.example.com 2>/dev/null \
  | openssl x509 -noout -subject -enddate
```

Run it after a renewal: the end date moves forward and no container
restart was needed.

The agent gateway (port 8443) has its own private CA and is **not** part of
this: agent certificates renew by themselves (see
[Keys and rotation](../maintenance/keys-and-rotation.md#gateway-ca-and-agent-certificates)).
