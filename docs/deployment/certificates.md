# Automatic certificate renewal (ACME)

Patchwright's web UI serves HTTPS with the certificate in
`PATCHWRIGHT_TLS_CERT_FILE` / `PATCHWRIGHT_TLS_KEY_FILE`. It checks those
files on every new connection and switches to the new pair as soon as they
change, with **no restart**. If the new pair cannot be read or does not match
(for example, renewal replaced the certificate a moment before the key),
Patchwright keeps serving the previous one and tries again on the next
connection.

That makes any ACME client work: let it write the files, and Patchwright
picks them up. Certificates from a public or internal ACME CA count as
"your own certificate": machines are expected to trust the CA, and the
agent install scripts do not pin them.

Mount the **directory** that holds the files, not the individual files. A
client usually replaces a file by renaming a new one over it, and a
single-file bind mount keeps pointing at the old file.

## certbot (Linux)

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

## win-acme (Windows, Docker Desktop)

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

## Other ACME clients (Caddy, acme.sh, lego, Traefik, your PKI)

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
