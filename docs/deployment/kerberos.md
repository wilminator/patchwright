# Kerberos for WinRM

Patchwright talks to Windows over WinRM with **NTLM by default**
(decision 11). For domain-joined servers you can switch a credential to
**Kerberos** instead. This page explains how that works from inside a
container, what the container needs, and how to turn it on.

## When to use it

| | NTLM (local accounts) | Kerberos (directory accounts) |
|---|---|---|
| Accounts | local and domain | domain only |
| Setup on the Patchwright side | none | DNS that sees the domain, synced clock (optionally a krb5.conf) |
| Server address | name or IP | DNS name only (an IP has no SPN) |
| Proves the server is genuine | only through the HTTPS certificate | yes, always: only the real computer can read the ticket |
| Works where NTLM is restricted by policy | no | yes |
| Workgroup / non-domain machines | yes | no |

Use Kerberos when your servers are in Active Directory and either your
security baseline restricts NTLM (Microsoft is deprecating it, and many
hardened domains already audit or block it), or you want mutual
authentication on plain-HTTP listeners. Keep NTLM for workgroup machines,
labs and anything you reach by IP address. Both kinds can be used side by
side; each credential picks one.

## How it works

Kerberos never sends the password to the Windows server. Instead:

1. **Get a ticket-granting ticket (TGT).** Patchwright contacts a domain
   controller's Key Distribution Center (KDC, TCP port 88) and proves it
   knows the account's password by encrypting a timestamp with a key
   derived from it ("pre-authentication"). The KDC answers with a TGT.
2. **Get a service ticket.** With the TGT, Patchwright asks the KDC for a
   ticket to the service principal name (SPN) `HTTP/srv01.corp.example.com`.
   The KDC encrypts that ticket with the *computer account's* key, so only
   the real `srv01` can open it.
3. **Present it to WinRM.** The ticket goes in an
   `Authorization: Negotiate …` HTTP header (SPNEGO). WinRM decrypts it,
   learns who you are, and answers with its own token, which proves it
   really is `srv01` (mutual authentication).
4. **Protect the traffic.** Over HTTPS (5986, the default) TLS encrypts
   everything. Over HTTP (5985) Patchwright turns on WinRM *message
   encryption*: every SOAP message is sealed with the session key from
   step 3, just as NTLM sealing does today.

All of this is done in pure Go by
[gokrb5](https://github.com/jcmturner/gokrb5) inside the WinRM library
Patchwright already uses. The container needs **no** MIT Kerberos
packages, no `kinit`, no keytab and no domain join. The TGT is kept in
memory only, for the length of one connection.

## What the container needs

**1. DNS that can see the domain.** Patchwright uses DNS twice: to find a
domain controller (SRV record `_kerberos._tcp.corp.example.com`) and to
resolve the server's name. Docker containers use the host's resolver by
default, so if the Docker host already uses your AD DNS servers there is
nothing to do. Otherwise point the container at them in
`deploy/compose.yaml`:

```yaml
  patchwright:
    dns:
      - 10.0.0.10   # a domain controller / AD-integrated DNS server
      - 10.0.0.11
```

**2. A clock within 5 minutes of the domain controllers.** A container
uses its host's clock, so sync the **Docker host** with NTP (ideally
against your DCs). A skew error says exactly this.

**3. Network access to the KDC**: TCP 88 from the container to the
domain controllers, in addition to 5985/5986 to the servers.

**4. The server's real DNS name.** Set the server's address to its FQDN
(`srv01.corp.example.com`), not an IP. Every domain computer already has
`HOST/srv01.corp.example.com`, and AD maps `HTTP/` onto it, so no `setspn`
is needed. You only need `setspn -S HTTP/<alias> <computer>` when you
reach a server through a CNAME or load-balancer name.

### krb5.conf (optional)

Kerberos clients read a `krb5.conf` to learn where the KDCs are.
Patchwright picks one in this order:

1. `PATCHWRIGHT_KRB5_CONF` (or `krb5_conf:` in the YAML config): the path
   of your own file.
2. `/etc/krb5.conf` inside the container, if you mount one there.
3. Otherwise it **generates one per realm** that finds the KDCs through
   DNS SRV records, the same way Windows does, and prefers TCP (AD
   tickets are often too large for one UDP packet).

Option 3 is enough for most domains. Supply your own file when DNS SRV
lookups are not available from the container, to pin specific domain
controllers, or to restrict encryption types. It is not secret, so a bind
mount or a Compose `configs:` entry is fine:

```yaml
  patchwright:
    environment:
      PATCHWRIGHT_KRB5_CONF: /etc/patchwright/krb5.conf
    volumes:
      - ./krb5.conf:/etc/patchwright/krb5.conf:ro
```

```ini
[libdefaults]
    default_realm = CORP.EXAMPLE.COM
    dns_lookup_kdc = false
    udp_preference_limit = 1

[realms]
    CORP.EXAMPLE.COM = {
        kdc = dc01.corp.example.com
        kdc = dc02.corp.example.com
    }

[domain_realm]
    .corp.example.com = CORP.EXAMPLE.COM
    corp.example.com = CORP.EXAMPLE.COM
```

## Turning it on

1. Create a credential with account type **Directory account** and
   **Windows signs in with** Kerberos. The login name must carry the DNS domain:
   `svc-patchwright@corp.example.com`. A NetBIOS name like
   `CORP\svc-patchwright` is rejected, because the Kerberos realm is the
   DNS domain name and `CORP` does not say what that is.

   ```sh
   pw -X POST $PW/api/v1/credentials -d '{"name": "ad-patch", "account_type": "directory", "windows_auth": "kerberos",
     "username": "svc-patchwright@corp.example.com", "secret": {"password": "..."}}'
   ```

   The password is sealed in the vault exactly like every other secret.
2. Point the server at it and use its FQDN as the address. Nothing else on
   the server record changes: HTTPS stays the default.
3. Run a scan. If it fails, the error includes a plain-English hint for
   the common Kerberos errors (see [Troubleshooting](../maintenance/troubleshooting.md#kerberos)).

A Kerberos failure is reported, **never silently retried with NTLM**:
quietly falling back would defeat the reason for choosing Kerberos. If
you want a fallback, list another transport (for example `ssh`) on the
server. The same credential also works for Windows OpenSSH, which logs in
with the password.

## Why not a keytab or a ticket cache?

A keytab is a file of password-derived keys; it is how Linux services
usually run Kerberos without a password. Patchwright already has an
encrypted vault with key rotation for credentials, so a keytab would be a
second, weaker place for the same secret (anyone who can read the file
can use it). A password in the vault lets gokrb5 get fresh tickets on its
own, with nothing to renew. A keytab or ticket-cache option can be added
later if a site forbids storing the password.

## Kerberos over RPC (SMB)

The same Kerberos credential works for the `rpc` transport. The
flow is the same, with two differences: the service ticket is for
`cifs/<fqdn>` (every domain computer has it through `HOST/`, so no
`setspn`), and it is presented in the SMB session setup instead of an
HTTP header. SMB 3 then signs and encrypts the session with keys derived
from the ticket. DNS, clock and FQDN rules are identical. Kerberos over
RPC is implemented by go-msrpc's own Kerberos client (a gokrb5 fork) and
has not been tested against a KDC; NTLM over RPC is tested against
Samba in CI (`test/smb/run.sh`).

## What has and has not been tested

- **Tested in CI-style runs:** the full client flow against a real MIT
  Kerberos KDC (`test/kerberos/run.sh`): TGT with pre-authentication,
  service ticket for `HTTP/localhost`, SPNEGO header, and a WinRM shell
  command against a fake WinRM endpoint that only accepts requests with a
  ticket it can decrypt. A wrong password produces the expected hint.
  Unit tests cover user-name parsing, SPN choice, the generated
  krb5.conf, HTTP vs HTTPS settings and the API validation.
- **Not tested:** a real Active Directory domain and a real Windows
  WinRM listener, including the HTTP + message-encryption path (that path
  is covered only by the WinRM library's own tests). Please report the
  first real-domain run.
