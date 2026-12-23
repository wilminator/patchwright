# SSH certificates: signing in to Linux without a stored password

Patchwright can sign in to Linux servers with a **short-lived SSH
certificate** instead of a password or a long-lived key. Patchwright runs its
own certificate authority (CA). Each server trusts the CA once; after that,
every connection uses a key pair and certificate that Patchwright makes
for that connection and that expire after a few minutes. There is no password
to store, rotate or type into `sudo`, and nothing to copy into a user's
`authorized_keys`.

This is what lets an account use `sudo` **without a password** safely: the
account has no password at all and can only be reached with a certificate
only Patchwright can sign.

The CA's private key is encrypted by the vault like every other secret and
**can never be displayed**. Patchwright rotates the CA on a schedule without
anyone touching the servers.

![The SSH certificates page](images/ssh-certificates.png)

## Set up

You do this once per server, plus one credential in Patchwright.

1. Open **Administration > SSH certificates**. The page shows a one-line
   command under **Set up a server** (**Copy command**).
2. Run it on a Linux server as root (or through `sudo`). The guided script
   asks for what it needs:

   - where Patchwright is (filled in for you),
   - whether the account Patchwright signs in as may use `sudo` without a
     password, and which account or group that is,
   - whether the server should fetch the CA keys every hour.

   While Patchwright still has a self-signed certificate, the script shows
   Patchwright's TLS key and asks you to confirm it; compare it with the one
   you know before you answer yes.
3. In **Administration > Credentials** press **Add credential**, choose the
   account type, enter the account name (see
   [Account names](#account-names)) and set **SSH signs in with** to
   **Patchwright certificate**. There is no key to enter; the credential may
   also store a password for Windows sign-in or sudo.

   ![Adding an SSH certificate credential](images/credential-add-cert.png)

4. Give the credential to the server (or to a group as its shared
   credential), with the **ssh** transport. The next job signs in with a
   certificate. The job log says so, and the **Audit log** shows the
   certificate's serial number, principals and the CA key that signed it
   (`credential.use`).

The script changes these files on the server, and nothing else:

| File | Purpose |
|---|---|
| `/etc/ssh/patchwright_ca.pub` | The CA public keys sshd trusts |
| `/etc/ssh/sshd_config.d/50-patchwright-ca.conf` | `TrustedUserCAKeys` (on a system without `sshd_config.d`, a marked block at the top of `sshd_config`) |
| `/etc/sudoers.d/patchwright` | Only if you allowed passwordless `sudo` |
| `/usr/local/sbin/patchwright-ssh-ca`, a systemd timer or `/etc/cron.d/patchwright-ssh-ca` | Only if you chose the hourly refresh |
| `/etc/patchwright-ssh-ca.conf` | Where the keys come from (no secret) |

It checks sshd's configuration (`sshd -t`) and the sudo rule (`visudo -c`)
before it keeps a change, undoes a change they reject, and does nothing
when run a second time. `sh setup-ssh-ca.sh --check` shows what is set up and
`--remove` takes everything out again; password and key sign-in are never
touched. `--help` lists every option.

sshd accepts one `TrustedUserCAKeys` file. If the server already trusts
another CA, the script stops and tells you to run it again with
`--ca-file <that file>` so Patchwright's keys are added to it.

## Bootstrap access to many servers from Patchwright

If you would rather not run anything on each server, use **Bootstrap access
to servers** on the same page. It sets up Patchwright's own ongoing access on
Linux **and** Windows servers in one pass:

| OS | What Patchwright does |
|---|---|
| Linux | The server trusts the CA; optionally a passwordless sudo rule for the account or group you name; optionally the hourly CA refresh. This is the script above, run for you |
| Windows | OpenSSH Server is installed and started, the firewall is opened and OpenSSH trusts the CA (the [Remote access](clients/windows-remote-access.md) tool); optionally WinRM too |

Choose the servers (their operating system must be known: scan new servers
first), then who signs in for the setup:

- **Each server's stored credential** (the default): for Linux the
  credential's password also answers `sudo`; for Windows it must be an
  administrator's password. The self-rotating account works.
- **A one-time login**: a sudo-capable account on Linux or an administrator
  on Windows. It is used for this run only and is never stored, logged or
  written to the audit log (only its name is).

If you pick a **certificate credential**, Patchwright then signs in to every
server with a certificate (and on Linux checks that sudo works) to prove the
setup, and, with **Switch each server that passes the check**, points the
server at that credential over SSH. A server that fails the check is left as
it was. The switch **replaces the server's credential and transports** with
the certificate credential over SSH, so only switch Windows servers whose
jobs should run over SSH. Up to 50 servers are handled at a time and each
result lists what went wrong, if anything. `server.bootstrap` in the audit
log records who ran it and on which servers.

## Account names

sshd compares the certificate's **principals** with the account name the
operating system reports. For an account from Active Directory through
winbind that name is `svc-patch`, `CORP\svc-patch` or `svc-patch@corp.example.com`
depending on winbind's settings (`winbind use default domain`,
`winbind separator`). Patchwright puts **every spelling that applies** to
the name you entered in the certificate, so any of those settings works.
Enter the account the way you would type it to sign in. If a sign-in is
refused with *Permission denied*, check on the server which name
`getent passwd svc-patch` returns, and that it is one of
`svc-patch`, `CORP\svc-patch` or `svc-patch@corp.example.com`.

If sshd uses `AuthorizedPrincipalsFile`, list the account in that file; the
script warns when it finds one.

## Passwordless sudo

With **Use sudo** on the credential, Patchwright runs each privileged step
as `sudo -n sh -c '<script>'`. The rule the script writes allows exactly
that, for the account or group you named, and nothing else:

```
Defaults:svc-patch !requiretty
svc-patch ALL=(root) NOPASSWD: /usr/bin/sh -c *, /bin/sh -c *
```

Understand what that means: **the account can run a root shell without a
password**, because Patchwright's steps are scripts (package manager calls
with their checks around them) rather than one fixed command. The account
protects that in three ways: it has no password, so it can be used only with
a certificate; certificates last minutes and only Patchwright's CA signs
them; and the rule works without a terminal, so it is no use from an
interactive login. You can narrow the rest with the
[source address setting](#settings). Other `sudo` commands
(such as `sudo cat /etc/shadow`) are refused.

## Sudo with a password

Passwordless sudo is optional. On a credential, switch on **Sudo asks for a
password: answer it with the stored one**. Privileged commands then run as
`sudo -S` and the credential's password answers sudo's prompt, so no
`NOPASSWD` rule is needed. The password is sent on standard input, never on
a command line, so sudo's log and the process list do not show it. The
stored password answers it (the login password, which password rotation keeps
current). A key or *Patchwright certificate* login that stores no password
takes a separate **Sudo password**, which **Replace secret** changes.
A wrong password fails the job at once (sudo reports "incorrect password").

## One credential for Kerberos, SSH and rotation

A **directory account** credential holds one password, used for Kerberos or
NTLM on Windows, for sudo and for rotation, and chooses separately how SSH
signs in: with the password, a key, or a Patchwright certificate. If the Linux
hosts expect another spelling of the name (`CORP\svc-patch` rather than
`svc-patch@corp.example.com`), fill in **SSH login name** on the credential:
SSH, and certificates, use it, while Kerberos and WinRM keep the login name.

## Rotating the CA

Patchwright rotates the CA in stages, so that no server loses access:

| Step | What happens |
|---|---|
| 1. New key published | A new CA key appears as **Next (published, not signing yet)**. Servers fetch it with their hourly refresh. |
| 2. Overlap | For the **overlap** (7 days by default) the old key keeps signing. |
| 3. New key signs | The new key becomes **Signing**. The old key becomes **Previous** and stays published. |
| 4. Old key retired | After another overlap the old key is **Retired**: it is no longer published, and its private key is deleted. |

Rotation starts by itself every 90 days (**Rotate every**), or when you
press **Rotate CA**. A server that fetches keys every hour has the new key
days before it is used. A server without the refresh must run the script
again (or your configuration management must) within the overlap, or
certificate sign-in stops working on it.

If the CA key may have leaked, press **Rotate now (leak)**. The new key signs
at once and every older key is retired at once; servers that have not
fetched the new key refuse Patchwright until they do (run the script on them,
or wait for the hourly refresh).

### Settings

| Setting | Default | Meaning |
|---|---|---|
| Rotate the CA automatically | on | Start a rotation when the signing key is older than **Rotate every** |
| Rotate every (days) | 90 | |
| Overlap (days) | 7 | How long a key is published before it signs and after it stops |
| Certificate lifetime (minutes) | 10 | Each certificate is valid this long (plus 3 minutes of allowance for a server whose clock runs behind) |
| Only accept certificates from these addresses | empty | Addresses or CIDR ranges, comma separated. Written into every certificate as sshd's `source-address` option, so a stolen certificate is useless from anywhere else. Set it to Patchwright's own address |

## Salt, Ansible and unattended installs

The script runs without questions when you give it the answers, so any
configuration management can run it. The server needs `curl` and reaches
Patchwright's web address:

```sh
sh setup-ssh-ca.sh --yes --user 'CORP\svc-patch' --sudo-nopasswd --refresh
```

For Salt, run that command with `cmd.script` or `cmd.run`; it is safe to run
on every highstate because it changes nothing when everything is current.
Use `--key-file` to supply the CA keys from a file you distribute yourself,
and `--tls-pin sha256//...` or `--cacert` while Patchwright's certificate is
not one the server trusts. Without `--refresh` you must run it again after
each rotation, during the overlap.

The trusted keys are public: `GET /api/v1/ssh-ca/trusted-keys` returns them
without a login, one key per line, which is the format `TrustedUserCAKeys`
expects.

## Audit and alerts

- **Audit log**: `sshca.create`, `sshca.rotate.start`, `sshca.activate`,
  `sshca.retire` and `sshca.configure`, with who and which key (fingerprints
  only), and `credential.use` for every certificate signed, with the job,
  server, serial number, principals, expiry and signing key.
- **Insight > Reports > Misconfigurations** lists a signing key that is
  past its rotation schedule (automatic rotation is off or failing) and a new
  key that should have started signing more than a day ago (no worker is
  running).

## Troubleshooting

| Symptom | Cause |
|---|---|
| *Permission denied (publickey)* | The server does not trust the CA yet (run the script), the account name is not one of the certificate's principals (see [Account names](#account-names)), the server's clock is more than a few minutes off, or the **source address** setting does not include Patchwright |
| *Permission denied* only after a rotation | The server fetched no new keys during the overlap. Run the script on it |
| *sudo: a password is required* | The sudo rule is missing or names another account or group. Run the script with `--sudo-nopasswd` |
| *no certificate was issued* | The job could not use the CA; see the job log and the Audit log |

On the server, `journalctl -u ssh` (or `/var/log/auth.log`,
`/var/log/secure`) shows why sshd refused a certificate; its `ID` field names
the Patchwright credential and certificate serial number.

## API

| Method | Path | |
|---|---|---|
| GET | `/ssh-ca` [global admin] | Keys (public side only), settings, setup command |
| PUT | `/ssh-ca/settings` [global admin] | `auto_rotate`, `rotate_days`, `overlap_days`, `cert_minutes`, `source_address` |
| POST | `/ssh-ca/rotate` [global admin] | `{"immediately": false}` |
| POST | `/bootstrap` [global admin] | `{"server_ids": [..], "login": {"username","password"} or null, "credential_id", "apply", "account", "group", "refresh", "winrm"}`: bootstraps up to 50 Linux and Windows servers; answers `{"items": [{"server_id","ok","applied","steps":[{"name","status","detail"}]}]}` |
| POST | `/ssh-ca/setup` [global admin] | `{"server_ids": [..], "account", "group", "refresh", "sudo_password"}`: runs the host setup on up to 50 servers; answers `{"items": [{"server_id","ok","message"}]}` |
| GET | `/ssh-ca/trusted-keys` | Public: the keys a server trusts |
| GET | `/ssh-ca/setup.sh` | Public: the guided script, with this server's address filled in |
