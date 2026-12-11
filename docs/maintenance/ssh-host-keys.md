# SSH host keys: pinning, rotation and re-trust

Patchwright never asks you to import `known_hosts`. The first time it
reaches a server over SSH it **pins** the server's host key fingerprint
(trust on first use, [decision 10](../decisions.md)). After that, every
connection must present the same key. This page covers what happens when
the key changes and how to accept the new one safely.

## What is stored per server

| Field | Meaning |
|---|---|
| `host_key_fingerprint` | The pinned key, `SHA256:...` (`""` = not pinned yet, the next connection pins) |
| `host_key_ip` | The IP address that presented the pinned key (`""` = unknown: pinned by hand, or before this was recorded) |
| `host_key_presented` | A **different** key the server presented, waiting for an admin (`""` = none) |
| `host_key_presented_ip` | The IP address that presented it |
| `host_key_mismatch_at` | When that key/IP pair was last recorded |

The IP addresses are the ones the TCP connection actually reached, not the
configured address. If `address` is a DNS name, the IP shows where that
name pointed at the time. A new key from a **new IP** is a much stronger
warning sign than a new key from the same IP.

## What happens when the key changes

1. A job (scan, install, reboot, agent deploy, validation) connects. The
   SSH handshake checks the key **before** any password or private key is
   used, so nothing is sent to the server.
2. The job fails with:
   ```
   ssh: host key fingerprint mismatch: pinned SHA256:AAAA..., server at 10.0.0.99 presented SHA256:BBBB...
   ```
   Patchwright does **not** fall back to WinRM or another transport,
   because the next step would be handing credentials to a machine that
   may be impersonating yours.
3. The presented key and IP are saved on the server. The pin stays as it
   is: a mismatch never changes what is trusted.
4. The first time a given key/IP pair is seen, the audit log gets a
   `server.host_key_mismatch` entry (actor `system`) with `pinned`,
   `pinned_ip`, `presented`, `presented_ip` and `ip_changed`. Repeated
   failures with the same key do not flood the log.
5. The server page shows a red **SSH host key changed** banner. It lists
   the pinned and presented fingerprints side by side, each with its IP,
   and flags **IP changed** when they differ.

All SSH jobs on that server keep failing until an admin decides what to
do.

![The red SSH host key changed banner on a server page](../images/server-host-key-changed.png)

## Accepting a rotated key (unplanned)

1. **Verify on the host itself**, over the console, hypervisor or cloud
   serial console, not over the network you are doubting:
   ```sh
   for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done          # Linux
   ```
   ```powershell
   Get-ChildItem C:\ProgramData\ssh\ssh_host_*_key.pub | % { ssh-keygen -lf $_.FullName }   # Windows OpenSSH
   ```
   One line must show the "now presented" fingerprint.
2. On the server page, click **Verify and trust new key…** and confirm.
   API equivalent:
   ```sh
   curl -b cookies -H 'X-Requested-With: patchwright' -H 'Content-Type: application/json' \
     -X POST https://patchwright.example.com/api/v1/servers/42/host-key/accept \
     -d '{"fingerprint": "SHA256:BBBB...", "previous": "SHA256:AAAA..."}'
   ```
3. Run a scan. It connects with the new pin.

Accepting pins **exactly** that fingerprint. Unlike a reset, it leaves no
window where some other key could be trusted. `previous` makes the
request compare-and-swap: if someone else changed the pin since you
looked, you get `409 Conflict` and nothing changes.

## Planned rotation

If you are about to regenerate keys, rebuild a VM or replace a cloud
instance, read the new fingerprint on the host and pin it before the
first job:

- UI: server page > **Change SSH host key…** > paste the fingerprint (a
  whole `ssh-keygen -lf` line works) > **Pin this fingerprint**.
- API: the same `POST .../host-key/accept` with the new fingerprint.

A key pinned by hand has no IP yet (`host_key_ip: ""`). The audit entry
records `source: "manual"`.

## Reset to trust on first use

**Change SSH host key… > Reset to trust on first use** (or
`DELETE /api/v1/servers/{id}/host-key`) forgets the pin. The next
connection trusts **whatever** key it sees and records its IP. Use this
only when you cannot read the new fingerprint on the host. Accepting a
verified fingerprint is always safer.

## Who can do it, and what is logged

Only an **admin of that server** can change a pin: a global admin, or an
admin of one of the server's groups. Operators can run jobs but cannot
change trust. Viewers see the banner.

| Audit action | Actor | Details |
|---|---|---|
| `server.host_key_pin` | `system` | First-use pin: `fingerprint`, `ip`, `address` |
| `server.host_key_mismatch` | `system` | `pinned`, `pinned_ip`, `presented`, `presented_ip`, `ip_changed`, `address` |
| `server.host_key_accept` | the admin | `previous`, `previous_ip`, `fingerprint`, `ip`, `ip_changed`, `source` (`presented` / `manual`), `address` |
| `server.host_key_reset` | the admin | `previous`, `previous_ip`, `presented`, `presented_ip`, `address` |

These show up under **Audit** and in the user activity report. Filter by
target `server:42` to see one server's whole key history.

`PATCH /servers/{id}` still accepts `host_key_fingerprint` for
compatibility. `""` acts as a reset and a value acts as an accept,
validated and audited the same way. A plain server edit never changes the
pin.

## Legitimate reasons for a new key

- The OS was reinstalled, or the VM was rebuilt or cloned from an image
  (clones should regenerate keys; if two servers show the **same**
  fingerprint, one of them was not regenerated).
- Someone regenerated the keys on purpose.
- An OS upgrade added a new key **type** (for example a first ECDSA or
  Ed25519 key). The SSH client picks the type it prefers, so the
  "presented" key can change even though the old key still exists.
- A DHCP or cloud IP now belongs to a different machine. Here the IP
  usually stays the same and the **machine** changed. Fix the server's
  address rather than accepting the key.

If you cannot explain the change, **do not accept or reset**. Find out
what answers on that address first.

## Not covered here

- **KVM snapshot hosts reached by direct SSH** (`kvm` provider without
  `host_server_id`) have a fingerprint in the provider settings. That
  fingerprint is configured, never learned. On rotation, edit the
  provider settings. A host managed as a server uses this page.
- **Agents** do not use SSH host keys. They pin the gateway CA instead
  ([Keys and rotation](keys-and-rotation.md)).
