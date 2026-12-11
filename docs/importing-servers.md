# Importing servers

Typing in a few hundred servers by hand is slow and error-prone. Patchwright
can import them from three kinds of places:

| Source | Good for | Identity used for re-runs |
|---|---|---|
| CSV file | anything, a one-off list, an export from another tool | the name (lower-cased) |
| Active Directory | every domain-joined Windows (and AD-joined Linux) server | `objectGUID` |
| Cloud / hypervisor: AWS EC2, Azure, VMware vSphere, Nutanix AHV | VMs, with snapshot targets filled in | instance id / resource id / instance UUID / extId |

Only global admins can import (Settings > Import, or the API in
`docs/api.md`, "Discovery").

## How an import works

Every source goes through the same three steps.

1. **Enumerate.** The source lists machines ("candidates"): name, address,
   an OS hint, suggested transports, tags and group.
2. **Preview.** Each candidate is compared with the servers you already
   have and labelled:
   - **new**: no matching server; apply creates one.
   - **update**: matches a server; apply would add tags or groups, or follow
     a re-IP / rename (see below). The `changes` list says exactly what.
   - **unchanged**: matches a server; nothing to do (apply just records the
     link).
   - **conflict**: matching is ambiguous, for example two servers have that
     address, or the address matches one server and the name another, or
     the server is already linked to a *different* VM (an IP that was
     reused). Conflicts are never applied; fix the server list and preview
     again.
   - **invalid**: the candidate itself is bad (CSV row errors, unknown
     credential name). The `errors` list says why.

   The preview also lists **missing** servers: servers this source imported
   earlier that it no longer reports. **Nothing is ever deleted
   automatically.** A VM can vanish from a listing for harmless reasons (a
   changed filter, a stopped instance, an API hiccup), and deleting a
   server also deletes its history. Review the list and delete by hand.
3. **Apply** the candidates you tick, with options (below). Each candidate
   is checked against the database again at apply time, so applying the
   same selection twice changes nothing the second time.

### How matching works

Matching is tried in this order: the **link** from an earlier import (the
source's own id for the machine), then the **address**, then the **name**
(both case-insensitive; IPs are compared as IPs).

When a candidate is applied, Patchwright stores a link: "server 12 is the
machine AWS calls i-0abc". Next time the link wins even if the VM got a new
IP. The link also remembers the name and address the source reported. A
later run updates a server's name or address only while the server still
has the value the source reported last time. So:

- A VM that was re-IP'd in the cloud is followed automatically.
- A server you renamed or re-addressed in Patchwright keeps your values.
- A server you added by hand and that the import "adopted" by address match
  keeps your name.

Transports and credentials of existing servers are never changed by an
import. Tags and groups are only ever added.

### Apply options

| Option | Effect |
|---|---|
| `credential_id` | credential for **new** servers (a CSV `credential` column wins) |
| `transports` | transports for **new** servers, replacing the source's suggestion (Windows -> `winrm`, Linux -> `ssh`) |
| `group_id` | add every applied server to this existing group |
| `tags` | add these tags to every applied server (e.g. `imported`) |
| `create_groups` | create suggested groups that do not exist yet (CSV `groups`, AD OU paths, cloud group tags). Off by default so a typo does not quietly create a new access scope. |
| `snapshot_targets` | cloud sources: map each server to its VM for snapshots (see `docs/snapshots.md`) unless a target is already set |

Saved sources have `defaults` with the same fields, used by scheduled runs
and when an apply request sends no options.

## CSV

Download the template (`GET /api/v1/import/csv/template`), fill it in with a
spreadsheet, export as CSV and upload it.

```
name,address,port,os_family,transports,credential,groups,tags
web01,10.0.0.11,,linux,ssh,linux-admin,web;prod,imported
sql01,sql01.corp.example.com,5986,windows,winrm,corp-admin,db,imported;tier1
```

- Columns are found by header name, in any order and any case. Only `name`
  or `address` is required. An unknown column is an error (so `adress`
  does not silently import nothing).
- Lists (`transports`, `groups`, `tags`) are separated by `;`.
- `credential` is the *name* of an existing credential.
- `os_family` (`linux` / `windows`) only picks default transports when
  `transports` is blank; the first scan detects the real OS.
- Excel quirks are handled: UTF-8 byte-order mark, CRLF line endings,
  quoted cells, blank lines. Lines starting with `#` are comments.
- Bad rows do not reject the file: each shows as **invalid** with its line
  number and every problem found, so you can fix them all at once.
- Limits: 5 MiB, 10,000 rows. A preview can be applied for 24 hours.

## Active Directory

Create a credential for the bind account first (any kind with a password;
username as `CORP\svc-patchwright`, `svc-patchwright@corp.example.com` or a
DN). Any domain user can read computer objects, so use a plain, low-privilege
account. Then create a source of kind `ad`:

```json
{
  "name": "corp.example.com servers",
  "kind": "ad",
  "credential_id": 3,
  "settings": {
    "url": "ldaps://dc1.corp.example.com",
    "base_dn": "DC=corp,DC=example,DC=com",
    "ous": ["OU=Servers,DC=corp,DC=example,DC=com"],
    "stale_days": 60,
    "ou_groups": "path"
  },
  "defaults": {"credential_id": 4, "tags": ["ad"]}
}
```

| Setting | Default | Meaning |
|---|---|---|
| `url` | required | `ldaps://host[:636]`, or `ldap://host[:389]` with `start_tls` |
| `start_tls` | false | upgrade an `ldap://` connection to TLS |
| `ca_cert_pem` | | your internal CA, if the DC certificate is not publicly trusted |
| `insecure` | false | skip certificate checks (lab only) |
| `allow_plaintext` | false | allow `ldap://` without TLS. The password crosses the network in clear text and current AD hardening rejects it anyway; lab only. |
| `base_dn` | required unless `ous` | where to search |
| `ous` | | search only these containers (each searched separately) |
| `filter` | enabled computers | LDAP filter. The default is `(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))`: computer objects whose ACCOUNTDISABLE bit is not set. To import only servers add `(operatingSystem=*Server*)`. |
| `stale_days` | 0 (off) | skip computers whose `lastLogonTimestamp` is older than this, or missing. AD updates that attribute only every 9-14 days, so use at least 30. |
| `name_format` | `short` | server name: `short` (the CN, lower-case) or `fqdn` |
| `ou_groups` | `none` | suggest a group from the OU: `path` (`Servers/Web`) or `leaf` (`Web`) |
| `ou_tags` | false | add tag `ou:Servers/Web` |
| `tags` | | tags added to every candidate |

Mapping: address = `dNSHostName` (falls back to the name); OS from
`operatingSystem`: Windows -> transports `winrm`, Linux distributions (joined
with SSSD/realmd) -> `ssh`; anything else (macOS, appliances) gets no OS
hint. Searches are paged (1000 per page, AD's maximum), so large domains
work.

## Cloud and hypervisors

Cloud sources reuse a **snapshot provider** (`docs/snapshots.md`) of the
same kind for the endpoint and credentials, so each vCenter / account is
configured once. The import source only says *what* to import:

```json
{"name": "aws prod", "kind": "aws", "provider_id": 2,
 "settings": {"regions": ["us-east-1", "eu-west-1"], "tag_filters": {"Environment": ["prod"]}},
 "defaults": {"snapshot_targets": true, "credential_id": 5}}
```

The provider's credentials need read access to the inventory as well (AWS
`ec2:DescribeInstances`; Azure `Reader` for VMs and network interfaces).

**AWS** (`aws`): `regions` (default: the provider's region),
`include_stopped` (default running only), `tag_filters` (`{"Key":
["value", ...]}`; an empty list means "tag present"), `address`
(`private_ip` default, `private_dns`, `public_ip`, `public_dns`),
`tag_keys` (copy these AWS tags as `Key:value`), `group_tag` (an AWS tag
whose value is the suggested group), `tags`. Name = the `Name` tag (else the
instance id); `Platform=windows` -> Windows, otherwise Linux.

**Azure** (`azure`): `resource_groups` (default: whole subscription),
`address` (`private_ip` of the primary NIC, default; `computer_name`;
`vm_name`), `tag_keys`, `group_tag`, `tags`. OS from the OS disk type.
Power state is not checked: deallocated VMs are listed too.

**VMware vSphere** (`vmware`): `include_powered_off`, `address` (`ip`
default, or `hostname`, both from VMware Tools), `name` (`vm` inventory name
default, or `hostname`), `tags`. Templates are skipped. VMs without VMware
Tools fall back to the VM name as address. Identity is the instance UUID,
which survives vMotion.

**Nutanix AHV** (`nutanix`): `include_powered_off`, `tags`. Uses the Prism
Central v4 VM list. Address = the first IPv4 on any NIC. The OS hint comes
from Nutanix Guest Tools when installed; otherwise set `transports` in the
apply options.

**Microsoft Hyper-V** (`hyperv`): `include_powered_off` (running only by
default; Saved/Paused count as off), `address` (`ip` default, or
`hostname` = guest FQDN), `name` (`vm` default, or `hostname`), `tags`.
Lists the VMs of one Hyper-V host (the provider's `host_server_id` or
WinRM address). Guest IPs, FQDN and OS name come from the integration
services (KVP); link-local and APIPA addresses are ignored, and a VM
without any falls back to its VM name as address. Identity is the VMId,
which survives live migration. Each candidate is tagged
`hyperv-host:<host>`.

**KVM / libvirt** (`kvm`): `include_powered_off` (running only by
default; paused counts as off), `address` (`ip` default, or `hostname` =
the guest's hostname from the QEMU guest agent), `name` (`domain` =
libvirt domain name, default, or `hostname`), `tags`. Lists the domains of
one libvirt host (the provider's `host_server_id` or SSH address). IPs
come from the guest agent, DHCP leases of libvirt networks or the host's
ARP table; a domain with none falls back to its name as address. libvirt
does not know the guest OS, so set `transports` in the apply options.
Identity is the domain UUID. Candidates are tagged `kvm`.

**TrueNAS** (`truenas`): `include_powered_off`, `domain`, `tags`. Lists
the NAS's VMs through the API. The API has no guest IPs or hostnames, so
the address is the lower-cased VM name plus `.domain` when set
(`web1.lab.example`); it must resolve in DNS, or edit it after the
import. The VM description is the OS hint ("Debian 13", "Windows Server
2025"). Identity is the VM UUID; the target gets the numeric VM id.
Candidates are tagged `truenas`.

With `snapshot_targets`, each imported server gets a snapshot target with
the explicit VM id (instance id + region, resource id + group, MoRef +
instance UUID, extId, Hyper-V VMId, libvirt domain UUID, TrueNAS VM id), so snapshots never have to guess which VM is meant.
An existing target is never overwritten.

## Scheduled re-sync

Set `interval_minutes` (at least 5) on a saved source. Every interval it
runs a preview; the result appears as the source's `last_run`, so new
machines, changes and missing ones are visible without anyone clicking.
With `auto_add: true` the scheduled run also applies the **new**
candidates using the source's `defaults`. Updates and conflicts are never
applied unattended, because they touch servers someone already manages.

Running several Patchwright replicas is fine: each due source is claimed
by exactly one of them (`SELECT ... FOR UPDATE SKIP LOCKED`).

## Wiring (for developers)

`cmd/patchwright` needs to:

```go
import _ "github.com/wilminator/patchwright/internal/importer/all"

store.RunGooseMigrations(ctx, pool, importer.Migrations, "migrations", importer.MigrationsTable)
imp := &importer.Service{Store: importer.NewPG(pool), Core: st, Snapshots: snapshot.NewPG(pool), Sealer: sealer}
imp.Routes(mux)
go imp.RunScheduler(ctx, time.Minute)
```

Applies are serialised within one process. Two replicas applying the same
candidates at the same moment could both create a server; the next preview
shows the pair as a conflict.
