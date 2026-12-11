# Running the Windows agent as a gMSA Patchwright manages

Patchwright can create a **group managed service account** (gMSA) for
patchwright-agent, add each Windows host to it as you deploy the agent,
take hosts out again as you remove it, and delete everything when you are
done. It does this with an **AD integration account** that you delegate a
few narrow rights to. This page explains the moving parts, gives the exact
delegation, and walks through the API.

If you only want to run the agent as a gMSA you created yourself, you do
not need any of this: deploy with `{"gmsa": "CORP\\pwagent$"}` as described
in [agent.md](agent.md#domain-controllers-and-gmsa).

## How a gMSA works (the short version)

A gMSA is an AD account with no password anyone knows. Domain controllers
compute its password from the forest's **KDS root key** and rotate it every
`password_interval_days` (30 by default). A computer may ask a DC for the
current password, and so run a service as the account, only if its
computer account is allowed by the gMSA's `msDS-GroupMSAMembership`
attribute. PowerShell shows that attribute as
`PrincipalsAllowedToRetrieveManagedPassword`; on the wire it is a small
security descriptor, `O:BAD:(A;;0xf01ff;;;<SID>)`.

Patchwright puts **one group** in that list and manages the group's
members:

```text
CN=pwagent,<account_ou>        the gMSA, sAMAccountName pwagent$
   msDS-GroupMSAMembership --> CN=pwagent-hosts,<group_ou>   global security group
                                  member: CN=WEB01,...       added by deploy_agent
                                  member: CN=WEB02,...       removed by remove_agent
```

Two details matter in practice:

- **Kerberos tickets carry group memberships.** A computer added to the
  group does not "see" it until it gets a new ticket (normally at reboot).
  The deploy script runs `klist -li 0x3e7 purge` (0x3e7 is the SYSTEM logon
  session, the computer's identity) right before installing, so Windows
  fetches a fresh ticket that includes the group.
- **Replication.** Patchwright writes to the DC in the profile's LDAP URL.
  If the host asks a different DC before that change replicates (seconds
  within a site, up to your inter-site schedule across sites), the service
  cannot log on. Point the profile at a DC in the hosts' site, or retry the
  deploy after replication.

## Prerequisites

| What | Why | How to check |
|---|---|---|
| Windows Server 2012 or later schema and at least one 2012+ DC | The `msDS-GroupManagedServiceAccount` class and the password computation | `check` reports `schema` and `dc_level` |
| A **KDS root key**, at least 10 hours old (or created with an earlier `-EffectiveTime` in a one-DC lab) | DCs derive gMSA passwords from it; it needs time to replicate | `check` reports `kds_root_key` (see below), or `Get-KdsRootKey` as an admin |
| Hosts joined to the domain and registered in AD | Patchwright finds the computer account by `dNSHostName` or `NAME$` | `add host` fails with "no computer account" otherwise |
| Two OUs: one for the gMSA, one for the hosts group | The delegation is scoped to them; dedicated OUs keep it narrow | `check` reports `account_ou`, `group_ou` |

Creating the KDS root key is a one-time, forest-wide Domain Admin step:

```powershell
Add-KdsRootKey -EffectiveImmediately          # then wait ~10 hours before using gMSAs
# One-DC lab only, usable at once:
Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10))
```

## 1. Create the integration account

A plain domain user, member of nothing but Domain Users:

```powershell
New-ADUser -Name svc-patchwright-ad -SamAccountName svc-patchwright-ad `
    -Path 'OU=Service Accounts,DC=corp,DC=example,DC=com' `
    -AccountPassword (Read-Host -AsSecureString 'Password') -Enabled $true `
    -PasswordNeverExpires $true -CannotChangePassword $true `
    -Description 'Patchwright: manages Patchwright gMSAs and their host groups'
Set-ADAccountControl svc-patchwright-ad -AccountNotDelegated $true
```

Store it in Patchwright as a credential with a password (kind
`winrm_password`; username `CORP\svc-patchwright-ad` or
`svc-patchwright-ad@corp.example.com`). Patchwright seals it with the
vault like every other secret. It may be the same account as an
[AD import source](importing-servers.md), which only needs to read.

## 2. Delegate the minimum rights

Create the two OUs (or pick existing, dedicated ones), then grant exactly
this:

| Where | Right | Why |
|---|---|---|
| gMSA OU (this OU only) | Create / delete `msDS-GroupManagedServiceAccount` objects | provision / teardown the gMSA |
| gMSA objects in that OU | Read / write `msDS-GroupMSAMembership` | link the hosts group; repair; unlink an adopted gMSA |
| Group OU (this OU only) | Create / delete `group` objects | provision / teardown the hosts group |
| Group objects in that OU | Read / write `member` | add / remove hosts |
| *(optional)* KDS root key container | List contents; read `msKds-UseStartTime` on root keys | lets `check` verify the KDS key |

Nothing else: no rights on computer objects, no domain-wide rights, no
group nesting rights elsewhere. Reading computer accounts and the schema
uses the read access every authenticated user already has. Creating
objects through "create child" delegation is not limited by
`ms-DS-MachineAccountQuota`.

### With dsacls

From an elevated prompt on a DC or a machine with RSAT, as a Domain Admin.
In PowerShell, write `${acct}` (with braces): `"$acct:..."` would be read
as a drive-qualified variable.

```powershell
$acct    = 'CORP\svc-patchwright-ad'
$gmsaOU  = 'OU=Patchwright gMSA,OU=Service Accounts,DC=corp,DC=example,DC=com'
$groupOU = 'OU=Patchwright Hosts,OU=Groups,DC=corp,DC=example,DC=com'

# The OU itself (no /I = this object only): create and delete gMSAs here.
dsacls $gmsaOU /G "${acct}:CCDC;msDS-GroupManagedServiceAccount"
# Inherited by gMSA objects below (/I:S): read and write who may get the password.
dsacls $gmsaOU /I:S /G "${acct}:RPWP;msDS-GroupMSAMembership;msDS-GroupManagedServiceAccount"

dsacls $groupOU /G "${acct}:CCDC;group"
dsacls $groupOU /I:S /G "${acct}:RPWP;member;group"
```

The syntax is `/G <who>:<rights>;<object or attribute>;<applies to class>`:
`CC`/`DC` create/delete child, `RP`/`WP` read/write property. Remove them
again with `dsacls <ou> /R CORP\svc-patchwright-ad` (this removes every
ACE for that account on the OU).

### With PowerShell

[scripts/gmsa/Set-PatchwrightGmsaDelegation.ps1](../scripts/gmsa/Set-PatchwrightGmsaDelegation.ps1)
grants the same ACEs (looking up each class's and attribute's
`schemaIDGUID`) and removes exactly those with `-Revoke`. It supports
`-WhatIf`:

```powershell
.\Set-PatchwrightGmsaDelegation.ps1 -Account svc-patchwright-ad -GmsaOU $gmsaOU -GroupOU $groupOU -WhatIf
.\Set-PatchwrightGmsaDelegation.ps1 -Account svc-patchwright-ad -GmsaOU $gmsaOU -GroupOU $groupOU
.\Set-PatchwrightGmsaDelegation.ps1 -Account svc-patchwright-ad -GmsaOU $gmsaOU -GroupOU $groupOU -Revoke
```

### Optional: let `check` see the KDS root key

The root keys live in the configuration partition. By default an ordinary
account may not list them, so `check` reports `kds_root_key: warn` ("could
not be checked") and you confirm with `Get-KdsRootKey` yourself. To let
Patchwright check, an **Enterprise Admin** grants a very narrow read
(`-KdsRead` in the script does the same):

```powershell
$kds = 'CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,DC=corp,DC=example,DC=com'
dsacls $kds /G "${acct}:LCRP"
dsacls $kds /I:S /G "${acct}:RP;msKds-UseStartTime;msKds-ProvRootKey"
```

> **Never grant general read on the root keys.** Anyone who can read a root
> key's `msKds-RootKeyData` can compute the password of every gMSA in the
> forest, offline, forever (the "Golden gMSA" attack). Only
> `msKds-UseStartTime` is needed.

### Verify

`POST /api/v1/gmsa/{id}/check` reads the constructed attribute
`allowedChildClassesEffective` on both OUs. AD computes it per caller from
the ACLs, so it answers "can this account create a gMSA here?" without
trying. If `account_ou` or `group_ou` says `fail`, the delegation did not
take.

## 3. Security notes (read these)

- **The integration account controls who can become the gMSA.** It can put
  any object into the hosts group, and every member can retrieve the gMSA
  password. The gMSA is a local administrator on every host running the
  agent, so treat the integration account as having admin rights over
  those hosts: keep its password in Patchwright's vault only, mark it
  sensitive (`AccountNotDelegated`), and alert on changes to the hosts
  group (Security events 4728/4729 for global groups). Patchwright itself
  only ever adds objects it found with `objectCategory=computer`.
- **Domain controllers are refused by default.** On a DC the agent adds its
  account to the domain's built-in Administrators group, so a DC in the
  hosts group would make the gMSA, and therefore the integration account,
  domain-admin equivalent. Patchwright refuses to add a DC
  (`userAccountControl` has `SERVER_TRUST_ACCOUNT`) unless the profile has
  `allow_domain_controllers: true`. If you want the agent on DCs as a gMSA,
  create a separate profile for them, so member servers never share it.
- **Owner rights.** The account becomes the owner of objects it creates,
  and owners implicitly get `WRITE_DAC` on them. If that is a concern, add
  an `OWNER RIGHTS` (S-1-3-4) ACE on the two OUs that grants only read,
  which replaces the implicit owner rights (Windows Server 2008+ DCs).
  Not done by the script because it changes behaviour for everyone who
  creates objects there.
- **Teardown deletes only what Patchwright created.** An existing gMSA or
  group it adopted (`adopt_existing`) is left in place; only Patchwright's
  ACE and the members it added are removed.

## 4. Use it

The endpoints are admin-only (reads: viewer). `pw` is the curl wrapper from
[api.md](api.md).

```sh
# 1. A profile (nothing happens in AD yet)
pw -X POST $PW/api/v1/gmsa -d '{
  "name": "pwagent",
  "credential_id": 12,
  "ldap": {"url": "ldaps://dc1.corp.example.com"},
  "account_ou": "OU=Patchwright gMSA,OU=Service Accounts,DC=corp,DC=example,DC=com",
  "group_ou":   "OU=Patchwright Hosts,OU=Groups,DC=corp,DC=example,DC=com"
}'
# 2. Preflight: domain, DC level, schema, KDS key, delegation, name clashes
pw -X POST $PW/api/v1/gmsa/1/check
# 3. Create the group and the gMSA, and link them
pw -X POST $PW/api/v1/gmsa/1/provision
# 4. Deploy agents as the gMSA: the job adds the host to the group first
pw -X POST $PW/api/v1/servers/42/deploy-agent -d '{"gmsa_id": 1}'
# Removing the agent takes the host out of the group again.
# 5. Done with it: delete the gMSA and the group (refused while hosts use it)
pw -X POST $PW/api/v1/gmsa/1/teardown            # or -d '{"force": true}'
pw -X DELETE $PW/api/v1/gmsa/1
```

| Endpoint | What it does |
|---|---|
| `GET /api/v1/gmsa`, `GET /api/v1/gmsa/{id}` | profiles; one profile includes `principal` and `hosts` |
| `POST /api/v1/gmsa`, `PUT /api/v1/gmsa/{id}` | create / edit. Once provisioned, `name`, `group_name`, the OUs, `dns_host_name`, `password_interval_days` and `encryption_types` are frozen (409) |
| `DELETE /api/v1/gmsa/{id}` | delete a profile that is not provisioned |
| `POST /api/v1/gmsa/{id}/check` | preflight; stores the report as `last_check` |
| `POST /api/v1/gmsa/{id}/provision` | create or adopt, link; safe to repeat (repairs the link) |
| `POST /api/v1/gmsa/{id}/teardown` | `{"force": bool}`; undo provision |
| `POST /api/v1/gmsa/{id}/hosts` | `{"server_id": n}`: add a host by hand |
| `DELETE /api/v1/gmsa/{id}/hosts/{server_id}` | take a host out by hand |

Profile fields: `name` (1-15 characters, the `$` is added),
`description`, `ldap` (`url`, `start_tls`, `ca_cert_pem`, `insecure`,
`allow_plaintext`: the same rules as the AD import source),
`credential_id`, `account_ou`, `group_ou`, `group_name` (default
`<name>-hosts`), `dns_host_name` (default `<name>.<domain>`),
`password_interval_days` (default 30, fixed at creation),
`encryption_types` (default 24 = AES128 + AES256; RC4 is left out),
`adopt_existing`, `allow_domain_controllers`.

What the jobs do:

- `deploy_agent` with `gmsa_id`: finds the host's computer account, adds it
  to the group (recorded in `gmsa_members`), installs with
  `--gmsa DOMAIN\name$` after purging the computer's tickets. If the deploy
  fails and the membership was new, it is taken back out. Passing both
  `gmsa` and `gmsa_id` is allowed only if they name the same account.
- `deploy_agent` without either: the host is taken out of any gMSA group
  Patchwright put it in (it no longer needs the password).
- `remove_agent` (any mode, including `force`): the host is taken out of
  every gMSA group Patchwright put it in. A failure there fails the job
  with a message; the agent is still revoked.

Every change is in the audit log (`gmsa.create`, `gmsa.provision`,
`gmsa.add_host`, `gmsa.remove_host`, `gmsa.teardown`, ...).

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Deploy fails, service will not start (error 1069, logon failure) | The host cannot get the password yet: replication, an old ticket, or a KDS key under 10 hours old | Wait for replication; on the host `klist -li 0x3e7 purge`; with RSAT `Test-ADServiceAccount pwagent` should say `True` |
| `check`: `account_ou` / `group_ou` fail | Delegation missing or on the wrong OU | Re-run the delegation; `dsacls <ou>` should list the account |
| `check`: `kds_root_key` warn "could not be checked" | The account may not list root keys (normal) | `Get-KdsRootKey` as an admin, or grant the narrow read above |
| `check`: `gmsa_object` fail "already exists" | A gMSA of that name exists | Pick another name or set `adopt_existing` |
| `add host`: "no computer account" | The server's name/address do not match `dNSHostName` or `NAME$` | Give the server its FQDN as address, or fix DNS registration |
| `add host`: "is a domain controller" | Safety check, see above | Separate profile with `allow_domain_controllers` |

## What is tested and what is not

No Active Directory was available while this was built. Tested, in Go,
against an in-memory fake directory (`internal/gmsa/fakedir_test.go`)
and real Postgres:

- the binary SID and security descriptor encoding (byte-for-byte against
  a hand-checked layout), and parsing it back;
- preflight results for missing delegation, missing / future / unreadable
  KDS keys, old DCs, name clashes, broken links;
- provision (create, adopt, repair, roll back the group when the gMSA
  cannot be created), teardown (created vs adopted objects), host lookup,
  idempotent add/remove with AD's result codes, the DC refusal;
- the service, store, API and RBAC; the deploy / remove job integration
  including rollback.

**Not tested** against a real domain controller, and worth checking the
first time:

- that AD accepts the gMSA `add` exactly as sent (attribute set, the
  `userAccountControl` value, the security descriptor) with only
  create-child delegation;
- the dsacls lines and the PowerShell delegation script;
- reading `allowedChildClassesEffective` and the KDS container with the
  delegated account;
- the `klist` purge making a freshly added host able to start the service
  without a reboot.

The quickest first test: create the profile, run `check`, `provision`,
then on one member server run `Test-ADServiceAccount pwagent` (RSAT) after
`POST .../hosts`, before deploying any agent.
