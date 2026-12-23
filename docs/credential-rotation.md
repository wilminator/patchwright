# Rotating stored domain passwords

A stored credential for a domain account (the account Patchwright signs in to
Windows servers with, or to Linux servers joined to the domain) can have its
password changed automatically. Nobody has to know the password, and it is
never shown: Patchwright generates a long random one, changes it in Active
Directory, and keeps it sealed in the vault like every other secret.

The account **changes its own password**, signing in to a domain controller
with the old one. There is no second privileged account, no agent, and
nothing to install on any server. It works for **directory accounts** (the
password stored on the credential), whatever they use on SSH, and keeps the
account's SSH key and sudo password as they are. Local accounts have nothing
to rotate: their password is changed on their own server. A Linux account
that signs in with a *Patchwright certificate* needs no password at all: see
[SSH certificates](ssh-certificates.md).

Rotation changes the password the way Active Directory (and Samba AD) accepts
it, over encrypted LDAP. For another kind of directory (FreeIPA, OpenLDAP,
an MIT Kerberos realm) Patchwright says the directory is not Active Directory
and leaves the password alone: change it in the directory.

![The Credentials page with a Password rotation column](images/credentials.png)

The **Password rotation** column shows Off, or the state of the last attempt:

| State | Meaning |
|---|---|
| Rotated | The last rotation worked. The column shows when and, for automatic rotation, the interval. |
| Not rotated yet | Rotation is set up but has not run. |
| Waiting for policy | The domain's password policy blocks the change right now (for example the minimum password age). Patchwright tries again when the policy allows it. |
| Failed, retrying | An error such as an unreachable domain controller. Patchwright retries after 1 hour, then 2, 4 and so on up to once a day. |
| Needs attention | A person has to act. Patchwright does not retry, because trying a refused password again could lock the account. |

## Set it up

1. Open **Administration > Credentials** and press **Rotation** on the row.
2. Enter the domain controller as an LDAPS address, for example
   `ldaps://dc1.corp.example.com`. For a `user@corp.example.com` account you
   can leave it empty to use `ldaps://corp.example.com`. Active Directory
   refuses password changes on an unencrypted connection, so plain LDAP is
   never used. If your domain controllers use a private CA, paste its
   certificate; **Do not verify** is for a lab.
3. Choose when to rotate:
   - **Rotate right away when a password is submitted here** (on by
     default): see [After an admin resets the password](#after-an-admin-resets-the-password).
   - **Rotate automatically**, every N days.
4. Press **Check** to see whether the account can be rotated, without
   changing anything. Press **Save**, or **Save and rotate now**.

![The Password rotation dialog](images/credential-rotation.png)

**Rotation** on a credential that already has it shows the same dialog with
the current state; **Remove rotation** turns it off and leaves the stored
password as it is.

## What a rotation does

1. Signs in to the domain controller as the account, with the stored password.
2. Checks the account (see below). If something blocks the change, it stops
   here and nothing is changed.
3. Generates a new random password (32 letters and digits, so it meets the
   complexity rule and breaks no command line) and **saves it sealed as
   pending**, before Active Directory hears about it.
4. Changes the password in Active Directory in one request that removes the
   old value and adds the new one.
5. Signs in again **with the new password, on the same domain controller**.
6. Only then makes the new password the credential's password and clears the
   pending one.

If any step fails, the old password stays. If Patchwright stops between steps
4 and 6, the next attempt finds the pending password, signs in with it, and
finishes the job instead of locking the account out.

Every rotation, wait and failure is written to the **Audit log**
(`credential.rotate`, `credential.rotate.waiting`, `credential.rotate.failed`,
`credential.rotation.configure`). The log never contains a password. A
rotation that is failing, waiting or needs attention also appears under
**Insight > Reports > Misconfigurations**.

## What is checked first

**Check** and every rotation read the account and the domain's policy:

| Finding | What happens |
|---|---|
| The account is disabled or locked out | Blocks. Needs a person. |
| "User cannot change password" is ticked | Blocks. Needs a person: clear the box in Active Directory Users and Computers, or reset and submit the password by hand. |
| The minimum password age has not passed since the password was last set | Blocks until it has, then Patchwright retries by itself. The message names the time. |
| "User must change password at next logon" is ticked | Not a block: this also skips the minimum age. See below. |
| Password history | Information only. Each new password is random, so it cannot repeat an old one. |
| The account's permissions could not be read | Information only: the cannot-change check was skipped. |

The domain's policy is read from the domain, or from the fine-grained
password policy that applies to the account.

## After an admin resets the password

Passwords are write-only: Patchwright cannot show you the current one, and it
does not need to. If the stored password is lost or refused (someone reset the
account, or it was changed outside Patchwright), reset the account's password
in Active Directory and enter it under **Replace secret**. With **Rotate right
away when a password is submitted here** on, Patchwright changes it to a
random value at once, so the one an admin typed does not stay valid. The
dialog shows what happened.

Tick **User must change password at next logon** when you reset the account.
That lets Patchwright rotate immediately instead of waiting out the minimum
password age. An account in that state cannot sign in, so Patchwright changes
its password from an unauthenticated connection, which Active Directory allows
when the old password is supplied. It cannot look the account up that way, so
enter the account's **distinguishedName** in the rotation dialog.

If the minimum password age blocks the rotation, the password you submitted
keeps working in the meantime, and Patchwright rotates it as soon as the policy
allows. This is a delay set by your password policy, not a failure.

![A check that finds the minimum password age blocking](images/credential-rotation-check.png)

## Permissions and network

- The account needs the default right to change its own password and nothing
  else. It does not need to be an administrator.
- Patchwright connects to the domain controller on LDAPS (TCP 636), or
  StartTLS on 389 for an `ldap://` address with StartTLS selected, from the
  server that runs Patchwright.
- Only admins can set up, check or run a rotation, and API requests are
  limited the same way (`/api/v1/credentials/{id}/rotation`, see [api.md](api.md)).
- Scheduled rotations run in the server process and are safe with several
  replicas: each credential is claimed by one at a time.
