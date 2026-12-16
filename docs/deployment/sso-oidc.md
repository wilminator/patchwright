# Single sign-on with OpenID Connect

Patchwright signs users in with any OpenID Connect identity provider
(IdP): Microsoft Entra ID, Okta, Keycloak, Authentik, Google Workspace and
others. It uses the authorization code flow with PKCE, verifies the ID
token's signature, issuer, audience, expiry and nonce, and keeps the
session server-side in Postgres.

Local accounts keep working alongside SSO. Keep the local `admin` as a
break-glass account in case the IdP is down or misconfigured.

## How roles are assigned

Patchwright has three roles: `viewer` (read), `operator` (scan, install,
reboot, deploy agents) and `admin` (servers, credentials, users,
settings). A role is **global** or limited to a **server group**.

At every SSO login Patchwright:

1. reads the claim named by `PATCHWRIGHT_OIDC_ROLE_CLAIM` (default
   `groups`) from the ID token. It may be a string or a list. Dots walk
   into nested objects (`realm_access.roles`); a claim whose name itself
   contains dots (`https://example.com/roles`) is tried first;
2. compares each value with the **role mappings** (**Administration > Role
   mappings**, or `PUT /api/v1/role-mappings`);
3. gives the user the union of all matching roles, replacing whatever
   they had before. Removing someone from the IdP group removes their
   role at their next login.

A mapping can also grant `service_admin` (who may manage service accounts
and API keys). Only a service admin can add, change or remove such a mapping;
a plain admin can still edit the others.

A user with no matching mapping can log in but sees nothing. That is
deliberate: membership in your IdP alone grants no access.

![Role mappings](../images/role-mappings.png)

A mapping looks like this:

```json
{"items": [
  {"provider": "oidc", "claim_value": "patch-admins",  "role": "admin",    "scope": ""},
  {"provider": "oidc", "claim_value": "patch-ops",     "role": "operator", "scope": ""},
  {"provider": "oidc", "claim_value": "patch-web-ops", "role": "operator", "scope": "group:web-prod"},
  {"provider": "oidc", "claim_value": "patch-viewers", "role": "viewer",   "scope": ""}
]}
```

`scope` is `""` (global) or `group:<server group name>`. `PUT` replaces
the whole list.

## Turn it on

There is no SSO form in the web UI. Single sign-on is switched on on the
Patchwright host with a guided script; only the **role mappings** (above)
are edited in the UI. Run the script from the repository clone:

```sh
scripts/configure-sso.sh        # Windows: .\scripts\configure-sso.ps1
```

First register Patchwright at your IdP (see the IdP sections below). You
need the **redirect URI** (under Settings), and the IdP gives you the
issuer URL, a client ID and a client secret. The script asks for:

| Question | Answer |
|---|---|
| Issuer URL | The `issuer` value of the IdP's discovery document, exactly |
| Client ID | From the IdP |
| Claim with group names | `groups` unless your IdP uses another name |
| Text on the login button | For example `PortalGuard` |
| Client secret | Typed without echo; stored as a Docker secret file |

It then fetches `<issuer>/.well-known/openid-configuration` and stops if the
issuer differs from what you typed, writes the `PATCHWRIGHT_OIDC_*`
settings to `deploy/.env`, adds `deploy/compose.sso.yaml` to `COMPOSE_FILE`
and offers to restart Patchwright. `scripts/install-production.sh` offers
the same setup at the end of a new install (`--sso` / `--no-sso`). Run the
script again at any time to change a value; stored values are the defaults.
`--help` lists options for unattended use.

When it finishes, open `<PATCHWRIGHT_PUBLIC_URL>/api/v1/auth/providers`
(`oidc` shows as enabled), sign in with the new button in a private window,
and give your IdP groups roles under **Administration > Role mappings**.
Until you do, SSO users see nothing.

### By hand

The script does these steps. Do them yourself if you manage `deploy/`
another way.

1. Put the client secret in a file:

   ```sh
   printf '%s' 'THE-CLIENT-SECRET' > deploy/secrets/patchwright_oidc_client_secret
   chmod 644 deploy/secrets/patchwright_oidc_client_secret
   ```

2. Add the settings to `deploy/.env`:

   ```sh
   PATCHWRIGHT_OIDC_ISSUER=https://idp.example.com/...
   PATCHWRIGHT_OIDC_CLIENT_ID=...
   PATCHWRIGHT_OIDC_ROLE_CLAIM=groups
   PATCHWRIGHT_OIDC_DISPLAY_NAME=Contoso SSO
   ```

3. Add `compose.sso.yaml` to the stack. It passes these settings to the
   container and mounts the secret. In `deploy/.env`:

   ```sh
   COMPOSE_FILE=compose.yaml:compose.production.yaml:compose.sso.yaml
   ```

   Without a production install, use `COMPOSE_FILE=compose.yaml:compose.sso.yaml`.
   On Windows the separator is `;`.
4. Restart: `cd deploy && docker compose up -d --force-recreate patchwright`.

## Settings

The **redirect URI** to register at the IdP is always:

```
<PATCHWRIGHT_PUBLIC_URL>/api/v1/auth/oidc/callback
```

Patchwright asks for the scopes `openid profile email`. The user name
comes from `preferred_username` (else `email`), the display name from
`name`.

When several server replicas run behind a load balancer they must share
`patchwright_cookie_key`, or a login started on one replica fails on
another ("state mismatch").

## Microsoft Entra ID

1. **Entra admin center > App registrations > New registration.**
   Name `Patchwright`, single tenant, redirect URI platform **Web**:
   `https://patchwright.example.com/api/v1/auth/oidc/callback`.
2. **Certificates & secrets > New client secret.** Copy the *value*
   (not the ID) into `deploy/secrets/patchwright_oidc_client_secret`.
   Note its expiry date; Entra secrets expire (max 24 months) and SSO
   stops working the day it does.
3. **Token configuration > Add groups claim.** Choose *Security groups*,
   and for the ID token pick **Group ID** (the default) or
   *sAMAccountName* for synced on-prem groups.
4. Settings:

   ```sh
   PATCHWRIGHT_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
   PATCHWRIGHT_OIDC_CLIENT_ID=<application (client) id>
   PATCHWRIGHT_OIDC_ROLE_CLAIM=groups
   PATCHWRIGHT_OIDC_DISPLAY_NAME=Microsoft
   ```

5. Role mappings use the group's **Object ID** (a GUID) as `claim_value`,
   unless you chose sAMAccountName.

**Large tenants:** if a user is in more than 200 groups, Entra leaves the
`groups` claim out of the token ("group overage") and the user gets no
role. Use **App roles** instead: define roles `Patchwright.Admin`,
`Patchwright.Operator`, `Patchwright.Viewer` under *App roles*, assign
groups to them under *Enterprise applications > Patchwright > Users and
groups*, set `PATCHWRIGHT_OIDC_ROLE_CLAIM=roles` and map the role values.
Also set *Assignment required = Yes* there so only assigned users can
sign in at all.

## Okta

1. **Applications > Create App Integration > OIDC > Web Application.**
   Sign-in redirect URI:
   `https://patchwright.example.com/api/v1/auth/oidc/callback`.
   Grant type: Authorization Code. Assign it to the groups that should
   have access.
2. **Sign On tab > OpenID Connect ID Token > Groups claim**: type
   *Filter*, name `groups`, *Starts with* `patch-` (only send the groups
   Patchwright cares about; tokens stay small).
3. Settings:

   ```sh
   PATCHWRIGHT_OIDC_ISSUER=https://<your-org>.okta.com
   PATCHWRIGHT_OIDC_CLIENT_ID=<client id>
   PATCHWRIGHT_OIDC_ROLE_CLAIM=groups
   PATCHWRIGHT_OIDC_DISPLAY_NAME=Okta
   ```

   With a custom authorization server the issuer is
   `https://<your-org>.okta.com/oauth2/<server-id>`, and the groups claim
   is configured on that server (*Security > API > Authorization Servers >
   Claims*, include in *ID Token*) instead.
4. Role mappings use the Okta group names (`patch-admins`, ...).

## Keycloak

1. In your realm: **Clients > Create client**, type OpenID Connect,
   client ID `patchwright`, *Client authentication* **On**,
   *Standard flow* on. Valid redirect URI:
   `https://patchwright.example.com/api/v1/auth/oidc/callback`.
   Copy the secret from the *Credentials* tab.
2. Choose where roles come from:
   - **Realm roles** (simplest): create `patch-admin`, `patch-operator`,
     `patch-viewer`, assign them to users or groups. Keycloak puts them
     in the ID token at `realm_access.roles` (check *Client scopes >
     roles > Mappers > realm roles*: *Add to ID token* on).
     Set `PATCHWRIGHT_OIDC_ROLE_CLAIM=realm_access.roles`.
   - **Groups**: *Client scopes > patchwright-dedicated > Add mapper >
     Group Membership*, name `groups`, claim `groups`, *Full group path*
     off, *Add to ID token* on. Keep the default `groups` claim setting.
3. Settings:

   ```sh
   PATCHWRIGHT_OIDC_ISSUER=https://keycloak.example.com/realms/<realm>
   PATCHWRIGHT_OIDC_CLIENT_ID=patchwright
   PATCHWRIGHT_OIDC_ROLE_CLAIM=realm_access.roles
   PATCHWRIGHT_OIDC_DISPLAY_NAME=Keycloak
   ```

## PortalGuard (BIO-key)

1. The issuer is `https://<portalguard host>` with no path and no
   trailing slash. Check it with
   `curl https://<host>/.well-known/openid-configuration`: the `issuer`
   value in the answer is what `configure-sso` needs, character for
   character.
2. Create a relying party for Patchwright. On the *Grants / Flows* tab:
   **Authorization Code Grant** on, **Allow PKCE** *off*. PortalGuard
   compares the callback URL again when it redeems a code that was issued
   with PKCE and rejects it (`invalid_grant`, "Invalid authorization
   code"), even when the URLs are identical. Patchwright still sends a
   PKCE challenge; PortalGuard ignores it while the box is unchecked.
   Restart PortalGuard after changing the setting.
3. Signing: RSA SHA-256. Callback URL: exactly
   `<PATCHWRIGHT_PUBLIC_URL>/api/v1/auth/oidc/callback`, lower case.
4. Identity claims (the relying party defines what the generic discovery
   document does not list):

   | Claim | Source | Used for |
   |---|---|---|
   | `sub` | a stable, never-empty identifier such as `employeeId` | Account key. Empty means login is refused. |
   | `preferred_username` | `samAccountName` | User name |
   | `email` | `mail` | Fallback user name |
   | `name` | `displayName` | Display name |
   | `groups` | Groups (unqualified names) | Role mappings |

   Make sure the groups claim is released in the ID token, not only from
   the userinfo endpoint.
5. Role mappings use the group names exactly as PortalGuard sends them.

## Testing and troubleshooting

1. Restart the server role and check `GET /api/v1/auth/providers`: it
   should say `"oidc": {"enabled": true, ...}`.
2. Log in with SSO in a private browser window.
3. If you land in Patchwright with no access, your claim values did not
   match any mapping. Decode the ID token your IdP issues (most IdPs have
   a token preview; Keycloak: *Client scopes > Evaluate*) and compare the
   claim values exactly, including case.

| Symptom | Cause |
|---|---|
| `oidc discovery` error in the log | Issuer URL wrong, or the server cannot reach the IdP on 443 (proxy, firewall, DNS). Patchwright fetches `<issuer>/.well-known/openid-configuration`. |
| IdP says "redirect URI mismatch" | The registered URI must be exactly `<PATCHWRIGHT_PUBLIC_URL>/api/v1/auth/oidc/callback`, same scheme, host and port. Patchwright lower-cases the host of `PATCHWRIGHT_PUBLIC_URL`, so register the callback with a lower-case host. |
| "state mismatch" / login loop | Cookie key differs between replicas, the login took over 10 minutes, or the proxy changes the host name. |
| Logged in, no servers visible | No role mapping matched; see above. Entra: group overage. |
| Worked yesterday, fails today | Client secret expired (Entra, Okta), or the IdP signing keys rotated and the IdP is unreachable. |
| Login fails with `invalid_grant` / "Invalid authorization code" in the log (`sso login failed`) | The IdP rejected the code exchange. PortalGuard: turn *Allow PKCE* off in the relying party. Otherwise check that the registered callback URL matches the public URL exactly. |
