"""Single sign-on against a real Keycloak. Run by run.ps1, inside the Compose
network. Prints PASS/FAIL lines and exits non-zero when anything failed."""
import html
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

PW = "https://patchwright:8444"
KC = "http://keycloak:8080"
USER_PASSWORD = os.environ["SSO_USER_PASSWORD"]
ADMIN_PASSWORD = os.environ["SSO_ADMIN_PASSWORD"]
KC_ADMIN_PASSWORD = os.environ["SSO_KC_ADMIN_PASSWORD"]

# Patchwright's certificate is self-signed and thrown away with the stack.
TLS = ssl.create_default_context()
TLS.check_hostname = False
TLS.verify_mode = ssl.CERT_NONE


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Browser:
    """Follows redirects by hand and keeps cookies per host. Keycloak marks
    its cookies Secure even on the test's plain HTTP, which the standard
    cookie jar would then refuse to send back."""

    def __init__(self):
        self.cookies = {}
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=TLS))

    def request(self, method, url, data=None, headers=None):
        host = urllib.parse.urlsplit(url).netloc
        req = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
        jar = self.cookies.setdefault(host, {})
        if jar:
            req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in jar.items()))
        try:
            res = self.opener.open(req, timeout=60)
        except urllib.error.HTTPError as e:
            res = e
        for line in res.headers.get_all("Set-Cookie") or []:
            name, _, rest = line.partition("=")
            value = rest.split(";", 1)[0]
            if value in ("", '""') or "Max-Age=0" in line:
                jar.pop(name.strip(), None)
            else:
                jar[name.strip()] = value
        return res.status, res.headers, res.read().decode("utf-8", "replace")

    def api(self, method, path, body=None):
        headers = {"Content-Type": "application/json", "X-Requested-With": "patchwright"}
        data = None if body is None else json.dumps(body).encode()
        status, _, text = self.request(method, PW + "/api/v1" + path, data, headers)
        try:
            return status, json.loads(text) if text else None
        except ValueError:
            return status, text

    def sso(self, user, password=USER_PASSWORD):
        """Signs in through Keycloak. Returns the last Location Patchwright
        sent, or Keycloak's page when it did not send the browser back."""
        status, headers, text = self.request("GET", PW + "/api/v1/auth/oidc/login?return_to=/servers")
        assert status == 302, f"login did not redirect ({status})"
        status, headers, text = self.request("GET", headers["Location"])
        form = re.search(r'action="([^"]*login-actions/authenticate[^"]*)"', text)
        assert form, f"no Keycloak login form ({status})"
        body = urllib.parse.urlencode({"username": user, "password": password}).encode()
        status, headers, text = self.request("POST", html.unescape(form.group(1)), body,
                                             {"Content-Type": "application/x-www-form-urlencoded"})
        if status != 302:
            return text
        status, headers, _ = self.request("GET", headers["Location"])
        return headers.get("Location", "")


failed = 0


def check(name, fn):
    global failed
    try:
        fn()
        print("PASS", name, flush=True)
    except Exception as e:  # noqa: BLE001 - every failure is a test result
        failed += 1
        print("FAIL", name, "-", e, flush=True)


def want(got, expected, what):
    assert got == expected, f"{what}: got {got!r}, want {expected!r}"


def wait_for_keycloak():
    for _ in range(120):
        try:
            with urllib.request.urlopen(KC + "/realms/pwtest/.well-known/openid-configuration", timeout=5):
                return
        except OSError:
            time.sleep(2)
    raise SystemExit("FAIL Keycloak did not come up with the pwtest realm")


def roles(me):
    return json.dumps(me.get("roles")), json.dumps(me.get("group_roles"))


wait_for_keycloak()
admin = Browser()
state = {}


def local_admin():
    status, me = admin.api("POST", "/auth/login", {"username": "admin", "password": ADMIN_PASSWORD})
    want(status, 200, "local login")
    status, providers = admin.api("GET", "/auth/providers")
    want(providers["oidc"], {"enabled": True, "name": "Keycloak"}, "providers.oidc")


def setup():
    ids = {}
    for name, address in (("web-01", "192.0.2.10"), ("db-01", "192.0.2.20")):
        status, server = admin.api("POST", "/servers", {"name": name, "address": address, "transports": ["ssh"]})
        want(status, 201, f"create {name}")
        ids[name] = server["id"]
    status, _ = admin.api("POST", "/groups", {"name": "web", "server_ids": [ids["web-01"]]})
    want(status, 201, "create group")
    mapping = lambda value, role, scope: {"provider": "oidc", "claim_value": value, "role": role, "scope": scope}
    status, body = admin.api("PUT", "/role-mappings", {"items": [
        mapping("patch-admin", "admin", ""), mapping("patch-viewer", "viewer", ""),
        mapping("patch-web-ops", "operator", "group:web")]})
    want(status, 200, f"role mappings {body}")
    state.update(ids)


def sso_admin():
    b = Browser()
    want(b.sso("sso-admin"), "/servers", "where the browser ends up")
    status, me = b.api("GET", "/auth/me")
    want(status, 200, "me")
    want(me["username"], "sso-admin", "username")
    want(b.api("GET", "/users")[0], 200, "admin may list users")
    want(b.api("POST", "/auth/logout")[0], 204, "logout")
    want(b.api("GET", "/auth/me")[0], 401, "session after logout")


def sso_viewer():
    b = Browser()
    b.sso("sso-viewer")
    status, servers = b.api("GET", "/servers")
    want(status, 200, "viewer lists servers")
    want(sorted(s["name"] for s in servers["items"]), ["db-01", "web-01"], "servers seen")
    want(b.api("POST", f"/servers/{state['web-01']}/scan")[0], 403, "viewer may not scan")
    want(b.api("GET", "/users")[0], 403, "viewer may not list users")


def sso_group_operator():
    b = Browser()
    b.sso("sso-webops")
    status, servers = b.api("GET", "/servers")
    want(status, 200, "scoped operator lists servers")
    want([s["name"] for s in servers["items"]], ["web-01"], "only the group's server")
    want(b.api("GET", f"/servers/{state['db-01']}")[0], 404, "server outside the group")
    want(b.api("POST", f"/servers/{state['web-01']}/scan")[0], 202, "scan in the group")


def sso_unmapped():
    b = Browser()
    want(b.sso("sso-nobody"), "/servers", "may sign in")
    status, me = b.api("GET", "/auth/me")
    want(status, 200, "me")
    assert not me.get("roles") and not me.get("group_roles"), f"has roles {roles(me)}"
    status, servers = b.api("GET", "/servers")
    assert status == 403 or not servers["items"], f"sees servers: {status} {servers}"


def wrong_password():
    b = Browser()
    page = b.sso("sso-admin", "not-the-password")
    assert "Invalid username or password" in page, "Keycloak did not refuse the password"
    want(b.api("GET", "/auth/me")[0], 401, "no session")


def forged_state():
    b = Browser()
    b.request("GET", PW + "/api/v1/auth/oidc/login")
    status, headers, _ = b.request("GET", PW + "/api/v1/auth/oidc/callback?state=forged&code=forged")
    want((status, headers.get("Location")), (302, "/login?error=sso_failed"), "forged callback")
    want(b.api("GET", "/auth/me")[0], 401, "no session")


def role_removed():
    kc = Browser()
    body = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                   "username": "kcadmin", "password": KC_ADMIN_PASSWORD}).encode()
    status, _, text = kc.request("POST", KC + "/realms/master/protocol/openid-connect/token", body,
                                 {"Content-Type": "application/x-www-form-urlencoded"})
    want(status, 200, "Keycloak admin login")
    auth = {"Authorization": "Bearer " + json.loads(text)["access_token"], "Content-Type": "application/json"}
    base = KC + "/admin/realms/pwtest"
    user = json.loads(kc.request("GET", base + "/users?username=sso-viewer&exact=true", headers=auth)[2])[0]
    role = json.loads(kc.request("GET", base + "/roles/patch-viewer", headers=auth)[2])
    status, _, text = kc.request("DELETE", f"{base}/users/{user['id']}/role-mappings/realm",
                                 json.dumps([role]).encode(), auth)
    want(status, 204, f"remove the role {text}")
    b = Browser()
    b.sso("sso-viewer")
    status, me = b.api("GET", "/auth/me")
    want(status, 200, "me")
    assert not me.get("roles"), f"role kept after removal: {roles(me)}"


check("local admin still signs in and the SSO button is offered", local_admin)
check("servers, a group and role mappings are set up", setup)
check("SSO admin role, logout", sso_admin)
check("SSO viewer can read but not change", sso_viewer)
check("SSO operator is limited to its server group", sso_group_operator)
check("SSO user with no mapped role sees nothing", sso_unmapped)
check("wrong password gives no session", wrong_password)
check("forged callback is refused", forged_state)
check("removing the role in Keycloak removes it at the next login", role_removed)
print(f"{'FAILED' if failed else 'OK'}: {failed} failed")
raise SystemExit(1 if failed else 0)
