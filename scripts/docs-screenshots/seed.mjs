// Seeds a fresh Patchwright with the demo data used by the documentation
// screenshots (see README.md in this folder).
//
//   PW_URL=https://localhost:8444 PW_ADMIN_PASSWORD=... node seed.mjs
//
// Everything that has a public API goes through it. What a scan would have
// found (packages, pending updates, job history) cannot be made up through
// the API, so the seed.sql step writes it directly; run.sh does both.
import { generateKeyPairSync } from "node:crypto";

const base = (process.env.PW_URL ?? "https://localhost:8444") + "/api/v1";
const password = process.env.PW_ADMIN_PASSWORD;
if (!password) throw new Error("set PW_ADMIN_PASSWORD");

let cookie = "";
async function call(method, path, body, raw) {
  const res = await fetch(base + path, {
    method,
    headers: {
      "X-Requested-With": "patchwright",
      ...(cookie ? { cookie } : {}),
      ...(body && !raw ? { "content-type": "application/json" } : {}),
    },
    body: raw ?? (body ? JSON.stringify(body) : undefined),
  });
  const set = res.headers.get("set-cookie");
  if (set) cookie = set.split(";")[0];
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text}`);
  return text ? JSON.parse(text) : null;
}

await call("POST", "/auth/login", { username: "admin", password });

// Re-running is harmless: the seed stops if it has already been applied.
if ((await call("GET", "/servers")).items.length > 0) {
  console.log("already seeded");
  process.exit(0);
}

// Credentials (secrets are write-only; these are throwaway values).
const { privateKey } = generateKeyPairSync("ed25519");
const key = await call("POST", "/credentials", {
  name: "linux-ops-key", account_type: "linux_local", ssh_auth: "key", username: "patchwright", sudo: true,
  secret: { private_key: privateKey.export({ type: "pkcs8", format: "pem" }) },
});
const win = await call("POST", "/credentials", {
  name: "windows-admin", account_type: "directory", windows_auth: "ntlm", username: "LAB\\svc-patchwright",
  secret: { password: "demo-only-not-a-real-password" },
});

// Password rotation: the account changes its own password, and Patchwright
// retries when the domain's minimum password age blocks it. (seed.sql sets
// the "last result" columns; the real thing needs a domain controller.)
await call("PUT", `/credentials/${win.id}/rotation`, {
  auto_rotate: true, interval_days: 30, rotate_on_submit: true, ldap: { url: "ldaps://dc-01.lab.example" },
});
const kerb = await call("POST", "/credentials", {
  name: "domain-patch-account", account_type: "directory", windows_auth: "kerberos", ssh_auth: "cert", username: "svc-patch@corp.lab.example",
  sudo: true, secret: { password: "demo-only-not-a-real-password" },
});
await call("PUT", `/credentials/${kerb.id}/rotation`, { auto_rotate: false, interval_days: 14, rotate_on_submit: true, ldap: {} });

// SSH certificates: no stored secret; Patchwright's CA signs a short-lived
// certificate per connection. A staged rotation puts a second CA key in view.
await call("POST", "/credentials", { name: "linux-prod-cert", account_type: "directory", windows_auth: "ntlm", ssh_auth: "cert", username: "CORP\\svc-patch", sudo: true });
await call("POST", "/ssh-ca/rotate", {});

// Servers.
const defs = [
  ["web-01", "10.20.1.11", ["ssh", "agent"], key, ["web", "prod"]],
  ["web-02", "10.20.1.12", ["ssh"], key, ["web", "prod"]],
  ["app-01", "10.20.2.21", ["ssh"], key, ["app", "prod"]],
  ["db-01", "10.20.3.31", ["ssh"], key, ["db", "prod"]],
  ["db-02", "10.20.3.32", ["ssh"], key, ["db", "prod"]],
  ["amzn-01", "10.20.4.41", ["ssh"], key, ["tools"]],
  ["dc-01", "10.20.5.51", ["winrm"], win, ["identity", "prod"]],
  ["dc-02", "10.20.5.52", ["winrm"], win, ["identity", "prod"]],
  ["file-01", "10.20.5.61", ["winrm", "agent"], win, ["files"]],
  ["build-01", "build-01.lab.example", ["ssh"], key, ["ci"]],
  ["legacy-01", "10.20.5.71", ["winrm"], win, ["legacy"]],
];
const id = {};
for (const [name, address, transports, cred, tags] of defs) {
  const s = await call("POST", "/servers", {
    name, address, transports, credential_id: cred.id, tags,
    port: 0, winrm_https: true, winrm_insecure: false,
  });
  id[name] = s.id;
}

// Groups. Web tier shares one credential; Databases is a two-node HA cluster.
const mk = (name, description, names, extra = {}) =>
  call("POST", "/groups", { name, description, server_ids: names.map((n) => id[n]), ...extra });
const gWeb = await mk("Web tier", "Public web servers", ["web-01", "web-02"], { default_credential_id: key.id });
const gDb = await mk("Databases", "Production databases", ["db-01", "db-02"], { ha_cluster: true, redundancy: "majority" });
await mk("Identity", "Domain controllers", ["dc-01", "dc-02"]);
await mk("Lab", "Everything else", ["amzn-01", "build-01", "file-01", "app-01"]);
// A dynamic group: its members are whatever the rule matches, now and later.
await call("POST", "/groups", { name: "Production", description: "Everything tagged prod", rule: "tag:prod" });
await call("POST", "/saved-searches", { name: "Production without databases", query: "tag:prod -tag:db" });

// Reboot order: database first, then the application, then the web tier.
for (const [a, b] of [["db-01", "app-01"], ["db-02", "app-01"], ["app-01", "web-01"], ["app-01", "web-02"], ["dc-01", "dc-02"]]) {
  await call("POST", "/reboot-dependencies", { before_server_id: id[a], after_server_id: id[b] });
}

// Group to group: every database node reboots before any web server.
await call("POST", "/reboot-dependencies", { before_group_id: gDb.id, after_group_id: gWeb.id });

// People.
await call("POST", "/users", { username: "pat.operator", display_name: "Pat Operator", email: "pat@lab.example", password: "demo-operator-pw-1", roles: ["operator"] });
await call("POST", "/users", { username: "val.viewer", display_name: "Val Viewer", email: "val@lab.example", password: "demo-viewer-pw-1", roles: ["viewer"] });

// SSO role mappings and an OS-level snapshot provider.
await call("PUT", "/role-mappings", { items: [
  { provider: "oidc", claim_value: "patchwright-admins", role: "admin", scope: "" },
  { provider: "oidc", claim_value: "patch-operators", role: "operator", scope: "" },
  { provider: "oidc", claim_value: "web-team", role: "operator", scope: "group:Web tier" },
] });
await call("POST", "/snapshot-providers", { name: "os-level", kind: "os", retention_hours: 72, settings: { lvm_snapshot_percent: 20, enable_system_protection: false } });
const vcenter = await call("POST", "/snapshot-providers", {
  name: "lab-vcenter", kind: "vmware", retention_hours: 24, settings: { endpoint: "vcenter.lab.example" },
  secret: { username: "svc-patchwright", password: "demo-only-not-a-real-password" },
});
// Snapshot policies: group defaults, and per-server overrides.
await call("PUT", `/groups/${gWeb.id}/snapshot-policy`, { mode: "hypervisor", provider_id: vcenter.id });
await call("PUT", `/groups/${gDb.id}/snapshot-policy`, { mode: "os" });
await call("PUT", `/servers/${id["web-02"]}/snapshot-policy`, { mode: "os", method: "lvm" });
await call("PUT", `/servers/${id["build-01"]}/snapshot-policy`, { mode: "none" });

// Validation script, deployment plan and schedule.
const script = await call("POST", "/validation-scripts", {
  name: "nginx answers", os_family: "linux", shell: "posix", timeout_sec: 60,
  script: "#!/bin/sh\ncurl -fsS http://localhost/healthz >/dev/null\n",
});
// Settings of a built-in script: the Databases cluster's health check, and
// web-01's own services.
const expected = (await call("GET", "/validation-scripts")).items.find((x) => x.builtin_key === "linux-validate-expected-state");
await call("PATCH", `/groups/${gDb.id}`, { validation_script_id: expected.id });
await call("PUT", `/script-settings/group/${gDb.id}/${expected.id}`, { params: { SERVICES: "postgresql sshd", TCP_PORTS: "22 5432" } });
await call("PUT", `/script-settings/server/${id["web-01"]}/${expected.id}`, { params: { SERVICES: "nginx sshd", TCP_PORTS: "22 443" } });
const plan = await call("POST", "/deployment-plans", {
  name: "Weekend security updates", target_group_ids: [], target_server_ids: ["web-01", "web-02", "app-01", "db-01", "db-02"].map((n) => id[n]),
  snapshot: false, snapshot_required: false, install: { security_only: true }, reboot: "if_required",
  checks: [{ kind: "service_running", arg: "nginx" }],
  validations: [{ script_id: script.id, version: 0 }],
  revert_on_failure: false, max_parallel: 2, max_failures: 1, health_check_timeout_sec: 600,
});
await call("POST", "/schedules", {
  plan_id: plan.id, name: "Saturday night", cron: "0 22 * * 6", tz: "Europe/Berlin", enabled: true,
  maintenance_window: { weekdays: [6], start: "21:00", end: "05:00", tz: "Europe/Berlin" },
});

// A baseline for the web tier: two revisions, followed by the group, with a
// hold on web-01 that keeps nginx on 1.24.0.
const web = await call("POST", "/baselines", {
  name: "web-prod", description: "Packages the public web tier runs", os_family: "linux", kind: "standard",
  entries: [
    { name: "openssl", version: "3.0.13-0ubuntu3.4" }, { name: "curl", version: "8.5.0-2ubuntu10.4" },
    { name: "nginx", version: "1.24.0-2ubuntu7" },
  ],
});
await call("POST", `/baselines/${web.id}/revisions`, {
  note: "December security round, tested on web-02",
  entries: [
    { name: "openssl", version: "3.0.13-0ubuntu3.5" }, { name: "curl", version: "8.5.0-2ubuntu10.5" },
    { name: "nginx", version: "1.24.0-2ubuntu7.1" }, { name: "bash", version: "5.2.21-2ubuntu4" },
  ],
});
await call("PUT", `/baselines/${web.id}/assignments`, { group_id: gWeb.id });
// A floor and a deny list for the same group.
const floor = await call("POST", "/baselines", {
  name: "min-nginx", description: "Fixes CVE-2024-7347", os_family: "linux", kind: "minimum",
  entries: [{ name: "nginx", version: "1.24.0-2ubuntu7.1" }],
});
await call("PUT", `/baselines/${floor.id}/assignments`, { group_id: gWeb.id });
const deny = await call("POST", "/baselines", {
  name: "no-old-curl", description: "curl 8.5.0-2ubuntu10.4 breaks the proxy auth", os_family: "linux", kind: "deny",
  entries: [{ name: "curl", version: "8.5.0-2ubuntu10.4" }],
});
await call("PUT", `/baselines/${deny.id}/assignments`, { group_id: gWeb.id });
// A baseline that holds Amazon Linux 2023 servers on one release.
await call("POST", "/baselines", {
  name: "al2023-release", description: "Amazon Linux 2023 stays on the October release", os_family: "linux", os_release: "amzn 2023", kind: "standard",
  entries: [{ name: "@release", version: "2023.6.20241010" }],
});
// Two baselines that do not fit what follows them, for the misconfiguration
// report: one scoped to a release no web server runs, and one without a
// release scope whose versions are built for RHEL 9.
const ub26 = await call("POST", "/baselines", {
  name: "ubuntu-26-test", description: "Test servers run Ubuntu 26.04", os_family: "linux", os_release: "ubuntu 26.04", kind: "standard",
  entries: [{ name: "openssl", version: "3.4.0-1ubuntu1" }],
});
await call("PUT", `/baselines/${ub26.id}/assignments`, { group_id: gWeb.id });
const el9 = await call("POST", "/baselines", {
  name: "openssl-el9", description: "OpenSSL for the RHEL 9 servers", os_family: "linux", kind: "standard",
  entries: [{ name: "openssl", version: "3.0.7-27.el9" }],
});
await call("PUT", `/baselines/${el9.id}/assignments`, { server_id: id["web-02"] });
// A baseline that publishes from the Web tier group after successful deployments, with approval on.
const canary = await call("POST", "/baselines", {
  name: "web-canary", description: "Whatever last worked on the Web tier", os_family: "linux", kind: "standard",
  entries: [{ name: "curl", version: "8.5.0-2ubuntu10.4" }, { name: "nginx", version: "1.24.0-2ubuntu7" }],
});
await call("PATCH", `/baselines/${canary.id}`, { auto_publish: { source_group_id: gWeb.id, require_approval: true } });
await call("POST", `/servers/${id["web-01"]}/holds`, { name: "nginx", version_glob: "1.24.*", reason: "Vendor module is built for 1.24.0" });

// A package to deploy.
const form = new FormData();
form.set("name", "contoso-agent"); form.set("version", "4.2.1"); form.set("os_family", "linux");
form.set("install_command", "dpkg -i {file}"); form.set("notes", "Internal monitoring agent");
form.set("file", new Blob(["demo package contents\n"]), "contoso-agent_4.2.1_amd64.deb");
await call("POST", "/artifacts", null, form);

// Service accounts for scripts.
const ci = await call("POST", "/service-accounts", { name: "lab-test-runner", description: "Runs the nightly lab tests and pulls error bundles", roles: ["operator"] });
await call("POST", `/service-accounts/${ci.id}/keys`, { name: "nightly run", scopes: ["servers:read", "jobs:write", "error-bundles:read"], expiry_days: 90 });
await call("POST", "/service-accounts", { name: "reporting", description: "Reads inventory for the weekly report", roles: ["viewer"], group_roles: [] });

console.log("seeded", Object.keys(id).length, "servers");
