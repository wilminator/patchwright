// The list of documentation screenshots: one entry per file in docs/images.
// capture.mjs takes them; check-docs.mjs checks that the docs use exactly
// these. To add a screenshot, add an entry here, run
// scripts/docs-screenshots/run.sh and refer to images/<name>.png in a doc.
import { rotationCheck, catalogSearch, importApplied, importPreview, importSources, hostState, scriptTestFailed, undoCheck, winrmCheck, remoteAccessApplied } from "./fixtures.mjs";

const click = (name) => (p) => p.getByRole("button", { name }).first().click();
const openRotation = (cred) => (p) => p.getByRole("row", { name: new RegExp(cred) }).getByRole("button", { name: "Rotation" }).click();
const tab = (name) => (p) => p.getByRole("tab", { name }).or(p.getByRole("button", { name, exact: true })).first().click();

// Server ids follow the creation order in seed.mjs.
export const SERVER = { "web-01": 1, "web-02": 2, "app-01": 3, "db-01": 4, "db-02": 5, "amzn-01": 6, "dc-01": 7, "dc-02": 8, "file-01": 9, "build-01": 10, "legacy-01": 11 };

// Serve a canned JSON answer for matching requests (see fixtures.mjs).
const mock = (glob, body) => (p) => p.route(glob, (r) => r.fulfill({ json: typeof body === "function" ? body() : body }));
const editGroup = (name) => (p) => p.getByRole("row", { name: new RegExp(name) }).getByRole("button", { name: "Edit" }).click();
// The demo agents are not connected to a gateway, so their rows would be
// "offline" and their Update buttons disabled. Show the ones that can update
// themselves as connected, as they are on a live system.
const agentsOnline = (p) =>
  p.route(/\/api\/v1\/agents(\?.*)?$/, async (r) => {
    const res = await r.fetch();
    const body = await res.json();
    for (const a of body.items ?? []) if (a.update_supported) a.connected = true;
    for (const a of body.items ?? []) if (a.connected) delete a.update_unavailable;
    await r.fulfill({ response: res, json: body });
  });
const updateResult = {
  started: 1, skipped: 1, failed: 0,
  results: [
    { agent_id: "agt_web-01", hostname: "web-01", status: "started", from: "1.0.0", to: "dev", message: "updating 1.0.0 to dev; the agent restarts in a few seconds" },
    { agent_id: "agt_db-01", hostname: "db-01", status: "skipped", from: "0.9.0", message: "this agent cannot update itself (it is too old, or not running as the installed service); redeploy it from its server's page, or run install --force on the host" },
  ],
};
const then = (...steps) => async (p) => { for (const s of steps) await s(p); };

/** @type {{name: string, path: string, step?: (p: import("playwright").Page) => Promise<void>, height?: number}[]} */
export const SHOTS = [
  { name: "servers", path: "/servers" },
  {
    name: "servers-os-filter", path: "/servers", height: 640,
    step: then((p) => p.getByLabel("OS family").selectOption("ubuntu"), (p) => p.getByLabel("OS release").selectOption({ index: 1 })),
  },
  { name: "servers-saved-search", path: "/servers?q=tag%3Aprod%20-tag%3Adb", height: 640 },
  { name: "server-add", path: "/servers/new" },
  { name: "server-updates", path: `/servers/${SERVER["web-01"]}` },
  { name: "servers-unsupported", path: "/servers", height: 640 },
  { name: "server-unsupported", path: `/servers/${SERVER["legacy-01"]}`, height: 640 },
  { name: "server-release-notice", path: `/servers/${SERVER["amzn-01"]}`, height: 640 },
  { name: "server-packages", path: `/servers/${SERVER["web-01"]}`, step: tab("Packages") },
  { name: "server-jobs", path: `/servers/${SERVER["web-01"]}`, step: tab("Jobs") },
  { name: "server-reboot-dependencies", path: `/servers/${SERVER["app-01"]}`, step: tab("Reboot dependencies") },
  { name: "server-script-settings", path: `/servers/${SERVER["web-01"]}`, height: 1100,
    step: then(tab("Script settings"), (p) => p.getByLabel("Script to set values for").selectOption({ label: "Linux - validate expected services and ports (validation)" }),
      (p) => p.getByLabel("Services that must be active").waitFor()) },
  { name: "server-snapshots", path: `/servers/${SERVER["web-01"]}`, step: tab("Snapshots") },
  { name: "server-host-key-changed", path: `/servers/${SERVER["db-02"]}` },
  { name: "server-windows", path: `/servers/${SERVER["dc-01"]}`, height: 960 },
  {
    name: "server-winrm-https", path: `/servers/${SERVER["dc-01"]}`, height: 1440,
    step: then(mock("**/api/v1/servers/*/winrm-https*", () => winrmCheck(SERVER["dc-01"], "10.20.5.51")), tab("WinRM HTTPS"), click("Run check"),
      (p) => p.getByText("ran over winrm").waitFor()),
  },
  {
    name: "server-remote-access", path: `/servers/${SERVER["dc-01"]}`, height: 1500,
    step: then(mock("**/api/v1/servers/*/remote-access/configure", () => remoteAccessApplied(SERVER["dc-01"], "10.20.5.51")), tab("Remote access"),
      (p) => p.getByRole("button", { name: "Preview (changes nothing)" }).click(), (p) => p.getByText("Changes", { exact: true }).waitFor()),
  },
  {
    name: "server-reboot-callback", path: `/servers/${SERVER["dc-01"]}`, height: 640,
    step: then(mock("**/api/v1/servers/*/reboot-callback", { mode: "on", effective: true, available: true }), tab("Reboot callback"),
      (p) => p.getByLabel("Reboot callback for this server").waitFor()),
  },
  { name: "credentials", path: "/credentials" },
  { name: "credential-add", path: "/credentials", height: 1150, step: click("Add credential") },
  { name: "credential-add-cert", path: "/credentials", height: 1150, step: then(click("Add credential"), (p) => p.getByLabel("SSH signs in with").selectOption("cert")) },
  { name: "ssh-certificates", path: "/ssh-certificates", height: 1900 },
  { name: "credential-rotation", path: "/credentials", height: 960, step: openRotation("windows-admin") },
  {
    name: "credential-rotation-check", path: "/credentials", height: 1100,
    step: then(mock("**/api/v1/credentials/*/rotation/check", rotationCheck), openRotation("domain-patch-account"), click("Check"),
      (p) => p.getByText("Rotation is blocked right now.").waitFor()),
  },
  { name: "groups-list", path: "/groups" },
  { name: "new-group", path: "/groups", height: 1000, step: click("Add group") },
  { name: "group-shared-settings", path: "/groups", height: 1000, step: editGroup("Web tier") },
  { name: "group-ha-cluster", path: "/groups", height: 1300, step: editGroup("Databases") },
  {
    name: "group-ha-minimum", path: "/groups", height: 1300,
    step: then(editGroup("Databases"), (p) => p.getByLabel("Redundancy mode").selectOption("minimum")),
  },
  {
    name: "group-script-settings", path: "/groups", height: 1500,
    step: then(editGroup("Databases"), (p) => p.getByText(/^Settings: Linux - validate expected/).click()),
  },
  { name: "group-dynamic", path: "/groups", height: 1000, step: editGroup("^Production Everything") },
  { name: "group-delete", path: "/groups", step: (p) => p.getByRole("row", { name: /Lab/ }).getByRole("button", { name: "Delete" }).click() },
  { name: "graph-groups", path: "/dependencies", step: tab("Groups") },
  { name: "jobs", path: "/jobs" },
  {
    name: "job-progress", path: "/jobs", height: 760,
    step: then((p) => p.getByRole("row", { name: /dc-02.*running/ }).getByRole("link").first().click(), (p) => p.getByTestId("job-progress").waitFor()),
  },
  {
    name: "job-incomplete", path: "/jobs", height: 700,
    step: then((p) => p.getByRole("row", { name: /file-01.*incomplete/ }).getByRole("link").first().click(), (p) => p.getByText("1 did not install").first().waitFor()),
  },
  {
    name: "job-error-bundle", path: "/jobs", height: 640,
    step: then((p) => p.getByRole("row", { name: /build-01.*failed/ }).getByRole("link").first().click(), (p) => p.getByRole("link", { name: "Download error bundle" }).waitFor()),
  },
  { name: "settings-error-bundles", path: "/settings", height: 1500, step: (p) => p.getByText("Keep error bundles for").waitFor() },
  { name: "service-accounts", path: "/service-accounts", height: 560 },
  { name: "service-account-new", path: "/service-accounts", height: 900, step: click("Add service account") },
  {
    name: "service-account-keys", path: "/service-accounts", height: 1500,
    step: then((p) => p.getByRole("row", { name: /lab-test-runner/ }).getByRole("button", { name: "Keys" }).click(), (p) => p.getByText("nightly run").first().waitFor()),
  },
  { name: "my-sessions", path: "/my-sessions", height: 460 },
  { name: "device-approve", path: "/device", height: 460 },
  { name: "server-install-progress", path: `/servers/${SERVER["app-01"]}`, height: 560 },
  { name: "dependencies", path: "/dependencies" },
  { name: "deployments", path: "/deployments" },
  {
    name: "deployment-undo-step", path: "/deployments", height: 640,
    step: then(mock("**/api/v1/deployment-plans/*/undo-check", () => undoCheck(SERVER["app-01"])), (p) => p.getByRole("button", { name: "Start", exact: true }).first().click(),
      click("Start deployment"), (p) => p.getByText("These updates cannot be undone").waitFor()),
  },
  {
    name: "deployment-progress", path: "/deployments", height: 800,
    step: then((p) => p.getByRole("row", { name: /Weekend security updates/ }).getByRole("link", { name: /^#\d+$/ }).first().click(), (p) => p.getByText("in this stage").first().waitFor()),
  },
  {
    name: "deployment-plan-new", path: "/deployments", height: 1900,
    step: then(click(/New plan/), (p) => p.getByRole("checkbox", { name: "web-01" }).check(), (p) => p.getByRole("checkbox", { name: "web-02" }).check(),
      (p) => p.getByText("Maintenance windows for the selected servers").waitFor()),
  },
  {
    name: "deployment-script-settings", path: "/deployments", height: 2300,
    step: then(mock("**/api/v1/servers/*/host-state", hostState), click(/New plan/),
      (p) => p.getByLabel(/Linux - validate expected services and ports/).check(),
      (p) => p.getByText(/^Settings: Linux - validate expected/).click(),
      (p) => p.getByLabel("Services that must be active").fill("nginx sshd"),
      (p) => p.getByLabel("Host to ask or test on").selectOption({ label: "web-01" }),
      (p) => p.getByRole("button", { name: "Pick from host" }).first().click(),
      (p) => p.getByText("A high performance web server").waitFor()),
  },
  {
    name: "deployment-script-test", path: "/deployments", height: 2300,
    step: then(mock("**/api/v1/validation-scripts/*/test", scriptTestFailed), click(/New plan/),
      (p) => p.getByLabel(/Linux - validate expected services and ports/).check(),
      (p) => p.getByText(/^Settings: Linux - validate expected/).click(),
      (p) => p.getByLabel("Services that must be active").fill("nginx sshd"),
      (p) => p.getByLabel("TCP ports that must be listening").fill("22 443 8443"),
      (p) => p.getByLabel("Host to ask or test on").selectOption({ label: "web-01" }),
      click("Test on host"), (p) => p.getByText(/Failed: exit code 1/).waitFor()),
  },
  {
    name: "deployment-baselines", path: "/deployments", height: 1100,
    step: then((p) => p.getByRole("row", { name: /Web tier baseline/ }).getByRole("link").first().click(), (p) => p.getByText("Baselines applied").waitFor()),
  },
  {
    name: "deployment-save-baseline", path: "/deployments", height: 900,
    step: then((p) => p.getByRole("row", { name: /Web tier baseline/ }).getByRole("link").first().click(), click("Save as baseline")),
  },
  { name: "baselines", path: "/baselines" },
  { name: "baseline-new", path: "/baselines", height: 900, step: click("New baseline") },
  { name: "baseline-new-deny", path: "/baselines", height: 900, step: then(click("New baseline"), (p) => p.getByLabel("Kind").selectOption("deny")) },
  {
    name: "baseline-new-screen", path: "/baselines", height: 1500,
    step: then(click("New baseline"), (p) => p.getByLabel("Where the versions come from").selectOption({ label: "Screen hosts for a minimum" }),
      (p) => p.getByLabel("Servers and groups").selectOption({ label: "Web tier" }), click("Propose versions"), (p) => p.getByText(/proposed/).waitFor()),
  },
  { name: "baseline-publishing", path: "/baselines", height: 1100, step: then((p) => p.getByRole("button", { name: "web-canary" }).click(), tab(/Publishing/)) },
  { name: "baseline-versions", path: "/baselines", height: 900, step: (p) => p.getByRole("button", { name: "web-prod" }).click() },
  { name: "baseline-revisions", path: "/baselines", height: 900, step: then((p) => p.getByRole("button", { name: "web-prod" }).click(), tab(/Revisions/)) },
  { name: "baseline-findings", path: "/baselines", height: 900, step: then((p) => p.getByRole("button", { name: "no-old-curl" }).click(), tab(/Needs attention/)) },
  { name: "baseline-staging", path: "/baselines", height: 900, step: then((p) => p.getByRole("button", { name: "web-prod" }).click(), tab(/Staging and cache/)) },
  { name: "baseline-assigned", path: "/baselines", height: 900, step: then((p) => p.getByRole("button", { name: "web-prod" }).click(), tab(/Assigned to/)) },
  { name: "baseline-release-pin", path: "/baselines", height: 900, step: (p) => p.getByRole("button", { name: "al2023-release" }).click() },
  {
    name: "baseline-assign-warning", path: "/baselines", height: 900,
    step: then((p) => p.getByRole("button", { name: "ubuntu-26-test" }).click(), tab(/Assigned to/),
      (p) => p.getByLabel("Group or server to add").selectOption({ label: "Databases" }), click("Assign"), (p) => p.getByText(/Saved, but check/).waitFor()),
  },
  { name: "baseline-scope", path: "/baselines", height: 900, step: then((p) => p.getByRole("button", { name: "no-old-curl" }).click(), tab(/^Scope$/)) },
  { name: "server-baselines", path: `/servers/${SERVER["web-01"]}`, height: 1400, step: tab("Baselines and holds") },
  { name: "schedules", path: "/schedules" },
  { name: "schedule-new", path: "/schedules", height: 1500, step: click("New schedule") },
  { name: "settings", path: "/settings" },
  { name: "validation-scripts", path: "/validation-scripts", height: 1000 },
  {
    name: "validation-script-view", path: "/validation-scripts", height: 1000,
    step: then((p) => p.getByRole("row", { name: /validate expected services and ports/ }).filter({ hasText: "Linux" }).getByRole("button", { name: "View" }).click(),
      (p) => p.locator("pre.output").waitFor()),
  },
  {
    name: "validation-script-copy", path: "/validation-scripts", height: 700,
    step: then((p) => p.getByRole("row", { name: /drain \(generic\)/ }).filter({ hasText: "Linux" }).getByRole("button", { name: "Copy" }).click()),
  },
  { name: "apps", path: "/apps" },
  {
    name: "discovery", path: "/discovery", height: 2100,
    step: then(
      (p) => p.getByLabel("Look for").selectOption([{ label: "Java (JRE/JDK) (Runtime)" }, { label: "Log4j 2 (log4j-core jar) (Java library)" }, { label: "PuTTY (Network tool)" }, { label: "OpenSSL libraries (Crypto library)" }]),
      (p) => p.getByLabel("On groups").selectOption({ index: 0 }),
      (p) => p.getByRole("checkbox", { name: "file-01" }).check(),
      (p) => p.getByText("Scan limits and folders").click(),
    ),
  },
  { name: "discovery-add-definition", path: "/discovery", height: 1100, step: then(click("Add definition"), click("Add a way to read the version")) },
  { name: "discovery-cve-feed", path: "/discovery", height: 1500, step: (p) => p.getByText("Programs to hunt for").scrollIntoViewIfNeeded() },
  { name: "report-discovered-apps", path: "/reports/discovery?managed=none" },
  { name: "server-discovered-apps", path: `/servers/${SERVER["web-01"]}`, step: tab("Discovered apps") },
  { name: "repositories", path: "/repositories", height: 1000 },
  { name: "server-direct-updates", path: `/servers/${SERVER["web-01"]}`, height: 1000, step: then(tab("Direct updates and CVEs"), (p) => p.getByLabel("Select openssl").check(), (p) => p.getByLabel("Select curl").check()) },
  { name: "server-offline-scan", path: `/servers/${SERVER["dc-01"]}`, height: 800, step: tab("Offline scan") },
  { name: "artifacts", path: "/artifacts" },
  { name: "artifact-upload", path: "/artifacts", step: click(/Upload/) },
  {
    name: "artifact-catalog-search", path: "/artifacts", height: 900,
    step: then(mock("**/api/v1/microsoft-catalog/search*", catalogSearch), click("Import from Microsoft Update Catalog"),
      (p) => p.getByPlaceholder(/KB number/).fill("KB5048654"), click("Search"), (p) => p.getByText("Security Updates").first().waitFor()),
  },
  { name: "agents", path: "/agents", step: then(agentsOnline, (p) => p.reload(), (p) => p.getByText("outdated").first().waitFor()) },
  {
    name: "agent-update", path: "/agents", height: 760,
    step: then(agentsOnline, (p) => p.reload(), click(/^Update agents/), (p) => p.getByRole("dialog", { name: "Update agents" }).waitFor(),
      (p) => p.getByRole("radio").nth(1).check()),
  },
  {
    name: "agent-update-result", path: "/agents", height: 760,
    step: then(agentsOnline, mock("**/api/v1/agents/update", updateResult), (p) => p.reload(), click(/^Update agents/),
      (p) => p.getByRole("radio").nth(1).check(), click(/^Update \d+ agents? now/), (p) => p.getByText("1 started").waitFor()),
  },
  { name: "agent-install-command", path: "/agents", step: click("Get install command") },
  { name: "agent-remove", path: "/agents", step: click(/^Remove/) },
  { name: "import-sources", path: "/import", height: 700, step: then(mock("**/api/v1/import-sources", importSources), (p) => p.reload(), (p) => p.getByText("corp-test.example.com servers").waitFor()) },
  {
    name: "import-source-ad", path: "/import", height: 1500,
    step: then(mock("**/api/v1/import-sources", importSources), (p) => p.reload(), click("Add source"), (p) => p.getByRole("dialog").waitFor(),
      (p) => p.getByLabel("Name", { exact: true }).fill("corp-prod.example.com Linux servers"),
      (p) => p.getByLabel("Domain controller URL").fill("ldaps://dc1.example.com"),
      (p) => p.getByLabel("Search base (DN)").fill("DC=example,DC=com"),
      (p) => p.getByLabel(/Computers with no recognisable/).selectOption("linux"),
      (p) => p.getByLabel(/Suggest a group/).selectOption("leaf")),
  },
  {
    name: "import-preview", path: "/import", height: 1500,
    step: then(mock("**/api/v1/import-sources", importSources), mock("**/api/v1/import-sources/1/preview", importPreview), (p) => p.reload(),
      click("Preview"), (p) => p.getByRole("cell", { name: "tlnx01", exact: true }).waitFor()),
  },
  {
    name: "import-applied", path: "/import", height: 900,
    step: then(mock("**/api/v1/import-sources", importSources), mock("**/api/v1/import-sources/1/preview", importPreview),
      (p) => p.route("**/api/v1/import-sources/1/apply", (r) => { const keys = r.request().postDataJSON().candidates; r.fulfill({ json: { ...importApplied, items: importApplied.items.filter((i) => keys.includes(i.key)) } }); }), (p) => p.reload(), click("Preview"), (p) => p.getByRole("cell", { name: "tlnx01", exact: true }).waitFor(),
      click(/^Apply \d+ servers?$/), (p) => p.getByText("Done.").waitFor()),
  },
  { name: "import-csv", path: "/import", height: 600, step: tab("CSV file") },
  { name: "snapshot-providers", path: "/snapshot-providers" },
  { name: "snapshot-provider-add", path: "/snapshot-providers", step: click(/Add/) },
  { name: "users", path: "/users" },
  { name: "user-add", path: "/users", step: click(/Add/) },
  { name: "role-mappings", path: "/role-mappings" },
  { name: "audit", path: "/audit" },
  { name: "reports", path: "/reports" },
  { name: "report-misconfigurations", path: "/reports/misconfigurations", height: 900 },
  { name: "report-available-updates", path: "/reports/available-updates" },
];

/** Every screenshot name, including the sign-in page that capture.mjs takes first. */
export const NAMES = ["login", ...SHOTS.map((s) => s.name)];
