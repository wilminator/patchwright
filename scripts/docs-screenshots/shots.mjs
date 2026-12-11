// The list of documentation screenshots: one entry per file in docs/images.
// capture.mjs takes them; check-docs.mjs checks that the docs use exactly
// these. To add a screenshot, add an entry here, run
// scripts/docs-screenshots/run.sh and refer to images/<name>.png in a doc.
import { catalogSearch, winrmCheck } from "./fixtures.mjs";

const click = (name) => (p) => p.getByRole("button", { name }).first().click();
const tab = (name) => (p) => p.getByRole("tab", { name }).or(p.getByRole("button", { name, exact: true })).first().click();

// Server ids follow the creation order in seed.mjs.
export const SERVER = { "web-01": 1, "web-02": 2, "app-01": 3, "db-01": 4, "db-02": 5, "amzn-01": 6, "dc-01": 7, "dc-02": 8, "file-01": 9, "build-01": 10 };

// Serve a canned JSON answer for matching requests (see fixtures.mjs).
const mock = (glob, body) => (p) => p.route(glob, (r) => r.fulfill({ json: typeof body === "function" ? body() : body }));
const then = (...steps) => async (p) => { for (const s of steps) await s(p); };

/** @type {{name: string, path: string, step?: (p: import("playwright").Page) => Promise<void>, height?: number}[]} */
export const SHOTS = [
  { name: "servers", path: "/servers" },
  { name: "server-add", path: "/servers/new" },
  { name: "server-updates", path: `/servers/${SERVER["web-01"]}` },
  { name: "server-packages", path: `/servers/${SERVER["web-01"]}`, step: tab("Packages") },
  { name: "server-jobs", path: `/servers/${SERVER["web-01"]}`, step: tab("Jobs") },
  { name: "server-reboot-dependencies", path: `/servers/${SERVER["app-01"]}`, step: tab("Reboot dependencies") },
  { name: "groups/groups-list", path: "/groups" },
  { name: "server-snapshots", path: `/servers/${SERVER["web-01"]}`, step: tab("Snapshots") },
  { name: "server-host-key-changed", path: `/servers/${SERVER["db-02"]}` },
  { name: "server-windows", path: `/servers/${SERVER["dc-01"]}`, height: 960 },
  {
    name: "server-winrm-https", path: `/servers/${SERVER["dc-01"]}`, height: 1440,
    step: then(mock("**/api/v1/servers/*/winrm-https*", () => winrmCheck(SERVER["dc-01"], "10.20.5.51")), tab("WinRM HTTPS"), click("Run check"),
      (p) => p.getByText("ran over winrm").waitFor()),
  },
  { name: "credentials", path: "/credentials" },
  { name: "credential-add", path: "/credentials", step: click("Add credential") },
  { name: "jobs", path: "/jobs" },
  { name: "dependencies", path: "/dependencies" },
  { name: "deployments", path: "/deployments" },
  { name: "deployment-plan-new", path: "/deployments", height: 1300, step: click(/New plan/) },
  { name: "schedules", path: "/schedules" },
  { name: "validation-scripts", path: "/validation-scripts" },
  { name: "apps", path: "/apps" },
  { name: "artifacts", path: "/artifacts" },
  { name: "artifact-upload", path: "/artifacts", step: click(/Upload/) },
  {
    name: "artifact-catalog-search", path: "/artifacts", height: 900,
    step: then(mock("**/api/v1/microsoft-catalog/search*", catalogSearch), click("Import from Microsoft Update Catalog"),
      (p) => p.getByPlaceholder(/KB number/).fill("KB5048654"), click("Search"), (p) => p.getByText("Security Updates").first().waitFor()),
  },
  { name: "agents", path: "/agents" },
  { name: "agent-install-command", path: "/agents", step: click("Get install command") },
  { name: "snapshot-providers", path: "/snapshot-providers" },
  { name: "snapshot-provider-add", path: "/snapshot-providers", step: click(/Add/) },
  { name: "users", path: "/users" },
  { name: "user-add", path: "/users", step: click(/Add/) },
  { name: "role-mappings", path: "/role-mappings" },
  { name: "audit", path: "/audit" },
  { name: "reports", path: "/reports" },
  { name: "report-available-updates", path: "/reports/available-updates" },
];

/** Every screenshot name, including the sign-in page that capture.mjs takes first. */
export const NAMES = ["login", ...SHOTS.map((s) => s.name)];
