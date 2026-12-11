// Takes the documentation screenshots (docs/images/*.png) from a running,
// seeded Patchwright. Usage (run.sh does all of this for you):
//
//   PW_URL=http://localhost:8080 PW_ADMIN_PASSWORD=... node capture.mjs [outdir]
//
// Every shot is listed in SHOTS: a file name, the page to open and an
// optional step that gets the page into the state the docs describe
// (open a dialog, switch a tab). Docs refer to the files as
// images/<name>.png. scripts/check-docs.mjs fails when a doc points at a
// missing image or an image is not used by any doc.
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { SHOTS } from "./shots.mjs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const url = process.env.PW_URL ?? "http://localhost:8080";
const password = process.env.PW_ADMIN_PASSWORD;
if (!password) throw new Error("set PW_ADMIN_PASSWORD");
const out = resolve(process.argv[2] ?? resolve(dirname(fileURLToPath(import.meta.url)), "../../docs/images"));
mkdirSync(out, { recursive: true });

const browser = await chromium.launch(process.env.PW_CHROMIUM ? { executablePath: process.env.PW_CHROMIUM } : {});
const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 1, colorScheme: "light" });
const page = await ctx.newPage();

// The login page is itself a screenshot, so sign in through the form.
await page.goto(url + "/login");
await page.getByLabel("Username").waitFor();
await page.screenshot({ path: resolve(out, "login.png") });
await page.getByLabel("Username").fill("admin");
await page.getByLabel("Password").fill(password);
await page.getByRole("button", { name: "Sign in" }).click();
await page.waitForURL("**/servers");

let failed = 0;
for (const s of SHOTS) {
  try {
    await page.setViewportSize({ width: 1280, height: s.height ?? 800 });
    await page.unroute("**/*").catch(() => {});
    await page.goto(url + s.path);
    await page.waitForLoadState("networkidle");
    if (s.step) await s.step(page);
    await page.waitForLoadState("networkidle");
    await page.waitForTimeout(700); // layout (the dependency graph) settles
    mkdirSync(dirname(resolve(out, s.name)), { recursive: true });
    await page.screenshot({ path: resolve(out, s.name + ".png") });
    console.log("ok  ", s.name);
  } catch (e) {
    failed++;
    console.error("FAIL", s.name, String(e).split("\n")[0]);
  }
}
await browser.close();
if (failed) process.exit(1);
