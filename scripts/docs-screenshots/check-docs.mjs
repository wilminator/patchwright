// Checks the documentation rules that can be checked by a program. Needs
// only Node, no browser and no running Patchwright:
//
//   node scripts/docs-screenshots/check-docs.mjs      (make docs-check)
//
// 1. Every image a doc embeds exists, and has alt text.
// 2. Every file in docs/images is embedded by some doc and has an entry in
//    shots.mjs (so `make docs-screenshots` can regenerate it), and every
//    entry in shots.mjs has its file.
// 3. Directions describe the product as it is today, so the directions
//    pages must not contain history or plans ("Phase 2", "later", "not
//    supported yet"). Those belong in docs/decisions.md and
//    docs/roadmap.md, the two pages that are exempt. Text in `code spans`
//    and fenced code blocks is ignored: it may quote an error message.
import { readdirSync, readFileSync, statSync, existsSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { NAMES } from "./shots.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const docs = join(root, "docs");
const problems = [];

function walk(dir) {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}
const mdFiles = [...walk(docs).filter((f) => f.endsWith(".md")), join(root, "README.md")];
const exempt = new Set(["decisions.md", "roadmap.md"].map((f) => join(docs, f)));

const used = new Set();
const bad = [
  [/\bphase\s+[0-9]\b/i, "phase names"],
  [/\(later\)|\blater (release|version|phase)s?\b|\bin (a )?future (release|version)s?\b|\bin the future\b/i, "future plans"],
  [/\b(coming soon|will be added|will come|to be added|for now)\b/i, "future plans"],
  [/\bnot (supported|implemented|available|tested|built) yet\b|\bnot yet (supported|implemented|available|tested|built)\b/i, "'not yet'"],
  [/\b(previously|used to be|was renamed|has been renamed|no longer (supports?|uses?|does))\b/i, "history"],
];

for (const file of mdFiles) {
  const rel = relative(root, file);
  const text = readFileSync(file, "utf8");
  const lines = text.split("\n");
  let fenced = false;
  lines.forEach((line, i) => {
    if (/^\s*(```|~~~)/.test(line)) fenced = !fenced;
    // Image references.
    for (const m of line.matchAll(/!\[([^\]]*)\]\(([^)]+)\)/g)) {
      const [, alt, target] = m;
      if (/^https?:/.test(target)) continue;
      const path = resolve(dirname(file), target.split("#")[0]);
      if (!existsSync(path)) problems.push(`${rel}:${i + 1}: image not found: ${target}`);
      else if (relative(docs, path).startsWith("images")) used.add(path);
      if (!alt.trim()) problems.push(`${rel}:${i + 1}: image has no alt text: ${target}`);
    }
    if (fenced || exempt.has(file)) return;
    const prose = line.replace(/`[^`]*`/g, "");
    for (const [re, what] of bad) {
      const m = prose.match(re);
      if (m) problems.push(`${rel}:${i + 1}: ${what} ("${m[0]}") belongs in docs/decisions.md or docs/roadmap.md, not in directions`);
    }
  });
}

const imagesDir = join(docs, "images");
const files = existsSync(imagesDir) ? readdirSync(imagesDir).filter((f) => f.endsWith(".png")) : [];
for (const f of files) {
  if (!used.has(join(imagesDir, f))) problems.push(`docs/images/${f}: not used by any doc`);
  if (!NAMES.includes(f.replace(/\.png$/, ""))) problems.push(`docs/images/${f}: no entry in scripts/docs-screenshots/shots.mjs, so it cannot be regenerated`);
}
for (const n of NAMES) if (!(n.includes("/") ? existsSync(join(imagesDir, n + ".png")) : files.includes(n + ".png"))) problems.push(`docs/images/${n}.png: listed in shots.mjs but missing; run scripts/docs-screenshots/run.sh`);

if (problems.length) {
  console.error(problems.join("\n"));
  console.error(`\n${problems.length} documentation problem(s).`);
  process.exit(1);
}
console.log(`docs ok: ${mdFiles.length} pages, ${files.length} screenshots`);
