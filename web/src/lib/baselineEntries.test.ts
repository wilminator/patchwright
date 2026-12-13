import assert from "node:assert/strict";
import { test } from "node:test";
import { entriesText, parseEntries } from "./baselineEntries.ts";

test("parseEntries reads name, version and optional arch per line", () => {
  const es = parseEntries("curl 8.6.0-1 amd64\n\n# comment\nKB5034441 KB5034441\n");
  assert.deepEqual(es, [
    { name: "curl", version: "8.6.0-1", arch: "amd64" },
    { name: "KB5034441", version: "KB5034441" },
  ]);
  assert.equal(entriesText(es), "curl 8.6.0-1 amd64\nKB5034441 KB5034441");
});
