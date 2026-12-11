import { test } from "node:test";
import assert from "node:assert/strict";
import { haSummary, parseRedundancy } from "./redundancy.ts";

test("parseRedundancy matches the Go rules", () => {
  const cases: [string, string, number, number][] = [
    ["", "N+1", 4, 3],
    ["n + 2", "N+2", 5, 3],
    ["N", "N", 3, 3],
    ["50%+1", "50%+1", 4, 3],
    ["50%+1", "50%+1", 3, 2],
    ["50%+1", "50%+1", 5, 3],
    ["50%", "50%", 4, 2],
    ["66%", "66%", 3, 2],
    ["2", "2", 5, 2],
    ["N+5", "N+5", 3, 0],
  ];
  for (const [input, text, size, min] of cases) {
    const r = parseRedundancy(input);
    assert.notEqual(typeof r, "string", input);
    if (typeof r === "string") continue;
    assert.equal(r.text, text, input);
    assert.equal(r.minOnline(size), min, input);
  }
  for (const bad of ["N-1", "x", "150%", "0%", "50%-1"]) assert.equal(typeof parseRedundancy(bad), "string", bad);
});

test("haSummary counts offline members against the budget", () => {
  const servers = new Map([
    [1, { last_scan_status: "ok" }],
    [2, { last_scan_status: "ok" }],
    [3, { last_scan_status: "error" }],
  ]);
  const g = { server_ids: [1, 2, 3], redundancy: "N+1", settle_seconds: 300, drain_script_id: null, resume_script_id: null };
  assert.equal(haSummary(g, servers).maxDown, 0);
  assert.equal(haSummary({ ...g, redundancy: "1" }, servers).maxDown, 1);
});
