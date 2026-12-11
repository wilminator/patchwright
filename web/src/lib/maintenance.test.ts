import { test } from "node:test";
import assert from "node:assert/strict";
import { describeWindow, expandTargets, windowsFor } from "./maintenance.ts";

const groups = [{ id: 1, server_ids: [1, 2] }, { id: 2, server_ids: [3] }] as never[];
const plans = [{ id: 10, name: "web", target_group_ids: [1], target_server_ids: null }] as never[];
const win = { weekdays: [6, 0], start: "22:00", end: "04:00", tz: "Europe/Berlin" };

test("describeWindow", () => {
  assert.equal(describeWindow(win), "Sun, Sat 22:00–04:00 Europe/Berlin");
  assert.equal(describeWindow({ weekdays: null, start: "01:00", end: "02:00", tz: "" }), "Every day 01:00–02:00 UTC");
});

test("describeWindow per-server zone", () => {
  assert.equal(describeWindow({ weekdays: [2], start: "01:00", end: "03:00", tz: "server" }), "Tue 01:00–03:00 (each server's local time)");
});

test("expandTargets combines groups and servers", () => {
  assert.deepEqual([...expandTargets([1], [3], groups)].sort(), [1, 2, 3]);
});

test("windowsFor uses schedule targets over plan targets", () => {
  const scheds = [
    { id: 1, name: "plan targets", plan_id: 10, maintenance_window: win, target_group_ids: [], target_server_ids: [] },
    { id: 2, name: "own", plan_id: 10, maintenance_window: win, target_group_ids: [2], target_server_ids: [] },
    { id: 3, name: "no window", plan_id: 10, maintenance_window: null },
  ] as never[];
  const rows = windowsFor(new Set([1, 3]), scheds, plans, groups);
  assert.deepEqual(rows.map((r) => [r.schedule, r.covers]), [["plan targets", 1], ["own", 1]]);
  assert.equal(windowsFor(new Set([9]), scheds, plans, groups).length, 0);
});
