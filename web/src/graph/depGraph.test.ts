// Unit tests for depGraph.ts. Run with `npm test` (Node's built-in test
// runner with type stripping; no extra dependencies).

import { test } from "node:test";
import assert from "node:assert/strict";
import { DepGraph, assignClusters, blockedServers, edgeKey, expandRules, focusSet, groupEdges, ruleFromEnds, ruleKey } from "./depGraph.ts";

const e = (b: number, a: number) => ({ before_server_id: b, after_server_id: a });

test("waves level the graph like the planner", () => {
  // 1 -> 2 -> 4, 3 -> 4, 5 alone
  const g = new DepGraph([1, 2, 3, 4, 5], [e(1, 2), e(2, 4), e(3, 4)]);
  const w = g.waves();
  assert.deepEqual(
    [1, 2, 3, 4, 5].map((n) => w.get(n)),
    [0, 1, 0, 2, 0],
  );
});

test("reach follows edges transitively in both directions", () => {
  const g = new DepGraph([], [e(1, 2), e(2, 3), e(9, 3)]);
  assert.deepEqual([...g.reach(1, "down")].sort(), [2, 3]);
  assert.deepEqual([...g.reach(3, "up")].sort(), [1, 2, 9]);
});

test("wouldCycle matches the store's check", () => {
  const g = new DepGraph([], [e(1, 2), e(2, 3)]);
  assert.equal(g.wouldCycle(3, 1), true); // 1->2->3->1
  assert.equal(g.wouldCycle(1, 3), false); // redundant but legal
  assert.equal(g.wouldCycle(4, 4), true);
});

test("cycles finds every node and edge on a loop, and nothing else", () => {
  // 1 -> 2 -> 3 -> 1 is a cycle; 3 -> 4 leaves it; 5 -> 5 self-loop.
  const edges = [e(1, 2), e(2, 3), e(3, 1), e(3, 4), e(5, 5)];
  const c = new DepGraph([], edges).cycles();
  assert.deepEqual([...c.nodes].sort(), [1, 2, 3, 5]);
  assert.deepEqual([...c.edges].sort(), ["1->2", "2->3", "3->1", "5->5"]);
  assert.equal(c.edges.has(edgeKey(e(3, 4))), false);
});

test("cycle members get no wave", () => {
  const g = new DepGraph([], [e(1, 2), e(2, 1), e(2, 3), e(7, 8)]);
  const w = g.waves();
  assert.equal(w.has(1), false);
  assert.equal(w.has(3), false); // downstream of the cycle
  assert.equal(w.get(8), 1);
});

test("a long chain does not overflow the stack", () => {
  const n = 20000;
  const edges = Array.from({ length: n - 1 }, (_, i) => e(i, i + 1));
  const g = new DepGraph([], edges);
  assert.equal(g.cycles().nodes.size, 0);
  assert.equal(g.waves().get(n - 1), n - 1);
});

test("blockedServers marks everything downstream of an unhealthy server", () => {
  const g = new DepGraph([1, 2, 3, 4], [e(1, 2), e(2, 3)]);
  const b = blockedServers(g, [{ id: 1, last_scan_status: "error" }, { id: 4, last_scan_status: "ok" }], new Set());
  assert.deepEqual([...b.keys()].sort(), [2, 3]);
  assert.match(b.get(3)![0], /unhealthy server 1/);
});

test("assignClusters puts a multi-group server in its first chosen group", () => {
  const groups = [
    { id: 10, name: "web", server_ids: [1, 2] },
    { id: 20, name: "db", server_ids: [2, 3] },
    { id: 30, name: "hidden", server_ids: [4] },
  ];
  const { primary, also } = assignClusters(groups, new Set([10, 20]));
  assert.equal(primary.get(2), 10);
  assert.deepEqual(also.get(2), [20]);
  assert.equal(primary.get(3), 20);
  assert.equal(primary.has(4), false);
});

test("groupEdges summarizes server edges between groups", () => {
  const groups = [
    { id: 10, name: "db", server_ids: [1, 2] },
    { id: 20, name: "app", server_ids: [3, 4] },
  ];
  const { between, internal } = groupEdges(groups, [e(1, 3), e(2, 4), e(1, 2)]);
  assert.equal(between.length, 1);
  assert.equal(between[0].before_group_id, 10);
  assert.equal(between[0].after_group_id, 20);
  assert.equal(between[0].edges.length, 2);
  assert.equal(internal.get(10), 1);
});

test("focusSet adds one hop of context around a group", () => {
  const { members, context } = focusSet({ id: 1, name: "g", server_ids: [1, 2] }, [e(9, 1), e(2, 8), e(8, 7)]);
  assert.deepEqual([...members].sort(), [1, 2]);
  assert.deepEqual([...context].sort(), [8, 9]);
});

test("groupEdges ignores edges internal to an overlapping group", () => {
  // dc01 is in both Identity (1) and Infra (2); dc01 -> dc02 is internal
  // to Identity and must not draw Infra -> Identity.
  const groups = [
    { id: 1, name: "Identity", server_ids: [10, 11] },
    { id: 2, name: "Infra", server_ids: [10, 12] },
  ];
  const { between, internal } = groupEdges(groups, [e(10, 11), e(10, 12)]);
  assert.equal(between.length, 0);
  assert.equal(internal.get(1), 1);
  assert.equal(internal.get(2), 1);
});

test("expandRules passes order through group ends", () => {
  const groups = [
    { id: 1, name: "db", server_ids: [10, 11] },
    { id: 2, name: "app", server_ids: [20, 21] },
  ];
  const rules = [
    { before_group_id: 1, after_group_id: 2 }, // every db before every app
    { before_group_id: 2, after_server_id: 30 }, // every app before the LB
    { before_server_id: 5, after_server_id: 6 },
  ];
  const keys = expandRules(rules, groups).map(edgeKey).sort();
  assert.deepEqual(keys, ["10->20", "10->21", "11->20", "11->21", "20->30", "21->30", "5->6"].sort());
  const g = new DepGraph([], expandRules(rules, groups));
  const w = g.waves();
  assert.deepEqual([10, 11, 20, 21, 30].map((n) => w.get(n)), [0, 0, 1, 1, 2]);
});

test("a server on both ends of a group rule is a cycle", () => {
  const groups = [
    { id: 1, name: "a", server_ids: [1, 2] },
    { id: 2, name: "b", server_ids: [2, 3] },
  ];
  const g = new DepGraph([], expandRules([{ before_group_id: 1, after_group_id: 2 }], groups));
  assert.deepEqual([...g.cycles().nodes], [2]);
});

test("rule keys round-trip through ruleFromEnds", () => {
  const r = ruleFromEnds("g3", "s9");
  assert.deepEqual(r, { before_group_id: 3, after_server_id: 9 });
  assert.equal(ruleKey(r), "g3>s9");
});
