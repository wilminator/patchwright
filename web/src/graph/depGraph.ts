// Pure graph logic for the reboot-dependency view (pages/Dependencies.tsx).
//
// Nothing here touches the DOM or the API, so it can be unit tested with
// Node's built-in test runner (depGraph.test.ts) and reused elsewhere.
//
// Terminology, matching internal/deploy/planner.go:
//   edge  before -> after   "after" may reboot only once "before" has
//                           rebooted and passed its health check.
//   wave                    the planner's level: wave 0 has no prerequisites,
//                           wave n waits only on servers in waves < n.
//   upstream (ancestors)    every server that must reboot before this one.
//   downstream (descendants) every server that waits on this one.

export interface Edge {
  before_server_id: number;
  after_server_id: number;
}

export interface ServerLike {
  id: number;
  last_scan_status?: string;
}

export interface GroupLike {
  id: number;
  name: string;
  server_ids: number[] | null;
}

export const edgeKey = (e: Edge) => `${e.before_server_id}->${e.after_server_id}`;

/**
 * A dependency rule as the API returns it: each end is a server or a group
 * (meaning every member of the group).
 */
export interface Rule {
  before_server_id?: number;
  after_server_id?: number;
  before_group_id?: number;
  after_group_id?: number;
}

/** "s12" or "g3": one end of a rule. */
export type End = string;
export const beforeEnd = (r: Rule): End => (r.before_group_id ? `g${r.before_group_id}` : `s${r.before_server_id}`);
export const afterEnd = (r: Rule): End => (r.after_group_id ? `g${r.after_group_id}` : `s${r.after_server_id}`);
export const ruleKey = (r: Rule) => `${beforeEnd(r)}>${afterEnd(r)}`;
export const hasGroupEnd = (r: Rule) => !!(r.before_group_id || r.after_group_id);

/** Builds the API body for a rule from two ends. */
export function ruleFromEnds(before: End, after: End): Rule {
  const r: Rule = {};
  const id = (e: End) => Number(e.slice(1));
  if (before.startsWith("g")) r.before_group_id = id(before);
  else r.before_server_id = id(before);
  if (after.startsWith("g")) r.after_group_id = id(after);
  else r.after_server_id = id(after);
  return r;
}

/**
 * Turns rules into plain server -> server edges, the way the deployment
 * planner sees them: a group end stands for each of its members, and order
 * passes through groups (A -> group G -> B means A before every member of
 * G, and every member of G before B).
 *
 * Like model.ExpandRebootDependencies in Go, it never builds the full
 * member x member cross product. Group ends become virtual nodes (negative
 * ids), and we then walk from each real server through virtual nodes to
 * the next real servers, so the result has only real servers. A member on
 * both ends of a rule comes out as a self-edge, which cycles() reports.
 */
export function expandRules(rules: Rule[], groups: GroupLike[]): Edge[] {
  const members = new Map(groups.map((g) => [g.id, g.server_ids ?? []]));
  const out = (g: number) => -2 * g; // "every member of g has rebooted"
  const inn = (g: number) => -2 * g - 1; // "members of g may reboot"
  const adj = new Map<number, number[]>();
  const usedOut = new Set<number>();
  const usedIn = new Set<number>();
  for (const r of rules) {
    let b = r.before_server_id ?? 0;
    let a = r.after_server_id ?? 0;
    if (r.before_group_id) {
      b = out(r.before_group_id);
      usedOut.add(r.before_group_id);
    }
    if (r.after_group_id) {
      a = inn(r.after_group_id);
      usedIn.add(r.after_group_id);
    }
    push(adj, b, a);
  }
  for (const g of usedOut) for (const m of members.get(g) ?? []) push(adj, m, out(g));
  for (const g of usedIn) for (const m of members.get(g) ?? []) push(adj, inn(g), m);

  const edges: Edge[] = [];
  const seenPair = new Set<string>();
  for (const s of adj.keys()) {
    if (s < 0) continue;
    const seen = new Set<number>();
    const stack = [...(adj.get(s) ?? [])];
    while (stack.length) {
      const n = stack.pop()!;
      if (seen.has(n)) continue;
      seen.add(n);
      if (n >= 0) {
        const k = `${s}->${n}`;
        if (!seenPair.has(k)) {
          seenPair.add(k);
          edges.push({ before_server_id: s, after_server_id: n });
        }
        continue; // n's own successors are handled from n
      }
      for (const m of adj.get(n) ?? []) stack.push(m);
    }
  }
  return edges;
}

/** Adjacency lists in both directions, built once and shared by the helpers. */
export class DepGraph {
  readonly out = new Map<number, number[]>(); // before -> afters
  readonly in = new Map<number, number[]>(); // after -> befores
  readonly nodes: Set<number>;
  readonly edges: Edge[];

  // (No constructor parameter properties: Node's type stripping, used by
  // the unit tests, only removes types and can't rewrite those.)
  constructor(nodeIds: Iterable<number>, edges: Edge[]) {
    this.edges = edges;
    this.nodes = new Set(nodeIds);
    for (const e of edges) {
      // Edges can name servers the caller can't see (or that were deleted);
      // keep them as nodes so reachability stays correct.
      this.nodes.add(e.before_server_id);
      this.nodes.add(e.after_server_id);
      push(this.out, e.before_server_id, e.after_server_id);
      push(this.in, e.after_server_id, e.before_server_id);
    }
  }

  /** All servers reachable by following edges forward (or backward). */
  reach(start: number, dir: "down" | "up"): Set<number> {
    const adj = dir === "down" ? this.out : this.in;
    const seen = new Set<number>();
    const stack = [...(adj.get(start) ?? [])];
    while (stack.length) {
      const n = stack.pop()!;
      if (seen.has(n)) continue;
      seen.add(n);
      for (const m of adj.get(n) ?? []) stack.push(m);
    }
    seen.delete(start); // only on a cycle, and then it's reported separately
    return seen;
  }

  /**
   * Would adding before -> after create a cycle? True when "before" is
   * already downstream of "after". The server does the same check (a
   * recursive CTE in store/reboot.go); doing it here too lets the UI say no
   * before a round trip.
   */
  wouldCycle(before: number, after: number): boolean {
    return before === after || this.reach(after, "down").has(before);
  }

  /**
   * Strongly connected components with more than one node (or a self-loop)
   * are cycles. The store refuses cycles, but we still look, so a graph
   * damaged some other way (manual SQL, a restore) is shown, not hidden.
   * Tarjan's algorithm, iterative so a long chain can't overflow the stack.
   */
  cycles(): { nodes: Set<number>; edges: Set<string> } {
    let index = 0;
    const idx = new Map<number, number>();
    const low = new Map<number, number>();
    const onStack = new Set<number>();
    const stack: number[] = [];
    const comp = new Map<number, number>();
    let compId = 0;
    const cycleNodes = new Set<number>();

    for (const root of this.nodes) {
      if (idx.has(root)) continue;
      // Each frame: node and the position of the next child to visit.
      const work: [number, number][] = [[root, 0]];
      idx.set(root, index);
      low.set(root, index++);
      stack.push(root);
      onStack.add(root);
      while (work.length) {
        const frame = work[work.length - 1];
        const [v, i] = frame;
        const kids = this.out.get(v) ?? [];
        if (i < kids.length) {
          frame[1]++;
          const w = kids[i];
          if (!idx.has(w)) {
            idx.set(w, index);
            low.set(w, index++);
            stack.push(w);
            onStack.add(w);
            work.push([w, 0]);
          } else if (onStack.has(w)) {
            low.set(v, Math.min(low.get(v)!, idx.get(w)!));
          }
          continue;
        }
        work.pop();
        if (work.length) {
          const parent = work[work.length - 1][0];
          low.set(parent, Math.min(low.get(parent)!, low.get(v)!));
        }
        if (low.get(v) === idx.get(v)) {
          const members: number[] = [];
          let w: number;
          do {
            w = stack.pop()!;
            onStack.delete(w);
            comp.set(w, compId);
            members.push(w);
          } while (w !== v);
          if (members.length > 1) members.forEach((m) => cycleNodes.add(m));
          compId++;
        }
      }
    }

    const cycleEdges = new Set<string>();
    for (const e of this.edges) {
      const self = e.before_server_id === e.after_server_id;
      if (self) cycleNodes.add(e.before_server_id);
      if (self || (cycleNodes.has(e.before_server_id) && comp.get(e.before_server_id) === comp.get(e.after_server_id))) {
        cycleEdges.add(edgeKey(e));
      }
    }
    return { nodes: cycleNodes, edges: cycleEdges };
  }

  /**
   * Wave per server, the same leveling as deploy.PlanWaves (without the
   * max-parallel split): Kahn's algorithm, one whole level at a time.
   * Servers on or downstream of a cycle never reach in-degree 0 and are
   * left out of the map; the caller shows them as blocked.
   */
  waves(): Map<number, number> {
    const indeg = new Map<number, number>();
    for (const n of this.nodes) indeg.set(n, 0);
    for (const e of this.edges) indeg.set(e.after_server_id, (indeg.get(e.after_server_id) ?? 0) + 1);
    const wave = new Map<number, number>();
    let level = [...this.nodes].filter((n) => indeg.get(n) === 0);
    let w = 0;
    while (level.length) {
      const next: number[] = [];
      for (const n of level) {
        wave.set(n, w);
        for (const m of this.out.get(n) ?? []) {
          const d = indeg.get(m)! - 1;
          indeg.set(m, d);
          if (d === 0) next.push(m);
        }
      }
      level = next;
      w++;
    }
    return wave;
  }
}

/**
 * Servers that cannot finish a reboot wave right now: anything downstream
 * of an unhealthy server (last scan failed, so it is probably unreachable
 * and would never pass its health check) or on/after a cycle.
 * Returns server id -> the reasons, for the details panel.
 */
export function blockedServers(
  g: DepGraph,
  servers: ServerLike[],
  cycleNodes: Set<number>,
): Map<number, string[]> {
  const out = new Map<number, string[]>();
  const add = (id: number, why: string) => {
    const l = out.get(id) ?? [];
    if (!l.includes(why)) l.push(why);
    out.set(id, l);
  };
  for (const s of servers) {
    if (s.last_scan_status !== "error") continue;
    for (const d of g.reach(s.id, "down")) add(d, `waits on unhealthy server ${s.id}`);
  }
  for (const c of cycleNodes) {
    add(c, "part of a dependency cycle");
    for (const d of g.reach(c, "down")) if (!cycleNodes.has(d)) add(d, "downstream of a cycle");
  }
  return out;
}

/**
 * Picks one cluster (group) per server. Graph layouts nest a node in at
 * most one parent, but a server can belong to many groups, so we use the
 * first of the chosen groups (in the order given) that contains it and
 * report the rest as "also in". Servers in no chosen group stay unclustered.
 */
export function assignClusters(
  groups: GroupLike[],
  chosen: Set<number>,
): { primary: Map<number, number>; also: Map<number, number[]> } {
  const primary = new Map<number, number>();
  const also = new Map<number, number[]>();
  for (const g of groups) {
    if (!chosen.has(g.id)) continue;
    for (const sid of g.server_ids ?? []) {
      if (!primary.has(sid)) primary.set(sid, g.id);
      else push(also, sid, g.id);
    }
  }
  return { primary, also };
}

export interface GroupEdge {
  before_group_id: number;
  after_group_id: number;
  edges: Edge[]; // the server edges this group edge summarizes
}

/**
 * Summarizes server edges as group -> group edges: group A -> group B when
 * some server in A must reboot before some server in B. A server in several
 * groups contributes to each of them, except where the edge is internal to
 * one of the two groups. Edges within one group are counted per group
 * instead (internal), since a self-loop would only add clutter.
 */
export function groupEdges(
  groups: GroupLike[],
  edges: Edge[],
): { between: GroupEdge[]; internal: Map<number, number> } {
  const member = new Map<number, number[]>(); // server -> groups
  for (const g of groups) for (const s of g.server_ids ?? []) push(member, s, g.id);
  const between = new Map<string, GroupEdge>();
  const internal = new Map<number, number>();
  for (const e of edges) {
    const bs = member.get(e.before_server_id) ?? [];
    const as = member.get(e.after_server_id) ?? [];
    for (const bg of bs) {
      for (const ag of as) {
        if (bg === ag) {
          internal.set(bg, (internal.get(bg) ?? 0) + 1);
          continue;
        }
        // With overlapping groups, only count A -> B when the edge really
        // crosses between them: if "before" is also in B (or "after" also
        // in A) the edge is internal to one group and would otherwise show
        // a misleading A <-> B loop.
        if (as.includes(bg) || bs.includes(ag)) continue;
        const k = `${bg}->${ag}`;
        let ge = between.get(k);
        if (!ge) between.set(k, (ge = { before_group_id: bg, after_group_id: ag, edges: [] }));
        ge.edges.push(e);
      }
    }
  }
  return { between: [...between.values()], internal };
}

/**
 * The servers to draw when focusing one group: its members, plus every
 * server one edge away from a member so cross-group dependencies stay
 * visible (the caller dims those as "context").
 */
export function focusSet(group: GroupLike, edges: Edge[]): { members: Set<number>; context: Set<number> } {
  const members = new Set(group.server_ids ?? []);
  const context = new Set<number>();
  for (const e of edges) {
    if (members.has(e.before_server_id) && !members.has(e.after_server_id)) context.add(e.after_server_id);
    if (members.has(e.after_server_id) && !members.has(e.before_server_id)) context.add(e.before_server_id);
  }
  return { members, context };
}

function push<K, V>(m: Map<K, V[]>, k: K, v: V) {
  const l = m.get(k);
  if (l) l.push(v);
  else m.set(k, [v]);
}
