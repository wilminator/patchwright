// Reboot-dependency graph: every rule "A must reboot before B" drawn as a
// left-to-right DAG. Either end of a rule can be a server or a group (all
// of its members). Servers are boxed by group, HA-cluster groups are
// marked, cycles and blocked servers are highlighted, and admins can add
// and remove rules right on the graph.
//
// The graph logic (expanding group ends, waves, cycles, blocked servers)
// is in graph/depGraph.ts; drawing is components/DepGraphCanvas.tsx
// (Cytoscape.js + ELK layout). This file wires those to the API and URL:
//   ?view=servers|groups  &group=<id> (focus one group)  &server=<id> (selected)
//   &boxes=0 (don't box by group)  &all=1 (include servers with no dependencies)

import { ServerFilter, useServerSearch } from "../components/ServerPicker";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useGroups, useServers } from "../api/queries";
import type { Group, List, RebootDependency, Server } from "../api/types";
import { useAuth } from "../auth";
import { Badge, ErrorBox, PageHeader, QueryState, Tabs } from "../components/ui";
import DepGraphCanvas, { type GCluster, type GEdge, type GNode } from "../components/DepGraphCanvas";
import {
  DepGraph,
  afterEnd,
  assignClusters,
  beforeEnd,
  blockedServers,
  expandRules,
  focusSet,
  groupEdges,
  hasGroupEnd,
  ruleFromEnds,
  ruleKey,
  type End,
  type Rule,
} from "../graph/depGraph";
import { haSummary, redundancyLabel } from "../graph/redundancy";

type View = "servers" | "groups";
type Sel = { kind: "group"; id: number } | { kind: "rule"; key: string } | { kind: "summary"; b: number; a: number } | null;

// Element ids. Cytoscape ids are strings and must be unique across kinds:
//   s12 server, c3 group box, p3 group drawn as a single node ("pill"),
//   g3 group node in the groups view, r:<ruleKey> a rule, d:3>4 a summary.
const sId = (id: number) => `s${id}`;
const cId = (id: number) => `c${id}`;
const pId = (id: number) => `p${id}`;
const gId = (id: number) => `g${id}`;
const rId = (r: Rule) => `r:${ruleKey(r)}`;
const num = (s: string) => Number(s.replace(/^\D+/, ""));
/** Graph element id -> rule end ("s12" / "g3"), or null for non-ends. */
const endOf = (elId: string): End | null => {
  if (/^s\d+$/.test(elId)) return elId;
  if (/^[cpg]\d+$/.test(elId)) return `g${num(elId)}`;
  return null;
};

export default function DependenciesPage() {
  const servers = useServers();
  const groups = useGroups();
  const deps = useQuery({
    queryKey: ["reboot-deps", "all"],
    queryFn: async () => (await api.get<List<RebootDependency>>("/reboot-dependencies")).items ?? [],
  });
  return (
    <>
      <PageHeader title="Reboot dependencies" />
      <p className="intro muted">
        An arrow <b>A → B</b> means B may reboot only after A has rebooted and passed its health check. Either end can
        be a server or a whole group (every member). Deployments reboot in waves from left to right; members of an{" "}
        <b>HA cluster</b> group reboot only as many at a time as their redundancy allows.
      </p>
      <QueryState
        query={{
          isPending: servers.isPending || groups.isPending || deps.isPending,
          error: servers.error ?? groups.error ?? deps.error,
        }}
      >
        {servers.data && groups.data && deps.data && (
          <Explorer servers={servers.data} groups={groups.data} rules={deps.data} />
        )}
      </QueryState>
    </>
  );
}

function Explorer({ servers, groups, rules }: { servers: Server[]; groups: Group[]; rules: Rule[] }) {
  const { can } = useAuth();
  const canEdit = can("admin");
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const view: View = params.get("view") === "groups" ? "groups" : "servers";
  const focusGroup = params.get("group") ? Number(params.get("group")) : null;
  const boxes = params.get("boxes") !== "0";
  // With no dependencies at all, an empty canvas would be confusing, so
  // show every server; otherwise hide the unconnected ones by default.
  const showAll = params.get("all") === "1" || (params.get("all") === null && rules.length === 0);
  const selServer = params.get("server") ? Number(params.get("server")) : null;
  const [sel, setSel] = useState<Sel>(null);
  const [connectFrom, setConnectFrom] = useState<End | null | "armed">(null);
  const [fit, setFit] = useState(0);
  const [note, setNote] = useState<string | null>(null);
  const [localErr, setLocalErr] = useState<string | null>(null);

  const set = (k: string, v: string | null) =>
    setParams(
      (p) => {
        if (v === null) p.delete(k);
        else p.set(k, v);
        return p;
      },
      { replace: true },
    );
  const selectServer = (id: number | null) => {
    setSel(null);
    set("server", id === null ? null : String(id));
  };
  const select = (s: Sel) => {
    set("server", null);
    setSel(s);
  };

  const byId = useMemo(() => new Map(servers.map((s) => [s.id, s])), [servers]);
  const groupById = useMemo(() => new Map(groups.map((g) => [g.id, g])), [groups]);
  const name = (id: number) => byId.get(id)?.name ?? `server ${id}`;
  const gname = (id: number) => groupById.get(id)?.name ?? `group ${id}`;
  const endName = (e: End) => (e.startsWith("g") ? `group ${gname(num(e))}` : name(num(e)));
  const endMembers = (e: End): number[] => (e.startsWith("g") ? (groupById.get(num(e))?.server_ids ?? []) : [num(e)]);

  // ---- analysis over the whole graph, with group ends expanded ----
  const analysis = useMemo(() => {
    const edges = expandRules(rules, groups);
    const g = new DepGraph(
      servers.map((s) => s.id),
      edges,
    );
    const cyc = g.cycles();
    return { edges, g, cyc, waves: g.waves(), blocked: blockedServers(g, servers, cyc.nodes) };
  }, [servers, groups, rules]);
  const { edges: serverEdges, g, cyc, waves, blocked } = analysis;
  const waveCount = waves.size ? Math.max(...waves.values()) + 1 : 0;
  const ruleInCycle = (r: Rule) =>
    endMembers(beforeEnd(r)).some((x) => cyc.nodes.has(x)) && endMembers(afterEnd(r)).some((x) => cyc.nodes.has(x));

  // ---- add / remove ----
  const invalidate = () => qc.invalidateQueries({ queryKey: ["reboot-deps"] });
  const add = useMutation({
    mutationFn: (r: Rule) => api.post("/reboot-dependencies", r),
    onSuccess: (_d, r) => {
      setNote(`Added: ${endName(beforeEnd(r))} reboots before ${endName(afterEnd(r))}.`);
      invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (r: Rule) => api.del("/reboot-dependencies", r),
    onSuccess: (_d, r) => {
      setNote(`Removed: ${endName(beforeEnd(r))} → ${endName(afterEnd(r))}.`);
      setSel(null);
      invalidate();
    },
  });
  const tryAdd = (before: End, after: End) => {
    add.reset();
    remove.reset();
    setNote(null);
    const r = ruleFromEnds(before, after);
    if (before === after) {
      setLocalErr("Something cannot depend on itself.");
      return;
    }
    if (rules.some((x) => ruleKey(x) === ruleKey(r))) {
      setLocalErr("That dependency already exists.");
      return;
    }
    // Same check the server does: expand with the new rule and look for a
    // loop that wasn't there before.
    const next = new DepGraph([], expandRules([...rules, r], groups)).cycles().nodes;
    if ([...next].some((n) => !cyc.nodes.has(n))) {
      setLocalErr(
        `This would create a cycle: ${endName(after)} already reboots (directly or indirectly) before ${endName(before)}, or the two share a server.`,
      );
      return;
    }
    setLocalErr(null);
    add.mutate(r);
  };
  const selRule = sel?.kind === "rule" ? rules.find((r) => ruleKey(r) === sel.key) : undefined;

  // Esc cancels drawing; Delete removes the selected rule.
  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if ((ev.target as HTMLElement)?.closest("input,select,textarea")) return;
      if (ev.key === "Escape") setConnectFrom(null);
      if ((ev.key === "Delete" || ev.key === "Backspace") && canEdit && selRule) remove.mutate(selRule);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  // ---- what to draw ----
  const drawn = useMemo(() => {
    return view === "groups" ? groupElements() : serverElements();

    function serverElements() {
      // Which servers: a focused group (+1 hop of context), or everything
      // that has a dependency (or all of them, if asked).
      let ids: Set<number>;
      let context = new Set<number>();
      const fg = focusGroup !== null ? groupById.get(focusGroup) : undefined;
      if (fg) {
        const f = focusSet(fg, serverEdges);
        ids = new Set([...f.members, ...f.context]);
        context = f.context;
        if (!showAll) for (const m of f.members) if (!g.out.has(m) && !g.in.has(m)) ids.delete(m);
      } else if (showAll) {
        ids = new Set(servers.map((s) => s.id));
      } else {
        ids = new Set();
        for (const e of serverEdges) {
          ids.add(e.before_server_id);
          ids.add(e.after_server_id);
        }
      }
      for (const r of rules) {
        // Direct server ends of drawn rules are always shown.
        if (!fg || showAll) {
          if (r.before_server_id) ids.add(r.before_server_id);
          if (r.after_server_id) ids.add(r.after_server_id);
        }
      }
      if (selServer !== null && byId.has(selServer)) ids.add(selServer);
      // Rules might name a server this user can't see; skip those ids.
      for (const id of ids) if (!byId.has(id)) ids.delete(id);

      // Boxes: rule-end groups first, so their members sit inside the box
      // the arrow points at; then HA clusters; then the rest.
      const ruleGroups = new Set(rules.flatMap((r) => [r.before_group_id, r.after_group_id]).filter(Boolean) as number[]);
      const order = [...groups].sort(
        (a, b) =>
          Number(ruleGroups.has(b.id)) - Number(ruleGroups.has(a.id)) || Number(b.ha_cluster) - Number(a.ha_cluster),
      );
      const chosen = new Set(boxes ? (fg ? [fg.id] : groups.map((x) => x.id)) : []);
      const { primary } = assignClusters(order, chosen);
      const usedClusters = new Set<number>();
      const nodes: GNode[] = [...ids]
        .sort((a, b) => a - b)
        .map((id) => {
          const s = byId.get(id)!;
          const cl = primary.get(id);
          if (cl !== undefined) usedClusters.add(cl);
          const w = waves.get(id);
          const cls = [
            "server",
            s.reboot_required ? "reboot" : "",
            s.last_scan_status === "error" ? "unhealthy" : "",
            blocked.has(id) ? "blocked" : "",
            cyc.nodes.has(id) ? "cycle" : "",
            context.has(id) ? "context" : "",
          ];
          return {
            id: sId(id),
            label: `${s.name}\n${w === undefined ? "no wave (cycle)" : `wave ${w}`}`,
            classes: cls.filter(Boolean).join(" "),
            width: 160,
            height: 46,
            parent: cl !== undefined ? cId(cl) : undefined,
          };
        });
      const clusters: GCluster[] = order
        .filter((x) => usedClusters.has(x.id))
        .map((x) => ({
          id: cId(x.id),
          label: x.ha_cluster ? `${x.name} · HA ${redundancyLabel(x.redundancy)}` : x.name,
          classes: x.ha_cluster ? "ha" : "",
        }));

      // Where a group end attaches: its box if drawn, else a group node.
      const pills = new Map<number, GNode>();
      const groupEl = (gid: number) => {
        if (usedClusters.has(gid)) return cId(gid);
        if (!pills.has(gid)) {
          const x = groupById.get(gid);
          pills.set(gid, {
            id: pId(gid),
            label: `group ${x?.name ?? gid}${x?.ha_cluster ? ` (HA ${redundancyLabel(x.redundancy)})` : ""}\n${(x?.server_ids ?? []).length} servers`,
            classes: `gpill${x?.ha_cluster ? " ha" : ""}`,
            width: 180,
            height: 46,
          });
        }
        return pId(gid);
      };
      const endEl = (e: End) => (e.startsWith("g") ? groupEl(num(e)) : ids.has(num(e)) ? sId(num(e)) : null);
      const edges: GEdge[] = [];
      for (const r of rules) {
        // In a focused view, only rules that touch what is drawn.
        if (fg) {
          const touches = [beforeEnd(r), afterEnd(r)].some((e) => endMembers(e).some((m) => ids.has(m)));
          if (!touches) continue;
        }
        const b = endEl(beforeEnd(r));
        const a = endEl(afterEnd(r));
        if (!b || !a) continue;
        edges.push({
          id: rId(r),
          source: b,
          target: a,
          classes: [
            hasGroupEnd(r) ? "grouprule" : "",
            ruleInCycle(r) ? "cycle" : "",
            endMembers(afterEnd(r)).some((x) => blocked.has(x)) ? "blocked" : "",
          ]
            .filter(Boolean)
            .join(" "),
        });
      }
      return { nodes: [...nodes, ...pills.values()], clusters, edges };
    }

    function groupElements() {
      // Group -> group rules are drawn as they are; for other pairs, a
      // dashed summary counts the server rules running between the groups.
      const serverOnly = rules.filter((r) => !hasGroupEnd(r)) as { before_server_id: number; after_server_id: number }[];
      const { between, internal } = groupEdges(groups, serverOnly);
      const nodes: GNode[] = groups.map((x) => {
        const n = (x.server_ids ?? []).length;
        const i = internal.get(x.id) ?? 0;
        const b = (x.server_ids ?? []).filter((s) => blocked.has(s)).length;
        const cyclic = (x.server_ids ?? []).some((s) => cyc.nodes.has(s));
        const lines = [
          x.name,
          `${n} server${n === 1 ? "" : "s"}${i ? ` · ${i} inside` : ""}${b ? ` · ${b} blocked` : ""}`,
          x.ha_cluster ? `HA ${redundancyLabel(x.redundancy)}` : "",
        ];
        return {
          id: gId(x.id),
          label: lines.filter(Boolean).join("\n"),
          classes: ["group", b ? "blocked" : "", cyclic ? "cycle" : "", x.ha_cluster ? "ha" : ""].filter(Boolean).join(" "),
          width: 200,
          height: x.ha_cluster ? 64 : 56,
        };
      });
      const edges: GEdge[] = [];
      const ruled = new Set<string>();
      for (const r of rules) {
        if (!r.before_group_id || !r.after_group_id) continue;
        ruled.add(`${r.before_group_id}>${r.after_group_id}`);
        edges.push({
          id: rId(r),
          source: gId(r.before_group_id),
          target: gId(r.after_group_id),
          classes: ["grouprule", ruleInCycle(r) ? "cycle" : ""].filter(Boolean).join(" "),
        });
      }
      for (const ge of between) {
        if (ruled.has(`${ge.before_group_id}>${ge.after_group_id}`)) continue;
        edges.push({
          id: `d:${ge.before_group_id}>${ge.after_group_id}`,
          source: gId(ge.before_group_id),
          target: gId(ge.after_group_id),
          label: String(ge.edges.length),
          classes: "derived",
        });
      }
      return { nodes, clusters: [] as GCluster[], edges };
    }
  }, [view, focusGroup, showAll, boxes, selServer, servers, groups, rules, analysis, byId, groupById]);

  // ---- highlighting: selection, its upstream/downstream, drawing source ----
  const decorated = useMemo(() => {
    let { nodes, edges, clusters } = drawn;
    // Real servers each element stands for (a group stands for its members).
    const membersOf = (elId: string) => {
      const e = endOf(elId);
      return e ? endMembers(e) : [];
    };
    const selEnd: End | null =
      view === "servers" && selServer !== null ? sId(selServer) : sel?.kind === "group" ? `g${sel.id}` : null;
    if (selEnd) {
      const me = new Set(endMembers(selEnd));
      const up = new Set<number>();
      const down = new Set<number>();
      for (const f of me) {
        g.reach(f, "up").forEach((x) => up.add(x));
        g.reach(f, "down").forEach((x) => down.add(x));
      }
      for (const m of me) {
        up.delete(m);
        down.delete(m);
      }
      const tagNode = (n: GNode) => {
        const ms = membersOf(n.id);
        if (endOf(n.id) === selEnd) return "selected";
        if (ms.some((x) => up.has(x))) return "upstream";
        if (ms.some((x) => down.has(x))) return "downstream";
        if (ms.some((x) => me.has(x))) return "";
        return "faded";
      };
      nodes = nodes.map((n) => ({ ...n, classes: `${n.classes} ${tagNode(n)}` }));
      edges = edges.map((e) => {
        const b = membersOf(e.source);
        const a = membersOf(e.target);
        const t =
          b.some((x) => up.has(x)) && a.some((x) => up.has(x) || me.has(x))
            ? "upstream"
            : a.some((x) => down.has(x)) && b.some((x) => down.has(x) || me.has(x))
              ? "downstream"
              : "faded";
        return { ...e, classes: `${e.classes} ${t}` };
      });
      clusters = clusters.map((c) => (endOf(c.id) === selEnd ? { ...c, classes: `${c.classes ?? ""} selected` } : c));
    }
    const selEl = sel?.kind === "rule" ? `r:${sel.key}` : sel?.kind === "summary" ? `d:${sel.b}>${sel.a}` : null;
    if (selEl) edges = edges.map((e) => (e.id === selEl ? { ...e, classes: `${e.classes} selected` } : e));
    if (typeof connectFrom === "string" && connectFrom !== "armed") {
      const mark = <T extends { id: string; classes?: string }>(x: T): T =>
        endOf(x.id) === connectFrom ? { ...x, classes: `${x.classes ?? ""} pending-source` } : x;
      nodes = nodes.map(mark);
      clusters = clusters.map(mark);
    }
    return { nodes, edges, clusters };
    // endMembers only reads groupById.
  }, [drawn, view, selServer, sel, connectFrom, g, groupById]); // eslint-disable-line react-hooks/exhaustive-deps

  // ---- clicks ----
  const onTapNode = (id: string) => {
    const end = endOf(id);
    if (!end) return;
    if (connectFrom === "armed") {
      setConnectFrom(end);
      return;
    }
    if (typeof connectFrom === "string") {
      tryAdd(connectFrom, end);
      setConnectFrom("armed"); // stay in drawing mode for the next one
      return;
    }
    if (end.startsWith("g")) select({ kind: "group", id: num(end) });
    else selectServer(num(end));
  };
  const onTapEdge = (id: string) => {
    if (connectFrom !== null) return;
    if (id.startsWith("r:")) select({ kind: "rule", key: id.slice(2) });
    else if (id.startsWith("d:")) {
      const [b, a] = id.slice(2).split(">").map(Number);
      select({ kind: "summary", b, a });
    }
  };
  const onTapBackground = () => {
    if (connectFrom !== null) return;
    select(null);
  };

  const stats = {
    blocked: [...blocked.keys()].filter((id) => byId.has(id)).length,
    unhealthy: servers.filter((s) => s.last_scan_status === "error").length,
    ha: groups.filter((x) => x.ha_cluster).length,
  };
  const endChoices = (exclude: End) => ({
    servers: servers.filter((o) => sId(o.id) !== exclude),
    groups: groups.filter((o) => `g${o.id}` !== exclude),
  });
  const panelProps = {
    name,
    gname,
    endName,
    canEdit,
    busy: add.isPending || remove.isPending,
    onRemove: (r: Rule) => remove.mutate(r),
  };

  return (
    <div className="graph-page">
      <div className="toolbar">
        <Tabs<View>
          tabs={[
            { id: "servers", label: "Servers" },
            { id: "groups", label: "Groups" },
          ]}
          active={view}
          onChange={(v) => {
            setSel(null);
            setConnectFrom(null);
            set("view", v === "servers" ? null : v);
          }}
        />
        {view === "servers" && (
          <>
            <select value={focusGroup ?? ""} onChange={(e) => set("group", e.target.value || null)} title="Focus on one group">
              <option value="">All groups</option>
              {groups.map((x) => (
                <option key={x.id} value={x.id}>
                  Group: {x.name}
                </option>
              ))}
            </select>
            <label className="check">
              <input type="checkbox" checked={boxes} onChange={(e) => set("boxes", e.target.checked ? null : "0")} />
              Box by group
            </label>
            <label className="check">
              <input type="checkbox" checked={showAll} onChange={(e) => set("all", e.target.checked ? "1" : "0")} />
              Include servers without dependencies
            </label>
          </>
        )}
        {canEdit && (
          <button
            className={connectFrom !== null ? "btn btn-primary" : "btn"}
            onClick={() => {
              setConnectFrom(connectFrom === null ? "armed" : null);
              setLocalErr(null);
            }}
            title="Click a server or group, then the server or group that must wait for it"
          >
            {connectFrom !== null ? "Done drawing" : "Draw dependency"}
          </button>
        )}
        <span className="spacer" />
        <button className="btn" onClick={() => setFit((n) => n + 1)}>
          Fit
        </button>
      </div>

      {connectFrom !== null && (
        <div className="alert alert-info">
          {connectFrom === "armed" ? (
            <>
              Click the server or group (box) that reboots <b>first</b>.
            </>
          ) : (
            <>
              Now click what must wait for <b>{endName(connectFrom)}</b>.
            </>
          )}{" "}
          <span className="muted">Esc to stop.</span>
        </div>
      )}
      <ErrorBox error={localErr ? new Error(localErr) : (add.error ?? remove.error)} />
      {note && !localErr && !add.error && !remove.error && <div className="alert alert-ok">{note}</div>}

      <div className="graph-layout">
        <DepGraphCanvas
          {...decorated}
          onTapNode={onTapNode}
          onTapEdge={onTapEdge}
          onTapBackground={onTapBackground}
          fitSignal={fit}
          focusId={selServer !== null ? sId(selServer) : null}
        />
        <aside className="graph-side">
          {decorated.nodes.length === 0 && (
            <div className="card">
              <h3>Nothing to draw</h3>
              <p className="muted">
                {rules.length === 0
                  ? "No reboot dependencies yet."
                  : "No server in this view has a dependency. Tick “Include servers without dependencies” to see them."}
              </p>
            </div>
          )}
          {view === "servers" && selServer !== null && byId.has(selServer) ? (
            <ServerPanel
              {...panelProps}
              s={byId.get(selServer)!}
              g={g}
              rules={rules}
              groups={groups}
              wave={waves.get(selServer)}
              blockedWhy={blocked.get(selServer) ?? []}
              choices={endChoices(sId(selServer))}
              onAdd={tryAdd}
            />
          ) : sel?.kind === "rule" && selRule ? (
            <RulePanel {...panelProps} rule={selRule} cyclic={ruleInCycle(selRule)} />
          ) : sel?.kind === "summary" ? (
            <SummaryPanel
              b={sel.b}
              a={sel.a}
              groups={groups}
              rules={rules}
              name={name}
              gname={gname}
              onSelect={(id) => {
                set("view", null);
                selectServer(id);
              }}
            />
          ) : sel?.kind === "group" && groupById.has(sel.id) ? (
            <GroupPanel
              {...panelProps}
              grp={groupById.get(sel.id)!}
              rules={rules}
              blocked={blocked}
              servers={byId}
              choices={endChoices(`g${sel.id}`)}
              onAdd={tryAdd}
              onOpen={
                view === "groups"
                  ? () => {
                      const id = sel.id;
                      setSel(null);
                      setParams((p) => {
                        p.delete("view");
                        p.set("group", String(id));
                        return p;
                      });
                    }
                  : undefined
              }
            />
          ) : (
            <div className="card">
              <h3>Overview</h3>
              <ul className="plain-list">
                <li>
                  {rules.length} rule{rules.length === 1 ? "" : "s"} among {servers.length} servers and {groups.length}{" "}
                  groups
                </li>
                <li>
                  {waveCount} reboot wave{waveCount === 1 ? "" : "s"}
                </li>
                <li>
                  {stats.unhealthy ? (
                    <Badge tone="danger">{stats.unhealthy} unhealthy</Badge>
                  ) : (
                    <Badge tone="ok">all healthy</Badge>
                  )}{" "}
                  {stats.blocked > 0 && <Badge tone="warn">{stats.blocked} blocked</Badge>}{" "}
                  {cyc.nodes.size > 0 && <Badge tone="danger">{cyc.nodes.size} in cycles</Badge>}{" "}
                  {stats.ha > 0 && (
                    <Badge tone="info">
                      {stats.ha} HA cluster{stats.ha === 1 ? "" : "s"}
                    </Badge>
                  )}
                </li>
              </ul>
              <p className="muted small">
                Click a server or a group box to see what must reboot before it (blue) and what waits for it (orange).
                {canEdit &&
                  " Use “Draw dependency” to add one (servers or group boxes), or click an arrow to remove it."}
              </p>
            </div>
          )}
          <Legend view={view} />
        </aside>
      </div>
    </div>
  );
}

interface PanelBase {
  name: (id: number) => string;
  gname: (id: number) => string;
  endName: (e: End) => string;
  canEdit: boolean;
  busy: boolean;
  onRemove: (r: Rule) => void;
}

/** Select of servers and groups for adding a rule end. */
function EndPicker(p: {
  label: string;
  choices: { servers: Server[]; groups: Group[] };
  busy: boolean;
  onPick: (e: End) => void;
}) {
  const [v, setV] = useState("");
  const search = useServerSearch();
  const allowed = new Set(p.choices.servers.map((o) => o.id));
  const servers = search.servers.filter((o) => allowed.has(o.id));
  return (
    <div className="row">
      <ServerFilter search={search} />
      <select value={v} onChange={(e) => setV(e.target.value)} aria-label={p.label}>
        <option value="">{p.label}</option>
        <optgroup label="Groups (every member)">
          {p.choices.groups.map((o) => (
            <option key={o.id} value={`g${o.id}`}>
              {o.name}
              {o.ha_cluster ? " (HA)" : ""}
            </option>
          ))}
        </optgroup>
        <optgroup label="Servers">
          {servers.map((o) => (
            <option key={o.id} value={`s${o.id}`}>
              {o.name}
            </option>
          ))}
        </optgroup>
      </select>
      <button
        className="btn btn-small"
        disabled={!v || p.busy}
        onClick={() => {
          p.onPick(v);
          setV("");
        }}
      >
        Add
      </button>
    </div>
  );
}

/** A list of rules, each named by its other end, with remove buttons. */
function RuleList(
  p: PanelBase & { rules: Rule[]; other: (r: Rule) => End; empty: string; note?: (r: Rule) => string },
) {
  return (
    <ul className="dep-list">
      {p.rules.length === 0 && <li className="muted">{p.empty}</li>}
      {p.rules.map((r) => (
        <li key={ruleKey(r)}>
          {p.endName(p.other(r))}
          {p.note && <span className="muted small"> {p.note(r)}</span>}
          {p.canEdit && (
            <button className="btn btn-small btn-link" disabled={p.busy} onClick={() => p.onRemove(r)}>
              remove
            </button>
          )}
        </li>
      ))}
    </ul>
  );
}

function ServerPanel(
  p: PanelBase & {
    s: Server;
    g: DepGraph;
    rules: Rule[];
    groups: Group[];
    wave: number | undefined;
    blockedWhy: string[];
    choices: { servers: Server[]; groups: Group[] };
    onAdd: (before: End, after: End) => void;
  },
) {
  const { s, g } = p;
  const me = `s${s.id}`;
  const mine = new Set((s.group_ids ?? []).map((id) => `g${id}`));
  const isMe = (e: End) => e === me;
  const viaGroup = (e: End) => mine.has(e);
  const before = p.rules.filter((r) => isMe(afterEnd(r)) || viaGroup(afterEnd(r)));
  const after = p.rules.filter((r) => isMe(beforeEnd(r)) || viaGroup(beforeEnd(r)));
  const up = g.reach(s.id, "up").size;
  const down = g.reach(s.id, "down").size;
  const ha = p.groups.filter((x) => x.ha_cluster && (s.group_ids ?? []).includes(x.id));
  const groupNames = (s.group_ids ?? []).map(p.gname);
  return (
    <div className="card">
      <h3>
        <Link to={`/servers/${s.id}`}>{s.name}</Link>
      </h3>
      <div className="row small">
        {p.wave === undefined ? <Badge tone="danger">no wave</Badge> : <Badge tone="info">wave {p.wave}</Badge>}
        {s.last_scan_status === "error" && <Badge tone="danger">last scan failed</Badge>}
        {s.reboot_required && <Badge tone="warn">reboot required</Badge>}
        {p.blockedWhy.length > 0 && <Badge tone="warn">blocked</Badge>}
        {ha.map((x) => (
          <Badge key={x.id} tone="info">
            HA {redundancyLabel(x.redundancy)}: {x.name}
          </Badge>
        ))}
      </div>
      {p.blockedWhy.length > 0 && (
        <ul className="small muted">
          {p.blockedWhy.map((w) => (
            <li key={w}>{w.replace(/server (\d+)/, (_m, id) => p.name(Number(id)))}</li>
          ))}
        </ul>
      )}
      {groupNames.length > 0 && <p className="small muted">Groups: {groupNames.join(", ")}</p>}

      <h4>Reboots after ({before.length})</h4>
      <RuleList
        {...p}
        rules={before}
        other={beforeEnd}
        empty="Nothing; can go in wave 0."
        note={(r) => (viaGroup(afterEnd(r)) ? `(via ${p.endName(afterEnd(r))})` : "")}
      />
      {p.canEdit && (
        <EndPicker label="Add a prerequisite…" choices={p.choices} busy={p.busy} onPick={(e) => p.onAdd(e, me)} />
      )}

      <h4>Waited on by ({after.length})</h4>
      <RuleList
        {...p}
        rules={after}
        other={afterEnd}
        empty="Nothing waits for it."
        note={(r) => (viaGroup(beforeEnd(r)) ? `(via ${p.endName(beforeEnd(r))})` : "")}
      />
      {p.canEdit && (
        <EndPicker label="Add a dependent…" choices={p.choices} busy={p.busy} onPick={(e) => p.onAdd(me, e)} />
      )}
      <p className="small muted">
        In total {up} server{up === 1 ? "" : "s"} must reboot before it and {down} wait{down === 1 ? "s" : ""} on it.
      </p>
    </div>
  );
}

function RulePanel(p: PanelBase & { rule: Rule; cyclic: boolean }) {
  const b = beforeEnd(p.rule);
  const a = afterEnd(p.rule);
  return (
    <div className="card">
      <h3>Dependency</h3>
      <p>
        <b>{p.endName(a)}</b> reboots only after <b>{p.endName(b)}</b> is back and healthy.
      </p>
      {hasGroupEnd(p.rule) && (
        <p className="small muted">
          A group end means every current member, including servers added to the group later.
        </p>
      )}
      {p.cyclic && (
        <p>
          <Badge tone="danger">part of a cycle</Badge> Remove a rule on the loop so deployments can plan waves.
        </p>
      )}
      {p.canEdit && (
        <button className="btn btn-danger-outline" disabled={p.busy} onClick={() => p.onRemove(p.rule)}>
          Remove dependency
        </button>
      )}
      {p.canEdit && <p className="small muted">Tip: Delete removes the selected arrow.</p>}
    </div>
  );
}

function SummaryPanel(p: {
  b: number;
  a: number;
  groups: Group[];
  rules: Rule[];
  name: (id: number) => string;
  gname: (id: number) => string;
  onSelect: (id: number) => void;
}) {
  const serverOnly = p.rules.filter((r) => !hasGroupEnd(r)) as { before_server_id: number; after_server_id: number }[];
  const ge = groupEdges(
    p.groups.filter((x) => x.id === p.b || x.id === p.a),
    serverOnly,
  ).between.find((x) => x.before_group_id === p.b && x.after_group_id === p.a);
  return (
    <div className="card">
      <h3>
        {p.gname(p.b)} → {p.gname(p.a)}
      </h3>
      <p className="muted small">
        Server rules from {p.gname(p.b)} to {p.gname(p.a)}. To order the whole groups, draw a group → group rule.
      </p>
      <ul className="dep-list">
        {(ge?.edges ?? []).map((e) => (
          <li key={`${e.before_server_id}-${e.after_server_id}`}>
            <button className="btn-link link-button" onClick={() => p.onSelect(e.before_server_id)}>
              {p.name(e.before_server_id)}
            </button>{" "}
            →{" "}
            <button className="btn-link link-button" onClick={() => p.onSelect(e.after_server_id)}>
              {p.name(e.after_server_id)}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

function GroupPanel(
  p: PanelBase & {
    grp: Group;
    rules: Rule[];
    blocked: Map<number, string[]>;
    servers: Map<number, Server>;
    choices: { servers: Server[]; groups: Group[] };
    onAdd: (before: End, after: End) => void;
    onOpen?: () => void;
  },
) {
  const me = `g${p.grp.id}`;
  const before = p.rules.filter((r) => afterEnd(r) === me);
  const after = p.rules.filter((r) => beforeEnd(r) === me);
  const members = p.grp.server_ids ?? [];
  const nBlocked = members.filter((s) => p.blocked.has(s)).length;
  const ha = p.grp.ha_cluster ? haSummary(p.grp, p.servers) : null;
  return (
    <div className="card">
      <h3>
        {p.grp.name} {p.grp.ha_cluster && <Badge tone="info">HA {redundancyLabel(p.grp.redundancy)}</Badge>}
      </h3>
      <p className="small muted">
        {members.length} servers{nBlocked > 0 && ` · ${nBlocked} blocked`}
      </p>
      {ha ? (
        <p className="small">
          {ha.text} <Link to="/groups">Edit</Link>
        </p>
      ) : (
        <p className="small muted">
          Not an HA cluster: members with no rules between them may reboot together.{" "}
          <Link to="/groups">Edit group</Link>
        </p>
      )}
      <h4>Reboots after ({before.length})</h4>
      <RuleList {...p} rules={before} other={beforeEnd} empty="No group rule." />
      {p.canEdit && (
        <EndPicker label="Add a prerequisite…" choices={p.choices} busy={p.busy} onPick={(e) => p.onAdd(e, me)} />
      )}
      <h4>Waited on by ({after.length})</h4>
      <RuleList {...p} rules={after} other={afterEnd} empty="No group rule." />
      {p.canEdit && (
        <EndPicker label="Add a dependent…" choices={p.choices} busy={p.busy} onPick={(e) => p.onAdd(me, e)} />
      )}
      {p.onOpen && (
        <button className="btn" onClick={p.onOpen}>
          Show this group's servers
        </button>
      )}
    </div>
  );
}

function Legend({ view }: { view: View }) {
  return (
    <div className="card graph-legend small">
      <h3>Legend</h3>
      <div>
        <span className="lg lg-arrow" /> A → B: B reboots after A
      </div>
      <div>
        <span className="lg lg-grouprule" /> rule with a group end (every member)
      </div>
      {view === "groups" && (
        <div>
          <span className="lg lg-derived" /> number of server rules between two groups
        </div>
      )}
      <div>
        <span className="lg lg-ha" /> HA cluster (redundancy limit, e.g. N+1)
      </div>
      <div>
        <span className="lg lg-reboot" /> reboot required
      </div>
      <div>
        <span className="lg lg-unhealthy" /> last scan failed (unhealthy)
      </div>
      <div>
        <span className="lg lg-blocked" /> blocked: waits on an unhealthy server or a cycle
      </div>
      <div>
        <span className="lg lg-cycle" /> part of a cycle
      </div>
      <div>
        <span className="lg lg-up" /> must reboot before the selection
      </div>
      <div>
        <span className="lg lg-down" /> waits for the selection
      </div>
      {view === "servers" && (
        <div>
          <span className="lg lg-group" /> group box (a server in several groups sits in one)
        </div>
      )}
    </div>
  );
}
