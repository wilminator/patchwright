// Reboot-dependency graph: every "A must reboot before B" edge drawn as a
// left-to-right DAG, with servers boxed by group, a group-level summary
// view, cycle/blocked highlighting, and (for admins) adding and removing
// dependencies right on the graph.
//
// The graph logic (waves, cycles, blocked servers) is in graph/depGraph.ts;
// drawing is components/DepGraphCanvas.tsx (Cytoscape.js + ELK layout).
// This file wires those to the API and the URL:
//   ?view=servers|groups  &group=<id> (focus one group)  &server=<id> (selected)
//   &boxes=0 (don't box by group)  &all=1 (include servers with no dependencies)

import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useGroups, useServers } from "../api/queries";
import type { Group, List, RebootDependency, Server } from "../api/types";
import { useAuth } from "../auth";
import { Badge, ErrorBox, PageHeader, QueryState, Tabs } from "../components/ui";
import DepGraphCanvas, { type GCluster, type GEdge, type GNode } from "../components/DepGraphCanvas";
import { DepGraph, assignClusters, blockedServers, edgeKey, focusSet, groupEdges, type Edge } from "../graph/depGraph";

type View = "servers" | "groups";

// Element ids. Cytoscape ids are strings and must be unique across kinds.
const sId = (id: number) => `s${id}`;
const gId = (id: number) => `g${id}`;
const cId = (id: number) => `c${id}`;
const eId = (e: Edge) => `e${e.before_server_id}-${e.after_server_id}`;
const geId = (b: number, a: number) => `ge${b}-${a}`;
const num = (s: string) => Number(s.replace(/^\D+/, ""));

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
        An arrow <b>A → B</b> means B may reboot only after A has rebooted and passed its health check. Deployments
        reboot in waves from left to right: wave 0 has no prerequisites, wave 1 waits only on wave 0, and so on.
      </p>
      <QueryState
        query={{
          isPending: servers.isPending || groups.isPending || deps.isPending,
          error: servers.error ?? groups.error ?? deps.error,
        }}
      >
        {servers.data && groups.data && deps.data && (
          <Explorer servers={servers.data} groups={groups.data} deps={deps.data} />
        )}
      </QueryState>
    </>
  );
}

function Explorer({ servers, groups, deps }: { servers: Server[]; groups: Group[]; deps: RebootDependency[] }) {
  const { can } = useAuth();
  const canEdit = can("admin");
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const view: View = params.get("view") === "groups" ? "groups" : "servers";
  const focusGroup = params.get("group") ? Number(params.get("group")) : null;
  const boxes = params.get("boxes") !== "0";
  // With no dependencies at all, an empty canvas would be confusing, so
  // show every server; otherwise hide the unconnected ones by default.
  const showAll = params.get("all") === "1" || (params.get("all") === null && deps.length === 0);
  const selServer = params.get("server") ? Number(params.get("server")) : null;
  const [selEdge, setSelEdge] = useState<string | null>(null); // "b->a" or group edge "gb->ga"
  const [selGroup, setSelGroup] = useState<number | null>(null);
  const [connectFrom, setConnectFrom] = useState<number | null | "armed">(null);
  const [fit, setFit] = useState(0);
  const [note, setNote] = useState<string | null>(null);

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
    setSelEdge(null);
    setSelGroup(null);
    set("server", id === null ? null : String(id));
  };

  const byId = useMemo(() => new Map(servers.map((s) => [s.id, s])), [servers]);
  const groupById = useMemo(() => new Map(groups.map((g) => [g.id, g])), [groups]);
  const name = (id: number) => byId.get(id)?.name ?? `server ${id}`;

  // ---- analysis over the whole graph (not just what's drawn) ----
  const analysis = useMemo(() => {
    const g = new DepGraph(
      servers.map((s) => s.id),
      deps,
    );
    const cyc = g.cycles();
    return { g, cyc, waves: g.waves(), blocked: blockedServers(g, servers, cyc.nodes) };
  }, [servers, deps]);
  const { g, cyc, waves, blocked } = analysis;
  const waveCount = waves.size ? Math.max(...waves.values()) + 1 : 0;

  // ---- add / remove ----
  const invalidate = () => qc.invalidateQueries({ queryKey: ["reboot-deps"] });
  const add = useMutation({
    mutationFn: (e: Edge) => api.post("/reboot-dependencies", e),
    onSuccess: (_d, e) => {
      setNote(`Added: ${name(e.before_server_id)} reboots before ${name(e.after_server_id)}.`);
      invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (e: Edge) => api.del("/reboot-dependencies", e),
    onSuccess: (_d, e) => {
      setNote(`Removed: ${name(e.before_server_id)} → ${name(e.after_server_id)}.`);
      setSelEdge(null);
      invalidate();
    },
  });
  const tryAdd = (before: number, after: number) => {
    add.reset();
    if (g.wouldCycle(before, after)) {
      setNote(null);
      setLocalErr(
        before === after
          ? "A server cannot depend on itself."
          : `${name(before)} already waits (directly or indirectly) on ${name(after)}, so this would create a cycle.`,
      );
      return;
    }
    if (deps.some((d) => d.before_server_id === before && d.after_server_id === after)) {
      setLocalErr("That dependency already exists.");
      return;
    }
    setLocalErr(null);
    add.mutate({ before_server_id: before, after_server_id: after });
  };
  const [localErr, setLocalErr] = useState<string | null>(null);

  // Esc cancels drawing; Delete removes the selected edge.
  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if ((ev.target as HTMLElement)?.closest("input,select,textarea")) return;
      if (ev.key === "Escape") setConnectFrom(null);
      if ((ev.key === "Delete" || ev.key === "Backspace") && canEdit && selEdge && !selEdge.startsWith("g")) {
        const [b, a] = selEdge.split("->").map(Number);
        remove.mutate({ before_server_id: b, after_server_id: a });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  // ---- what to draw ----
  const drawn = useMemo(() => {
    if (view === "groups") return groupElements();
    return serverElements();

    function serverElements() {
      // Which servers: a focused group (+1 hop of context), or everything
      // that has a dependency (or all of them, if asked).
      let ids: Set<number>;
      let context = new Set<number>();
      const fg = focusGroup !== null ? groupById.get(focusGroup) : undefined;
      if (fg) {
        const f = focusSet(fg, deps);
        ids = new Set([...f.members, ...f.context]);
        context = f.context;
        if (!showAll) for (const m of f.members) if (!g.out.has(m) && !g.in.has(m)) ids.delete(m);
      } else if (showAll) {
        ids = new Set(servers.map((s) => s.id));
      } else {
        ids = new Set();
        for (const d of deps) {
          ids.add(d.before_server_id);
          ids.add(d.after_server_id);
        }
      }
      if (selServer !== null && byId.has(selServer)) ids.add(selServer);
      // Edges might name a server this user can't see; skip those ids.
      for (const id of ids) if (!byId.has(id)) ids.delete(id);

      const chosen = new Set(boxes ? (fg ? [fg.id] : groups.map((x) => x.id)) : []);
      const { primary } = assignClusters(groups, chosen);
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
      const clusters: GCluster[] = groups.filter((x) => usedClusters.has(x.id)).map((x) => ({ id: cId(x.id), label: x.name }));
      const edges: GEdge[] = deps
        .filter((d) => ids.has(d.before_server_id) && ids.has(d.after_server_id))
        .map((d) => ({
          id: eId(d),
          source: sId(d.before_server_id),
          target: sId(d.after_server_id),
          classes: [cyc.edges.has(edgeKey(d)) ? "cycle" : "", blocked.has(d.after_server_id) ? "blocked" : ""]
            .filter(Boolean)
            .join(" "),
        }));
      return { nodes, clusters, edges };
    }

    function groupElements() {
      const { between, internal } = groupEdges(groups, deps);
      const blockedIn = (x: Group) => (x.server_ids ?? []).filter((s) => blocked.has(s)).length;
      const nodes: GNode[] = groups.map((x) => {
        const n = (x.server_ids ?? []).length;
        const i = internal.get(x.id) ?? 0;
        const b = blockedIn(x);
        const cyclic = (x.server_ids ?? []).some((s) => cyc.nodes.has(s));
        return {
          id: gId(x.id),
          label: `${x.name}\n${n} server${n === 1 ? "" : "s"}${i ? ` · ${i} inside` : ""}${b ? ` · ${b} blocked` : ""}`,
          classes: ["group", b ? "blocked" : "", cyclic ? "cycle" : ""].filter(Boolean).join(" "),
          width: 200,
          height: 56,
        };
      });
      const edges: GEdge[] = between.map((ge) => ({
        id: geId(ge.before_group_id, ge.after_group_id),
        source: gId(ge.before_group_id),
        target: gId(ge.after_group_id),
        label: String(ge.edges.length),
        classes: ge.edges.some((d) => cyc.edges.has(edgeKey(d))) ? "cycle" : "",
      }));
      return { nodes, clusters: [], edges };
    }
  }, [view, focusGroup, showAll, boxes, selServer, servers, groups, deps, g, cyc, waves, blocked, byId, groupById]);

  // ---- highlighting: selection, its upstream/downstream, drawing source ----
  const decorated = useMemo(() => {
    let { nodes, edges } = drawn;
    const pending = typeof connectFrom === "number" ? sId(connectFrom) : null;
    if (view === "servers" && selServer !== null) {
      const up = new Set([...g.reach(selServer, "up")].map(sId));
      const down = new Set([...g.reach(selServer, "down")].map(sId));
      const me = sId(selServer);
      const tag = (id: string) => (id === me ? "selected" : up.has(id) ? "upstream" : down.has(id) ? "downstream" : "faded");
      nodes = nodes.map((n) => ({ ...n, classes: `${n.classes} ${tag(n.id)}` }));
      edges = edges.map((e) => {
        const t = up.has(e.source) && (up.has(e.target) || e.target === me)
          ? "upstream"
          : (down.has(e.target) && (down.has(e.source) || e.source === me))
            ? "downstream"
            : "faded";
        return { ...e, classes: `${e.classes} ${t}` };
      });
    } else if (view === "groups" && selGroup !== null) {
      const me = gId(selGroup);
      const touch = new Set(edges.filter((e) => e.source === me || e.target === me).flatMap((e) => [e.source, e.target]));
      nodes = nodes.map((n) => ({ ...n, classes: `${n.classes} ${n.id === me ? "selected" : touch.has(n.id) ? "" : "faded"}` }));
      edges = edges.map((e) => ({ ...e, classes: `${e.classes} ${e.source === me || e.target === me ? "" : "faded"}` }));
    }
    if (selEdge) {
      const [b, a] = selEdge.replace(/g/g, "").split("->").map(Number);
      const id = selEdge.startsWith("g") ? geId(b, a) : eId({ before_server_id: b, after_server_id: a });
      edges = edges.map((e) => (e.id === id ? { ...e, classes: `${e.classes} selected` } : e));
    }
    if (pending) nodes = nodes.map((n) => (n.id === pending ? { ...n, classes: `${n.classes} pending-source` } : n));
    return { ...drawn, nodes, edges };
  }, [drawn, view, selServer, selGroup, selEdge, connectFrom, g]);

  // ---- clicks ----
  const onTapNode = (id: string) => {
    if (id.startsWith("g")) {
      setSelEdge(null);
      setSelGroup(num(id));
      return;
    }
    const sid = num(id);
    if (connectFrom === "armed") {
      setConnectFrom(sid);
      return;
    }
    if (typeof connectFrom === "number") {
      tryAdd(connectFrom, sid);
      setConnectFrom("armed"); // stay in drawing mode for the next one
      return;
    }
    selectServer(sid);
  };
  const onTapEdge = (id: string) => {
    if (connectFrom !== null) return;
    if (id.startsWith("ge")) {
      const [b, a] = id.slice(2).split("-").map(Number);
      setSelGroup(null);
      setSelEdge(`g${b}->g${a}`);
    } else {
      const [b, a] = id.slice(1).split("-").map(Number);
      set("server", null);
      setSelEdge(`${b}->${a}`);
    }
  };
  const onTapBackground = () => {
    if (connectFrom !== null) return;
    setSelEdge(null);
    setSelGroup(null);
    set("server", null);
  };

  const stats = {
    blocked: [...blocked.keys()].filter((id) => byId.has(id)).length,
    unhealthy: servers.filter((s) => s.last_scan_status === "error").length,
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
            setSelEdge(null);
            setSelGroup(null);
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
            {canEdit && (
              <button
                className={connectFrom !== null ? "btn btn-primary" : "btn"}
                onClick={() => {
                  setConnectFrom(connectFrom === null ? "armed" : null);
                  setLocalErr(null);
                }}
                title="Click a server, then the server that must wait for it"
              >
                {connectFrom !== null ? "Done drawing" : "Draw dependency"}
              </button>
            )}
          </>
        )}
        <span className="spacer" />
        <button className="btn" onClick={() => setFit((n) => n + 1)}>
          Fit
        </button>
      </div>

      {connectFrom !== null && (
        <div className="alert alert-info">
          {connectFrom === "armed" ? (
            <>Click the server that reboots <b>first</b>.</>
          ) : (
            <>
              Now click the server that must wait for <b>{name(connectFrom)}</b>.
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
                {deps.length === 0
                  ? "No reboot dependencies yet."
                  : "No server in this view has a dependency. Tick “Include servers without dependencies” to see them."}
              </p>
            </div>
          )}
          {view === "servers" && selServer !== null && byId.has(selServer) ? (
            <ServerPanel
              s={byId.get(selServer)!}
              g={g}
              wave={waves.get(selServer)}
              blockedWhy={blocked.get(selServer) ?? []}
              name={name}
              servers={servers}
              groupNames={(byId.get(selServer)!.group_ids ?? []).map((id) => groupById.get(id)?.name ?? `group ${id}`)}
              canEdit={canEdit}
              busy={add.isPending || remove.isPending}
              onAdd={tryAdd}
              onRemove={(e) => remove.mutate(e)}
              onSelect={selectServer}
            />
          ) : selEdge && !selEdge.startsWith("g") ? (
            <EdgePanel
              edge={(() => {
                const [b, a] = selEdge.split("->").map(Number);
                return { before_server_id: b, after_server_id: a };
              })()}
              name={name}
              cyclic={cyc.edges.has(selEdge)}
              canEdit={canEdit}
              busy={remove.isPending}
              onRemove={(e) => remove.mutate(e)}
              onSelect={selectServer}
            />
          ) : selEdge ? (
            <GroupEdgePanel
              ids={selEdge.replace(/g/g, "").split("->").map(Number) as [number, number]}
              groups={groupById}
              deps={deps}
              name={name}
              onSelect={(id) => {
                set("view", null);
                selectServer(id);
              }}
            />
          ) : view === "groups" && selGroup !== null && groupById.has(selGroup) ? (
            <GroupPanel
              grp={groupById.get(selGroup)!}
              groups={groupById}
              deps={deps}
              blocked={blocked}
              onOpen={() => {
                setSelGroup(null);
                setParams((p) => {
                  p.delete("view");
                  p.set("group", String(selGroup));
                  return p;
                });
              }}
            />
          ) : (
            <div className="card">
              <h3>Overview</h3>
              <ul className="plain-list">
                <li>
                  {deps.length} dependenc{deps.length === 1 ? "y" : "ies"} among {servers.length} servers
                </li>
                <li>{waveCount} reboot wave{waveCount === 1 ? "" : "s"}</li>
                <li>
                  {stats.unhealthy ? <Badge tone="danger">{stats.unhealthy} unhealthy</Badge> : <Badge tone="ok">all healthy</Badge>}{" "}
                  {stats.blocked > 0 && <Badge tone="warn">{stats.blocked} blocked</Badge>}{" "}
                  {cyc.nodes.size > 0 && <Badge tone="danger">{cyc.nodes.size} in cycles</Badge>}
                </li>
              </ul>
              <p className="muted small">
                Click a server to see what must reboot before it (blue) and what waits for it (orange).
                {canEdit && " Use “Draw dependency” to add one, or click an arrow to remove it."}
              </p>
            </div>
          )}
          <Legend view={view} />
        </aside>
      </div>
    </div>
  );
}

function ServerPanel(p: {
  s: Server;
  g: DepGraph;
  wave: number | undefined;
  blockedWhy: string[];
  name: (id: number) => string;
  servers: Server[];
  groupNames: string[];
  canEdit: boolean;
  busy: boolean;
  onAdd: (before: number, after: number) => void;
  onRemove: (e: Edge) => void;
  onSelect: (id: number) => void;
}) {
  const { s, g } = p;
  const before = g.in.get(s.id) ?? [];
  const after = g.out.get(s.id) ?? [];
  const up = g.reach(s.id, "up").size;
  const down = g.reach(s.id, "down").size;
  const [addBefore, setAddBefore] = useState("");
  const [addAfter, setAddAfter] = useState("");
  // Offer only choices that are new and wouldn't create a cycle.
  const others = p.servers.filter((o) => o.id !== s.id);
  const beforeChoices = others.filter((o) => !before.includes(o.id) && !g.wouldCycle(o.id, s.id));
  const afterChoices = others.filter((o) => !after.includes(o.id) && !g.wouldCycle(s.id, o.id));
  const ServerLink = ({ id }: { id: number }) => (
    <button className="btn-link link-button" onClick={() => p.onSelect(id)}>
      {p.name(id)}
    </button>
  );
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
      </div>
      {p.blockedWhy.length > 0 && (
        <ul className="small muted">
          {p.blockedWhy.map((w) => (
            <li key={w}>{w.replace(/server (\d+)/, (_m, id) => p.name(Number(id)))}</li>
          ))}
        </ul>
      )}
      {p.groupNames.length > 0 && <p className="small muted">Groups: {p.groupNames.join(", ")}</p>}

      <h4>Reboots after ({before.length})</h4>
      <ul className="dep-list">
        {before.length === 0 && <li className="muted">Nothing; can go in wave 0.</li>}
        {before.map((b) => (
          <li key={b}>
            <ServerLink id={b} />
            {p.canEdit && (
              <button className="btn btn-small btn-link" disabled={p.busy} onClick={() => p.onRemove({ before_server_id: b, after_server_id: s.id })}>
                remove
              </button>
            )}
          </li>
        ))}
      </ul>
      {p.canEdit && (
        <div className="row">
          <select value={addBefore} onChange={(e) => setAddBefore(e.target.value)}>
            <option value="">Add a prerequisite…</option>
            {beforeChoices.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
          <button
            className="btn btn-small"
            disabled={!addBefore || p.busy}
            onClick={() => {
              p.onAdd(Number(addBefore), s.id);
              setAddBefore("");
            }}
          >
            Add
          </button>
        </div>
      )}

      <h4>Waited on by ({after.length})</h4>
      <ul className="dep-list">
        {after.length === 0 && <li className="muted">Nothing waits for it.</li>}
        {after.map((a) => (
          <li key={a}>
            <ServerLink id={a} />
            {p.canEdit && (
              <button className="btn btn-small btn-link" disabled={p.busy} onClick={() => p.onRemove({ before_server_id: s.id, after_server_id: a })}>
                remove
              </button>
            )}
          </li>
        ))}
      </ul>
      {p.canEdit && (
        <div className="row">
          <select value={addAfter} onChange={(e) => setAddAfter(e.target.value)}>
            <option value="">Add a dependent…</option>
            {afterChoices.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
          <button
            className="btn btn-small"
            disabled={!addAfter || p.busy}
            onClick={() => {
              p.onAdd(s.id, Number(addAfter));
              setAddAfter("");
            }}
          >
            Add
          </button>
        </div>
      )}
      <p className="small muted">
        In total {up} server{up === 1 ? "" : "s"} must reboot before it and {down} wait{down === 1 ? "s" : ""} on it.
      </p>
    </div>
  );
}

function EdgePanel(p: {
  edge: Edge;
  name: (id: number) => string;
  cyclic: boolean;
  canEdit: boolean;
  busy: boolean;
  onRemove: (e: Edge) => void;
  onSelect: (id: number) => void;
}) {
  const { before_server_id: b, after_server_id: a } = p.edge;
  return (
    <div className="card">
      <h3>Dependency</h3>
      <p>
        <button className="btn-link link-button" onClick={() => p.onSelect(a)}>
          {p.name(a)}
        </button>{" "}
        reboots only after{" "}
        <button className="btn-link link-button" onClick={() => p.onSelect(b)}>
          {p.name(b)}
        </button>{" "}
        is back and healthy.
      </p>
      {p.cyclic && <p><Badge tone="danger">part of a cycle</Badge> Remove an edge on the loop so deployments can plan waves.</p>}
      {p.canEdit && (
        <button className="btn btn-danger-outline" disabled={p.busy} onClick={() => p.onRemove(p.edge)}>
          Remove dependency
        </button>
      )}
      {p.canEdit && <p className="small muted">Tip: Delete removes the selected arrow.</p>}
    </div>
  );
}

function GroupEdgePanel(p: {
  ids: [number, number];
  groups: Map<number, Group>;
  deps: RebootDependency[];
  name: (id: number) => string;
  onSelect: (id: number) => void;
}) {
  const [b, a] = p.ids;
  const ge = groupEdges([p.groups.get(b)!, p.groups.get(a)!].filter(Boolean), p.deps).between.find(
    (x) => x.before_group_id === b && x.after_group_id === a,
  );
  return (
    <div className="card">
      <h3>
        {p.groups.get(b)?.name} → {p.groups.get(a)?.name}
      </h3>
      <p className="muted small">Servers in {p.groups.get(a)?.name} that wait on servers in {p.groups.get(b)?.name}:</p>
      <ul className="dep-list">
        {(ge?.edges ?? []).map((e) => (
          <li key={edgeKey(e)}>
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

function GroupPanel(p: {
  grp: Group;
  groups: Map<number, Group>;
  deps: RebootDependency[];
  blocked: Map<number, string[]>;
  onOpen: () => void;
}) {
  const { between, internal } = groupEdges([...p.groups.values()], p.deps);
  const ins = between.filter((x) => x.after_group_id === p.grp.id);
  const outs = between.filter((x) => x.before_group_id === p.grp.id);
  const members = p.grp.server_ids ?? [];
  const nBlocked = members.filter((s) => p.blocked.has(s)).length;
  const gname = (id: number) => p.groups.get(id)?.name ?? `group ${id}`;
  return (
    <div className="card">
      <h3>{p.grp.name}</h3>
      <p className="small muted">
        {members.length} servers · {internal.get(p.grp.id) ?? 0} dependencies inside the group
        {nBlocked > 0 && ` · ${nBlocked} blocked`}
      </p>
      <h4>Waits on groups</h4>
      <ul className="dep-list">
        {ins.length === 0 && <li className="muted">None.</li>}
        {ins.map((x) => (
          <li key={x.before_group_id}>
            {gname(x.before_group_id)} <span className="muted">({x.edges.length})</span>
          </li>
        ))}
      </ul>
      <h4>Waited on by groups</h4>
      <ul className="dep-list">
        {outs.length === 0 && <li className="muted">None.</li>}
        {outs.map((x) => (
          <li key={x.after_group_id}>
            {gname(x.after_group_id)} <span className="muted">({x.edges.length})</span>
          </li>
        ))}
      </ul>
      <button className="btn" onClick={p.onOpen}>
        Show this group's servers
      </button>
    </div>
  );
}

function Legend({ view }: { view: View }) {
  return (
    <div className="card graph-legend small">
      <h3>Legend</h3>
      <div><span className="lg lg-arrow" /> A → B: B reboots after A</div>
      {view === "groups" && <div><span className="lg lg-arrow" /> number = server dependencies between the groups</div>}
      <div><span className="lg lg-reboot" /> reboot required</div>
      <div><span className="lg lg-unhealthy" /> last scan failed (unhealthy)</div>
      <div><span className="lg lg-blocked" /> blocked: waits on an unhealthy server or a cycle</div>
      <div><span className="lg lg-cycle" /> part of a cycle</div>
      {view === "servers" && (
        <>
          <div><span className="lg lg-up" /> must reboot before the selection</div>
          <div><span className="lg lg-down" /> waits for the selection</div>
          <div><span className="lg lg-group" /> group box (a server in several groups sits in the first)</div>
        </>
      )}
    </div>
  );
}
