// A thin React wrapper around Cytoscape.js for the dependency graph.
//
// Cytoscape owns its own canvas and state, so React doesn't re-render the
// graph. Instead we keep one Cytoscape instance for the component's life
// and, when props change, either:
//   - re-run the ELK layout and replace all elements (structure changed:
//     nodes or edges added/removed), or
//   - just update labels and CSS-like classes in place (selection, health,
//     highlighting), which is cheap even with thousands of nodes.

import { useEffect, useRef, useState } from "react";
import cytoscape, { type Core, type ElementDefinition, type StylesheetJson } from "cytoscape";
import { layeredLayout } from "../graph/layout";

export interface GNode {
  id: string;
  label: string;
  classes: string;
  width: number;
  height: number;
  parent?: string;
}
export interface GCluster {
  id: string;
  label: string;
  classes?: string;
}
export interface GEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  classes: string;
}

interface Props {
  nodes: GNode[];
  clusters: GCluster[];
  edges: GEdge[];
  onTapNode: (id: string) => void;
  onTapEdge: (id: string) => void;
  onTapBackground: () => void;
  /** Increment to zoom to fit everything. */
  fitSignal: number;
  /** Element to pan into view (e.g. the selected server), if any. */
  focusId?: string | null;
}

/** Cytoscape styles can't use CSS variables, so read their current values. */
function palette() {
  const cs = getComputedStyle(document.documentElement);
  const v = (name: string) => cs.getPropertyValue(name).trim();
  return {
    text: v("--text"),
    muted: v("--muted"),
    panel: v("--panel"),
    bg: v("--bg"),
    border: v("--border-strong"),
    accent: v("--accent"),
    ok: v("--ok"),
    warn: v("--warn"),
    warnBg: v("--warn-bg"),
    danger: v("--danger"),
    dangerBg: v("--danger-bg"),
    info: v("--info"),
    neutralBg: v("--neutral-bg"),
    font: v("--font"),
  };
}

function stylesheet(): StylesheetJson {
  const c = palette();
  return [
    {
      selector: "node",
      style: {
        shape: "round-rectangle",
        width: "data(w)",
        height: "data(h)",
        label: "data(label)",
        "text-wrap": "wrap",
        "text-max-width": "data(tw)",
        "text-valign": "center",
        "text-halign": "center",
        "font-family": c.font,
        "font-size": 12,
        color: c.text,
        "background-color": c.panel,
        "border-width": 1.5,
        "border-color": c.border,
      },
    },
    // Group boxes (compound nodes): label on top, sized by their children.
    {
      selector: ":parent",
      style: {
        shape: "round-rectangle",
        "background-color": c.neutralBg,
        "background-opacity": 0.55,
        "border-width": 1,
        "border-style": "dashed",
        "border-color": c.border,
        // Cytoscape sizes a group box from its children plus this padding;
        // the label sits just above the box, in the extra room ELK left.
        "text-valign": "top",
        "text-halign": "center",
        "text-margin-y": -3,
        "font-weight": "bold",
        "font-size": 12,
        color: c.muted,
        padding: "12px",
      },
    },
    { selector: "node.group", style: { "background-color": c.neutralBg, "font-weight": "bold" } },
    // HA cluster: a double accent border, on boxes and on group nodes.
    { selector: "node.ha", style: { "border-style": "double", "border-width": 4, "border-color": c.info, color: c.info } },
    // A group drawn as one node (an end of a rule) when it has no box.
    {
      selector: "node.gpill",
      style: { shape: "tag", "background-color": c.neutralBg, "font-weight": "bold", "border-style": "dashed" },
    },
    { selector: "node.reboot", style: { "background-color": c.warnBg } },
    { selector: "node.unhealthy", style: { "border-color": c.danger, "border-width": 2.5 } },
    { selector: "node.blocked", style: { "border-color": c.warn, "border-style": "dashed", "border-width": 2.5 } },
    { selector: "node.cycle", style: { "border-color": c.danger, "background-color": c.dangerBg, "border-width": 3 } },
    { selector: "node.context", style: { opacity: 0.5 } },
    {
      selector: "edge",
      style: {
        width: 1.5,
        "curve-style": "bezier",
        "line-color": c.muted,
        "target-arrow-color": c.muted,
        "target-arrow-shape": "triangle",
        "arrow-scale": 0.9,
        label: "data(label)",
        "font-size": 10,
        color: c.muted,
        "text-background-color": c.bg,
        "text-background-opacity": 1,
        "text-background-padding": "2px",
      },
    },
    // A rule with a group end ("every member").
    { selector: "edge.grouprule", style: { width: 3, "line-color": c.info, "target-arrow-color": c.info } },
    // Groups view: a summary of server rules between two groups.
    { selector: "edge.derived", style: { "line-style": "dashed" } },
    { selector: "edge.blocked", style: { "line-style": "dashed", "line-color": c.warn, "target-arrow-color": c.warn } },
    { selector: "edge.cycle", style: { "line-color": c.danger, "target-arrow-color": c.danger, width: 3 } },
    // Highlighting around the selection.
    { selector: ".faded", style: { opacity: 0.15 } },
    { selector: "node.upstream", style: { "border-color": c.info, "border-width": 3 } },
    { selector: "node.downstream", style: { "border-color": c.warn, "border-width": 3 } },
    { selector: "edge.upstream", style: { "line-color": c.info, "target-arrow-color": c.info, width: 2.5 } },
    { selector: "edge.downstream", style: { "line-color": c.warn, "target-arrow-color": c.warn, width: 2.5 } },
    { selector: "node.selected", style: { "border-color": c.accent, "border-width": 4 } },
    { selector: "edge.selected", style: { "line-color": c.accent, "target-arrow-color": c.accent, width: 4 } },
    { selector: "node.pending-source", style: { "border-color": c.ok, "border-width": 4, "border-style": "double" } },
  ];
}

const structureKey = (p: Pick<Props, "nodes" | "clusters" | "edges">) =>
  [
    p.clusters.map((c) => c.id).join(","),
    p.nodes.map((n) => `${n.id}@${n.parent ?? ""}`).join(","),
    p.edges.map((e) => e.id).join(","),
  ].join("|");

export default function DepGraphCanvas(props: Props) {
  const box = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const [laying, setLaying] = useState(false);
  const lastKey = useRef<string | null>(null);
  const layoutRun = useRef(0);
  // Handlers live in a ref so the Cytoscape listeners, bound once, always
  // call the latest versions.
  const handlers = useRef(props);
  handlers.current = props;

  // Create Cytoscape once.
  useEffect(() => {
    const cy = cytoscape({
      container: box.current,
      style: stylesheet(),
      wheelSensitivity: 0.3,
      minZoom: 0.05,
      maxZoom: 3,
      boxSelectionEnabled: false,
      autoungrabify: false, // nodes can be dragged to tidy up by hand
    });
    // Group boxes are taps too (ids start with "c"): they can be the end
    // of a dependency.
    cy.on("tap", "node", (ev) => handlers.current.onTapNode(ev.target.id()));
    cy.on("tap", "edge", (ev) => handlers.current.onTapEdge(ev.target.id()));
    cy.on("tap", (ev) => {
      if (ev.target === cy) handlers.current.onTapBackground();
    });
    // Follow light/dark mode changes.
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const restyle = () => cy.style(stylesheet());
    mq.addEventListener("change", restyle);
    cyRef.current = cy;
    return () => {
      mq.removeEventListener("change", restyle);
      cy.destroy();
      cyRef.current = null;
    };
  }, []);

  // Sync elements: full relayout when the structure changed, otherwise an
  // in-place update of labels and classes.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const key = structureKey(props);
    const toData = (n: GNode) => ({ id: n.id, label: n.label, w: n.width, h: n.height, tw: n.width - 10, parent: n.parent });

    if (key === lastKey.current) {
      cy.batch(() => {
        for (const n of props.nodes) cy.getElementById(n.id).data("label", n.label).classes(n.classes);
        for (const c of props.clusters) cy.getElementById(c.id).data("label", c.label).classes(c.classes ?? "");
        for (const e of props.edges) cy.getElementById(e.id).data("label", e.label ?? "").classes(e.classes);
      });
      return;
    }

    const first = lastKey.current === null || cy.elements().empty();
    lastKey.current = key;
    const run = ++layoutRun.current;
    setLaying(true);
    layeredLayout(
      props.nodes.map((n) => ({ id: n.id, width: n.width, height: n.height, parent: n.parent })),
      props.clusters,
      props.edges,
    )
      .then((pos) => {
        if (run !== layoutRun.current || cyRef.current !== cy) return; // a newer layout won
        const els: ElementDefinition[] = [
          ...props.clusters.map((c) => ({ group: "nodes" as const, data: { id: c.id, label: c.label }, classes: c.classes })),
          ...props.nodes.map((n) => ({
            group: "nodes" as const,
            data: toData(n),
            classes: n.classes,
            position: pos.get(n.id) ?? { x: 0, y: 0 },
          })),
          ...props.edges.map((e) => ({
            group: "edges" as const,
            data: { id: e.id, source: e.source, target: e.target, label: e.label ?? "" },
            classes: e.classes,
          })),
        ];
        cy.batch(() => {
          cy.elements().remove();
          cy.add(els);
        });
        // Keep the user's zoom after an edit; fit only on first draw.
        if (first) cy.fit(undefined, 30);
      })
      .catch((err) => console.error("graph layout failed", err))
      .finally(() => {
        if (run === layoutRun.current) setLaying(false);
      });
  });

  useEffect(() => {
    if (props.fitSignal) cyRef.current?.fit(undefined, 30);
  }, [props.fitSignal]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || !props.focusId || laying) return;
    const el = cy.getElementById(props.focusId);
    if (el.nonempty()) {
      // Only pan if it's off screen, so clicking around doesn't jump.
      const bb = el.renderedBoundingBox();
      if (bb.x1 < 0 || bb.y1 < 0 || bb.x2 > cy.width() || bb.y2 > cy.height()) cy.animate({ center: { eles: el } }, { duration: 250 });
    }
  }, [props.focusId, laying]);

  return (
    <div className="graph-canvas">
      <div ref={box} className="graph-cy" />
      {laying && <div className="graph-busy">Laying out…</div>}
    </div>
  );
}
