// Layered ("Sugiyama") layout with ELK, run in a Web Worker.
//
// Why ELK: dependency graphs read best as layers flowing one way, which is
// exactly how the deployment planner runs them (wave 0, then wave 1, ...).
// ELK's "layered" algorithm does that, minimizes edge crossings, and,
// unlike dagre, lays out nested nodes (servers inside group boxes) together
// with edges that cross between boxes. Running it in a worker keeps the page
// responsive while a few thousand servers are being placed.
//
// Cytoscape then just draws the result with its "preset" layout (use the
// positions we give it).

import ELK, { type ElkNode, type ElkExtendedEdge } from "elkjs/lib/elk-api.js";
// "?url" makes Vite copy the worker script into dist/ and give us its URL.
import elkWorkerUrl from "elkjs/lib/elk-worker.min.js?url";

let elk: InstanceType<typeof ELK> | null = null;
function engine() {
  // One worker for the whole session; created on first use.
  elk ??= new ELK({ workerUrl: elkWorkerUrl });
  return elk;
}

export interface LayoutNode {
  id: string;
  width: number;
  height: number;
  parent?: string; // cluster id, if nested
}
export interface LayoutCluster {
  id: string;
}
export interface LayoutEdge {
  id: string;
  source: string;
  target: string;
}

/** Returns the absolute center of every leaf node, keyed by id. */
export async function layeredLayout(
  nodes: LayoutNode[],
  clusters: LayoutCluster[],
  edges: LayoutEdge[],
): Promise<Map<string, { x: number; y: number }>> {
  const clusterNodes = new Map<string, ElkNode>(
    clusters.map((c) => [
      c.id,
      {
        id: c.id,
        children: [],
        // Room at the top of each group box for its label.
        layoutOptions: { "elk.padding": "[top=40,left=14,bottom=14,right=14]" },
      },
    ]),
  );
  const roots: ElkNode[] = [...clusterNodes.values()];
  for (const n of nodes) {
    const elkNode: ElkNode = { id: n.id, width: n.width, height: n.height };
    const parent = n.parent ? clusterNodes.get(n.parent) : undefined;
    if (parent) parent.children!.push(elkNode);
    else roots.push(elkNode);
  }

  const graph: ElkNode = {
    id: "root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "RIGHT", // read left to right: first to reboot on the left
      // Lay out group contents and cross-group edges as one problem, so
      // an edge from a server in group A to one in group B still flows right.
      "elk.hierarchyHandling": "INCLUDE_CHILDREN",
      "elk.layered.spacing.nodeNodeBetweenLayers": "60",
      "elk.spacing.nodeNode": "18",
      "elk.spacing.componentComponent": "40",
      "elk.layered.nodePlacement.strategy": "BRANDES_KOEPF",
      // Unconnected servers are packed into rows instead of one tall column.
      "elk.separateConnectedComponents": "true",
    },
    children: roots,
    edges: edges.map<ElkExtendedEdge>((e) => ({ id: e.id, sources: [e.source], targets: [e.target] })),
  };

  const out = await engine().layout(graph);

  // ELK positions are top-left corners relative to the parent; Cytoscape
  // wants absolute centers. Walk the tree adding parent offsets.
  const pos = new Map<string, { x: number; y: number }>();
  const walk = (n: ElkNode, ox: number, oy: number) => {
    for (const c of n.children ?? []) {
      const x = ox + (c.x ?? 0);
      const y = oy + (c.y ?? 0);
      if (c.children && c.children.length) walk(c, x, y);
      else pos.set(c.id, { x: x + (c.width ?? 0) / 2, y: y + (c.height ?? 0) / 2 });
    }
  };
  walk(out, 0, 0);
  return pos;
}
