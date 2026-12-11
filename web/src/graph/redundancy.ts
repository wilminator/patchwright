// HA-cluster redundancy rules, mirroring internal/model/redundancy.go so
// the UI can explain a rule before it is saved:
//   N+k    k spares: at most k members down at a time ("N" = none)
//   P%+k   at least ceil(P% of members) + k online (50%+1 = quorum)
//   k      at least k members online

export interface Redundancy {
  text: string;
  minOnline: (size: number) => number;
}

export function parseRedundancy(input: string): Redundancy | string {
  const t = input.replace(/\s+/g, "").toUpperCase() || "N+1";
  const bad = `"${input}": use N+k (spares), P%+k (percent online, e.g. 50%+1) or a minimum number online`;
  const clamp = (m: number, size: number) => Math.min(Math.max(m, 0), size);
  let m: RegExpMatchArray | null;
  if ((m = t.match(/^N(?:\+(\d+))?$/))) {
    const k = Number(m[1] ?? 0);
    return { text: k ? `N+${k}` : "N", minOnline: (size) => clamp(size - k, size) };
  }
  if ((m = t.match(/^(\d+(?:\.\d+)?)%(?:\+(\d+))?$/))) {
    const p = Number(m[1]);
    const k = Number(m[2] ?? 0);
    if (p <= 0 || p > 100) return bad;
    return {
      text: k ? `${p}%+${k}` : `${p}%`,
      // "P%" rounds up; "P%+k" is the quorum idiom (floor + k): 50%+1 = strict majority.
      minOnline: (size) => clamp(k ? Math.floor((p * size) / 100 + 1e-9) + k : Math.ceil((p * size) / 100 - 1e-9), size),
    };
  }
  if ((m = t.match(/^(\d+)$/))) {
    const k = Number(m[1]);
    return { text: String(k), minOnline: (size) => clamp(k, size) };
  }
  return bad;
}

interface GroupLike {
  server_ids: number[] | null;
  redundancy: string;
  settle_seconds: number;
  drain_script_id: number | null;
  resume_script_id: number | null;
}

/** Explains what a deployment would do with this cluster right now. */
export function haSummary(
  g: GroupLike,
  servers: Map<number, { last_scan_status: string }>,
): { maxDown: number; text: string } {
  const r = parseRedundancy(g.redundancy);
  const members = g.server_ids ?? [];
  const size = members.length;
  if (typeof r === "string") return { maxDown: 0, text: r };
  const down = members.filter((id) => servers.get(id)?.last_scan_status === "error").length;
  const min = r.minOnline(size);
  const maxDown = size - min - down;
  const mins = Math.round((g.settle_seconds || 300) / 60);
  const parts = [
    `Redundancy ${r.text}: ${min} of ${size} must stay online`,
    down ? `, ${down} already offline` : "",
    maxDown > 0
      ? `, so deployments reboot up to ${maxDown} at a time.`
      : ", so deployments cannot reboot any member right now (they are skipped).",
    ` A node counts as back after ${mins} min up and passing validation; a failed node stops the rest.`,
    g.drain_script_id ? " Drain script runs before each reboot." : "",
    g.resume_script_id ? " Resume script runs after validation." : "",
  ];
  return { maxDown, text: parts.join("") };
}
