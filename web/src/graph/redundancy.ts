// HA-cluster redundancy rules, mirroring internal/model/redundancy.go so
// the UI can explain a rule before it is saved:
//   N+k       k spares: at most k members down at a time ("N" = none)
//   Majority  a strict majority online (quorum): floor(size/2) + 1
//   k         at least k members online ("Minimum")
// Percent forms (66%, 50%+1) are still accepted from the API but the UI
// offers only the three modes above.

export interface Redundancy {
  text: string;
  minOnline: (size: number) => number;
}

export function parseRedundancy(input: string): Redundancy | string {
  const t = input.replace(/\s+/g, "").toUpperCase() || "N+1";
  const bad = `"${input}": use N+k (spares), Majority, or a minimum number online`;
  const clamp = (m: number, size: number) => Math.min(Math.max(m, 0), size);
  let m: RegExpMatchArray | null;
  if (t === "MAJORITY" || t === "50%+1") return { text: "Majority", minOnline: (size) => clamp(Math.floor(size / 2) + 1, size) };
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
  validation_script_id: number | null;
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
    g.validation_script_id ? " Cluster validation script must pass." : "",
    g.resume_script_id ? " Resume script runs after validation." : "",
  ];
  return { maxDown, text: parts.join("") };
}

export type RedundancyMode = "spares" | "majority" | "minimum";

/** Splits a stored rule into the dropdown mode and the dial value. */
export function redundancyParts(rule: string): { mode: RedundancyMode; n: number } {
  const t = rule.replace(/\s+/g, "").toUpperCase();
  if (t === "MAJORITY" || t === "50%+1") return { mode: "majority", n: 1 };
  let m: RegExpMatchArray | null;
  if ((m = t.match(/^N(?:\+(\d+))?$/))) return { mode: "spares", n: Number(m[1] ?? 0) };
  if (/^\d+$/.test(t)) return { mode: "minimum", n: Number(t) };
  // Percent forms have no dropdown entry; show them as the closest mode.
  return { mode: "spares", n: 1 };
}

/** Builds the stored rule from the dropdown mode and dial value. */
export function redundancyRule(mode: RedundancyMode, n: number): string {
  if (mode === "majority") return "Majority";
  if (mode === "minimum") return String(Math.max(0, Math.floor(n)));
  return n > 0 ? `N+${Math.floor(n)}` : "N";
}

/** Short label for badges: "N+1", "Majority", "min 3". */
export function redundancyLabel(rule: string): string {
  const { mode, n } = redundancyParts(rule);
  const t = rule.replace(/\s+/g, "");
  if (mode === "minimum") return `min ${n}`;
  if (mode === "spares" && /%/.test(t)) return t; // legacy percent form
  return redundancyRule(mode, n);
}
