// Summaries of the maintenance windows that apply to a set of servers.
import type { DeploymentPlan, Group, Schedule, TimeWindow } from "../api/types";

const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/** "Sat, Sun 22:00–04:00 Europe/Berlin" */
export function describeWindow(w: TimeWindow): string {
  const days = w.weekdays && w.weekdays.length ? [...w.weekdays].sort().map((d) => DAYS[d]).join(", ") : "Every day";
  return `${days} ${w.start}–${w.end} ${w.tz === "server" ? "(each server's local time)" : w.tz || "UTC"}`;
}

export interface WindowRow {
  schedule: string;
  plan: string;
  window: string;
  /** How many of the selected servers this schedule covers. */
  covers: number;
}

/** Servers named by a group list plus a server list. */
export function expandTargets(groupIds: number[], serverIds: number[], groups: Group[]): Set<number> {
  const out = new Set(serverIds);
  for (const g of groups) if (groupIds.includes(g.id)) for (const s of g.server_ids ?? []) out.add(s);
  return out;
}

/**
 * Schedules that have a maintenance window and would run on at least one of
 * the selected servers. A schedule's own targets replace its plan's.
 */
export function windowsFor(selected: Set<number>, schedules: Schedule[], plans: DeploymentPlan[], groups: Group[]): WindowRow[] {
  const rows: WindowRow[] = [];
  for (const sc of schedules) {
    if (!sc.maintenance_window) continue;
    const plan = plans.find((p) => p.id === sc.plan_id);
    const own = (sc.target_group_ids?.length ?? 0) + (sc.target_server_ids?.length ?? 0) > 0;
    const targets = own
      ? expandTargets(sc.target_group_ids ?? [], sc.target_server_ids ?? [], groups)
      : expandTargets(plan?.target_group_ids ?? [], plan?.target_server_ids ?? [], groups);
    let covers = 0;
    for (const s of selected) if (targets.has(s)) covers++;
    if (covers > 0)
      rows.push({ schedule: sc.name, plan: plan?.name ?? `#${sc.plan_id}`, window: describeWindow(sc.maintenance_window), covers });
  }
  return rows;
}
