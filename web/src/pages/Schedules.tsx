// Schedules: run a deployment plan on a cron schedule, optionally on its own
// targets and inside a maintenance window. Matches internal/deploy/http.go:
//   /schedules  GET viewer, POST/PATCH/DELETE admin

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useGroups, useServers } from "../api/queries";
import type { Schedule, TimeWindow } from "../api/types";
import { useAuth } from "../auth";
import { MultiSelect } from "../components/MultiSelect";
import { WindowEditor, newWindow } from "../components/WindowEditor";
import { Ago, Badge, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState } from "../components/ui";
import { describeWindow } from "../lib/maintenance";
import { usePlans } from "./Deployments";
import type { List } from "../api/types";

export function useSchedules() {
  return useQuery({
    queryKey: ["schedules"],
    queryFn: async () => (await api.get<List<Schedule>>("/schedules")).items ?? [],
  });
}

export default function SchedulesPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const schedules = useSchedules();
  const plans = usePlans();
  const [editing, setEditing] = useState<Schedule | "new" | null>(null);
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/schedules/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["schedules"] }),
  });
  const planName = (id: number) => plans.data?.find((p) => p.id === id)?.name ?? `#${id}`;
  const targets = (s: Schedule) => {
    const g = (s.target_group_ids ?? []).length;
    const v = (s.target_server_ids ?? []).length;
    if (g + v === 0) return <span className="muted">plan's targets</span>;
    return [g ? `${g} group${g > 1 ? "s" : ""}` : "", v ? `${v} server${v > 1 ? "s" : ""}` : ""].filter(Boolean).join(", ");
  };

  return (
    <>
      <PageHeader title="Schedules">
        {can("admin") && (
          <button className="btn btn-primary" onClick={() => setEditing("new")}>
            New schedule
          </button>
        )}
      </PageHeader>
      <p className="muted">
        A schedule starts a deployment plan on a cron timetable. Give it its own groups and servers to run the plan somewhere other
        than the plan's own targets, and a maintenance window to hold runs until the window is open.
      </p>
      <ErrorBox error={del.error} />
      <QueryState query={schedules}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Plan</th>
              <th>Targets</th>
              <th>Cron</th>
              <th>Maintenance window</th>
              <th>Next run</th>
              <th>Last run</th>
              <th>Enabled</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(schedules.data ?? []).length === 0 && (
              <tr>
                <td colSpan={9} className="empty">
                  No schedules yet.
                </td>
              </tr>
            )}
            {(schedules.data ?? []).map((s) => (
              <tr key={s.id}>
                <td>{s.name}</td>
                <td>{planName(s.plan_id)}</td>
                <td className="small">{targets(s)}</td>
                <td>
                  <span className="mono">{s.cron}</span>
                  <div className="muted small">{s.tz || "UTC"}</div>
                </td>
                <td className="small">{s.maintenance_window ? describeWindow(s.maintenance_window) : <span className="muted">none</span>}</td>
                <td>
                  <Ago iso={s.next_run_at} />
                </td>
                <td>
                  <Ago iso={s.last_run_at} />
                </td>
                <td>{s.enabled ? <Badge tone="ok">on</Badge> : <Badge>off</Badge>}</td>
                <td className="row-actions">
                  {can("admin") && (
                    <button className="btn btn-small" onClick={() => setEditing(s)}>
                      Change
                    </button>
                  )}
                  {can("admin") && (
                    <ConfirmButton
                      className="btn btn-small btn-danger-outline"
                      label="Delete"
                      title={`Delete schedule "${s.name}"?`}
                      message="Runs already started keep going."
                      confirmLabel="Delete"
                      danger
                      onConfirm={() => del.mutateAsync(s.id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {editing && <ScheduleDialog schedule={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </>
  );
}

function ScheduleDialog({ schedule, onClose }: { schedule: Schedule | null; onClose: () => void }) {
  const qc = useQueryClient();
  const plans = usePlans();
  const groups = useGroups();
  const servers = useServers();
  const [name, setName] = useState(schedule?.name ?? "");
  const [planId, setPlanId] = useState<number>(schedule?.plan_id ?? 0);
  const [groupIds, setGroupIds] = useState<number[]>(schedule?.target_group_ids ?? []);
  const [serverIds, setServerIds] = useState<number[]>(schedule?.target_server_ids ?? []);
  const [cron, setCron] = useState(schedule?.cron ?? "0 2 * * 0");
  const [tz, setTz] = useState(schedule?.tz ?? "");
  const [enabled, setEnabled] = useState(schedule?.enabled ?? true);
  const [win, setWin] = useState<TimeWindow | null>(schedule?.maintenance_window ?? null);

  const save = useMutation({
    mutationFn: () => {
      const body = {
        name,
        plan_id: planId || plans.data?.[0]?.id,
        cron,
        tz,
        enabled,
        target_group_ids: groupIds,
        target_server_ids: serverIds,
        ...(win ? { maintenance_window: win } : { clear_maintenance_window: true }),
      };
      return schedule ? api.patch(`/schedules/${schedule.id}`, body) : api.post("/schedules", body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["schedules"] });
      onClose();
    },
  });

  return (
    <Modal title={schedule ? `Change schedule "${schedule.name}"` : "New schedule"} onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required placeholder="Weekend patching – web" />
        </label>
        <label>
          Plan
          <select value={planId || plans.data?.[0]?.id || ""} onChange={(e) => setPlanId(Number(e.target.value))} required>
            {(plans.data ?? []).map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        <fieldset>
          <legend>Targets</legend>
          <span className="hint">Leave both lists empty to run the plan's own targets. Groups and servers are combined.</span>
          <MultiSelect
            label="Groups"
            options={(groups.data ?? []).map((g) => ({ id: g.id, label: `${g.name} (${(g.server_ids ?? []).length})` }))}
            value={groupIds}
            onChange={setGroupIds}
          />
          <MultiSelect
            label="Individual servers"
            options={(servers.data ?? []).map((s) => ({ id: s.id, label: s.name }))}
            value={serverIds}
            onChange={setServerIds}
          />
        </fieldset>
        <div className="row">
          <label>
            Cron (min hour day month weekday)
            <input className="mono" value={cron} onChange={(e) => setCron(e.target.value)} required placeholder="0 2 * * 0" />
          </label>
          <label>
            Cron time zone
            <input value={tz} onChange={(e) => setTz(e.target.value)} placeholder="UTC" />
          </label>
        </div>
        <fieldset>
          <legend>Maintenance window</legend>
          <label className="check">
            <input type="checkbox" checked={win !== null} onChange={(e) => setWin(e.target.checked ? newWindow() : null)} />
            Only run inside a maintenance window
          </label>
          {win && <WindowEditor value={win} onChange={setWin} />}
        </fieldset>
        <label className="check">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Enabled
        </label>
        <ErrorBox error={save.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={save.isPending}>
            Save schedule
          </button>
        </div>
      </form>
    </Modal>
  );
}
