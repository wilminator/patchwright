// Baselines and holds of one server or one group, edited in place. The
// same assignments can be edited from the baseline's own page.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type {
  Baseline,
  BaselineAlert,
  BaselineAssignment,
  BaselineHold,
  NativeLocks,
  EffectiveBaselines,
  List,
} from "../api/types";
import { Badge, ConfirmButton, ErrorBox, QueryState, fmtTime } from "./ui";

/** Warnings that came back with an assignment: the baseline does not fit what it was assigned to. */
export function AssignWarnings({ warnings, onDismiss }: { warnings: string[]; onDismiss: () => void }) {
  if (warnings.length === 0) return null;
  return (
    <div className="alert alert-warn" role="status">
      <b>Saved, but check this assignment.</b>
      <ul>
        {warnings.map((w) => (
          <li key={w}>{w}</li>
        ))}
      </ul>
      <button className="btn" onClick={onDismiss}>
        Dismiss
      </button>
    </div>
  );
}

export const ACTION_TONE: Record<string, string> = {
  install: "info",
  ok: "ok",
  held: "warn",
  denied: "danger",
  newer: "neutral",
  blocked: "danger",
  mismatch: "warn",
};

export function useBaselines() {
  return useQuery({
    queryKey: ["baselines"],
    queryFn: async () => (await api.get<List<Baseline>>("/baselines")).items ?? [],
  });
}

export function useAlerts() {
  return useQuery({
    queryKey: ["baseline-alerts"],
    queryFn: async () => (await api.get<List<BaselineAlert>>("/baselines/alerts")).items ?? [],
  });
}

export default function BaselineTargetPanel({
  serverId,
  groupId,
  canEdit,
}: {
  serverId?: number;
  groupId?: number;
  canEdit: boolean;
}) {
  const qc = useQueryClient();
  const base = serverId !== undefined ? `/servers/${serverId}` : `/groups/${groupId}`;
  const key = ["baseline-target", base];
  const data = useQuery({
    queryKey: key,
    queryFn: () =>
      api.get<{ assignments: BaselineAssignment[]; effective?: EffectiveBaselines }>(`${base}/baselines`),
  });
  const holds = useQuery({
    queryKey: ["holds", base],
    queryFn: async () => (await api.get<List<BaselineHold>>(`${base}/holds`)).items ?? [],
  });
  const all = useBaselines();
  const refresh = () => {
    qc.invalidateQueries({ queryKey: key });
    qc.invalidateQueries({ queryKey: ["holds", base] });
    qc.invalidateQueries({ queryKey: ["baselines"] });
    qc.invalidateQueries({ queryKey: ["baseline-assignments"] });
  };
  const [pick, setPick] = useState("");
  const [warnings, setWarnings] = useState<string[]>([]);
  const add = useMutation({
    mutationFn: () =>
      api.put<{ warnings?: string[] }>(`/baselines/${pick}/assignments`, serverId !== undefined ? { server_id: serverId } : { group_id: groupId }),
    onSuccess: (r) => {
      setPick("");
      setWarnings(r?.warnings ?? []);
      refresh();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/baseline-assignments/${id}`),
    onSuccess: refresh,
  });
  const [hold, setHold] = useState({ name: "", version_glob: "", reason: "", native: false });
  const addHold = useMutation({
    mutationFn: () => api.post(`${base}/holds`, hold),
    onSuccess: () => {
      setHold({ name: "", version_glob: "", reason: "", native: false });
      refresh();
    },
  });
  const delHold = useMutation({
    mutationFn: (id: number) => api.del(`/holds/${id}`),
    onSuccess: refresh,
  });

  const assigned = new Set((data.data?.assignments ?? []).map((a) => a.baseline_id));
  const choices = (all.data ?? []).filter((b) => !assigned.has(b.id));
  const eff = data.data?.effective;

  return (
    <QueryState query={data}>
      <div className="stack">
        <h3>Baselines</h3>
        <AssignWarnings warnings={warnings} onDismiss={() => setWarnings([])} />
        {(data.data?.assignments ?? []).length === 0 ? (
          <div className="muted">No baseline is assigned directly{serverId !== undefined ? " to this server" : " to this group"}.</div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Baseline</th>
                <th>Revision</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.data!.assignments.map((a) => (
                <tr key={a.id}>
                  <td>{a.baseline_name}</td>
                  <td>{a.pinned_rev ? `pinned to rev ${a.pinned_rev}` : `follows newest (rev ${a.latest_rev})`}</td>
                  <td>
                    {canEdit && (
                      <ConfirmButton
                        label="Remove"
                        title="Remove baseline"
                        message={`Stop applying ${a.baseline_name} here?`}
                        confirmLabel="Remove"
                        danger
                        onConfirm={() => remove.mutateAsync(a.id)}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {canEdit && (
          <div className="row">
            <select value={pick} onChange={(e) => setPick(e.target.value)} aria-label="Baseline to add">
              <option value="">Add a baseline…</option>
              {choices.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.name}
                </option>
              ))}
            </select>
            <button className="btn" disabled={!pick || add.isPending} onClick={() => add.mutate()}>
              Add baseline
            </button>
          </div>
        )}
        <ErrorBox error={add.error ?? remove.error} />

        <h3>Holds</h3>
        <div className="muted">
          A held package is left out of every plan for {serverId !== undefined ? "this server" : "this group's servers"}.
          The version pattern limits the hold to matching versions (for example <code>1.24.*</code>).
        </div>
        {(holds.data ?? []).length > 0 && (
          <table className="table">
            <thead>
              <tr>
                <th>Package</th>
                <th>Versions</th>
                <th>Reason</th>
                <th>Package manager</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {holds.data!.map((h) => (
                <tr key={h.id}>
                  <td>{h.name}</td>
                  <td>{h.version_glob || "all"}</td>
                  <td>{h.reason}</td>
                  <td>{h.native ? "locked there too" : <span className="muted">Patchwright only</span>}</td>
                  <td>
                    {canEdit && (
                      <button className="btn" onClick={() => delHold.mutate(h.id)}>
                        Release
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {canEdit && (
          <div className="row">
            <input placeholder="package or KB" value={hold.name} onChange={(e) => setHold({ ...hold, name: e.target.value })} aria-label="Package to hold" />
            <input placeholder="versions, e.g. 1.24.*" value={hold.version_glob} onChange={(e) => setHold({ ...hold, version_glob: e.target.value })} aria-label="Version pattern" />
            <input placeholder="reason" value={hold.reason} onChange={(e) => setHold({ ...hold, reason: e.target.value })} aria-label="Reason" />
            <label className="check">
              <input type="checkbox" checked={hold.native} onChange={(e) => setHold({ ...hold, native: e.target.checked })} />
              Also lock it in the package manager
            </label>
            <button className="btn" disabled={!hold.name.trim() || addHold.isPending} onClick={() => addHold.mutate()}>
              Hold package
            </button>
          </div>
        )}
        <ErrorBox error={addHold.error ?? delHold.error} />
        {serverId !== undefined && <NativeLocksSection serverId={serverId} canEdit={canEdit} />}

        {eff && (
          <>
            <h3>What applies to this server</h3>
            {eff.baselines.length === 0 && eff.holds.length === 0 ? (
              <div className="muted">No baseline or hold reaches this server.</div>
            ) : (
              <>
                <div className="muted">
                  {eff.baselines.map((b) => (
                    <span key={b.name} style={{ marginRight: 12 }}>
                      {b.name} rev {b.rev}
                      {b.pinned ? " (pinned)" : ""}
                      {b.not_applicable ? " (other OS, not applied)" : ""}
                    </span>
                  ))}
                </div>
                <DecisionTable decisions={eff.decisions} />
              </>
            )}
          </>
        )}
      </div>
    </QueryState>
  );
}

export function DecisionTable({ decisions }: { decisions: import("../api/types").BaselineDecision[] }) {
  if (decisions.length === 0) return null;
  return (
    <table className="table">
      <thead>
        <tr>
          <th>Package</th>
          <th>Baseline wants</th>
          <th>Installed</th>
          <th>Offered</th>
          <th>Result</th>
        </tr>
      </thead>
      <tbody>
        {decisions.map((d) => (
          <tr key={d.name + (d.arch ?? "")}>
            <td>{d.name}</td>
            <td>
              {d.want} <span className="muted">({d.baseline})</span>
            </td>
            <td>{d.installed ?? ""}</td>
            <td>{d.offered ?? ""}</td>
            <td>
              <Badge tone={ACTION_TONE[d.action]}>{d.action}</Badge>{d.from === "cache" && <Badge tone="info">from patch cache</Badge>} {d.reason}
              {d.notice && <div className="small"><Badge tone="warn">notice</Badge> {d.notice}</div>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** What Patchwright has set in a server's own package manager, with a sync button. */
function NativeLocksSection({ serverId, canEdit }: { serverId: number; canEdit: boolean }) {
  const qc = useQueryClient();
  const locks = useQuery({ queryKey: ["native-locks", serverId], queryFn: () => api.get<NativeLocks>(`/servers/${serverId}/native-locks`) });
  const sync = useMutation({
    mutationFn: () => api.post(`/servers/${serverId}/native-locks/sync`, {}),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["native-locks", serverId] }),
  });
  const d = locks.data;
  const pending = d ? d.plan.set.length + d.plan.clear.length : 0;
  return (
    <>
      <h3>Locks in the package manager</h3>
      <div className="muted">
        Holds marked "also lock it in the package manager" and do-not-install baselines that enforce natively are set in the server's own package
        manager, so updates started outside Patchwright respect them too. Patchwright removes only the locks it set.
      </div>
      <QueryState query={locks}>
        {d && (
          <>
            {d.applied.length === 0 ? (
              <div className="muted">Patchwright has not set any lock on this server.</div>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Lock</th>
                    <th>Package</th>
                    <th>Versions</th>
                    <th>Set</th>
                  </tr>
                </thead>
                <tbody>
                  {d.applied.map((l) => (
                    <tr key={`${l.kind}/${l.name}/${l.arch ?? ""}/${l.version ?? ""}`}>
                      <td>{l.kind === "hold" ? "Hold" : "Block"}</td>
                      <td>{l.name}</td>
                      <td>{l.version || "installed version"}</td>
                      <td>{fmtTime(l.applied_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {pending > 0 && (
              <div className="muted">
                {d.plan.set.length} lock(s) to set and {d.plan.clear.length} to remove.
              </div>
            )}
            {d.plan.unsupported.map((u) => (
              <div key={u} className="muted">
                Not enforced natively: {u}
              </div>
            ))}
            {canEdit && (
              <div className="row-right">
                <button className="btn" disabled={sync.isPending || pending === 0} onClick={() => sync.mutate()}>
                  Sync locks now
                </button>
              </div>
            )}
            <ErrorBox error={sync.error} />
          </>
        )}
      </QueryState>
    </>
  );
}
