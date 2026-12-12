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
  EffectiveBaselines,
  List,
} from "../api/types";
import { Badge, ConfirmButton, ErrorBox, QueryState } from "./ui";

export const ACTION_TONE: Record<string, string> = {
  install: "info",
  ok: "ok",
  held: "warn",
  denied: "danger",
  newer: "neutral",
  blocked: "danger",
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
  const add = useMutation({
    mutationFn: () =>
      api.put(`/baselines/${pick}/assignments`, serverId !== undefined ? { server_id: serverId } : { group_id: groupId }),
    onSuccess: () => {
      setPick("");
      refresh();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/baseline-assignments/${id}`),
    onSuccess: refresh,
  });
  const [hold, setHold] = useState({ name: "", version_glob: "", reason: "" });
  const addHold = useMutation({
    mutationFn: () => api.post(`${base}/holds`, hold),
    onSuccess: () => {
      setHold({ name: "", version_glob: "", reason: "" });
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
                <th />
              </tr>
            </thead>
            <tbody>
              {holds.data!.map((h) => (
                <tr key={h.id}>
                  <td>{h.name}</td>
                  <td>{h.version_glob || "all"}</td>
                  <td>{h.reason}</td>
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
            <button className="btn" disabled={!hold.name.trim() || addHold.isPending} onClick={() => addHold.mutate()}>
              Hold package
            </button>
          </div>
        )}
        <ErrorBox error={addHold.error ?? delHold.error} />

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
