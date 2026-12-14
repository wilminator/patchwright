// One deployment run (GET /deployments/{id}) with each server's stage,
// snapshot and jobs. Polls while the run is active.

import { Fragment, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { useServerNames } from "../api/queries";
import type { BaselineRun, Deployment, List, ServerRun } from "../api/types";
import { DecisionTable, useBaselines } from "../components/BaselineTargetPanel";
import { useAuth } from "../auth";
import { Badge, ConfirmButton, ErrorBox, JobStatusBadge, Modal, PageHeader, QueryState, fmtTime } from "../components/ui";
import { ProgressSummary, fmtDuration, secondsSince, useNow } from "../components/JobProgress";
import { snapshotRequired } from "./Deployments";

const ACTIVE = new Set(["pending", "running", "cancelling"]);

export default function DeploymentDetailPage() {
  const id = Number(useParams().id);
  const qc = useQueryClient();
  const { can } = useAuth();
  const names = useServerNames();
  const [openOutput, setOpenOutput] = useState<number | null>(null);
  const dep = useQuery({
    queryKey: ["deployments", id],
    queryFn: () => api.get<Deployment>(`/deployments/${id}`),
    refetchInterval: (q) => (ACTIVE.has(String(q.state.data?.status)) ? 2000 : false),
  });
  const runs = useQuery({
    queryKey: ["deployment-baselines", id],
    queryFn: async () => (await api.get<List<BaselineRun>>(`/deployments/${id}/baselines`)).items ?? [],
    enabled: !!dep.data?.plan.apply_baselines,
  });
  const [saving, setSaving] = useState(false);
  const cancel = useMutation({
    mutationFn: () => api.post(`/deployments/${id}/cancel`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["deployments"] }),
  });

  const d = dep.data;
  const now = useNow(!!d && ACTIVE.has(d.status));
  const servers: ServerRun[] = d?.servers ?? [];
  const plan = d?.plan;
  const unprotected = servers.filter((s) => s.snapshot_note).length;

  return (
    <QueryState query={dep}>
      {d && plan && (
        <>
          <PageHeader
            title={
              <>
                Deployment #{d.id}: {plan.name} <JobStatusBadge status={d.status} />
              </>
            }
          >
            {can("operator") && (d.status === "pending" || d.status === "running") && (
              <ConfirmButton
                className="btn btn-danger-outline"
                label="Cancel"
                title="Cancel deployment?"
                message="No new servers or stages are started; jobs already running finish first."
                confirmLabel="Cancel deployment"
                danger
                onConfirm={() => cancel.mutateAsync()}
              />
            )}
          </PageHeader>
          <ErrorBox error={cancel.error} />
          {d.error && <div className="alert alert-error">{d.error}</div>}
          <dl className="props props-grid">
            <dt>Plan</dt>
            <dd>{d.plan_id ? `#${d.plan_id}` : "deleted"} (copy frozen at start)</dd>
            <dt>Started by</dt>
            <dd>{d.started_by || (d.schedule_id ? `schedule #${d.schedule_id}` : "—")}</dd>
            <dt>Snapshot</dt>
            <dd>
              {plan.snapshot ? (
                <>
                  yes,{" "}
                  {snapshotRequired(plan)
                    ? "required (servers that can't be snapshotted are not patched)"
                    : "best effort (servers that can't be snapshotted are patched without one)"}
                  {plan.revert_on_failure && ", revert on failure"}
                </>
              ) : (
                "no"
              )}
            </dd>
            <dt>Reboot</dt>
            <dd>
              {plan.reboot}
              {plan.reboot_window && ` in window ${plan.reboot_window.start}–${plan.reboot_window.end} ${plan.reboot_window.tz || "UTC"}`}
            </dd>
            <dt>Started</dt>
            <dd>{fmtTime(d.started_at)}</dd>
            <dt>Finished</dt>
            <dd>{fmtTime(d.finished_at)}</dd>
            <dt>Total time</dt>
            <dd>{d.started_at ? fmtDuration(secondsSince(d.started_at, now, d.finished_at)) : "—"}</dd>
          </dl>
          {unprotected > 0 && (
            <div className="alert alert-warn">
              {unprotected} server(s) were patched without a snapshot (the plan does not require one). See the Snapshot
              column.
            </div>
          )}
          <table className="table">
            <thead>
              <tr>
                <th>Server</th>
                <th>Wave</th>
                <th>Stage</th>
                <th>Snapshot</th>
                <th>Jobs</th>
                <th>Error</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {servers.map((p) => (
                <Fragment key={p.server_id}>
                  <tr>
                    <td>
                      <Link to={`/servers/${p.server_id}`}>{names.get(p.server_id) ?? `server ${p.server_id}`}</Link>
                    </td>
                    <td>{p.wave + 1}</td>
                    <td>
                      <JobStatusBadge status={p.stage} />
                      {p.rebooted && <Badge>rebooted</Badge>}
                      {p.reverted && <Badge tone="warn">reverted</Badge>}
                      {!p.stage.match(/^(done|failed|skipped|pending)$/) && (
                        <div className="muted small" title="Time since this server last changed stage">
                          {fmtDuration(secondsSince(p.updated_at, now))} in this stage
                        </div>
                      )}
                      <ProgressSummary progress={p.progress} now={now} />
                    </td>
                    <td>
                      {p.snapshot_id ? (
                        <Link to={`/servers/${p.server_id}`} title="See the server's Snapshots tab">
                          #{p.snapshot_id}
                        </Link>
                      ) : p.snapshot_note ? (
                        <span title={p.snapshot_note}>
                          <Badge tone="warn">none</Badge> <span className="small">{p.snapshot_note}</span>
                        </span>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td className="small">
                      {p.install_job_id && <Link to={`/jobs/${p.install_job_id}`}>install</Link>}{" "}
                      {p.scan_job_id && <Link to={`/jobs/${p.scan_job_id}`}>scan</Link>}{" "}
                      {p.reboot_job_id && <Link to={`/jobs/${p.reboot_job_id}`}>reboot</Link>}
                    </td>
                    <td className="truncate" title={p.error}>
                      {p.error}
                    </td>
                    <td>
                      {(p.output || p.capture_output) && (
                        <button className="btn btn-small" onClick={() => setOpenOutput(openOutput === p.server_id ? null : p.server_id)}>
                          {openOutput === p.server_id ? "Hide output" : "Validation output"}
                        </button>
                      )}
                    </td>
                  </tr>
                  {openOutput === p.server_id && (
                    <tr>
                      <td colSpan={7}>
                        <pre className="output">{(p.capture_output ?? "") + (p.output ?? "")}</pre>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
          {plan.apply_baselines && (runs.data ?? []).length > 0 && (
            <>
              <h2>Baselines applied</h2>
              {runs.data!.map((r) => (
                <div key={r.server_id}>
                  <h3>
                    {names.get(r.server_id) ?? `server ${r.server_id}`}{" "}
                    <span className="muted small">
                      {Object.entries(r.revisions)
                        .map(([n, v]) => `${n} rev ${v}`)
                        .join(", ")}
                    </span>
                  </h3>
                  <DecisionTable decisions={r.decisions} />
                </div>
              ))}
            </>
          )}
          {can("admin") && d.status === "succeeded" && (
            <div className="row">
              <button className="btn" onClick={() => setSaving(true)}>
                Save as baseline
              </button>
            </div>
          )}
          {saving && <SaveAsBaseline deploymentId={d.id} onClose={() => setSaving(false)} />}
        </>
      )}
    </QueryState>
  );
}

function SaveAsBaseline({ deploymentId, onClose }: { deploymentId: number; onClose: () => void }) {
  const qc = useQueryClient();
  const all = useBaselines();
  const [target, setTarget] = useState("");
  const [name, setName] = useState("");
  const save = useMutation({
    mutationFn: () =>
      api.post("/baselines/from-deployment", {
        deployment_id: deploymentId,
        ...(target ? { baseline_id: Number(target) } : { name }),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["baselines"] });
      onClose();
    },
  });
  return (
    <Modal title="Save as baseline" onClose={onClose}>
      <form className="form" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <div className="muted">Saves the package versions this deployment installed.</div>
        <label>
          Save into
          <select value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">A new baseline</option>
            {(all.data ?? []).filter((b) => b.kind !== "tracking").map((b) => (
              <option key={b.id} value={b.id}>
                New revision of {b.name}
              </option>
            ))}
          </select>
        </label>
        {!target && (
          <label>
            Name of the new baseline
            <input value={name} onChange={(e) => setName(e.target.value)} required />
          </label>
        )}
        <ErrorBox error={save.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={save.isPending}>
            Save
          </button>
        </div>
      </form>
    </Modal>
  );
}
