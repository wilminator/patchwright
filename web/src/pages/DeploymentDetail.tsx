// Phase 2: one deployment with per-server, per-stage status. Polls while
// the deployment is active.

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { useServerNames } from "../api/queries";
import type { Loose } from "../api/types";
import { useAuth } from "../auth";
import { ConfirmButton, ErrorBox, JobStatusBadge, PageHeader, QueryState, fmtTime } from "../components/ui";

/** Provisional per-server row: { server_id, stage, status, job_id, error, stages?: {stage: status} } */
interface ServerProgress {
  server_id: number;
  stage?: string;
  status?: string;
  job_id?: number | null;
  error?: string;
  stages?: Record<string, string>;
}

const ACTIVE = new Set(["pending", "queued", "running", "waiting"]);

export default function DeploymentDetailPage() {
  const id = Number(useParams().id);
  const qc = useQueryClient();
  const { can } = useAuth();
  const names = useServerNames();
  const dep = useQuery({
    queryKey: ["deployments", id],
    queryFn: () => api.get<Loose>(`/deployments/${id}`),
    refetchInterval: (q) => (ACTIVE.has(String(q.state.data?.status)) ? 2000 : false),
  });
  const action = useMutation({
    mutationFn: (verb: "start" | "cancel") => api.post(`/deployments/${id}/${verb}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["deployments"] }),
  });

  const d = dep.data;
  const stages: string[] = Array.isArray(d?.stages) ? (d!.stages as string[]) : [];
  const servers: ServerProgress[] = Array.isArray(d?.servers) ? (d!.servers as ServerProgress[]) : [];
  const status = String(d?.status ?? "");

  return (
    <QueryState query={dep}>
      {d && (
        <>
          <PageHeader
            title={
              <>
                {String(d.name ?? `Deployment #${id}`)} <JobStatusBadge status={status} />
              </>
            }
          >
            {can("operator") && (status === "draft" || status === "pending" || status === "created") && (
              <ConfirmButton
                className="btn btn-primary"
                label="Start"
                title="Start deployment?"
                message={`Stages: ${stages.join(" → ")} on ${servers.length} server(s).`}
                confirmLabel="Start"
                onConfirm={() => action.mutateAsync("start")}
              />
            )}
            {can("operator") && ACTIVE.has(status) && (
              <ConfirmButton
                className="btn btn-danger-outline"
                label="Cancel"
                title="Cancel deployment?"
                message="Queued work is cancelled; jobs already running finish first."
                confirmLabel="Cancel deployment"
                danger
                onConfirm={() => action.mutateAsync("cancel")}
              />
            )}
          </PageHeader>
          <ErrorBox error={action.error} />
          <dl className="props props-grid">
            <dt>Stages</dt>
            <dd>{stages.join(" → ")}</dd>
            <dt>Created</dt>
            <dd>{fmtTime(d.created_at as string)}</dd>
            <dt>Started</dt>
            <dd>{fmtTime(d.started_at as string)}</dd>
            <dt>Finished</dt>
            <dd>{fmtTime(d.finished_at as string)}</dd>
          </dl>
          <table className="table">
            <thead>
              <tr>
                <th>Server</th>
                {stages.map((s) => (
                  <th key={s}>{s}</th>
                ))}
                <th>Current</th>
                <th>Job</th>
                <th>Error</th>
              </tr>
            </thead>
            <tbody>
              {servers.map((p) => (
                <tr key={p.server_id}>
                  <td>
                    <Link to={`/servers/${p.server_id}`}>{names.get(p.server_id) ?? `server ${p.server_id}`}</Link>
                  </td>
                  {stages.map((s) => (
                    <td key={s}>{p.stages?.[s] ? <JobStatusBadge status={p.stages[s]} /> : <span className="muted">—</span>}</td>
                  ))}
                  <td>
                    {p.stage} {p.status && <JobStatusBadge status={p.status} />}
                  </td>
                  <td>{p.job_id ? <Link to={`/jobs/${p.job_id}`}>#{p.job_id}</Link> : null}</td>
                  <td className="truncate" title={p.error}>
                    {p.error}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </QueryState>
  );
}
