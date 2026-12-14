// One job: metadata, params/result, and live output while it runs.

import { useEffect, useRef } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { useServers } from "../api/queries";
import type { Job } from "../api/types";
import { useAuth } from "../auth";
import { ACTIVE_JOB, ProgressSummary, jobElapsed, useNow } from "../components/JobProgress";
import { ErrorBox, JobStatusBadge, PageHeader, QueryState, fmtTime } from "../components/ui";

const ACTIVE = new Set(["queued", "running"]);

export default function JobDetailPage() {
  const id = Number(useParams().id);
  const qc = useQueryClient();
  const { canOn } = useAuth();
  const job = useQuery({
    queryKey: ["jobs", id],
    queryFn: () => api.get<Job>(`/jobs/${id}`),
    // Poll every 2s until the job reaches a final state.
    refetchInterval: (q) => (q.state.data && ACTIVE.has(q.state.data.status) ? 2000 : false),
  });
  const servers = useServers();
  const server = servers.data?.find((s) => s.id === job.data?.server_id);

  const cancel = useMutation({
    mutationFn: () => api.post<Job>(`/jobs/${id}/cancel`),
    onSuccess: (j) => qc.setQueryData(["jobs", id], (old: Job | undefined) => ({ ...old, ...j })),
  });

  // Keep the output scrolled to the bottom while new lines arrive, unless
  // the user has scrolled up to read something.
  const outRef = useRef<HTMLPreElement>(null);
  const stick = useRef(true);
  useEffect(() => {
    const el = outRef.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [job.data?.output]);

  const j = job.data;
  const now = useNow(!!j && ACTIVE_JOB.has(j.status));
  return (
    <QueryState query={job}>
      {j && (
        <>
          <PageHeader
            title={
              <>
                Job #{j.id} <span className="muted">{j.kind}</span> <JobStatusBadge status={j.status} />
              </>
            }
          >
            {(j.status === "failed" || j.status === "incomplete") && canOn("operator", server?.group_ids) && (
              <>
                <a className="btn" href={`/api/v1/error-bundles/${j.id}`} download>
                  Download error bundle
                </a>
                <a
                  className="btn"
                  href={`/api/v1/error-bundles/${j.id}?refresh=true`}
                  download
                  title="Reads the server's event logs again before building the bundle"
                >
                  Download with fresh server logs
                </a>
              </>
            )}
            {ACTIVE.has(j.status) && canOn("operator", server?.group_ids) && (
              <button className="btn" disabled={cancel.isPending} onClick={() => cancel.mutate()}>
                Cancel job
              </button>
            )}
          </PageHeader>
          <ErrorBox error={cancel.error} />
          <dl className="props">
            <dt>Server</dt>
            <dd>
              <Link to={`/servers/${j.server_id}`}>{server?.name ?? `server ${j.server_id}`}</Link>
            </dd>
            <dt>Requested by</dt>
            <dd>{j.requested_by}</dd>
            <dt>Created</dt>
            <dd>{fmtTime(j.created_at)}</dd>
            <dt>Started</dt>
            <dd>{fmtTime(j.started_at)}</dd>
            <dt>Finished</dt>
            <dd>{fmtTime(j.finished_at)}</dd>
            <dt>Total time</dt>
            <dd data-testid="job-total-time">{j.started_at || j.status === "queued" ? jobElapsed(j, now) : "—"}</dd>
            {ACTIVE.has(j.status) && j.progress && (
              <>
                <dt>Progress</dt>
                <dd data-testid="job-progress">
                  <ProgressSummary progress={j.progress} now={now} />
                </dd>
              </>
            )}
            {j.params != null && (
              <>
                <dt>Params</dt>
                <dd className="mono">{JSON.stringify(j.params)}</dd>
              </>
            )}
          </dl>
          {j.error && <div className={j.status === "incomplete" ? "alert alert-warn" : "alert alert-error"}>{j.error}</div>}
          <h2>Output {ACTIVE.has(j.status) && <span className="muted small">(live)</span>}</h2>
          <pre
            className="output"
            ref={outRef}
            onScroll={(e) => {
              const el = e.currentTarget;
              stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 20;
            }}
          >
            {j.output || (ACTIVE.has(j.status) ? "Waiting for output…" : "(no output)")}
          </pre>
          {j.result != null && (
            <>
              <h2>Result</h2>
              <pre className="output">{JSON.stringify(j.result, null, 2)}</pre>
            </>
          )}
        </>
      )}
    </QueryState>
  );
}
