// A paged job list, shared by the Jobs page and the server detail Jobs tab.

import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, qs } from "../api/client";
import { useServerNames } from "../api/queries";
import type { Job, List } from "../api/types";
import { ACTIVE_JOB, jobElapsed, progressText, useNow } from "./JobProgress";
import { Ago, JobStatusBadge, QueryState } from "./ui";

export default function JobsTable({ serverId, status }: { serverId?: number; status?: string }) {
  // Cursor paging: keep the stack of cursors we've visited so "Previous" works.
  const [cursors, setCursors] = useState<string[]>([""]);
  const cursor = cursors[cursors.length - 1];
  const names = useServerNames();

  const jobs = useQuery({
    queryKey: ["jobs", { serverId, status, cursor }],
    queryFn: () => api.get<List<Job>>(`/jobs${qs({ server_id: serverId, status, limit: 50, cursor })}`),
    // Refresh while anything on this page is still in flight.
    refetchInterval: (q) =>
      (q.state.data?.items ?? []).some((j) => j.status === "queued" || j.status === "running") ? 3000 : false,
  });
  const items = jobs.data?.items ?? [];
  const now = useNow(items.some((j) => ACTIVE_JOB.has(j.status)));

  return (
    <QueryState query={jobs}>
      <table className="table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Kind</th>
            {serverId === undefined && <th>Server</th>}
            <th>Status</th>
            <th>Progress</th>
            <th>Total time</th>
            <th>Requested by</th>
            <th>Created</th>
            <th>Finished</th>
            <th>Error</th>
          </tr>
        </thead>
        <tbody>
          {items.length === 0 && (
            <tr>
              <td colSpan={10} className="empty">
                No jobs.
              </td>
            </tr>
          )}
          {items.map((j) => (
            <tr key={j.id}>
              <td>
                <Link to={`/jobs/${j.id}`}>#{j.id}</Link>
              </td>
              <td>{j.kind}</td>
              {serverId === undefined && (
                <td>
                  <Link to={`/servers/${j.server_id}`}>{names.get(j.server_id) ?? `server ${j.server_id}`}</Link>
                </td>
              )}
              <td>
                <JobStatusBadge status={j.status} />
              </td>
              <td className="small">{ACTIVE_JOB.has(j.status) && j.progress ? progressText(j.progress) : ""}</td>
              <td>{j.started_at || j.status === "queued" ? jobElapsed(j, now) : "—"}</td>
              <td>{j.requested_by}</td>
              <td>
                <Ago iso={j.created_at} />
              </td>
              <td>
                <Ago iso={j.finished_at} />
              </td>
              <td className="truncate" title={j.error}>
                {j.error}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="pager">
        <button className="btn btn-small" disabled={cursors.length <= 1} onClick={() => setCursors((c) => c.slice(0, -1))}>
          ← Newer
        </button>
        <button
          className="btn btn-small"
          disabled={!jobs.data?.next_cursor}
          onClick={() => setCursors((c) => [...c, jobs.data!.next_cursor!])}
        >
          Older →
        </button>
      </div>
    </QueryState>
  );
}
