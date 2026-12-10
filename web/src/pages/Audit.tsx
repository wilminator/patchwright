// Append-only audit log with actor/target filters and cursor paging.

import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, qs } from "../api/client";
import type { AuditEntry, List } from "../api/types";
import { useAuth } from "../auth";
import { PageHeader, QueryState, SearchBox, fmtTime } from "../components/ui";

export default function AuditPage() {
  const { can } = useAuth();
  const [actor, setActor] = useState("");
  const [target, setTarget] = useState("");
  // Stack of cursors visited, so we can go back a page.
  const [cursors, setCursors] = useState<string[]>([""]);
  const cursor = cursors[cursors.length - 1];
  const resetPaging = () => setCursors([""]);

  const audit = useQuery({
    queryKey: ["audit", { actor, target, cursor }],
    queryFn: () => api.get<List<AuditEntry>>(`/audit${qs({ limit: 100, cursor, actor, target })}`),
    enabled: can("admin"),
  });
  const items = audit.data?.items ?? [];

  if (!can("admin")) return <div className="alert alert-error">Only admins can view the audit log.</div>;

  return (
    <>
      <PageHeader title="Audit log" />
      <div className="toolbar">
        <SearchBox value={actor} onChange={(v) => (setActor(v), resetPaging())} placeholder="Actor" />
        <SearchBox value={target} onChange={(v) => (setTarget(v), resetPaging())} placeholder="Target, e.g. server:12" />
      </div>
      <QueryState query={audit}>
        <table className="table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Target</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 && (
              <tr>
                <td colSpan={5} className="empty">
                  No entries.
                </td>
              </tr>
            )}
            {items.map((a) => (
              <tr key={a.id}>
                <td className="nowrap">{fmtTime(a.at)}</td>
                <td>{a.actor}</td>
                <td className="mono">{a.action}</td>
                <td className="mono">{a.target}</td>
                <td className="mono small truncate" title={JSON.stringify(a.details)}>
                  {a.details == null ? "" : JSON.stringify(a.details)}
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
            disabled={!audit.data?.next_cursor}
            onClick={() => setCursors((c) => [...c, audit.data!.next_cursor!])}
          >
            Older →
          </button>
        </div>
      </QueryState>
    </>
  );
}
