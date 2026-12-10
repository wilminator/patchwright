// Server inventory: filters, a dense table, and bulk scan.

import { useCallback, useMemo, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { useServers } from "../api/queries";
import type { Job, List } from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ErrorBox, PageHeader, QueryState, SearchBox, TriCheckbox } from "../components/ui";

export default function ServersPage() {
  const { can, canOn } = useAuth();
  const qc = useQueryClient();

  // Filters live in the URL so a filtered view can be bookmarked or shared.
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const osFamily = params.get("os_family") ?? "";
  const reboot = params.get("reboot_required") === "true";
  const hasUpdates = params.get("has_updates") === "true";
  const setParam = useCallback(
    (key: string, value: string) =>
      setParams(
        (p) => {
          if (value) p.set(key, value);
          else p.delete(key);
          return p;
        },
        { replace: true },
      ),
    [setParams],
  );

  const servers = useServers({ q, os_family: osFamily, reboot_required: reboot, has_updates: hasUpdates });
  const rows = useMemo(() => servers.data ?? [], [servers.data]);

  const [selected, setSelected] = useState<Set<number>>(new Set());
  const visibleSelected = rows.filter((s) => selected.has(s.id));
  const toggle = (id: number) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const [notice, setNotice] = useState("");
  const scan = useMutation({
    mutationFn: (ids: number[]) => api.post<List<Job>>("/servers/scan", { server_ids: ids }),
    onSuccess: (res) => {
      setNotice(`Queued ${res.items?.length ?? 0} scan job(s).`);
      setSelected(new Set());
      qc.invalidateQueries({ queryKey: ["jobs"] });
    },
  });

  // Bulk scan is allowed if the user can scan every selected server.
  const canScanSelected =
    visibleSelected.length > 0 && visibleSelected.every((s) => canOn("operator", s.group_ids));

  return (
    <>
      <PageHeader title="Servers">
        {can("operator") || rows.some((s) => canOn("operator", s.group_ids)) ? (
          <button
            className="btn"
            disabled={!canScanSelected || scan.isPending}
            onClick={() => scan.mutate(visibleSelected.map((s) => s.id))}
          >
            Scan selected{visibleSelected.length ? ` (${visibleSelected.length})` : ""}
          </button>
        ) : null}
        {can("admin") && (
          <Link className="btn btn-primary" to="/servers/new">
            Add server
          </Link>
        )}
      </PageHeader>

      <div className="toolbar">
        <SearchBox value={q} onChange={(v) => setParam("q", v)} placeholder="Search name, address, tag…" />
        <select value={osFamily} onChange={(e) => setParam("os_family", e.target.value)}>
          <option value="">All OS families</option>
          <option value="linux">Linux</option>
          <option value="windows">Windows</option>
        </select>
        <label className="check">
          <input type="checkbox" checked={reboot} onChange={(e) => setParam("reboot_required", e.target.checked ? "true" : "")} />
          Reboot required
        </label>
        <label className="check">
          <input type="checkbox" checked={hasUpdates} onChange={(e) => setParam("has_updates", e.target.checked ? "true" : "")} />
          Has updates
        </label>
      </div>

      <ErrorBox error={scan.error} />
      {notice && <div className="alert alert-ok">{notice} <Link to="/jobs">View jobs</Link></div>}

      <QueryState query={servers}>
        <table className="table">
          <thead>
            <tr>
              <th className="col-check">
                <TriCheckbox
                  label="Select all"
                  checked={rows.length > 0 && visibleSelected.length === rows.length}
                  indeterminate={visibleSelected.length > 0 && visibleSelected.length < rows.length}
                  onChange={(v) => setSelected(v ? new Set(rows.map((s) => s.id)) : new Set())}
                />
              </th>
              <th>Name</th>
              <th>Address</th>
              <th>OS</th>
              <th className="num">Pending</th>
              <th className="num">Security</th>
              <th>Reboot</th>
              <th>Last scan</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={8} className="empty">
                  No servers match.
                </td>
              </tr>
            )}
            {rows.map((s) => (
              <tr key={s.id} className={selected.has(s.id) ? "selected" : ""}>
                <td className="col-check">
                  <input type="checkbox" aria-label={`Select ${s.name}`} checked={selected.has(s.id)} onChange={() => toggle(s.id)} />
                </td>
                <td>
                  <Link to={`/servers/${s.id}`}>{s.name}</Link>
                  {(s.tags ?? []).map((t) => (
                    <span key={t} className="tag">
                      {t}
                    </span>
                  ))}
                </td>
                <td className="mono">{s.address}</td>
                <td>{s.os_name || s.os_family || <span className="muted">unknown</span>}</td>
                <td className="num">{s.pending_updates || <span className="muted">0</span>}</td>
                <td className="num">
                  {s.security_updates ? <Badge tone="danger">{s.security_updates}</Badge> : <span className="muted">0</span>}
                </td>
                <td>{s.reboot_required ? <Badge tone="warn">required</Badge> : null}</td>
                <td>
                  <Ago iso={s.last_scan_at} />
                  {s.last_scan_status === "error" && (
                    <span title={s.last_scan_error}>
                      {" "}
                      <Badge tone="danger">error</Badge>
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
    </>
  );
}
