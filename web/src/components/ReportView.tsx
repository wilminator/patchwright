// Generic report page: filter controls (kept in the URL so a report can be
// bookmarked or shared), summary tiles, an optional chart, a sortable table
// with "Load more" cursor paging, and a "Download CSV" link that hits the
// same endpoint with format=csv.
//
// Each report is described once in pages/reports/defs.tsx.

import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { API_BASE, api, qs } from "../api/client";
import { useGroups, useServers } from "../api/queries";
import type { List } from "../api/types";
import { ErrorBox, Loading, SearchBox } from "./ui";

export type Row = Record<string, unknown>;

export type FilterDef =
  | { kind: "dateRange" } // since / until
  | { kind: "group" } // group_id
  | { kind: "server" } // server_id
  | { kind: "search"; param: string; placeholder: string }
  | { kind: "select"; param: string; label: string; options: { value: string; label: string }[] }
  | { kind: "check"; param: string; label: string }
  | { kind: "number"; param: string; label: string; placeholder?: string };

export interface Column {
  key: string;
  label: string;
  render?: (r: Row) => ReactNode;
  /** Value used for sorting; defaults to the raw field. */
  sortValue?: (r: Row) => string | number | null;
  num?: boolean;
}

export interface Tile {
  label: string;
  value: ReactNode;
  tone?: "ok" | "warn" | "danger" | "info";
}

export interface ReportDef {
  key: string;
  title: string;
  description: string;
  /** API path under /api/v1, e.g. "/reports/software". */
  path: string;
  filters: FilterDef[];
  columns: Column[];
  /** Filter values applied when the page is opened with no query string. */
  defaults?: () => Record<string, string>;
  defaultSort?: { key: string; desc?: boolean };
  /** Tiles computed from the loaded rows. */
  tiles?: (rows: Row[]) => Tile[];
  /** A chart computed from the loaded rows. */
  chart?: (rows: Row[]) => ReactNode;
  /** A companion /summary endpoint (same filters) rendered above the table. */
  summary?: {
    path: string;
    render: (rows: Row[]) => ReactNode;
  };
  adminOnly?: boolean;
  /** Reports sharing a tab group are shown as tabs of one page. */
  tabGroup?: string;
  tabLabel?: string;
}

// ---- Value helpers shared by report definitions ----

export const str = (v: unknown): string => (v === null || v === undefined ? "" : String(v));
export const num = (v: unknown): number => (typeof v === "number" ? v : Number(v) || 0);

/** "YYYY-MM-DD" for a date `days` ago, in local time. */
export function dateDaysAgo(days: number): string {
  const d = new Date();
  d.setDate(d.getDate() - days);
  return localDate(d);
}

function localDate(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/**
 * Turns the URL's filter values into API query params. Date inputs hold
 * local calendar days; the API takes RFC 3339 instants, and `until` is
 * inclusive of the whole day.
 */
function apiParams(filters: Record<string, string>): Record<string, string> {
  const out = { ...filters };
  if (filters.since) out.since = new Date(`${filters.since}T00:00:00`).toISOString();
  if (filters.until) {
    const d = new Date(`${filters.until}T00:00:00`);
    d.setDate(d.getDate() + 1);
    out.until = d.toISOString();
  }
  return out;
}

function compare(a: string | number | null, b: string | number | null): number {
  if (a === b) return 0;
  if (a === null || a === "") return 1; // blanks last
  if (b === null || b === "") return -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
}

function rawSortValue(v: unknown): string | number | null {
  if (v === null || v === undefined) return null;
  if (typeof v === "number") return v;
  if (typeof v === "boolean") return v ? 1 : 0;
  return String(v);
}

const PAGE_SIZE = 500;

export function ReportView({ def }: { def: ReportDef }) {
  const [params, setParams] = useSearchParams();

  // Apply defaults once when the report is opened without any filters.
  useEffect(() => {
    if (def.defaults && [...params.keys()].length === 0) setParams(def.defaults(), { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [def.key]);

  const filters = useMemo(() => {
    const f: Record<string, string> = {};
    params.forEach((v, k) => {
      if (v) f[k] = v;
    });
    return f;
  }, [params]);
  const query = apiParams(filters);

  const setFilter = (patch: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace: true });
  };

  const rows = useInfiniteQuery({
    queryKey: ["reports", def.path, query],
    initialPageParam: "",
    queryFn: ({ pageParam }) => api.get<List<Row>>(`${def.path}${qs({ ...query, limit: PAGE_SIZE, cursor: pageParam })}`),
    getNextPageParam: (last) => last.next_cursor || undefined,
  });
  const items = useMemo(() => (rows.data?.pages ?? []).flatMap((p) => p.items ?? []), [rows.data]);

  const summary = useQuery({
    queryKey: ["reports", def.summary?.path, query],
    queryFn: async () => (await api.get<List<Row>>(`${def.summary!.path}${qs(query)}`)).items ?? [],
    enabled: !!def.summary,
  });

  const csvHref = `${API_BASE}${def.path}${qs({ ...query, format: "csv" })}`;
  const partial = !!rows.hasNextPage;

  return (
    <>
      <p className="intro muted">{def.description}</p>
      <Filters defs={def.filters} values={filters} onChange={setFilter} onClear={() => setParams({}, { replace: true })} />

      {def.summary && (
        <section className="report-section">
          {summary.isPending ? <Loading /> : summary.error ? <ErrorBox error={summary.error} /> : def.summary.render(summary.data ?? [])}
        </section>
      )}

      {rows.isPending ? (
        <Loading />
      ) : rows.error ? (
        <ErrorBox error={rows.error} />
      ) : (
        <>
          {def.tiles && <Tiles tiles={def.tiles(items)} partial={partial} />}
          {def.chart && <section className="report-section">{def.chart(items)}</section>}
          <div className="toolbar report-table-bar">
            <span className="muted">
              {items.length} row{items.length === 1 ? "" : "s"}
              {partial ? " loaded (more available)" : ""}
            </span>
            <span className="spacer" />
            <a className="btn btn-small" href={csvHref} download>
              Download CSV
            </a>
          </div>
          <SortableTable columns={def.columns} rows={items} defaultSort={def.defaultSort} />
          {rows.hasNextPage && (
            <div className="pager">
              <button className="btn btn-small" disabled={rows.isFetchingNextPage} onClick={() => rows.fetchNextPage()}>
                {rows.isFetchingNextPage ? "Loading…" : "Load more"}
              </button>
            </div>
          )}
        </>
      )}
    </>
  );
}

export function Tiles({ tiles, partial }: { tiles: Tile[]; partial?: boolean }) {
  return (
    <>
      <div className="tiles">
        {tiles.map((t) => (
          <div key={t.label} className={`tile ${t.tone ? `tile-${t.tone}` : ""}`}>
            <div className="tile-value">{t.value}</div>
            <div className="tile-label">{t.label}</div>
          </div>
        ))}
      </div>
      {partial && <div className="muted small tiles-note">Totals cover the rows loaded so far; load more (or download the CSV) for the full set.</div>}
    </>
  );
}

function Filters({
  defs,
  values,
  onChange,
  onClear,
}: {
  defs: FilterDef[];
  values: Record<string, string>;
  onChange: (patch: Record<string, string>) => void;
  onClear: () => void;
}) {
  const groups = useGroups();
  const servers = useServers();
  if (defs.length === 0) return null;

  return (
    <div className="toolbar report-filters">
      {defs.map((d) => {
        switch (d.kind) {
          case "dateRange":
            return (
              <div key="dates" className="row">
                <label className="inline-field">
                  From
                  <input type="date" value={values.since ?? ""} max={values.until} onChange={(e) => onChange({ since: e.target.value })} />
                </label>
                <label className="inline-field">
                  To
                  <input type="date" value={values.until ?? ""} min={values.since} onChange={(e) => onChange({ until: e.target.value })} />
                </label>
                {[7, 30, 90].map((n) => (
                  <button
                    key={n}
                    type="button"
                    className="btn btn-small"
                    onClick={() => onChange({ since: dateDaysAgo(n), until: "" })}
                  >
                    {n}d
                  </button>
                ))}
              </div>
            );
          case "group":
            return (
              <select key="group" aria-label="Group" value={values.group_id ?? ""} onChange={(e) => onChange({ group_id: e.target.value })}>
                <option value="">All groups</option>
                {(groups.data ?? []).map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            );
          case "server":
            return (
              <select key="server" aria-label="Server" value={values.server_id ?? ""} onChange={(e) => onChange({ server_id: e.target.value })}>
                <option value="">All servers</option>
                {(servers.data ?? []).map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            );
          case "search":
            return <SearchBox key={d.param} value={values[d.param] ?? ""} onChange={(v) => onChange({ [d.param]: v })} placeholder={d.placeholder} />;
          case "select":
            return (
              <select key={d.param} aria-label={d.label} value={values[d.param] ?? ""} onChange={(e) => onChange({ [d.param]: e.target.value })}>
                <option value="">{d.label}: any</option>
                {d.options.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </select>
            );
          case "check":
            return (
              <label key={d.param} className="check">
                <input type="checkbox" checked={values[d.param] === "true"} onChange={(e) => onChange({ [d.param]: e.target.checked ? "true" : "" })} />
                {d.label}
              </label>
            );
          case "number":
            return (
              <label key={d.param} className="inline-field">
                {d.label}
                <input
                  type="number"
                  min={0}
                  className="input-narrow"
                  placeholder={d.placeholder}
                  value={values[d.param] ?? ""}
                  onChange={(e) => onChange({ [d.param]: e.target.value })}
                />
              </label>
            );
        }
      })}
      <button type="button" className="btn btn-small btn-link" onClick={onClear}>
        Clear filters
      </button>
    </div>
  );
}

export function SortableTable({
  columns,
  rows,
  defaultSort,
  rowKey,
}: {
  columns: Column[];
  rows: Row[];
  defaultSort?: { key: string; desc?: boolean };
  rowKey?: (r: Row, i: number) => string;
}) {
  const [sort, setSort] = useState<{ key: string; desc: boolean } | null>(
    defaultSort ? { key: defaultSort.key, desc: !!defaultSort.desc } : null,
  );
  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find((c) => c.key === sort.key);
    if (!col) return rows;
    const val = col.sortValue ?? ((r: Row) => rawSortValue(r[col.key]));
    const out = [...rows].sort((a, b) => compare(val(a), val(b)));
    return sort.desc ? out.reverse() : out;
  }, [rows, sort, columns]);

  function toggle(key: string) {
    setSort((s) => (s?.key === key ? { key, desc: !s.desc } : { key, desc: false }));
  }

  return (
    <div className="table-scroll">
      <table className="table">
        <thead>
          <tr>
            {columns.map((c) => {
              const active = sort?.key === c.key;
              return (
                <th
                  key={c.key}
                  className={c.num ? "num" : undefined}
                  aria-sort={active ? (sort!.desc ? "descending" : "ascending") : "none"}
                >
                  <button type="button" className="th-sort" onClick={() => toggle(c.key)}>
                    {c.label}
                    <span className="sort-ind" aria-hidden="true">
                      {active ? (sort!.desc ? "▼" : "▲") : "↕"}
                    </span>
                  </button>
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.length === 0 && (
            <tr>
              <td colSpan={columns.length} className="empty">
                No rows match these filters.
              </td>
            </tr>
          )}
          {sorted.map((r, i) => (
            <tr key={rowKey ? rowKey(r, i) : i}>
              {columns.map((c) => (
                <td key={c.key} className={c.num ? "num" : undefined}>
                  {c.render ? c.render(r) : str(r[c.key])}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
