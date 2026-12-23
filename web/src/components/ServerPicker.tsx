// One way to pick servers everywhere. Every picker has the same filter box,
// and the box understands the same search syntax as the Servers page
// (tag:prod, os:linux, a OR b, -x, parentheses). The server does the
// filtering, so a picker never disagrees with the Servers page.
//
//   useServerSearch()  the filter text plus the matching servers
//   ServerFilter       the filter box (and a hint when the search is invalid)
//   ServerChecklist    pick several servers (checkboxes)
//   ServerSelect       pick one server (drop-down)
//
// Pages with a different shape of picker (a drop-down that mixes groups and
// servers, say) use useServerSearch and ServerFilter directly.

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, qs } from "../api/client";
import type { List, Server } from "../api/types";
import { useServers } from "../api/queries";
import { SearchBox } from "./ui";

export type ServerSearch = ReturnType<typeof useServerSearch>;

/**
 * The servers that match a filter. `extra` adds fixed filters of the page's
 * own, such as `{ os_family: "windows" }`. While a new search loads, the
 * previous results stay on screen so the list does not flicker.
 */
export function useServerSearch(extra: Record<string, string | boolean> = {}) {
  const [filter, setFilter] = useState("");
  const filters = filter.trim() === "" ? extra : { ...extra, q: filter.trim() };
  const query = useQuery({
    // Same key shape as useServers, so invalidating ["servers"] refreshes it.
    queryKey: ["servers", filters],
    queryFn: async () => (await api.get<List<Server>>(`/servers${qs(filters)}`)).items ?? [],
    placeholderData: keepPreviousData,
  });
  return {
    filter,
    setFilter,
    servers: query.data ?? [],
    error: query.isError ? (query.error as Error) : null,
    loading: query.isLoading,
  };
}

export function ServerFilter({ search, placeholder }: { search: ServerSearch; placeholder?: string }) {
  return (
    <>
      <SearchBox
        value={search.filter}
        onChange={search.setFilter}
        placeholder={placeholder ?? "Filter servers… (tag:prod, os:linux, a OR b)"}
      />
      {search.error && <span className="hint">That search is not valid: {search.error.message}</span>}
    </>
  );
}

/** Pick several servers. Picks made under one search stay when the search changes. */
export function ServerChecklist({
  label = "Servers",
  value,
  onChange,
  extra,
}: {
  label?: string;
  value: number[];
  onChange: (ids: number[]) => void;
  extra?: Record<string, string | boolean>;
}) {
  const search = useServerSearch(extra);
  const picked = new Set(value);
  const shown = search.servers;
  const set = (ids: Iterable<number>) => onChange(Array.from(ids));
  return (
    <div className="field">
      <span className="field-label">
        {label} ({picked.size} selected)
      </span>
      <ServerFilter search={search} />
      <div className="row">
        <button
          type="button"
          className="btn btn-small"
          disabled={shown.length === 0}
          onClick={() => set(new Set([...picked, ...shown.map((s) => s.id)]))}
        >
          Select the {shown.length} shown
        </button>
        <button
          type="button"
          className="btn btn-small"
          disabled={shown.length === 0}
          onClick={() => {
            const gone = new Set(shown.map((s) => s.id));
            set([...picked].filter((id) => !gone.has(id)));
          }}
        >
          Clear the shown
        </button>
      </div>
      <div className="check-grid scroll-box">
        {shown.map((s) => (
          <label key={s.id} className="check">
            <input
              type="checkbox"
              checked={picked.has(s.id)}
              onChange={(e) => {
                const n = new Set(picked);
                if (e.target.checked) n.add(s.id);
                else n.delete(s.id);
                set(n);
              }}
            />
            {s.name}
          </label>
        ))}
        {shown.length === 0 && <span className="muted small">No server matches.</span>}
      </div>
    </div>
  );
}

/** Pick one server from a drop-down that has the same filter box. */
export function ServerSelect({
  value,
  onChange,
  emptyLabel = "Choose a server…",
  ariaLabel = "Server",
  exclude,
  extra,
  optionLabel,
}: {
  value: string;
  onChange: (id: string) => void;
  emptyLabel?: string;
  ariaLabel?: string;
  /** Servers to leave out of the list (for example the page's own server). */
  exclude?: (s: Server) => boolean;
  extra?: Record<string, string | boolean>;
  optionLabel?: (s: Server) => string;
}) {
  const search = useServerSearch(extra);
  // The chosen server stays in the list even when the filter no longer matches it.
  const all = useServers(extra ?? {});
  const chosen = (all.data ?? []).find((s) => String(s.id) === value);
  let list = search.servers.filter((s) => !exclude || !exclude(s));
  if (chosen && !list.some((s) => s.id === chosen.id)) list = [chosen, ...list];
  return (
    <span className="server-select">
      <ServerFilter search={search} />
      <select value={value} onChange={(e) => onChange(e.target.value)} aria-label={ariaLabel}>
        <option value="">{emptyLabel}</option>
        {list.map((s) => (
          <option key={s.id} value={s.id}>
            {optionLabel ? optionLabel(s) : s.name}
          </option>
        ))}
      </select>
    </span>
  );
}
