// A menu of named Servers search expressions: pick one to run it, save the
// current search under a name, or delete the one that is open. Shared by
// everyone who signs in.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { List, SavedSearch } from "../api/types";
import { ErrorBox } from "./ui";

export function SavedSearches({ query, onPick }: { query: string; onPick: (q: string) => void }) {
  const qc = useQueryClient();
  const list = useQuery({
    queryKey: ["saved-searches"],
    queryFn: async () => (await api.get<List<SavedSearch>>("/saved-searches")).items ?? [],
  });
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState("");
  const current = (list.data ?? []).find((s) => s.query === query.trim());
  const refresh = () => qc.invalidateQueries({ queryKey: ["saved-searches"] });
  const save = useMutation({
    mutationFn: () => api.post<SavedSearch>("/saved-searches", { name, query }),
    onSuccess: () => {
      setNaming(false);
      setName("");
      refresh();
    },
  });
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/saved-searches/${id}`),
    onSuccess: refresh,
  });

  return (
    <>
      <select
        aria-label="Saved searches"
        value={current?.id ?? ""}
        onChange={(e) => {
          const s = (list.data ?? []).find((x) => x.id === Number(e.target.value));
          onPick(s ? s.query : "");
        }}
      >
        <option value="">Saved searches…</option>
        {(list.data ?? []).map((s) => (
          <option key={s.id} value={s.id}>
            {s.name}
          </option>
        ))}
      </select>
      {current && (
        <button type="button" className="btn" onClick={() => del.mutate(current.id)}>
          Delete saved search
        </button>
      )}
      {!current && query.trim() !== "" && !naming && (
        <button type="button" className="btn" onClick={() => setNaming(true)}>
          Save search
        </button>
      )}
      {naming && (
        <form
          style={{ display: "inline-flex", gap: 6 }}
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <input aria-label="Search name" placeholder="Name this search" value={name} onChange={(e) => setName(e.target.value)} required autoFocus />
          <button className="btn btn-primary" disabled={save.isPending}>
            Save
          </button>
          <button type="button" className="btn" onClick={() => setNaming(false)}>
            Cancel
          </button>
        </form>
      )}
      {save.error && <ErrorBox error={save.error} />}
      {del.error && <ErrorBox error={del.error} />}
    </>
  );
}
