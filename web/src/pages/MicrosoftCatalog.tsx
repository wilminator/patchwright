// Import a specific update from the Microsoft Update Catalog as an
// artifact, so it can be deployed by hand like any uploaded package (for
// servers that cannot reach Microsoft, or to push one KB ahead of WSUS).
// The Patchwright server does the download: search, pick a file, check
// the suggested name/version/install command, import. The download runs in
// the background and is verified against the catalog's SHA-256.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, qs } from "../api/client";
import type { CatalogFiles, CatalogImport, CatalogUpdate, List } from "../api/types";
import { useServers } from "../api/queries";
import { Ago, Badge, ErrorBox, Modal, QueryState, fmtBytes } from "../components/ui";

/** Recent imports, refreshed every 2 s while any is still running. */
export function CatalogImports() {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["catalog-imports"],
    queryFn: async () => {
      const items = (await api.get<List<CatalogImport>>("/microsoft-catalog/imports")).items ?? [];
      // When an import finishes, its artifact appears in the list above.
      if (items.some((i) => i.status === "succeeded")) qc.invalidateQueries({ queryKey: ["artifacts"] });
      return items;
    },
    refetchInterval: (query) =>
      (query.state.data ?? []).some((i) => i.status === "queued" || i.status === "downloading") ? 2000 : false,
  });
  const rows = q.data ?? [];
  if (rows.length === 0) return null;
  return (
    <>
      <h3>Microsoft Update Catalog imports</h3>
      <QueryState query={q}>
        <table className="table">
          <thead>
            <tr>
              <th>Update</th>
              <th>Artifact</th>
              <th>Status</th>
              <th>Started</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((i) => (
              <tr key={i.id}>
                <td>
                  {i.title}
                  <div className="mono small muted">{i.file_name}</div>
                </td>
                <td className="mono small">
                  {i.artifact_name} {i.artifact_version}
                </td>
                <td>
                  <ImportStatus imp={i} />
                </td>
                <td>
                  <Ago iso={i.created_at} /> <span className="muted small">by {i.requested_by}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
    </>
  );
}

function ImportStatus({ imp }: { imp: CatalogImport }) {
  switch (imp.status) {
    case "succeeded":
      return <Badge tone="ok">imported ({fmtBytes(imp.bytes_done)})</Badge>;
    case "failed":
      return (
        <>
          <Badge tone="danger">failed</Badge> <span className="small">{imp.error}</span>
        </>
      );
    case "downloading": {
      const pct = imp.bytes_total > 0 ? Math.floor((imp.bytes_done * 100) / imp.bytes_total) : null;
      return (
        <Badge tone="info">
          downloading {fmtBytes(imp.bytes_done)}
          {pct !== null ? ` (${pct}%)` : ""}
        </Badge>
      );
    }
    default:
      return <Badge>queued</Badge>;
  }
}

/** The search → pick → import dialog. */
export function CatalogImportDialog({ onClose }: { onClose: () => void }) {
  const [text, setText] = useState("");
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<CatalogUpdate | null>(null);
  // Optional: the server the update is for. The catalog searches every
  // Windows product, so a loose term returns Windows 10 rows next to
  // Server 2025 ones; naming the server marks the rows that do not apply.
  const [serverId, setServerId] = useState("");
  const [onlyMatching, setOnlyMatching] = useState(true);
  const servers = useServers({ os_family: "windows" });

  const search = useQuery({
    queryKey: ["catalog-search", query, serverId],
    queryFn: async () =>
      (await api.get<List<CatalogUpdate>>(`/microsoft-catalog/search${qs({ q: query, server_id: serverId })}`)).items ?? [],
    enabled: query !== "",
    staleTime: 5 * 60_000,
  });
  const all = search.data ?? [];
  // Rows that do apply (or are unknown) first; hide the rest on request.
  const rows = [...all]
    .filter((u) => !(serverId && onlyMatching && u.applies === false))
    .sort((a, b) => Number(a.applies === false) - Number(b.applies === false));
  const hidden = all.length - rows.length;

  return (
    <Modal title="Import from Microsoft Update Catalog" onClose={onClose} wide>
      {picked ? (
        <PickFile update={picked} onBack={() => setPicked(null)} onDone={onClose} />
      ) : (
        <>
          <form
            className="toolbar"
            onSubmit={(e) => {
              e.preventDefault();
              setQuery(text.trim());
            }}
          >
            <input
              autoFocus
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="KB number or title words, e.g. KB5048661"
            />
            <select value={serverId} onChange={(e) => setServerId(e.target.value)} title="Mark updates that do not apply to this server">
              <option value="">For any Windows…</option>
              {(servers.data ?? []).map((s) => (
                <option key={s.id} value={s.id}>
                  For {s.name} ({s.os_name || "not scanned"})
                </option>
              ))}
            </select>
            <button className="btn btn-primary" disabled={!text.trim()}>
              Search
            </button>
          </form>
          {serverId && (
            <label className="check">
              <input type="checkbox" checked={onlyMatching} onChange={(e) => setOnlyMatching(e.target.checked)} />
              Hide updates for other Windows versions{hidden > 0 ? ` (${hidden} hidden)` : ""}
            </label>
          )}
          <p className="hint">
            The Patchwright server searches catalog.update.microsoft.com and later downloads the file itself, so it needs
            outbound HTTPS to Microsoft. Use the KB number shown on a server's Updates tab.
          </p>
          {query && (
            <QueryState query={search}>
              <table className="table">
                <thead>
                  <tr>
                    <th>Title</th>
                    <th>Products</th>
                    <th>Classification</th>
                    <th>Updated</th>
                    <th className="num">Size</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rows.length === 0 && (
                    <tr>
                      <td colSpan={6} className="empty">
                        No updates found for "{query}"{hidden > 0 ? ` that apply to this server (${hidden} for other Windows versions hidden)` : ""}.
                      </td>
                    </tr>
                  )}
                  {rows.map((u) => (
                    <tr key={u.id} className={u.applies === false ? "muted" : undefined}>
                      <td>
                        {u.title} {u.applies === false && <Badge tone="warn">other Windows version</Badge>}
                      </td>
                      <td className="small">{u.products}</td>
                      <td className="small">{u.classification}</td>
                      <td className="small">{u.last_updated}</td>
                      <td className="num">{fmtBytes(u.size)}</td>
                      <td className="row-actions">
                        <button className="btn btn-small" onClick={() => setPicked(u)}>
                          Choose
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </QueryState>
          )}
        </>
      )}
    </Modal>
  );
}

function PickFile({ update, onBack, onDone }: { update: CatalogUpdate; onBack: () => void; onDone: () => void }) {
  const qc = useQueryClient();
  const files = useQuery({
    queryKey: ["catalog-files", update.id],
    queryFn: () => api.get<CatalogFiles>(`/microsoft-catalog/updates/${update.id}`),
  });
  const list = files.data?.files ?? [];
  const [fileUrl, setFileUrl] = useState("");
  const chosen = list.find((f) => f.url === fileUrl) ?? (list.length === 1 ? list[0] : undefined);
  // Editable copies of the suggestion; reset when another file is chosen.
  const [edits, setEdits] = useState<{ url: string; name: string; version: string; cmd: string } | null>(null);
  const form =
    chosen && edits?.url === chosen.url
      ? edits
      : chosen
        ? { url: chosen.url, name: chosen.suggested.name, version: chosen.suggested.version, cmd: chosen.suggested.install_command }
        : null;
  const set = (patch: Partial<NonNullable<typeof form>>) => form && setEdits({ ...form, ...patch });

  const start = useMutation({
    mutationFn: () =>
      api.post<CatalogImport>("/microsoft-catalog/imports", {
        update_id: update.id,
        file_url: chosen!.url,
        name: form!.name,
        version: form!.version,
        install_command: form!.cmd,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["catalog-imports"] });
      onDone();
    },
  });

  return (
    <QueryState query={files}>
      <p>
        <b>{update.title}</b>
      </p>
      {list.length > 1 && (
        <label className="field">
          File
          <select value={fileUrl} onChange={(e) => setFileUrl(e.target.value)}>
            <option value="">Choose a file…</option>
            {list.map((f) => (
              <option key={f.url} value={f.url}>
                {f.file_name}
              </option>
            ))}
          </select>
        </label>
      )}
      {chosen && form && (
        <form
          className="form"
          onSubmit={(e) => {
            e.preventDefault();
            start.mutate();
          }}
        >
          <p className="mono small">
            {chosen.file_name}
            <br />
            SHA-256 {chosen.sha256 || "(not published; verified by SHA-1)"}
          </p>
          <label>
            Artifact name
            <input value={form.name} onChange={(e) => set({ name: e.target.value })} required />
          </label>
          <label>
            Version
            <input value={form.version} onChange={(e) => set({ version: e.target.value })} required />
          </label>
          <label>
            Install command
            <textarea className="mono" rows={4} value={form.cmd} onChange={(e) => set({ cmd: e.target.value })} required />
            <span className="hint">
              PowerShell on the server. <code>{"{file}"}</code> is replaced with the downloaded file's path. The default for
              .msu/.cab uses DISM, which works over WinRM/SSH (wusa.exe does not).
            </span>
          </label>
          <ErrorBox error={start.error} />
          <div className="row-right">
            <button type="button" className="btn" onClick={onBack}>
              Back
            </button>
            <button className="btn btn-primary" disabled={start.isPending}>
              {start.isPending ? "Starting…" : "Import"}
            </button>
          </div>
        </form>
      )}
      {!chosen && (
        <div className="row-right">
          <button type="button" className="btn" onClick={onBack}>
            Back
          </button>
        </div>
      )}
    </QueryState>
  );
}
