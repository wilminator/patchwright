// Discover apps: find executables and libraries that no package manager or
// installer put on a server (a JDK unzipped into /opt, a portable PuTTY, a
// stray log4j jar). Discovery only reports; nothing here updates anything.
//
// Matches internal/discovery/http.go:
//   GET/POST /discovery/definitions, GET/PATCH/DELETE /discovery/definitions/{id}
//   GET/PUT /discovery/defaults, POST /discovery/scans
// Findings are shown by the "Discovered apps" report.

import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useGroups, useServers } from "../api/queries";
import type { Job, List } from "../api/types";
import { useAuth } from "../auth";
import { MultiSelect } from "../components/MultiSelect";
import { Badge, ErrorBox, Modal, PageHeader, QueryState } from "../components/ui";

export interface VersionMethod {
  kind: string;
  arg: string;
  regex: string;
}

export interface DiscoveryDefinition {
  id: number;
  key: string;
  name: string;
  built_in: boolean;
  enabled: boolean;
  os_family: "linux" | "windows" | "any";
  category: string;
  description: string;
  patterns: string[];
  version_methods: VersionMethod[];
  cpes?: string[];
}

interface ScanOptions {
  roots_linux: string[];
  roots_windows: string[];
  excludes_linux: string[];
  excludes_windows: string[];
  max_depth: number;
  time_limit_sec: number;
  max_files: number;
  include_network: boolean;
  run_binaries: "trusted" | "never" | "always";
}

interface ScanResponse {
  jobs: Job[];
  skipped: { server_id: number; name: string; reason: string }[];
}

const METHODS: { id: string; label: string; argHint: string; regexHint: string }[] = [
  { id: "release_file", label: "Release file next to the program", argHint: "../release|../../release", regexHint: 'JAVA_VERSION="([^"]+)"' },
  { id: "file_version", label: "Windows file version", argHint: "ProductVersion or FileVersion", regexHint: "optional" },
  { id: "command", label: "Run the program", argHint: "--version", regexHint: "curl (\\d+\\.\\d+\\.\\d+)" },
  { id: "jar_manifest", label: "Jar manifest", argHint: "Implementation-Version", regexHint: "optional" },
  { id: "binary_strings", label: "Text inside the file", argHint: "", regexHint: "OpenSSL ([0-9]+\\.[0-9]+\\.[0-9]+)" },
  { id: "filename", label: "File name", argHint: "", regexHint: "log4j-core-(\\d+(?:\\.\\d+)+)\\.jar" },
];

const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);

export function useDiscoveryDefinitions() {
  return useQuery({
    queryKey: ["discovery", "definitions"],
    queryFn: async () => (await api.get<List<DiscoveryDefinition>>("/discovery/definitions")).items ?? [],
  });
}

export default function DiscoveryPage() {
  const { can } = useAuth();
  const defs = useDiscoveryDefinitions();
  const groups = useGroups();
  const servers = useServers();
  const defaults = useQuery({ queryKey: ["discovery", "defaults"], queryFn: () => api.get<ScanOptions>("/discovery/defaults") });
  const qc = useQueryClient();

  const [defIds, setDefIds] = useState<number[]>([]);
  const [groupIds, setGroupIds] = useState<number[]>([]);
  const [serverIds, setServerIds] = useState<number[]>([]);
  const [opts, setOpts] = useState<ScanOptions | null>(null);
  const [editing, setEditing] = useState<DiscoveryDefinition | "new" | null>(null);
  const [prefill, setPrefill] = useState<Partial<DiscoveryDefinition> | undefined>();

  useEffect(() => {
    if (defaults.data && !opts) setOpts(defaults.data);
  }, [defaults.data, opts]);

  const enabledDefs = (defs.data ?? []).filter((d) => d.enabled);
  const scan = useMutation({
    mutationFn: () =>
      api.post<ScanResponse>("/discovery/scans", { definition_ids: defIds, group_ids: groupIds, server_ids: serverIds, options: opts }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["jobs"] }),
  });
  const saveDefaults = useMutation({
    mutationFn: () => api.put<ScanOptions>("/discovery/defaults", opts),
    onSuccess: (o) => {
      qc.setQueryData(["discovery", "defaults"], o);
      setOpts(o);
    },
  });
  const toggle = useMutation({
    mutationFn: (d: DiscoveryDefinition) => api.patch(`/discovery/definitions/${d.id}`, { enabled: !d.enabled }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["discovery", "definitions"] }),
  });
  const del = useMutation({
    mutationFn: (d: DiscoveryDefinition) => api.del(`/discovery/definitions/${d.id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["discovery", "definitions"] }),
  });

  const osLabel = (o: string) => (o === "any" ? "Linux and Windows" : o === "linux" ? "Linux" : "Windows");
  const serverNames = useMemo(() => new Map((servers.data ?? []).map((s) => [s.id, s.name])), [servers.data]);
  const canScan = defIds.length > 0 && groupIds.length + serverIds.length > 0 && !scan.isPending;

  return (
    <>
      <PageHeader title="Discover apps">
        <Link className="btn" to="/reports/discovery">
          View findings
        </Link>
      </PageHeader>
      <p className="muted">
        Find programs that no package manager or installer put on a server: a JDK unzipped into a folder, a portable PuTTY, a stray log4j jar.
        Choose what to look for and where. Discovery only reports what it finds; Patchwright does not manage these programs.
      </p>

      {can("operator") && (
        <section className="card">
          <h2>Scan servers</h2>
          <form
            className="form"
            onSubmit={(e) => {
              e.preventDefault();
              scan.mutate();
            }}
          >
            <div className="row">
              <MultiSelect
                label="Look for"
                size={9}
                options={enabledDefs.map((d) => ({ id: d.id, label: `${d.name} (${d.category || "other"})` }))}
                value={defIds}
                onChange={setDefIds}
              />
              <MultiSelect
                label="On groups"
                size={9}
                options={(groups.data ?? []).map((g) => ({ id: g.id, label: `${g.name} (${(g.server_ids ?? []).length})` }))}
                value={groupIds}
                onChange={setGroupIds}
              />
              <MultiSelect
                label="On servers"
                size={9}
                options={(servers.data ?? []).map((s) => ({ id: s.id, label: s.name }))}
                value={serverIds}
                onChange={setServerIds}
              />
            </div>
            {opts && (
              <details>
                <summary>Scan limits and folders</summary>
                <OptionsForm value={opts} onChange={setOpts} />
                {can("admin") && (
                  <div className="row-right">
                    <button type="button" className="btn btn-small" disabled={saveDefaults.isPending} onClick={() => saveDefaults.mutate()}>
                      Save as the default for new scans
                    </button>
                  </div>
                )}
                <ErrorBox error={saveDefaults.error} />
              </details>
            )}
            <ErrorBox error={scan.error} />
            <div className="row-right">
              <button className="btn btn-primary" disabled={!canScan}>
                Start scan
              </button>
            </div>
          </form>
          {scan.data && (
            <div className="notice" role="status">
              <strong>
                Started {scan.data.jobs.length} scan{scan.data.jobs.length === 1 ? "" : "s"}.
              </strong>{" "}
              {scan.data.jobs.map((j) => (
                <Link key={j.id} to={`/jobs/${j.id}`} style={{ marginRight: 8 }}>
                  {serverNames.get(j.server_id) ?? `#${j.server_id}`}
                </Link>
              ))}
              {scan.data.skipped.length > 0 && (
                <ul>
                  {scan.data.skipped.map((s) => (
                    <li key={s.server_id}>
                      {s.name}: {s.reason}
                    </li>
                  ))}
                </ul>
              )}
              <div>
                Results appear in <Link to="/reports/discovery">Discovered apps</Link> when a scan finishes.
              </div>
            </div>
          )}
        </section>
      )}

      <CVEPanel
        canAdmin={can("admin")}
        onCreate={(p) => {
          setPrefill(p);
          setEditing("new");
        }}
      />

      <section className="card">
        <div className="toolbar">
          <h2>What can be found</h2>
          <span className="spacer" />
          {can("admin") && (
            <button className="btn" onClick={() => setEditing("new")}>
              Add definition
            </button>
          )}
        </div>
        <ErrorBox error={toggle.error ?? del.error} />
        <QueryState query={defs}>
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Category</th>
                <th>OS</th>
                <th>File names</th>
                <th>Version read from</th>
                <th>Enabled</th>
                {can("admin") && <th />}
              </tr>
            </thead>
            <tbody>
              {(defs.data ?? []).map((d) => (
                <tr key={d.id}>
                  <td title={d.description}>
                    {d.name} {d.built_in ? <Badge>built-in</Badge> : null}
                  </td>
                  <td>{d.category}</td>
                  <td>{osLabel(d.os_family)}</td>
                  <td className="mono small">{d.patterns.join(", ")}</td>
                  <td className="small">{d.version_methods.map((m) => METHODS.find((x) => x.id === m.kind)?.label ?? m.kind).join(", ") || "presence only"}</td>
                  <td>{d.enabled ? <Badge tone="ok">enabled</Badge> : <Badge>disabled</Badge>}</td>
                  {can("admin") && (
                    <td className="row-actions">
                      <button className="btn btn-small" onClick={() => toggle.mutate(d)}>
                        {d.enabled ? "Disable" : "Enable"}
                      </button>
                      {!d.built_in && (
                        <>
                          <button className="btn btn-small" onClick={() => setEditing(d)}>
                            Change
                          </button>
                          <button className="btn btn-small btn-danger-outline" onClick={() => del.mutate(d)}>
                            Delete
                          </button>
                        </>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </QueryState>
      </section>
      {editing && <DefinitionDialog def={editing === "new" ? null : editing} prefill={prefill} onClose={() => { setEditing(null); setPrefill(undefined); }} />}
    </>
  );
}

function OptionsForm({ value, onChange }: { value: ScanOptions; onChange: (o: ScanOptions) => void }) {
  const set = <K extends keyof ScanOptions>(k: K, v: ScanOptions[K]) => onChange({ ...value, [k]: v });
  const text = (k: "roots_linux" | "roots_windows" | "excludes_linux" | "excludes_windows") => (
    <textarea
      className="mono"
      rows={4}
      value={value[k].join("\n")}
      onChange={(e) => set(k, e.target.value.split("\n"))}
      onBlur={(e) => set(k, lines(e.target.value))}
    />
  );
  return (
    <div className="form">
      <div className="row">
        <label>
          Linux folders to search
          {text("roots_linux")}
          <span className="hint">One per line. Empty means the whole file system (/).</span>
        </label>
        <label>
          Windows folders to search
          {text("roots_windows")}
          <span className="hint">One per line. Empty means every fixed drive.</span>
        </label>
      </div>
      <div className="row">
        <label>
          Linux folders to skip
          {text("excludes_linux")}
        </label>
        <label>
          Windows folders to skip
          {text("excludes_windows")}
          <span className="hint">%SystemRoot% style variables work.</span>
        </label>
      </div>
      <div className="row">
        <label>
          Folder depth
          <input type="number" min={1} max={64} value={value.max_depth} onChange={(e) => set("max_depth", Number(e.target.value))} />
        </label>
        <label>
          Time limit per server (seconds)
          <input type="number" min={5} value={value.time_limit_sec} onChange={(e) => set("time_limit_sec", Number(e.target.value))} />
        </label>
        <label>
          Most files per server
          <input type="number" min={1} value={value.max_files} onChange={(e) => set("max_files", Number(e.target.value))} />
        </label>
      </div>
      <label>
        Running programs to read their version
        <select value={value.run_binaries} onChange={(e) => set("run_binaries", e.target.value as ScanOptions["run_binaries"])}>
          <option value="trusted">Only files owned by root or Administrators and not writable by others</option>
          <option value="never">Never run anything</option>
          <option value="always">Any file found (a planted file would run with the scan's privileges)</option>
        </select>
      </label>
      <label className="check">
        <input type="checkbox" checked={value.include_network} onChange={(e) => set("include_network", e.target.checked)} />
        Also search network file systems (NFS, SMB, mapped drives). Slow, and loads the file server.
      </label>
    </div>
  );
}

function DefinitionDialog({ def, prefill, onClose }: { def: DiscoveryDefinition | null; prefill?: Partial<DiscoveryDefinition>; onClose: () => void }) {
  const qc = useQueryClient();
  const [key, setKey] = useState(def?.key ?? prefill?.key ?? "");
  const [name, setName] = useState(def?.name ?? prefill?.name ?? "");
  const [os, setOs] = useState(def?.os_family ?? "any");
  const [category, setCategory] = useState(def?.category ?? "");
  const [description, setDescription] = useState(def?.description ?? "");
  const [patterns, setPatterns] = useState((def?.patterns ?? []).join("\n"));
  const [cpes, setCpes] = useState((def?.cpes ?? prefill?.cpes ?? []).join("\n"));
  const [methods, setMethods] = useState<VersionMethod[]>(def?.version_methods ?? []);
  const save = useMutation({
    mutationFn: () => {
      const body = { key, name, os_family: os, category, description, patterns: lines(patterns), cpes: lines(cpes), version_methods: methods };
      if (def) {
        const { key: _k, ...rest } = body;
        void _k;
        return api.patch(`/discovery/definitions/${def.id}`, rest);
      }
      return api.post("/discovery/definitions", body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["discovery", "definitions"] });
      onClose();
    },
  });
  const setMethod = (i: number, m: Partial<VersionMethod>) => setMethods(methods.map((x, j) => (j === i ? { ...x, ...m } : x)));

  return (
    <Modal title={def ? `Change "${def.name}"` : "Add definition"} onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <div className="row">
          <label>
            Name
            <input value={name} onChange={(e) => setName(e.target.value)} required placeholder="Acme Agent" />
          </label>
          <label>
            Key
            <input value={key} onChange={(e) => setKey(e.target.value)} required disabled={!!def} placeholder="acme-agent" />
          </label>
          <label>
            Category
            <input value={category} onChange={(e) => setCategory(e.target.value)} placeholder="Runtime" />
          </label>
          <label>
            Servers
            <select value={os} onChange={(e) => setOs(e.target.value as DiscoveryDefinition["os_family"])}>
              <option value="any">Linux and Windows</option>
              <option value="linux">Linux</option>
              <option value="windows">Windows</option>
            </select>
          </label>
        </div>
        <label>
          What it is (shown as a tooltip)
          <input value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <label>
          File names to look for
          <textarea className="mono" rows={3} value={patterns} onChange={(e) => setPatterns(e.target.value)} placeholder={"acme-agent\nacme-agent.exe"} required />
          <span className="hint">One per line. * and ? match any characters. Only the file name, never a folder. Windows names ignore case.</span>
        </label>
        <label>
          Vulnerability feed names (optional)
          <textarea className="mono" rows={2} value={cpes} onChange={(e) => setCpes(e.target.value)} placeholder={"vendor:product"} />
          <span className="hint">One vendor:product per line, as NVD names it (for example apache:log4j). Lets the vulnerability feed flag found versions with known CVEs.</span>
        </label>
        <fieldset>
          <legend>How to read the version (tried in order, the first that finds one wins)</legend>
          {methods.map((m, i) => (
            <div className="row" key={i}>
              <label>
                Method
                <select value={m.kind} onChange={(e) => setMethod(i, { kind: e.target.value })}>
                  {METHODS.map((x) => (
                    <option key={x.id} value={x.id}>
                      {x.label}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Argument
                <input value={m.arg} onChange={(e) => setMethod(i, { arg: e.target.value })} placeholder={METHODS.find((x) => x.id === m.kind)?.argHint} />
              </label>
              <label>
                Version pattern (regex, group 1)
                <input className="mono" value={m.regex} onChange={(e) => setMethod(i, { regex: e.target.value })} placeholder={METHODS.find((x) => x.id === m.kind)?.regexHint} />
              </label>
              <button type="button" className="btn btn-small" onClick={() => setMethods(methods.filter((_, j) => j !== i))}>
                Remove
              </button>
            </div>
          ))}
          <div>
            <button type="button" className="btn btn-small" onClick={() => setMethods([...methods, { kind: "command", arg: "--version", regex: "" }])}>
              Add a way to read the version
            </button>
          </div>
        </fieldset>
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

interface CVEStatus {
  nvd_at: string | null;
  kev_at: string | null;
  nvd_count: number;
  kev_count: number;
  last_error: string;
  cves: number;
  running: boolean;
}

interface Suggestion {
  product: string;
  cves: number;
  max_cvss: number;
  kev: number;
  latest: string;
  examples: string[];
  description: string;
}

const when = (t: string | null) => (t ? new Date(t).toLocaleString() : "never");

// Vulnerability data: the NVD and CISA KEV feeds, downloaded or imported from
// files, flag discovered versions with known CVEs and suggest programs to hunt.
function CVEPanel({ canAdmin, onCreate }: { canAdmin: boolean; onCreate: (p: Partial<DiscoveryDefinition>) => void }) {
  const qc = useQueryClient();
  const status = useQuery({
    queryKey: ["discovery", "cve", "status"],
    queryFn: () => api.get<CVEStatus>("/discovery/cve/status"),
    refetchInterval: (q) => (q.state.data?.running ? 3000 : false),
  });
  const sugg = useQuery({
    queryKey: ["discovery", "cve", "suggestions"],
    queryFn: async () => (await api.get<List<Suggestion>>("/discovery/cve/suggestions?years=2&min_cvss=7")).items ?? [],
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["discovery", "cve"] });
  const sync = useMutation({ mutationFn: () => api.post("/discovery/cve/sync"), onSuccess: refresh });
  const [file, setFile] = useState<File | null>(null);
  const [note, setNote] = useState("");
  const upload = useMutation({
    mutationFn: async () => {
      const res = await fetch("/api/v1/discovery/cve/import", {
        method: "POST",
        credentials: "include",
        headers: { "X-Requested-With": "patchwright", "Content-Type": "application/json", Accept: "application/json" },
        body: file,
      });
      const text = await res.text();
      if (!res.ok) throw new Error(text || res.statusText);
      return JSON.parse(text) as { kind: string; stored: number; read: number };
    },
    onSuccess: (r) => {
      setNote(`Imported ${r.stored} of ${r.read} ${r.kind.toUpperCase()} entries.`);
      setFile(null);
      refresh();
    },
  });
  const st = status.data;
  return (
    <section className="card">
      <h2>Vulnerability data</h2>
      <p className="muted">
        Downloads the CISA known-exploited list and NVD entries (CVSS 7.0 and up) for the programs above, then flags discovered versions that known CVEs affect.
        Matching is advisory: confirm against the vendor advisory before acting. On a network without internet access, import files downloaded elsewhere.
      </p>
      {st && (
        <p>
          <strong>{st.cves}</strong> CVEs stored. NVD updated {when(st.nvd_at)}, KEV updated {when(st.kev_at)}.
          {st.running && <Badge tone="info">downloading</Badge>}
          {st.last_error && <Badge tone="danger">{st.last_error}</Badge>}
        </p>
      )}
      {canAdmin && (
        <div className="row">
          <button className="btn" disabled={sync.isPending || st?.running} onClick={() => sync.mutate()}>
            Download now
          </button>
          <label>
            Import a downloaded file
            <input type="file" accept=".json,application/json" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          </label>
          <button className="btn" disabled={!file || upload.isPending} onClick={() => upload.mutate()}>
            Import
          </button>
        </div>
      )}
      <ErrorBox error={sync.error ?? upload.error} />
      {note && <div className="notice" role="status">{note}</div>}
      <h3>Programs to hunt for</h3>
      <p className="muted">Products with serious CVEs in the last two years that no definition below covers, known-exploited first.</p>
      <QueryState query={sugg}>
        {(sugg.data ?? []).length === 0 ? (
          <p className="muted">No suggestions. Download or import vulnerability data to see candidates.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Product</th>
                <th>CVEs</th>
                <th>Highest CVSS</th>
                <th>Known exploited</th>
                <th>Example</th>
                {canAdmin && <th />}
              </tr>
            </thead>
            <tbody>
              {(sugg.data ?? []).map((x) => (
                <tr key={x.product}>
                  <td className="mono">{x.product}</td>
                  <td>{x.cves}</td>
                  <td>{x.max_cvss.toFixed(1)}</td>
                  <td>{x.kev ? <Badge tone="danger">{x.kev}</Badge> : "0"}</td>
                  <td className="small" title={x.description}>{x.examples[0]}</td>
                  {canAdmin && (
                    <td>
                      <button
                        className="btn btn-small"
                        onClick={() => onCreate({ key: x.product.split(":")[1]?.replace(/_/g, "-"), name: x.product.split(":")[1]?.replace(/_/g, " "), cpes: [x.product] })}
                      >
                        Create definition
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </QueryState>
    </section>
  );
}
