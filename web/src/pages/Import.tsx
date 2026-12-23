// Import servers: bring many machines in at once from a CSV file, Active
// Directory or a cloud / hypervisor inventory. Every source follows the same
// three steps: preview (nothing changes), tick the rows you want, apply.
//
// Matches internal/importer/http.go:
//   GET/POST /import-sources, PATCH/DELETE /import-sources/{id}
//   POST /import-sources/{id}/preview and /apply
//   POST /import/csv/preview (multipart "file") and /import/csv/apply
//   GET  /import/csv/template
// An apply can carry one set of options (a single credential), so the review
// panel applies Linux, Windows and unknown-OS rows as separate calls: that is
// how one AD source can give Linux servers an SSH credential and Windows
// servers a WinRM one.

import { useMemo, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useCredentials, useGroups } from "../api/queries";
import type { Credential, List, SnapshotProvider } from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState, Tabs, splitList } from "../components/ui";

type ItemStatus = "new" | "update" | "unchanged" | "conflict" | "invalid";

interface ImportItem {
  key: string;
  name: string;
  address: string;
  os_family?: "linux" | "windows" | "";
  os_name?: string;
  transports?: string[];
  tags?: string[];
  groups?: string[];
  credential?: string;
  status: ItemStatus;
  changes?: { field: string; from?: string; to?: string }[];
  reason?: string;
  errors?: string[];
  warnings?: string[];
  row?: number;
  applied?: "created" | "updated" | "unchanged" | "skipped" | "failed";
}

interface ImportRun {
  id: number;
  source_id: number | null;
  mode: "preview" | "apply";
  status: "ok" | "error";
  summary: Record<string, number>;
  items?: ImportItem[];
  missing?: { server_id: number; name: string; address: string }[];
  error?: string;
  started_at: string;
}

interface ApplyOptions {
  credential_id?: number | null;
  transports?: string[];
  group_id?: number | null;
  tags?: string[];
  create_groups?: boolean;
}

interface ImportSource {
  id: number;
  name: string;
  kind: string;
  settings: Record<string, unknown>;
  credential_id: number | null;
  provider_id: number | null;
  defaults: ApplyOptions;
  interval_minutes: number;
  auto_add: boolean;
  last_run?: ImportRun;
}

interface SourceList extends List<ImportSource> {
  kinds: string[];
}

const KIND_LABEL: Record<string, string> = {
  ad: "Active Directory",
  aws: "AWS EC2",
  azure: "Azure",
  vmware: "VMware vSphere",
  nutanix: "Nutanix AHV",
  hyperv: "Microsoft Hyper-V",
  kvm: "KVM / libvirt",
  truenas: "TrueNAS",
};

const STATUS_TONE: Record<ItemStatus, string> = {
  new: "ok",
  update: "info",
  unchanged: "neutral",
  conflict: "warn",
  invalid: "bad",
};

const isLinuxCred = (c: Credential) => c.account_type !== "windows_local";
const isWindowsCred = (c: Credential) => c.account_type !== "linux_local";
/** The directory bind needs a stored password, which a directory account or a password sign-in has. */
const isPasswordCred = (c: Credential) => c.account_type === "directory" || c.ssh_auth === "password";

export function useImportSources() {
  return useQuery({ queryKey: ["import-sources"], queryFn: () => api.get<SourceList>("/import-sources") });
}

export default function ImportPage() {
  const { can } = useAuth();
  const [tab, setTab] = useState<"sources" | "csv">("sources");
  if (!can("admin")) return <div className="alert alert-error">Only admins can import servers.</div>;
  return (
    <>
      <PageHeader title="Import servers" />
      <p className="muted">
        Add many servers at once. Nothing changes until you have looked at the preview and pressed Apply, and nothing is
        ever deleted.
      </p>
      <Tabs
        tabs={[
          { id: "sources", label: "Directory and cloud sources" },
          { id: "csv", label: "CSV file" },
        ]}
        active={tab}
        onChange={setTab}
      />
      {tab === "sources" ? <SourcesTab /> : <CsvTab />}
    </>
  );
}

/* ------------------------------ CSV ------------------------------ */

function CsvTab() {
  const [file, setFile] = useState<File | null>(null);
  const preview = useMutation({
    mutationFn: () => {
      const fd = new FormData();
      fd.append("file", file as File);
      return api.post<ImportRun>("/import/csv/preview", fd);
    },
  });
  return (
    <div className="pad-top">
      <p>
        Fill in the template with a spreadsheet, save it as CSV and upload it.{" "}
        <a href="/api/v1/import/csv/template" download>
          Download the template
        </a>
        . Only <code>name</code> or <code>address</code> is required; <code>credential</code> is the name of an existing
        credential.
      </p>
      <form
        className="row"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          if (file) preview.mutate();
        }}
      >
        <input
          type="file"
          accept=".csv,text/csv"
          aria-label="CSV file"
          onChange={(e) => {
            setFile(e.target.files?.[0] ?? null);
            preview.reset();
          }}
        />
        <button className="btn btn-primary" disabled={!file || preview.isPending}>
          Preview
        </button>
      </form>
      <ErrorBox error={preview.error} />
      {preview.data && <Review run={preview.data} applyPath="/import/csv/apply" defaults={{}} />}
    </div>
  );
}

/* ----------------------------- Sources ----------------------------- */

function SourcesTab() {
  const qc = useQueryClient();
  const sources = useImportSources();
  const [editing, setEditing] = useState<ImportSource | "new" | null>(null);
  const [run, setRun] = useState<{ source: ImportSource; run: ImportRun } | null>(null);

  const doPreview = useMutation({
    mutationFn: (s: ImportSource) => api.post<ImportRun>(`/import-sources/${s.id}/preview`).then((r) => ({ source: s, run: r })),
    onSuccess: (r) => {
      setRun(r);
      qc.invalidateQueries({ queryKey: ["import-sources"] });
    },
  });
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/import-sources/${id}`),
    onSuccess: () => {
      setRun(null);
      qc.invalidateQueries({ queryKey: ["import-sources"] });
    },
  });

  return (
    <div className="pad-top">
      <div className="toolbar">
        <button className="btn btn-primary" onClick={() => setEditing("new")}>
          Add source
        </button>
        <span className="muted">
          A source remembers where to look (a domain, a cloud account) and the defaults to apply, so the next import is
          one click.
        </span>
      </div>
      <ErrorBox error={doPreview.error ?? del.error} />
      <QueryState query={sources}>
        {(sources.data?.items ?? []).length === 0 ? (
          <p className="muted">No sources yet. Add one to import from Active Directory or a cloud account.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Last preview</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {sources.data!.items!.map((s) => (
                <tr key={s.id}>
                  <td>{s.name}</td>
                  <td>{KIND_LABEL[s.kind] ?? s.kind}</td>
                  <td>
                    {s.last_run ? (
                      <>
                        <Ago iso={s.last_run.started_at} />
                        {s.last_run.status === "error" ? (
                          <> <Badge tone="bad">failed</Badge></>
                        ) : (
                          <span className="muted">
                            {" "}
                            {s.last_run.summary.new ?? 0} new, {s.last_run.summary.update ?? 0} to update
                          </span>
                        )}
                      </>
                    ) : (
                      <span className="muted">never</span>
                    )}
                  </td>
                  <td className="row-actions">
                    <button className="btn btn-primary" disabled={doPreview.isPending} onClick={() => doPreview.mutate(s)}>
                      {doPreview.isPending && doPreview.variables?.id === s.id ? "Searching…" : "Preview"}
                    </button>
                    <button className="btn" onClick={() => setEditing(s)}>
                      Settings
                    </button>
                    <ConfirmButton
                      label="Remove"
                      title={`Remove ${s.name}?`}
                      message="Servers it already imported stay exactly as they are."
                      confirmLabel="Remove"
                      danger
                      onConfirm={() => del.mutateAsync(s.id)}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </QueryState>
      {run && (
        <div className="card">
          <h3>Preview of {run.source.name}</h3>
          <Review key={run.run.id} run={run.run} applyPath={`/import-sources/${run.source.id}/apply`} defaults={run.source.defaults} />
        </div>
      )}
      {editing && <SourceDialog source={editing === "new" ? null : editing} kinds={sources.data?.kinds ?? ["ad"]} onClose={() => setEditing(null)} />}
    </div>
  );
}

const SETTINGS_HINT: Record<string, string> = {
  aws: '{"regions": ["us-east-1"], "tag_filters": {"Environment": ["prod"]}}',
  azure: '{"resource_groups": ["prod-rg"]}',
  vmware: '{"include_powered_off": false}',
  nutanix: "{}",
  hyperv: "{}",
  kvm: "{}",
  truenas: '{"domain": "lab.example"}',
};

function SourceDialog({ source, kinds, onClose }: { source: ImportSource | null; kinds: string[]; onClose: () => void }) {
  const qc = useQueryClient();
  const creds = useCredentials();
  const groups = useGroups();
  const providers = useQuery({ queryKey: ["snapshot-providers"], queryFn: () => api.get<List<SnapshotProvider>>("/snapshot-providers") });
  const s = (source?.settings ?? {}) as Record<string, unknown>;

  const [kind, setKind] = useState(source?.kind ?? "ad");
  const [name, setName] = useState(source?.name ?? "");
  // Active Directory
  const [url, setUrl] = useState((s.url as string) ?? "ldaps://");
  const [baseDN, setBaseDN] = useState((s.base_dn as string) ?? "");
  const [ous, setOUs] = useState(((s.ous as string[]) ?? []).join("\n"));
  const [bindCred, setBindCred] = useState<number | "">(source?.credential_id ?? "");
  const [assumeOS, setAssumeOS] = useState((s.assume_os as string) ?? "");
  const [ouGroups, setOUGroups] = useState((s.ou_groups as string) ?? "none");
  const [filter, setFilter] = useState((s.filter as string) ?? "");
  const [staleDays, setStaleDays] = useState(String((s.stale_days as number) ?? 0));
  const [startTLS, setStartTLS] = useState(!!s.start_tls);
  const [caPEM, setCaPEM] = useState((s.ca_cert_pem as string) ?? "");
  const [insecureTLS, setInsecureTLS] = useState(!!s.insecure);
  const [discover, setDiscover] = useState(!!s.discover_dcs);
  const [site, setSite] = useState((s.site as string) ?? "");
  // Cloud
  const [providerId, setProviderId] = useState<number | "">(source?.provider_id ?? "");
  const [cloudJSON, setCloudJSON] = useState(source && source.kind !== "ad" ? JSON.stringify(s, null, 2) : "");
  // Defaults and schedule
  const [defCred, setDefCred] = useState<number | "">(source?.defaults.credential_id ?? "");
  const [defGroup, setDefGroup] = useState<number | "">(source?.defaults.group_id ?? "");
  const [defTags, setDefTags] = useState((source?.defaults.tags ?? []).join(", "));
  const [defCreate, setDefCreate] = useState(!!source?.defaults.create_groups);
  const [interval, setIntervalMin] = useState(String(source?.interval_minutes ?? 0));
  const [autoAdd, setAutoAdd] = useState(!!source?.auto_add);
  const [parseErr, setParseErr] = useState("");

  const save = useMutation({
    mutationFn: () => {
      let settings: Record<string, unknown>;
      if (kind === "ad") {
        settings = { url, base_dn: baseDN || undefined, ous: ous.split("\n").map((x) => x.trim()).filter(Boolean), ou_groups: ouGroups, stale_days: Number(staleDays) || 0 };
        if (assumeOS) settings.assume_os = assumeOS;
        if (filter.trim()) settings.filter = filter.trim();
        if (startTLS) settings.start_tls = true;
        if (caPEM.trim()) settings.ca_cert_pem = caPEM;
        if (insecureTLS) settings.insecure = true;
        if (discover) settings.discover_dcs = true;
        if (discover && site.trim()) settings.site = site.trim();
        if (!settings.ous || (settings.ous as string[]).length === 0) delete settings.ous;
      } else {
        try {
          settings = cloudJSON.trim() ? JSON.parse(cloudJSON) : {};
        } catch (e) {
          throw new Error(`Settings is not valid JSON: ${(e as Error).message}`);
        }
      }
      const body = {
        name,
        kind,
        settings,
        credential_id: kind === "ad" ? bindCred || null : null,
        provider_id: kind === "ad" ? null : providerId || null,
        defaults: {
          credential_id: defCred || null,
          group_id: defGroup || null,
          tags: splitList(defTags),
          create_groups: defCreate,
          snapshot_targets: kind !== "ad" ? true : undefined,
        },
        interval_minutes: Number(interval) || 0,
        auto_add: autoAdd,
      };
      return source ? api.patch(`/import-sources/${source.id}`, { ...body, kind: undefined }) : api.post("/import-sources", body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["import-sources"] });
      onClose();
    },
    onError: (e) => setParseErr((e as Error).message),
  });

  const kindProviders = (providers.data?.items ?? []).filter((p) => p.kind === kind);
  const allCreds = creds.data ?? [];

  return (
    <Modal title={source ? `Settings for ${source.name}` : "Add import source"} onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          setParseErr("");
          save.mutate();
        }}
      >
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required placeholder="corp.example.com servers" />
        </label>
        <label>
          Kind
          <select value={kind} disabled={!!source} onChange={(e) => setKind(e.target.value)}>
            {kinds.map((k) => (
              <option key={k} value={k}>
                {KIND_LABEL[k] ?? k}
              </option>
            ))}
          </select>
        </label>

        {kind === "ad" ? (
          <fieldset>
            <legend>Active Directory</legend>
            <label>
              Domain controller URLs (one per line; tried in order, each checked against its own name)
              <textarea
                rows={2}
                className="mono"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                required
                placeholder={"ldaps://dc1.corp.example.com\nldaps://dc2.corp.example.com"}
              />
            </label>
            <label className="check">
              <input type="checkbox" checked={discover} onChange={(e) => setDiscover(e.target.checked)} />
              The URL is the domain name (ldaps://corp.example.com): find its domain controllers in DNS and use the first
              one that answers
            </label>
            {discover && (
              <label>
                AD site (optional, prefers controllers in that site)
                <input value={site} onChange={(e) => setSite(e.target.value)} placeholder="Default-First-Site-Name" />
              </label>
            )}
            <label>
              Search base (DN)
              <input value={baseDN} onChange={(e) => setBaseDN(e.target.value)} placeholder="DC=corp,DC=example,DC=com" />
            </label>
            <label>
              Only these OUs (one DN per line, optional)
              <textarea rows={2} className="mono" value={ous} onChange={(e) => setOUs(e.target.value)} placeholder="OU=Servers,DC=corp,DC=example,DC=com" />
            </label>
            <label>
              Bind account (a credential with a password; any domain user can read computers)
              <select value={bindCred} onChange={(e) => setBindCred(e.target.value ? Number(e.target.value) : "")} required>
                <option value="">Choose…</option>
                {allCreds.filter(isPasswordCred).map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.username})
                  </option>
                ))}
              </select>
            </label>
            <label>
              Computers with no recognisable operating system are
              <select value={assumeOS} onChange={(e) => setAssumeOS(e.target.value)}>
                <option value="">left without an OS (you pick the transport when applying)</option>
                <option value="linux">Linux (SSH)</option>
                <option value="windows">Windows (WinRM)</option>
              </select>
              <span className="hint">
                Linux servers joined with Samba/winbind report the operating system &ldquo;Samba&rdquo; or nothing at all. Samba is
                recognised as Linux; for blank ones choose Linux here and narrow the OUs or the filter so only Linux
                machines are included.
              </span>
            </label>
            <label>
              Suggest a group from the OU
              <select value={ouGroups} onChange={(e) => setOUGroups(e.target.value)}>
                <option value="none">No</option>
                <option value="path">Full OU path (Servers/Web)</option>
                <option value="leaf">Last OU only (Web)</option>
              </select>
            </label>
            <label>
              Skip computers not seen in this many days (0 = keep all, otherwise 30 or more)
              <input type="number" min={0} value={staleDays} onChange={(e) => setStaleDays(e.target.value)} />
            </label>
            <label>
              LDAP filter (optional; default: enabled computers)
              <input className="mono" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="(&(objectCategory=computer)(operatingSystem=Samba*))" />
            </label>
            <label className="check">
              <input type="checkbox" checked={startTLS} onChange={(e) => setStartTLS(e.target.checked)} />
              Upgrade an ldap:// connection with StartTLS
            </label>
            <label>
              CA certificate (PEM, only if your internal CA is not already trusted)
              <textarea rows={3} className="mono" value={caPEM} onChange={(e) => setCaPEM(e.target.value)} />
              <span className="hint">
                The certificate must also cover the name in the URL. A domain name such as avc.edu is not on a domain
                controller&rsquo;s certificate: use a controller&rsquo;s own name (ldaps://dc1.avc.edu).
              </span>
            </label>
            <label className="check">
              <input type="checkbox" checked={insecureTLS} onChange={(e) => setInsecureTLS(e.target.checked)} />
              Do not verify the certificate (anyone on the network path could impersonate the domain controller and
              read the bind password)
            </label>
          </fieldset>
        ) : (
          <fieldset>
            <legend>{KIND_LABEL[kind] ?? kind}</legend>
            <label>
              Account or host (a snapshot provider; set it up under Snapshot providers first)
              <select value={providerId} onChange={(e) => setProviderId(e.target.value ? Number(e.target.value) : "")} required>
                <option value="">Choose…</option>
                {kindProviders.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              What to import (JSON, see the import guide)
              <textarea rows={5} className="mono" value={cloudJSON} onChange={(e) => setCloudJSON(e.target.value)} placeholder={SETTINGS_HINT[kind] ?? "{}"} />
            </label>
          </fieldset>
        )}

        <fieldset>
          <legend>Defaults for imported servers</legend>
          <label>
            Credential
            <select value={defCred} onChange={(e) => setDefCred(e.target.value ? Number(e.target.value) : "")}>
              <option value="">None (choose per import)</option>
              {allCreds.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Add to group
            <select value={defGroup} onChange={(e) => setDefGroup(e.target.value ? Number(e.target.value) : "")}>
              <option value="">None</option>
              {(groups.data ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Tags (comma separated)
            <input value={defTags} onChange={(e) => setDefTags(e.target.value)} placeholder="imported, prod" />
          </label>
          <label className="check">
            <input type="checkbox" checked={defCreate} onChange={(e) => setDefCreate(e.target.checked)} />
            Create suggested groups that do not exist yet
          </label>
        </fieldset>

        <fieldset>
          <legend>Re-check on a schedule</legend>
          <label>
            Every how many minutes (0 = only when you press Preview)
            <input type="number" min={0} value={interval} onChange={(e) => setIntervalMin(e.target.value)} />
          </label>
          <label className="check">
            <input type="checkbox" checked={autoAdd} onChange={(e) => setAutoAdd(e.target.checked)} />
            Also add new machines automatically, using the defaults above (changes are never applied unattended)
          </label>
        </fieldset>

        <ErrorBox error={save.error ?? (parseErr ? new Error(parseErr) : null)} />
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

/* ------------------------- Review and apply ------------------------- */

const FAMILIES = [
  { id: "linux", label: "Linux", transport: "ssh" },
  { id: "windows", label: "Windows", transport: "winrm" },
  { id: "other", label: "Unknown OS", transport: "" },
] as const;
type Family = (typeof FAMILIES)[number]["id"];

const familyOf = (i: ImportItem): Family => (i.os_family === "linux" || i.os_family === "windows" ? i.os_family : "other");

function Review({ run, applyPath, defaults }: { run: ImportRun; applyPath: string; defaults: ApplyOptions }) {
  const qc = useQueryClient();
  const creds = useCredentials();
  const groups = useGroups();
  const items = run.items ?? [];
  const [selected, setSelected] = useState<Set<string>>(() => new Set(items.filter((i) => i.status === "new" || i.status === "update").map((i) => i.key)));
  const [statusFilter, setStatusFilter] = useState<"all" | ItemStatus>("all");
  const [osFilter, setOsFilter] = useState<"all" | Family>("all");
  const [credFor, setCredFor] = useState<Record<Family, number | "">>({
    linux: defaults.credential_id ?? "",
    windows: defaults.credential_id ?? "",
    other: defaults.credential_id ?? "",
  });
  const [otherTransport, setOtherTransport] = useState("");
  const [group, setGroup] = useState<number | "">(defaults.group_id ?? "");
  const [tags, setTags] = useState((defaults.tags ?? []).join(", "));
  const [createGroups, setCreateGroups] = useState(!!defaults.create_groups);
  const [results, setResults] = useState<ImportItem[] | null>(null);

  const shown = useMemo(
    () => items.filter((i) => (statusFilter === "all" || i.status === statusFilter) && (osFilter === "all" || familyOf(i) === osFilter)),
    [items, statusFilter, osFilter],
  );
  const selectable = (i: ImportItem) => i.status !== "conflict" && i.status !== "invalid";
  const chosen = items.filter((i) => selected.has(i.key) && selectable(i));
  const byFamily = (f: Family) => chosen.filter((i) => familyOf(i) === f);

  const toggle = (k: string, on: boolean) =>
    setSelected((cur) => {
      const n = new Set(cur);
      if (on) n.add(k);
      else n.delete(k);
      return n;
    });
  const setShown = (on: boolean) =>
    setSelected((cur) => {
      const n = new Set(cur);
      shown.filter(selectable).forEach((i) => (on ? n.add(i.key) : n.delete(i.key)));
      return n;
    });

  const counts: Record<string, number> = {};
  items.forEach((i) => (counts[i.status] = (counts[i.status] ?? 0) + 1));

  const apply = useMutation({
    mutationFn: async () => {
      const out: ImportItem[] = [];
      for (const f of FAMILIES) {
        const part = byFamily(f.id);
        if (part.length === 0) continue;
        const options: ApplyOptions = {
          credential_id: credFor[f.id] || null,
          group_id: group || null,
          tags: splitList(tags),
          create_groups: createGroups,
        };
        if (f.id === "other" && otherTransport) options.transports = [otherTransport];
        const r = await api.post<ImportRun>(applyPath, { run_id: run.id, candidates: part.map((i) => i.key), options });
        out.push(...(r.items ?? []));
      }
      return out;
    },
    onSuccess: (r) => {
      setResults(r);
      qc.invalidateQueries({ queryKey: ["servers"] });
      qc.invalidateQueries({ queryKey: ["groups"] });
      qc.invalidateQueries({ queryKey: ["import-sources"] });
    },
  });

  if (run.status === "error") return <div className="alert alert-error">{run.error}</div>;
  if (results) return <ApplyResults items={results} />;
  if (items.length === 0) return <p className="muted">The source did not report any machines.</p>;

  const credOptions = (f: Family) =>
    (creds.data ?? []).filter((c) => (f === "linux" ? isLinuxCred(c) : f === "windows" ? isWindowsCred(c) : true));
  const needCred = chosen.some((i) => !i.credential && !credFor[familyOf(i)] && i.status === "new");

  return (
    <div className="import-review">
      <p>
        {items.length} found:{" "}
        {(["new", "update", "unchanged", "conflict", "invalid"] as ItemStatus[])
          .filter((s) => counts[s])
          .map((s) => `${counts[s]} ${s}`)
          .join(", ")}
        .
      </p>
      {(run.missing ?? []).length > 0 && (
        <p className="muted">
          {run.missing!.length} previously imported server{run.missing!.length > 1 ? "s are" : " is"} no longer reported (
          {run.missing!.slice(0, 5).map((m) => m.name).join(", ")}
          {run.missing!.length > 5 ? ", …" : ""}). They are left as they are.
        </p>
      )}
      <div className="toolbar">
        <label className="row">
          Show
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)} aria-label="Show status">
            <option value="all">all statuses</option>
            {Object.keys(counts).map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select value={osFilter} onChange={(e) => setOsFilter(e.target.value as typeof osFilter)} aria-label="Show OS">
            <option value="all">all operating systems</option>
            {FAMILIES.map((f) => (
              <option key={f.id} value={f.id}>
                {f.label}
              </option>
            ))}
          </select>
        </label>
        <button className="btn" onClick={() => setShown(true)}>
          Select shown
        </button>
        <button className="btn" onClick={() => setShown(false)}>
          Clear shown
        </button>
      </div>
      <div className="table-scroll">
        <table className="table">
          <thead>
            <tr>
              <th />
              <th>Status</th>
              <th>Name</th>
              <th>Address</th>
              <th>Operating system</th>
              <th>Groups</th>
              <th>Notes</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((i) => (
              <tr key={i.key}>
                <td>
                  <input
                    type="checkbox"
                    aria-label={`Import ${i.name || i.address}`}
                    disabled={!selectable(i)}
                    checked={selected.has(i.key) && selectable(i)}
                    onChange={(e) => toggle(i.key, e.target.checked)}
                  />
                </td>
                <td>
                  <Badge tone={STATUS_TONE[i.status]}>{i.status}</Badge>
                </td>
                <td>{i.name}</td>
                <td className="mono">{i.address}</td>
                <td>{i.os_name || (i.os_family ? i.os_family : <span className="muted">unknown</span>)}</td>
                <td>{(i.groups ?? []).join(", ")}</td>
                <td className="muted">
                  {[i.reason, ...(i.errors ?? []), ...(i.changes ?? []).map((c) => `${c.field}: ${c.to ?? ""}`), ...(i.warnings ?? [])].filter(Boolean).join("; ")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <fieldset className="form apply-panel">
        <legend>Apply {chosen.length} selected</legend>
        <p className="muted">
          New servers get the credential for their operating system. Existing servers keep theirs; tags and groups are only
          ever added.
        </p>
        {FAMILIES.map((f) => {
          const n = byFamily(f.id).length;
          if (n === 0) return null;
          return (
            <div key={f.id} className="row">
              <label>
                {f.label} servers ({n}): credential
                <select value={credFor[f.id]} onChange={(e) => setCredFor({ ...credFor, [f.id]: e.target.value ? Number(e.target.value) : "" })}>
                  <option value="">None</option>
                  {credOptions(f.id).map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name}
                    </option>
                  ))}
                </select>
              </label>
              {f.id === "other" && (
                <label>
                  Connect with
                  <select value={otherTransport} onChange={(e) => setOtherTransport(e.target.value)}>
                    <option value="">No transport yet (set it on the server later)</option>
                    <option value="ssh">SSH</option>
                    <option value="winrm">WinRM</option>
                  </select>
                </label>
              )}
            </div>
          );
        })}
        <div className="row">
          <label>
            Add to group
            <select value={group} onChange={(e) => setGroup(e.target.value ? Number(e.target.value) : "")}>
              <option value="">None</option>
              {(groups.data ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Tags
            <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="imported, prod" />
          </label>
        </div>
        <label className="check">
          <input type="checkbox" checked={createGroups} onChange={(e) => setCreateGroups(e.target.checked)} />
          Create the suggested groups (OU paths, CSV groups) that do not exist yet
        </label>
        {needCred && <p className="muted">Some new servers have no credential. They will be added but cannot be scanned until you give them one.</p>}
        <ErrorBox error={apply.error} />
        <div className="row-right">
          <button className="btn btn-primary" disabled={chosen.length === 0 || apply.isPending} onClick={() => apply.mutate()}>
            {apply.isPending ? "Applying…" : `Apply ${chosen.length} server${chosen.length === 1 ? "" : "s"}`}
          </button>
        </div>
      </fieldset>
    </div>
  );
}

function ApplyResults({ items }: { items: ImportItem[] }) {
  const n = (k: string) => items.filter((i) => i.applied === k).length;
  const bad = items.filter((i) => i.applied === "failed" || i.applied === "skipped");
  return (
    <div>
      <p>
        <strong>Done.</strong> {n("created")} added, {n("updated")} updated, {n("unchanged")} already up to date
        {bad.length > 0 ? `, ${bad.length} not applied` : ""}.
      </p>
      {bad.length > 0 && (
        <ul>
          {bad.map((i) => (
            <li key={i.key}>
              {i.name || i.key}: {i.applied}
              {i.reason ? ` (${i.reason})` : ""}
            </li>
          ))}
        </ul>
      )}
      <Link to="/servers">Go to the server list</Link>
    </div>
  );
}
