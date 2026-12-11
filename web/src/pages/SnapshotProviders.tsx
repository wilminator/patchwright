// Hypervisor / cloud / OS-level connections used to snapshot servers before
// patching (internal/snapshot/http.go, docs/snapshots.md). Admin only.
//
// The API takes {name, kind, settings, retention_hours, secret}. settings is
// kind-specific JSON (unknown keys are rejected); secret is write-only JSON
// and only `has_secret` comes back. The forms come from snapshotKinds.ts.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useServers } from "../api/queries";
import type { ProviderTestResult, SnapshotProvider, SnapshotProviderList } from "../api/types";
import { useAuth } from "../auth";
import { Badge, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState } from "../components/ui";
import { KIND_SCHEMAS, schemaFor, type KindSchema, type SettingField } from "./snapshotKinds";

export function useSnapshotProviders(enabled = true) {
  return useQuery({
    queryKey: ["snapshot-providers"],
    queryFn: () => api.get<SnapshotProviderList>("/snapshot-providers"),
    enabled,
    retry: false,
  });
}

export function kindLabel(kind: string): string {
  return KIND_SCHEMAS[kind]?.label ?? kind;
}

/** One-line summary of the most telling settings, for the table. */
function settingsSummary(p: SnapshotProvider, serverName: (id: number) => string): string {
  const s = p.settings ?? {};
  if (typeof s.host_server_id === "number") return `host: ${serverName(s.host_server_id)}`;
  for (const k of ["endpoint", "url", "address", "region", "subscription_id"]) {
    if (typeof s[k] === "string" && s[k]) return String(s[k]);
  }
  return "";
}

export default function SnapshotProvidersPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const isAdmin = can("admin");
  const list = useSnapshotProviders(isAdmin);
  const servers = useServers();
  const serverName = (id: number) => servers.data?.find((s) => s.id === id)?.name ?? `server #${id}`;
  const [editing, setEditing] = useState<SnapshotProvider | "new" | null>(null);
  const [tests, setTests] = useState<Record<number, ProviderTestResult | "running">>({});

  const del = useMutation({
    mutationFn: (id: number) => api.del(`/snapshot-providers/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["snapshot-providers"] }),
  });

  async function test(id: number) {
    setTests((t) => ({ ...t, [id]: "running" }));
    try {
      const r = await api.post<ProviderTestResult>(`/snapshot-providers/${id}/test`);
      setTests((t) => ({ ...t, [id]: r }));
    } catch (e) {
      setTests((t) => ({ ...t, [id]: { ok: false, error: e instanceof Error ? e.message : String(e) } }));
    }
  }

  if (!isAdmin) return <div className="alert alert-error">Only admins can manage snapshot providers.</div>;
  const providers = list.data?.items ?? [];
  const kinds = list.data?.kinds ?? [];

  return (
    <>
      <PageHeader title="Snapshot providers">
        <button className="btn btn-primary" onClick={() => setEditing("new")}>
          Add
        </button>
      </PageHeader>
      <div className="muted intro">
        Deployments can snapshot each server before installing updates and revert if validation fails. A server uses its
        own snapshot target (set on the server's Snapshots tab); servers without one use the OS-level provider, if one
        exists.
      </div>
      <ErrorBox error={del.error} />
      <QueryState query={list}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Kind</th>
              <th>Connection</th>
              <th>Secret</th>
              <th>Retention</th>
              <th>Test</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {providers.length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  No snapshot providers yet.
                </td>
              </tr>
            )}
            {providers.map((p) => {
              const t = tests[p.id];
              return (
                <tr key={p.id}>
                  <td>{p.name}</td>
                  <td>
                    {kindLabel(p.kind)} <span className="muted small">({p.kind})</span>
                  </td>
                  <td className="mono small truncate">{settingsSummary(p, serverName)}</td>
                  <td>{p.has_secret ? <Badge tone="ok">stored</Badge> : <span className="muted">none</span>}</td>
                  <td>{p.retention_hours ? `${p.retention_hours} h` : <span className="muted">keep</span>}</td>
                  <td>
                    {t === "running" && <span className="muted">testing…</span>}
                    {t && t !== "running" && t.ok && <Badge tone="ok">ok</Badge>}
                    {t && t !== "running" && !t.ok && (
                      <span title={t.error}>
                        <Badge tone="danger">failed</Badge> <span className="small">{t.error}</span>
                      </span>
                    )}
                  </td>
                  <td className="row-actions">
                    <button className="btn btn-small" disabled={t === "running"} onClick={() => test(p.id)}>
                      Test connection
                    </button>
                    <button className="btn btn-small" onClick={() => setEditing(p)}>
                      Edit
                    </button>
                    <ConfirmButton
                      className="btn btn-small btn-danger-outline"
                      label="Delete"
                      title={`Delete ${p.name}?`}
                      message="Servers whose snapshot target uses this provider lose their target. Existing snapshots are not deleted from the hypervisor/cloud."
                      confirmLabel="Delete"
                      danger
                      onConfirm={() => del.mutateAsync(p.id)}
                    />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </QueryState>
      {editing && (
        <ProviderDialog
          provider={editing === "new" ? null : editing}
          kinds={kinds}
          existing={providers}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  );
}

type Values = Record<string, unknown>;

function ProviderDialog({
  provider,
  kinds,
  existing,
  onClose,
}: {
  provider: SnapshotProvider | null;
  kinds: string[];
  existing: SnapshotProvider[];
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const servers = useServers();
  const editing = provider !== null;
  const hasOS = existing.some((p) => p.kind === "os" && p.id !== provider?.id);

  // Every kind the server supports plus the ones this UI has forms for.
  const kindOptions = Array.from(new Set([...kinds, ...Object.keys(KIND_SCHEMAS)]));
  const firstKind = kindOptions.find((k) => kinds.includes(k) && !(k === "os" && hasOS)) ?? "vmware";

  const [name, setName] = useState(provider?.name ?? "");
  const [kind, setKind] = useState(provider?.kind ?? firstKind);
  const [retention, setRetention] = useState<number | "">(provider?.retention_hours ?? 72);
  const [settings, setSettings] = useState<Values>(() => ({ ...(provider?.settings ?? {}) }));
  const [secret, setSecret] = useState<Record<string, string>>({});
  const [clearSecret, setClearSecret] = useState(false);
  // Raw JSON for kinds without a schema.
  const [rawSettings, setRawSettings] = useState(() => (provider?.settings ? JSON.stringify(provider.settings, null, 2) : ""));
  const [rawSecret, setRawSecret] = useState("");
  const [formErr, setFormErr] = useState<string | null>(null);

  const schema = schemaFor(kind);
  const registered = kinds.length === 0 || kinds.includes(kind);

  const save = useMutation({
    mutationFn: (body: Values) =>
      editing ? api.patch(`/snapshot-providers/${provider!.id}`, body) : api.post("/snapshot-providers", body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["snapshot-providers"] });
      onClose();
    },
  });

  function buildSettings(s: KindSchema): Values {
    // Keep keys we don't render (added server-side later), then apply ours.
    // Empty values are dropped: every Go field is omitempty with a default.
    const out: Values = editing ? { ...(provider!.settings ?? {}) } : {};
    for (const f of s.settings) {
      const v = settings[f.key];
      if (v === undefined || v === null || v === "" || v === false) delete out[f.key];
      else out[f.key] = v;
    }
    return out;
  }

  function submit() {
    setFormErr(null);
    const body: Values = { name, retention_hours: retention === "" ? 0 : retention };
    if (!editing) body.kind = kind;
    if (schema) {
      for (const f of schema.settings) {
        if (f.required && (settings[f.key] === undefined || settings[f.key] === "")) {
          setFormErr(`${f.label} is required.`);
          return;
        }
      }
      body.settings = buildSettings(schema);
      const typed = Object.fromEntries(Object.entries(secret).filter(([, v]) => v !== ""));
      if (clearSecret) {
        body.secret = {};
      } else if (Object.keys(typed).length > 0) {
        const missing = schema.secret.filter((f) => !f.optional && !typed[f.key]);
        if (missing.length) {
          setFormErr(`To set credentials, fill in: ${missing.map((f) => f.label).join(", ")}.`);
          return;
        }
        body.secret = typed;
      } else if (!editing && schema.secretMode === "required") {
        setFormErr("Credentials are required for this kind.");
        return;
      }
    } else {
      try {
        if (rawSettings.trim()) body.settings = JSON.parse(rawSettings);
        if (rawSecret.trim()) body.secret = JSON.parse(rawSecret);
      } catch {
        setFormErr("Settings / secret: invalid JSON.");
        return;
      }
    }
    save.mutate(body);
  }

  return (
    <Modal title={editing ? `Edit ${provider!.name}` : "Add snapshot provider"} onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required />
        </label>
        <label>
          Kind
          <select
            value={kind}
            disabled={editing}
            onChange={(e) => {
              setKind(e.target.value);
              setSettings({});
              setSecret({});
            }}
          >
            {kindOptions.map((k) => {
              const sc = KIND_SCHEMAS[k];
              const notHere = kinds.length > 0 && !kinds.includes(k);
              return (
                <option key={k} value={k} disabled={k === "os" && hasOS}>
                  {sc?.label ?? k}
                  {sc?.placeholder ? " — placeholder" : ""}
                  {notHere ? " (not in this server build)" : ""}
                  {k === "os" && hasOS ? " (already configured)" : ""}
                </option>
              );
            })}
          </select>
          {editing && <span className="hint">Kind can't be changed; create a new provider instead.</span>}
        </label>
        {schema && <div className="muted small">{schema.description}</div>}
        {(schema?.placeholder || !registered) && (
          <div className="alert alert-warn">
            {schema?.placeholder ? "Placeholder form: this provider is still being built and its fields may change. " : ""}
            {!registered ? "This server build does not support this kind yet, so saving will be rejected." : ""}
          </div>
        )}

        {schema ? (
          <>
            <fieldset>
              <legend>Settings</legend>
              <div className="stack">
                {schema.settings.map((f) => (
                  <SettingInput
                    key={f.key}
                    field={f}
                    value={settings[f.key]}
                    servers={servers.data ?? []}
                    onChange={(v) => setSettings((p) => ({ ...p, [f.key]: v }))}
                  />
                ))}
                {schema.settings.length === 0 && <span className="muted">No settings.</span>}
              </div>
            </fieldset>
            {schema.secretMode !== "none" && (
              <fieldset>
                <legend>Credentials (write-only)</legend>
                <div className="stack">
                  <span className="hint">
                    {editing
                      ? provider!.has_secret
                        ? "Credentials are stored. Leave blank to keep them; fill in every field to replace them."
                        : "No credentials stored."
                      : ""}{" "}
                    {schema.secretHint}
                  </span>
                  {schema.secret.map((f) => (
                    <label key={f.key}>
                      {f.label}
                      {f.optional ? " (optional)" : ""}
                      <input
                        type={f.password ? "password" : "text"}
                        autoComplete="off"
                        disabled={clearSecret}
                        value={secret[f.key] ?? ""}
                        placeholder={editing && provider!.has_secret ? "(unchanged)" : f.placeholder}
                        onChange={(e) => setSecret((p) => ({ ...p, [f.key]: e.target.value }))}
                      />
                    </label>
                  ))}
                  {editing && provider!.has_secret && schema.secretMode === "optional" && (
                    <label className="check">
                      <input type="checkbox" checked={clearSecret} onChange={(e) => setClearSecret(e.target.checked)} />
                      Remove stored credentials
                    </label>
                  )}
                </div>
              </fieldset>
            )}
          </>
        ) : (
          <>
            <label>
              Settings (JSON)
              <textarea rows={5} className="mono" spellCheck={false} value={rawSettings} onChange={(e) => setRawSettings(e.target.value)} />
              <span className="hint">No form for kind "{kind}" yet; see docs/snapshots.md for its settings.</span>
            </label>
            <label>
              Secret (JSON, write-only)
              <textarea
                rows={3}
                className="mono"
                spellCheck={false}
                value={rawSecret}
                placeholder={editing && provider!.has_secret ? "(unchanged — type to replace)" : ""}
                onChange={(e) => setRawSecret(e.target.value)}
              />
            </label>
          </>
        )}

        <label>
          Delete snapshots after (hours)
          <input
            type="number"
            min={0}
            value={retention}
            onChange={(e) => setRetention(e.target.value === "" ? "" : Number(e.target.value))}
          />
          <span className="hint">0 keeps snapshots until deleted by hand. Old snapshots slow VMs and use space.</span>
        </label>
        {formErr && <div className="alert alert-error">{formErr}</div>}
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

function SettingInput({
  field: f,
  value,
  servers,
  onChange,
}: {
  field: SettingField;
  value: unknown;
  servers: { id: number; name: string }[];
  onChange: (v: unknown) => void;
}) {
  const hint = f.hint && <span className="hint">{f.hint}</span>;
  switch (f.type) {
    case "checkbox":
      return (
        <label className="check">
          <input type="checkbox" checked={!!value} onChange={(e) => onChange(e.target.checked)} />
          {f.label}
        </label>
      );
    case "number":
      return (
        <label>
          {f.label}
          <input
            type="number"
            value={value == null ? "" : String(value)}
            onChange={(e) => onChange(e.target.value === "" ? null : Number(e.target.value))}
          />
          {hint}
        </label>
      );
    case "select":
      return (
        <label>
          {f.label}
          <select value={String(value ?? "")} onChange={(e) => onChange(e.target.value)}>
            {(f.options ?? []).map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
          {hint}
        </label>
      );
    case "server":
      return (
        <label>
          {f.label}
          <select value={value == null ? "" : String(value)} onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}>
            <option value="">—</option>
            {servers.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
          {hint}
        </label>
      );
    default:
      return (
        <label>
          {f.label}
          {f.required ? " *" : ""}
          <input value={String(value ?? "")} placeholder={f.placeholder} onChange={(e) => onChange(e.target.value)} />
          {hint}
        </label>
      );
  }
}
