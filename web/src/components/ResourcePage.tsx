// A generic list + create/edit/delete page for simple REST resources.
//
// Phase 2 APIs (schedules, snapshot providers, ...) are being designed at
// the same time as this UI, so instead of hand-building each form we
// describe the fields once and let this component render the table and
// the dialog. Unknown extra fields from the server are preserved on edit.

import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useGroups } from "../api/queries";
import type { List, Loose } from "../api/types";
import { ConfirmButton, ErrorBox, Modal, PageHeader, QueryState } from "./ui";

export interface Field {
  name: string;
  label: string;
  type?: "text" | "textarea" | "number" | "checkbox" | "select" | "json" | "group" | "datetime" | "secret";
  options?: string[];
  placeholder?: string;
  hint?: string;
  required?: boolean;
  /** Only show this field when the predicate is true for the current values. */
  when?: (values: Record<string, unknown>) => boolean;
}

export interface Column {
  label: string;
  render: (row: Loose) => ReactNode;
}

export function ResourcePage({
  title,
  path,
  queryKey,
  columns,
  fields,
  defaults = {},
  canEdit,
  canDelete = canEdit,
  canDeleteRow = () => true,
  intro,
  rowActions,
  headerActions,
}: {
  title: string;
  path: string; // e.g. "/schedules"
  queryKey: string;
  columns: Column[];
  fields: Field[];
  defaults?: Record<string, unknown>;
  canEdit: boolean;
  canDelete?: boolean;
  canDeleteRow?: (row: Loose) => boolean;
  intro?: ReactNode;
  rowActions?: (row: Loose) => ReactNode;
  headerActions?: ReactNode;
}) {
  const qc = useQueryClient();
  const list = useQuery({
    queryKey: [queryKey],
    queryFn: async () => (await api.get<List<Loose>>(path)).items ?? [],
  });
  const [editing, setEditing] = useState<Loose | "new" | null>(null);
  const del = useMutation({
    mutationFn: (id: number) => api.del(`${path}/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: [queryKey] }),
  });

  return (
    <>
      <PageHeader title={title}>
        {headerActions}
        {canEdit && (
          <button className="btn btn-primary" onClick={() => setEditing("new")}>
            Add
          </button>
        )}
      </PageHeader>
      {intro && <div className="muted intro">{intro}</div>}
      <ErrorBox error={del.error} />
      <QueryState query={list}>
        <table className="table">
          <thead>
            <tr>
              {columns.map((c) => (
                <th key={c.label}>{c.label}</th>
              ))}
              <th />
            </tr>
          </thead>
          <tbody>
            {(list.data ?? []).length === 0 && (
              <tr>
                <td colSpan={columns.length + 1} className="empty">
                  Nothing here yet.
                </td>
              </tr>
            )}
            {(list.data ?? []).map((row) => (
              <tr key={row.id}>
                {columns.map((c) => (
                  <td key={c.label}>{c.render(row)}</td>
                ))}
                <td className="row-actions">
                  {rowActions?.(row)}
                  {canEdit && (
                    <button className="btn btn-small" onClick={() => setEditing(row)}>
                      Edit
                    </button>
                  )}
                  {canDelete && canDeleteRow(row) && (
                    <ConfirmButton
                      className="btn btn-small btn-danger-outline"
                      label="Delete"
                      title="Delete this item?"
                      message={`This removes ${String(row.name ?? `#${row.id}`)}.`}
                      confirmLabel="Delete"
                      danger
                      onConfirm={() => del.mutateAsync(row.id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {editing && (
        <ResourceDialog
          title={editing === "new" ? `Add ${title.toLowerCase()}` : `Edit ${String(editing.name ?? `#${editing.id}`)}`}
          path={path}
          queryKey={queryKey}
          fields={fields}
          initial={editing === "new" ? defaults : editing}
          id={editing === "new" ? null : editing.id}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  );
}

export function ResourceDialog({
  title,
  path,
  queryKey,
  fields,
  initial,
  id,
  onClose,
}: {
  title: string;
  path: string;
  queryKey: string;
  fields: Field[];
  initial: Record<string, unknown>;
  id: number | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const groups = useGroups();
  // JSON fields are edited as text and parsed on save.
  const [values, setValues] = useState<Record<string, unknown>>(() => {
    const v: Record<string, unknown> = { ...initial };
    for (const f of fields) {
      if (f.type === "json") v[f.name] = v[f.name] === undefined ? "" : JSON.stringify(v[f.name], null, 2);
      if (f.type === "secret") v[f.name] = ""; // write-only: never prefill
    }
    return v;
  });
  const [parseErr, setParseErr] = useState<string | null>(null);
  const set = (k: string, v: unknown) => setValues((p) => ({ ...p, [k]: v }));

  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => (id === null ? api.post(path, body) : api.patch(`${path}/${id}`, body)),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: [queryKey] });
      onClose();
    },
  });

  function submit() {
    setParseErr(null);
    const body: Record<string, unknown> = {};
    for (const f of fields) {
      if (f.when && !f.when(values)) continue;
      let v = values[f.name];
      if (f.type === "json") {
        const text = String(v ?? "").trim();
        if (!text) continue;
        try {
          v = JSON.parse(text);
        } catch {
          setParseErr(`${f.label}: invalid JSON`);
          return;
        }
      }
      if (f.type === "secret") {
        // Only send a secret when the user typed one (blank = keep current).
        const text = String(v ?? "").trim();
        if (!text) continue;
        try {
          v = JSON.parse(text);
        } catch {
          v = text;
        }
      }
      if (f.type === "datetime" && v) v = new Date(String(v)).toISOString();
      body[f.name] = v;
    }
    save.mutate(body);
  }

  return (
    <Modal title={title} onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        {fields
          .filter((f) => !f.when || f.when(values))
          .map((f) => (
            <FieldInput key={f.name} field={f} value={values[f.name]} onChange={(v) => set(f.name, v)} groups={groups.data ?? []} editing={id !== null} />
          ))}
        {parseErr && <div className="alert alert-error">{parseErr}</div>}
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

function FieldInput({
  field: f,
  value,
  onChange,
  groups,
  editing,
}: {
  field: Field;
  value: unknown;
  onChange: (v: unknown) => void;
  groups: { id: number; name: string }[];
  editing: boolean;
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
    case "select":
      return (
        <label>
          {f.label}
          <select value={String(value ?? "")} onChange={(e) => onChange(e.target.value)} required={f.required}>
            {!f.required && <option value="">—</option>}
            {(f.options ?? []).map((o) => (
              <option key={o}>{o}</option>
            ))}
          </select>
          {hint}
        </label>
      );
    case "group":
      return (
        <label>
          {f.label}
          <select
            value={value == null ? "" : String(value)}
            onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}
            required={f.required}
          >
            <option value="">—</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
          {hint}
        </label>
      );
    case "number":
      return (
        <label>
          {f.label}
          <input type="number" value={value == null ? "" : String(value)} onChange={(e) => onChange(e.target.value === "" ? null : Number(e.target.value))} required={f.required} />
          {hint}
        </label>
      );
    case "datetime":
      return (
        <label>
          {f.label}
          <input
            type="datetime-local"
            value={value ? toLocalInput(String(value)) : ""}
            onChange={(e) => onChange(e.target.value)}
            required={f.required}
          />
          {hint}
        </label>
      );
    case "textarea":
    case "json":
    case "secret":
      return (
        <label>
          {f.label}
          <textarea
            rows={f.type === "textarea" ? 8 : 5}
            className="mono"
            spellCheck={false}
            value={String(value ?? "")}
            onChange={(e) => onChange(e.target.value)}
            placeholder={f.type === "secret" && editing ? "(unchanged — type to replace)" : f.placeholder}
            required={f.required && !(f.type === "secret" && editing)}
          />
          {hint}
        </label>
      );
    default:
      return (
        <label>
          {f.label}
          <input value={String(value ?? "")} onChange={(e) => onChange(e.target.value)} placeholder={f.placeholder} required={f.required} />
          {hint}
        </label>
      );
  }
}

/** ISO string -> "YYYY-MM-DDTHH:mm" in local time for <input type=datetime-local>. */
function toLocalInput(iso: string): string {
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso; // already a local input value
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** Shorthand for a text column showing row[key]. */
export const col = (label: string, key: string): Column => ({
  label,
  render: (r) => {
    const v = r[key];
    if (v == null || v === "") return <span className="muted">—</span>;
    if (typeof v === "boolean") return v ? "yes" : "no";
    if (typeof v === "object") return <span className="mono small">{JSON.stringify(v)}</span>;
    return String(v);
  },
});
