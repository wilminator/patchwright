// Scripts that run on servers around a patch run: drain (before a reboot),
// capture (record state before the install), validation (pass/fail after
// the reboot) and resume (back into service). Patchwright ships built-in
// ones; they are read-only, so changing one means copying it first. Edits
// to your own scripts store a new version, so a plan always runs the code
// that was reviewed.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { List } from "../api/types";
import { useAuth } from "../auth";
import type { ParamDef } from "../components/ScriptSettings";
import { Badge, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState, fmtTime } from "../components/ui";

export interface ScriptRow {
  id: number;
  name: string;
  role: string;
  description: string;
  os_family: string;
  shell: string;
  script: string;
  timeout_sec: number;
  version: number;
  builtin: boolean;
  created_by: string;
  created_at: string;
  versions?: ScriptRow[];
  params?: ParamDef[];
}

export const ROLES = ["drain", "capture", "validation", "resume"] as const;

export default function ValidationScriptsPage() {
  const { can } = useAuth();
  const admin = can("admin");
  const qc = useQueryClient();
  const list = useQuery({
    queryKey: ["validation-scripts"],
    queryFn: async () => (await api.get<List<ScriptRow>>("/validation-scripts")).items ?? [],
  });
  const [role, setRole] = useState("");
  const [viewing, setViewing] = useState<ScriptRow | null>(null);
  const [copying, setCopying] = useState<ScriptRow | null>(null);
  const [editing, setEditing] = useState<ScriptRow | "new" | null>(null);
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/validation-scripts/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["validation-scripts"] }),
  });
  const rows = (list.data ?? []).filter((r) => !role || r.role === role);

  return (
    <>
      <PageHeader title="Validation scripts">
        <select value={role} onChange={(e) => setRole(e.target.value)} aria-label="Filter by role">
          <option value="">All roles</option>
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>
        {admin && (
          <button className="btn btn-primary" onClick={() => setEditing("new")}>
            Add
          </button>
        )}
      </PageHeader>
      <div className="muted intro">
        Scripts run on a server around a patch run: <b>drain</b> before its reboot, <b>capture</b> to record services and
        ports before the install, <b>validation</b> after the reboot (a non-zero exit code fails it) and <b>resume</b> to put it
        back into service. Built-in scripts are read-only. Their settings (service lists, ports, wait times) are set where the script is used: in the deployment plan, the HA group or the server's Script settings tab. Copy a script only to change its code. Only admins can edit scripts
        because they execute on servers.
      </div>
      <ErrorBox error={del.error} />
      <QueryState query={list}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Role</th>
              <th>OS</th>
              <th>Version</th>
              <th>Description</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  Nothing here yet.
                </td>
              </tr>
            )}
            {rows.map((r) => (
              <tr key={r.id}>
                <td>
                  {r.name.replace(/^Built-in: /, "")} {r.builtin && <Badge tone="info">built-in</Badge>}
                </td>
                <td>{r.role || "any"}</td>
                <td>{r.os_family || "any"}</td>
                <td>v{r.version}</td>
                <td>{r.description}</td>
                <td className="row-actions">
                  <button className="btn btn-small" onClick={() => setViewing(r)}>
                    View
                  </button>
                  {admin && (
                    <button className="btn btn-small" onClick={() => setCopying(r)}>
                      Copy
                    </button>
                  )}
                  {admin && !r.builtin && (
                    <button className="btn btn-small" onClick={() => setEditing(r)}>
                      New version
                    </button>
                  )}
                  {admin && !r.builtin && (
                    <ConfirmButton
                      className="btn btn-small btn-danger-outline"
                      label="Delete"
                      title="Delete this script?"
                      message={`This removes ${r.name}. Plans that pin a version keep working.`}
                      confirmLabel="Delete"
                      danger
                      onConfirm={() => del.mutateAsync(r.id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {viewing && <ViewDialog id={viewing.id} onClose={() => setViewing(null)} />}
      {copying && <CopyDialog script={copying} onClose={() => setCopying(null)} />}
      {editing && <EditDialog script={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </>
  );
}

function ViewDialog({ id, onClose }: { id: number; onClose: () => void }) {
  const q = useQuery({ queryKey: ["validation-scripts", id], queryFn: () => api.get<ScriptRow>(`/validation-scripts/${id}`) });
  const [shown, setShown] = useState<number | null>(null);
  const versions = q.data?.versions ?? [];
  const current = versions.find((v) => v.version === (shown ?? q.data?.version));
  return (
    <Modal title={q.data?.name ?? "Script"} onClose={onClose} wide>
      <QueryState query={q}>
        <p className="muted">{q.data?.description}</p>
        <label>
          Version{" "}
          <select value={current?.version ?? ""} onChange={(e) => setShown(Number(e.target.value))}>
            {versions.map((v) => (
              <option key={v.version} value={v.version}>
                v{v.version} - {fmtTime(v.created_at)} - {v.created_by}
              </option>
            ))}
          </select>
        </label>
        {(current?.params ?? []).length > 0 && (
          <>
            <h4>Settings</h4>
            <ul>
              {(current?.params ?? []).map((p) => (
                <li key={p.name}>
                  {p.label} <span className="muted small">({p.name}, {p.type}{p.default ? `, default ${p.default}` : ""})</span>
                </li>
              ))}
            </ul>
          </>
        )}
        <pre className="output">{current?.script ?? ""}</pre>
        <div className="row-right">
          <button className="btn" onClick={onClose}>
            Close
          </button>
        </div>
      </QueryState>
    </Modal>
  );
}

function CopyDialog({ script, onClose }: { script: ScriptRow; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState(script.name.replace(/^Built-in: /, "") + " (copy)");
  const copy = useMutation({
    mutationFn: () => api.post(`/validation-scripts/${script.id}/copy`, { name }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["validation-scripts"] });
      onClose();
    },
  });
  return (
    <Modal title={`Copy ${script.name.replace(/^Built-in: /, "")}`} onClose={onClose}>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          copy.mutate();
        }}
      >
        <label>
          Name of the copy
          <input value={name} onChange={(e) => setName(e.target.value)} required />
        </label>
        <p className="muted small">The copy is yours to edit. Open it with New version to change the settings at the top of the script.</p>
        <ErrorBox error={copy.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={copy.isPending}>
            Copy
          </button>
        </div>
      </form>
    </Modal>
  );
}

function EditDialog({ script, onClose }: { script: ScriptRow | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState(script?.name ?? "");
  const [role, setRole] = useState(script?.role ?? "");
  const [os, setOs] = useState(script?.os_family || "linux");
  const [timeout, setTimeoutSec] = useState(script?.timeout_sec ?? 300);
  const [description, setDescription] = useState(script?.description ?? "");
  const [text, setText] = useState(script?.script ?? "");
  const save = useMutation({
    mutationFn: () => {
      const body = { name, role, os_family: os, timeout_sec: timeout, description, script: text };
      return script ? api.put(`/validation-scripts/${script.id}`, body) : api.post("/validation-scripts", body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["validation-scripts"] });
      onClose();
    },
  });
  return (
    <Modal title={script ? `New version of ${script.name}` : "Add script"} onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required />
        </label>
        <label>
          Role
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="">any</option>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
        </label>
        <label>
          OS family
          <select value={os} onChange={(e) => setOs(e.target.value)}>
            <option value="linux">linux (POSIX sh)</option>
            <option value="windows">windows (PowerShell)</option>
          </select>
        </label>
        <label>
          Timeout (seconds)
          <input type="number" min={1} max={3600} value={timeout} onChange={(e) => setTimeoutSec(Number(e.target.value))} />
        </label>
        <label>
          Description
          <input value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <label>
          Script
          <textarea rows={14} className="mono" spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} required />
        </label>
        <div className="muted small">
          To give the script settings that appear as form fields, declare each one in a comment above its variable, for example{" "}
          <code>{'# @param SERVICES services "Services that must be active" default="sshd"'}</code>. Types: services, ports, number, text, bool.
          The value replaces the script&apos;s own <code>SERVICES=</code> line when it runs.
        </div>
        <ErrorBox error={save.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={save.isPending}>
            {script ? "Save as new version" : "Create"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
