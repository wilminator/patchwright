// Add or edit a server. Used for both /servers/new and /servers/:id/edit.

import { useEffect, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api/client";
import { useCredentials, useGroups } from "../api/queries";
import { TRANSPORTS, type Server, type ServerInput, type Transport } from "../api/types";
import { useAuth } from "../auth";
import { ErrorBox, PageHeader, QueryState, splitList } from "../components/ui";

const EMPTY: ServerInput = {
  name: "",
  address: "",
  port: 0,
  transports: ["ssh"],
  credential_id: null,
  winrm_https: true, // HTTPS/5986 is the secure default (decision #11)
  winrm_insecure: false,
  tags: [],
};

export default function ServerFormPage() {
  const { id } = useParams();
  const editing = id !== undefined;
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { can } = useAuth();

  const existing = useQuery({
    queryKey: ["servers", Number(id)],
    queryFn: () => api.get<Server>(`/servers/${id}`),
    enabled: editing,
  });
  const creds = useCredentials();
  const groups = useGroups();

  const [form, setForm] = useState<ServerInput>(EMPTY);
  const [tagText, setTagText] = useState("");
  const [groupIds, setGroupIds] = useState<Set<number>>(new Set());
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  // Copy the loaded server into the form once.
  useEffect(() => {
    const s = existing.data;
    if (!s) return;
    setForm({
      name: s.name,
      address: s.address,
      port: s.port,
      transports: s.transports?.length ? s.transports : ["ssh"],
      credential_id: s.credential_id,
      winrm_https: s.winrm_https,
      winrm_insecure: s.winrm_insecure,
      tags: s.tags ?? [],
    });
    setTagText((s.tags ?? []).join(", "));
    setGroupIds(new Set(s.group_ids ?? []));
  }, [existing.data]);

  const set = <K extends keyof ServerInput>(k: K, v: ServerInput[K]) => setForm((f) => ({ ...f, [k]: v }));

  // Transport order matters: the first one that works is used.
  const moveTransport = (i: number, delta: number) => {
    const t = [...form.transports];
    const j = i + delta;
    if (j < 0 || j >= t.length) return;
    [t[i], t[j]] = [t[j], t[i]];
    set("transports", t);
  };
  const unused = TRANSPORTS.filter((t) => !form.transports.includes(t));
  const usesWinRM = form.transports.includes("winrm");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setErr(null);
    if (form.transports.length === 0) {
      setErr(new Error("Pick at least one transport."));
      return;
    }
    setBusy(true);
    try {
      const body: ServerInput = { ...form, tags: splitList(tagText) };
      const saved = editing
        ? await api.patch<Server>(`/servers/${id}`, body)
        : await api.post<Server>("/servers", body);

      // Group membership is stored on the group (Group.server_ids), so update
      // each group whose membership changed. Only admins can edit groups.
      for (const g of groups.data ?? []) {
        const members = new Set(g.server_ids ?? []);
        const want = groupIds.has(g.id);
        if (want === members.has(saved.id)) continue;
        if (want) members.add(saved.id);
        else members.delete(saved.id);
        await api.patch(`/groups/${g.id}`, { server_ids: [...members] });
      }

      qc.invalidateQueries({ queryKey: ["servers"] });
      qc.invalidateQueries({ queryKey: ["groups"] });
      navigate(`/servers/${saved.id}`);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  }

  if (!can("admin")) return <div className="alert alert-error">Only admins can add or edit servers.</div>;

  const body = (
    <form className="form" onSubmit={submit}>
      <fieldset>
        <legend>Host</legend>
        <label>
          Name
          <input value={form.name} onChange={(e) => set("name", e.target.value)} required />
        </label>
        <label>
          Address
          <input
            value={form.address}
            onChange={(e) => set("address", e.target.value)}
            placeholder="hostname or IP"
            required
          />
        </label>
        <label>
          Port
          <input
            type="number"
            min={0}
            max={65535}
            value={form.port}
            onChange={(e) => set("port", Number(e.target.value))}
          />
          <span className="hint">0 = transport default (SSH 22, WinRM 5986/5985, RPC 445). Applies to the first transport only.</span>
        </label>
      </fieldset>

      <fieldset>
        <legend>Connection</legend>
        <div className="field">
          <span className="field-label">Transports (tried in order)</span>
          <ol className="ordered-list">
            {form.transports.map((t, i) => (
              <li key={t}>
                <span className="mono">{t}</span>
                <span className="spacer" />
                <button type="button" className="btn btn-small" disabled={i === 0} onClick={() => moveTransport(i, -1)} aria-label={`Move ${t} up`}>
                  ↑
                </button>
                <button
                  type="button"
                  className="btn btn-small"
                  disabled={i === form.transports.length - 1}
                  onClick={() => moveTransport(i, 1)}
                  aria-label={`Move ${t} down`}
                >
                  ↓
                </button>
                <button
                  type="button"
                  className="btn btn-small"
                  onClick={() => set("transports", form.transports.filter((x) => x !== t))}
                >
                  Remove
                </button>
              </li>
            ))}
          </ol>
          <span className="hint">
            rpc reaches Windows over SMB (TCP 445) when WinRM is off or blocked; it uses the same Windows
            credential as WinRM.
          </span>
          {unused.length > 0 && (
            <div className="row">
              {unused.map((t) => (
                <button
                  type="button"
                  key={t}
                  className="btn btn-small"
                  onClick={() => set("transports", [...form.transports, t as Transport])}
                >
                  + {t}
                </button>
              ))}
            </div>
          )}
        </div>

        <label>
          Credential
          <select
            value={form.credential_id ?? ""}
            onChange={(e) => set("credential_id", e.target.value ? Number(e.target.value) : null)}
          >
            <option value="">(none — a group's default, else agent only)</option>
            {(creds.data ?? []).map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.kind}, {c.username})
              </option>
            ))}
          </select>
          <span className="hint">
            Leave empty to use the default credential of one of the server's groups. <Link to="/credentials">Manage credentials</Link>
          </span>
        </label>

        {usesWinRM && (
          <>
            <label className="check">
              <input type="checkbox" checked={form.winrm_https} onChange={(e) => set("winrm_https", e.target.checked)} />
              WinRM over HTTPS (recommended)
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={form.winrm_insecure}
                disabled={!form.winrm_https}
                onChange={(e) => set("winrm_insecure", e.target.checked)}
              />
              Skip TLS certificate verification (lab only)
            </label>
          </>
        )}

        {editing && (
          <p className="hint">
            The pinned SSH host key is managed on the server page (accept a rotated key, pin a new one, or reset).
          </p>
        )}
      </fieldset>

      <fieldset>
        <legend>Organization</legend>
        <label>
          Tags
          <input value={tagText} onChange={(e) => setTagText(e.target.value)} placeholder="comma separated, e.g. prod, web" />
        </label>
        <div className="field">
          <span className="field-label">Groups</span>
          {(groups.data ?? []).length === 0 && (
            <span className="muted small">
              No groups yet. <Link to="/groups">Create one</Link>.
            </span>
          )}
          <div className="check-grid">
            {(groups.data ?? []).map((g) => (
              <label key={g.id} className="check">
                <input
                  type="checkbox"
                  checked={groupIds.has(g.id)}
                  onChange={(e) =>
                    setGroupIds((p) => {
                      const n = new Set(p);
                      if (e.target.checked) n.add(g.id);
                      else n.delete(g.id);
                      return n;
                    })
                  }
                />
                {g.name}
              </label>
            ))}
          </div>
        </div>
      </fieldset>

      <ErrorBox error={err} />
      <div className="row">
        <button className="btn btn-primary" disabled={busy}>
          {busy ? "Saving…" : editing ? "Save changes" : "Add server"}
        </button>
        <Link className="btn" to={editing ? `/servers/${id}` : "/servers"}>
          Cancel
        </Link>
      </div>
    </form>
  );

  return (
    <>
      <PageHeader title={editing ? `Edit ${existing.data?.name ?? "server"}` : "Add server"} />
      {editing ? <QueryState query={existing}>{body}</QueryState> : body}
    </>
  );
}
