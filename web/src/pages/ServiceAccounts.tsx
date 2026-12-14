// Service accounts: identities for scripts. An account has roles like a
// user; its API keys carry scopes that can only narrow those roles. Only
// the service_admin role gets here.

import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useGroups } from "../api/queries";
import { ROLES, type ApiKey, type Role, type RoleBinding, type ServiceAccount } from "../api/types";
import { useAuth } from "../auth";
import { Ago, ConfirmButton, CopyButton, ErrorBox, fmtTime, Modal, PageHeader, QueryState } from "../components/ui";

const useAccounts = () =>
  useQuery({
    queryKey: ["service-accounts"],
    queryFn: async () => (await api.get<{ items: ServiceAccount[] }>("/service-accounts")).items,
  });

export default function ServiceAccountsPage() {
  const { isServiceAdmin } = useAuth();
  const qc = useQueryClient();
  const accounts = useAccounts();
  const [editing, setEditing] = useState<ServiceAccount | "new" | null>(null);
  const [keysFor, setKeysFor] = useState<number | null>(null);
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/service-accounts/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["service-accounts"] }),
  });
  if (!isServiceAdmin) return <div className="alert alert-error">Only service administrators can manage service accounts.</div>;

  const keyAccount = accounts.data?.find((a) => a.id === keysFor);
  return (
    <>
      <PageHeader title="Service accounts">
        <button className="btn btn-primary" onClick={() => setEditing("new")}>
          Add service account
        </button>
      </PageHeader>
      <p className="muted">
        A service account is an identity for a script. It has roles like a user, so it reaches only the servers its roles allow. Its API keys
        add scopes that narrow it further: a key can do only what both the account and its scopes allow.
      </p>
      <ErrorBox error={del.error} />
      <QueryState query={accounts}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Description</th>
              <th>Roles</th>
              <th>Keys</th>
              <th>Status</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(accounts.data ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No service accounts.
                </td>
              </tr>
            )}
            {(accounts.data ?? []).map((a) => (
              <tr key={a.id}>
                <td className="mono">{a.name}</td>
                <td>{a.description}</td>
                <td>{rolesSummary(a)}</td>
                <td>{a.keys.length}</td>
                <td>{a.disabled ? "disabled" : "active"}</td>
                <td className="row-actions">
                  <button className="btn btn-small" onClick={() => setKeysFor(a.id)}>
                    Keys
                  </button>
                  <button className="btn btn-small" onClick={() => setEditing(a)}>
                    Change
                  </button>
                  <ConfirmButton
                    className="btn btn-small btn-danger-outline"
                    label="Delete"
                    title={`Delete ${a.name}?`}
                    message="Its keys stop working at once."
                    confirmLabel="Delete"
                    danger
                    onConfirm={() => del.mutateAsync(a.id)}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {editing && <AccountDialog account={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
      {keyAccount && <KeysDialog account={keyAccount} onClose={() => setKeysFor(null)} />}
    </>
  );
}

function rolesSummary(a: ServiceAccount): string {
  const parts = [...a.roles, ...a.group_roles.map((b) => `${b.role} on group ${b.group_id}`)];
  return parts.length ? parts.join(", ") : "none";
}

function AccountDialog({ account, onClose }: { account: ServiceAccount | null; onClose: () => void }) {
  const qc = useQueryClient();
  const groups = useGroups();
  const [name, setName] = useState(account?.name ?? "");
  const [description, setDescription] = useState(account?.description ?? "");
  const [disabled, setDisabled] = useState(account?.disabled ?? false);
  const [roles, setRoles] = useState<Role[]>(account?.roles ?? ["viewer"]);
  const [groupRoles, setGroupRoles] = useState<RoleBinding[]>(account?.group_roles ?? []);
  const save = useMutation({
    mutationFn: () => {
      const body = { description, roles, group_roles: groupRoles };
      return account ? api.patch(`/service-accounts/${account.id}`, { ...body, disabled }) : api.post("/service-accounts", { ...body, name });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["service-accounts"] });
      onClose();
    },
  });
  const toggle = (r: Role, on: boolean) => setRoles((p) => (on ? [...p, r] : p.filter((x) => x !== r)));
  return (
    <Modal title={account ? `Change ${account.name}` : "Add service account"} onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} disabled={!!account} required placeholder="lab-test-runner" />
        </label>
        <span className="hint">Lower-case letters, digits, '.', '_' and '-'. It cannot be changed later.</span>
        <label>
          Description
          <input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Runs the nightly lab tests" />
        </label>
        <fieldset>
          <legend>Global roles</legend>
          <div className="row">
            {ROLES.map((r) => (
              <label key={r} className="check">
                <input type="checkbox" checked={roles.includes(r)} onChange={(e) => toggle(r, e.target.checked)} />
                {r}
              </label>
            ))}
          </div>
          <span className="hint">You can give only roles you hold yourself.</span>
        </fieldset>
        <fieldset>
          <legend>Group-scoped roles</legend>
          {groupRoles.map((b, i) => (
            <div className="row" key={i}>
              <select value={b.role} onChange={(e) => setGroupRoles((p) => p.map((x, j) => (j === i ? { ...x, role: e.target.value as Role } : x)))}>
                {ROLES.map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
              <span>on</span>
              <select
                value={b.group_id ?? ""}
                onChange={(e) => setGroupRoles((p) => p.map((x, j) => (j === i ? { ...x, group_id: Number(e.target.value) } : x)))}
              >
                {(groups.data ?? []).map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
              <button type="button" className="btn btn-small" onClick={() => setGroupRoles((p) => p.filter((_, j) => j !== i))}>
                Remove
              </button>
            </div>
          ))}
          <button
            type="button"
            className="btn btn-small"
            disabled={(groups.data ?? []).length === 0}
            onClick={() => setGroupRoles((p) => [...p, { role: "operator", group_id: groups.data![0].id }])}
          >
            + Add group role
          </button>
        </fieldset>
        {account && (
          <label className="check">
            <input type="checkbox" checked={disabled} onChange={(e) => setDisabled(e.target.checked)} />
            Disabled (all its keys stop working)
          </label>
        )}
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

type Level = "" | "read" | "write";

function scopesFrom(levels: Record<string, Level>): string[] {
  return Object.entries(levels)
    .filter(([, l]) => l)
    .map(([area, l]) => `${area}:${l}`);
}

function KeysDialog({ account, onClose }: { account: ServiceAccount; onClose: () => void }) {
  const qc = useQueryClient();
  const catalog = useQuery({
    queryKey: ["api-scopes"],
    queryFn: async () => (await api.get<{ items: string[] }>("/api-scopes")).items,
  });
  const areas = [...new Set((catalog.data ?? []).map((s) => s.split(":")[0]))].sort((a, b) => (a === "all" ? -1 : b === "all" ? 1 : a.localeCompare(b)));
  const [name, setName] = useState("");
  const [days, setDays] = useState(90);
  const [levels, setLevels] = useState<Record<string, Level>>({});
  const [fresh, setFresh] = useState<ApiKey | null>(null);
  const create = useMutation({
    mutationFn: () => api.post<ApiKey>(`/service-accounts/${account.id}/keys`, { name, expiry_days: days, scopes: scopesFrom(levels) }),
    onSuccess: (k) => {
      setFresh(k);
      setName("");
      setLevels({});
      qc.invalidateQueries({ queryKey: ["service-accounts"] });
    },
  });
  const revoke = useMutation({
    mutationFn: (id: number) => api.del(`/service-accounts/${account.id}/keys/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["service-accounts"] }),
  });
  return (
    <Modal title={`Keys for ${account.name}`} onClose={onClose} wide>
      <div className="stack">
        {fresh?.key && (
          <div className="alert alert-warn" data-testid="new-key">
            <p>
              Copy the key <b>{fresh.name}</b> now. It is not shown again.
            </p>
            <p>
              <span className="mono">{fresh.key}</span> <CopyButton text={fresh.key} />
            </p>
          </div>
        )}
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Ends in</th>
              <th>Scopes</th>
              <th>Expires</th>
              <th>Last used</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {account.keys.length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No keys.
                </td>
              </tr>
            )}
            {account.keys.map((k) => (
              <tr key={k.id}>
                <td>{k.name}</td>
                <td className="mono">…{k.last_chars}</td>
                <td className="mono">{k.scopes.join(" ")}</td>
                <td>{fmtTime(k.expires_at)}</td>
                <td>{k.last_used_at ? <Ago iso={k.last_used_at} /> : "never"}</td>
                <td className="row-actions">
                  <ConfirmButton
                    className="btn btn-small btn-danger-outline"
                    label="Revoke"
                    title={`Revoke ${k.name}?`}
                    message="Scripts using this key stop working at once."
                    confirmLabel="Revoke"
                    danger
                    onConfirm={() => revoke.mutateAsync(k.id)}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <ErrorBox error={revoke.error} />
        <form
          className="form"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            create.mutate();
          }}
        >
          <h3>New key</h3>
          <div className="row">
            <label>
              Key name
              <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} placeholder="nightly run" />
            </label>
            <label>
              Expires after (days)
              <input type="number" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} />
            </label>
          </div>
          <fieldset>
            <legend>What the script may do (write includes read)</legend>
            <div className="scope-grid">
              {areas.map((area) => (
                <label key={area}>
                  {area === "all" ? "All areas" : area}
                  <select value={levels[area] ?? ""} onChange={(e) => setLevels((p) => ({ ...p, [area]: e.target.value as Level }))}>
                    <option value="">none</option>
                    <option value="read">read</option>
                    <option value="write">write</option>
                  </select>
                </label>
              ))}
            </div>
          </fieldset>
          <ErrorBox error={create.error} />
          <div className="row-right">
            <button className="btn btn-primary" disabled={create.isPending || !name.trim() || scopesFrom(levels).length === 0}>
              Create key
            </button>
          </div>
        </form>
      </div>
    </Modal>
  );
}
