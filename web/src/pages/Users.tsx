// Users: local accounts are fully editable; OIDC/SAML users get their
// roles from IdP claims at each login, so their roles are read-only here.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useGroups } from "../api/queries";
import { ALL_ROLES, ROLES, type List, type Role, type RoleBinding, type User } from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState } from "../components/ui";

export default function UsersPage() {
  const { can, user: me } = useAuth();
  const qc = useQueryClient();
  const users = useQuery({
    queryKey: ["users"],
    queryFn: async () => (await api.get<List<User>>("/users")).items ?? [],
    enabled: can("admin"),
  });
  const groups = useGroups();
  const groupName = new Map((groups.data ?? []).map((g) => [g.id, g.name]));
  const [editing, setEditing] = useState<User | "new" | null>(null);
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/users/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }),
  });

  if (!can("admin")) return <div className="alert alert-error">Only admins can manage users.</div>;

  return (
    <>
      <PageHeader title="Users">
        <button className="btn btn-primary" onClick={() => setEditing("new")}>
          Add local user
        </button>
      </PageHeader>
      <ErrorBox error={del.error} />
      <QueryState query={users}>
        <table className="table">
          <thead>
            <tr>
              <th>Username</th>
              <th>Name</th>
              <th>Email</th>
              <th>Source</th>
              <th>Roles</th>
              <th>Last login</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(users.data ?? []).map((u) => (
              <tr key={u.id} className={u.disabled ? "dim" : ""}>
                <td>
                  {u.username} {u.disabled && <Badge tone="neutral">disabled</Badge>}
                </td>
                <td>{u.display_name}</td>
                <td>{u.email}</td>
                <td>{u.source}</td>
                <td>
                  {(u.roles ?? []).map((r) => (
                    <Badge key={r} tone="info">
                      {r}
                    </Badge>
                  ))}{" "}
                  {(u.group_roles ?? []).map((b, i) => (
                    <Badge key={i} tone="neutral">
                      {b.role} @ {b.group_id !== null ? groupName.get(b.group_id) ?? `group ${b.group_id}` : "all"}
                    </Badge>
                  ))}
                </td>
                <td>
                  <Ago iso={u.last_login_at} />
                </td>
                <td className="row-actions">
                  <button className="btn btn-small" onClick={() => setEditing(u)}>
                    Edit
                  </button>
                  {u.id !== me.id && (
                    <ConfirmButton
                      className="btn btn-small btn-danger-outline"
                      label="Delete"
                      title={`Delete ${u.username}?`}
                      message="The user's sessions end immediately. Their audit history is kept."
                      confirmLabel="Delete"
                      danger
                      onConfirm={() => del.mutateAsync(u.id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {editing && <UserDialog user={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </>
  );
}

function UserDialog({ user, onClose }: { user: User | null; onClose: () => void }) {
  const qc = useQueryClient();
  const groups = useGroups();
  const isLocal = !user || user.source === "local";
  const [username, setUsername] = useState(user?.username ?? "");
  const [displayName, setDisplayName] = useState(user?.display_name ?? "");
  const [email, setEmail] = useState(user?.email ?? "");
  const [password, setPassword] = useState("");
  const [disabled, setDisabled] = useState(user?.disabled ?? false);
  const [roles, setRoles] = useState<Role[]>(user?.roles ?? ["viewer"]);
  const [groupRoles, setGroupRoles] = useState<RoleBinding[]>((user?.group_roles ?? []).filter((b) => b.group_id !== null));

  const save = useMutation({
    mutationFn: () => {
      const common = {
        display_name: displayName,
        email,
        roles,
        // group_roles isn't in the documented body yet; see report.
        group_roles: groupRoles,
      };
      if (!user) return api.post("/users", { ...common, username, password });
      const patch: Record<string, unknown> = { ...common, disabled };
      if (password) patch.password = password; // blank = keep current password
      return api.patch(`/users/${user.id}`, patch);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["me"] });
      onClose();
    },
  });

  const toggleRole = (r: Role, on: boolean) => setRoles((p) => (on ? [...p, r] : p.filter((x) => x !== r)));

  return (
    <Modal title={user ? `Edit ${user.username}` : "Add local user"} onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        {!user && (
          <label>
            Username
            <input value={username} onChange={(e) => setUsername(e.target.value)} required autoComplete="off" />
          </label>
        )}
        <label>
          Display name
          <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </label>
        <label>
          Email
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
        </label>
        {isLocal && (
          <label>
            {user ? "New password (leave blank to keep)" : "Password"}
            <input
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required={!user}
            />
          </label>
        )}
        {user && (
          <label className="check">
            <input type="checkbox" checked={disabled} onChange={(e) => setDisabled(e.target.checked)} />
            Disabled (cannot sign in)
          </label>
        )}

        {!isLocal && (
          <p className="muted">
            Roles for {user?.source} users are recomputed from IdP claims at each login. Edit{" "}
            <Link to="/role-mappings">role mappings</Link> instead.
          </p>
        )}
        <fieldset disabled={!isLocal}>
          <legend>Global roles</legend>
          <div className="row">
            {ALL_ROLES.map((r) => (
              <label key={r} className="check">
                <input type="checkbox" checked={roles.includes(r)} onChange={(e) => toggleRole(r, e.target.checked)} />
                {r}
              </label>
            ))}
          </div>
          <span className="hint">
            viewer: read; operator: scan/install/reboot; admin: everything. service_admin: makes and manages service accounts and their keys (not part of admin).
          </span>
        </fieldset>

        <fieldset disabled={!isLocal}>
          <legend>Group-scoped roles</legend>
          {groupRoles.map((b, i) => (
            <div className="row" key={i}>
              <select
                value={b.role}
                onChange={(e) =>
                  setGroupRoles((p) => p.map((x, j) => (j === i ? { ...x, role: e.target.value as Role } : x)))
                }
              >
                {ROLES.map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
              <span>on</span>
              <select
                value={b.group_id ?? ""}
                onChange={(e) =>
                  setGroupRoles((p) => p.map((x, j) => (j === i ? { ...x, group_id: Number(e.target.value) } : x)))
                }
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
