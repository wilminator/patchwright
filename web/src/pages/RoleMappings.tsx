// Role mappings: IdP claim value -> role (optionally scoped to a group).
// The API replaces the whole list at once (PUT), so we edit a local copy
// and save it in one go.

import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useGroups } from "../api/queries";
import { ALL_ROLES, type List, type Role, type RoleMapping } from "../api/types";
import { useAuth } from "../auth";
import { ErrorBox, PageHeader, QueryState } from "../components/ui";

export default function RoleMappingsPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const groups = useGroups();
  const mappings = useQuery({
    queryKey: ["role-mappings"],
    queryFn: async () => (await api.get<List<RoleMapping>>("/role-mappings")).items ?? [],
    enabled: can("admin"),
  });
  const [rows, setRows] = useState<RoleMapping[]>([]);
  const [saved, setSaved] = useState(false);
  useEffect(() => setRows(mappings.data ?? []), [mappings.data]);

  const save = useMutation({
    mutationFn: () => api.put<List<RoleMapping>>("/role-mappings", { items: rows }),
    onSuccess: (res) => {
      qc.setQueryData(["role-mappings"], res.items ?? []);
      setSaved(true);
    },
  });

  const update = (i: number, patch: Partial<RoleMapping>) => {
    setSaved(false);
    setRows((p) => p.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  };

  if (!can("admin")) return <div className="alert alert-error">Only admins can edit role mappings.</div>;

  return (
    <>
      <PageHeader title="Role mappings">
        <button className="btn btn-primary" disabled={save.isPending} onClick={() => save.mutate()}>
          Save all
        </button>
      </PageHeader>
      <p className="muted">
        When an SSO user signs in, each claim value they carry (for example a group name in the <code>groups</code>{" "}
        claim) is matched here and the role is granted. Mappings from the config file also apply and are not shown.
      </p>
      <ErrorBox error={save.error} />
      {saved && <div className="alert alert-ok">Saved. Changes apply at each user's next login.</div>}
      <QueryState query={mappings}>
        <table className="table">
          <thead>
            <tr>
              <th>Provider</th>
              <th>Claim value</th>
              <th>Role</th>
              <th>Scope</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={5} className="empty">
                  No mappings.
                </td>
              </tr>
            )}
            {rows.map((m, i) => (
              <tr key={i}>
                <td>
                  <select value={m.provider} onChange={(e) => update(i, { provider: e.target.value })}>
                    <option value="oidc">oidc</option>
                    <option value="saml">saml</option>
                  </select>
                </td>
                <td>
                  <input value={m.claim_value} onChange={(e) => update(i, { claim_value: e.target.value })} placeholder="patch-admins" />
                </td>
                <td>
                  <select value={m.role} onChange={(e) => update(i, { role: e.target.value as Role })}>
                    {ALL_ROLES.map((r) => (
                      <option key={r}>{r}</option>
                    ))}
                  </select>
                </td>
                <td>
                  {/* Scope is "" (global) or "group:<name>". */}
                  <select value={m.scope} onChange={(e) => update(i, { scope: e.target.value })}>
                    <option value="">global</option>
                    {(groups.data ?? []).map((g) => (
                      <option key={g.id} value={`group:${g.name}`}>
                        group: {g.name}
                      </option>
                    ))}
                    {m.scope && !(groups.data ?? []).some((g) => `group:${g.name}` === m.scope) && (
                      <option value={m.scope}>{m.scope}</option>
                    )}
                  </select>
                </td>
                <td>
                  <button className="btn btn-small" onClick={() => setRows((p) => p.filter((_, j) => j !== i))}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <button
          className="btn btn-small"
          onClick={() => {
            setSaved(false);
            setRows((p) => [...p, { id: 0, provider: "oidc", claim_value: "", role: "viewer", scope: "" }]);
          }}
        >
          + Add mapping
        </button>
      </QueryState>
    </>
  );
}
