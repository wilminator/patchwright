// Server groups: named sets of servers used for scoped roles now and for
// deployments/schedules in Phase 2.

import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useGroups, useServers } from "../api/queries";
import type { Group } from "../api/types";
import { useAuth } from "../auth";
import { ConfirmButton, ErrorBox, Modal, PageHeader, QueryState, SearchBox } from "../components/ui";
import { GroupSnapshotCell } from "./SnapshotPolicy";
import { GroupUpdateSourceCell, useGroupUpdateSources } from "./WindowsUpdateSource";

export default function GroupsPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const groups = useGroups();
  const servers = useServers();
  const names = new Map((servers.data ?? []).map((s) => [s.id, s.name]));
  const sources = new Map((useGroupUpdateSources().data ?? []).map((g) => [g.group_id, g.source]));
  const [editing, setEditing] = useState<Group | "new" | null>(null);
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/groups/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["groups"] }),
  });

  return (
    <>
      <PageHeader title="Groups">
        {can("admin") && (
          <button className="btn btn-primary" onClick={() => setEditing("new")}>
            Add group
          </button>
        )}
      </PageHeader>
      <ErrorBox error={del.error} />
      <QueryState query={groups}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Description</th>
              <th>Servers</th>
              <th title="Where Windows servers in this group get updates; a server's own setting wins">Windows update source</th>
              <th title="Default for the group's servers; a server's own snapshot policy wins">Pre-patch snapshot</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(groups.data ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No groups.
                </td>
              </tr>
            )}
            {(groups.data ?? []).map((g) => (
              <tr key={g.id}>
                <td>{g.name}</td>
                <td>{g.description}</td>
                <td>
                  {(g.server_ids ?? []).map((id, i) => (
                    <span key={id}>
                      {i > 0 && ", "}
                      <Link to={`/servers/${id}`}>{names.get(id) ?? id}</Link>
                    </span>
                  ))}
                </td>
                <td>
                  <GroupUpdateSourceCell groupId={g.id} source={sources.get(g.id) ?? "inherit"} canEdit={can("admin")} />
                </td>
                <td>
                  <GroupSnapshotCell groupId={g.id} canEdit={can("admin")} />
                </td>
                <td className="row-actions">
                  {can("admin") && (
                    <>
                      <button className="btn btn-small" onClick={() => setEditing(g)}>
                        Edit
                      </button>
                      <ConfirmButton
                        className="btn btn-small btn-danger-outline"
                        label="Delete"
                        title={`Delete group ${g.name}?`}
                        message="Servers stay; roles scoped to this group stop applying."
                        confirmLabel="Delete"
                        danger
                        onConfirm={() => del.mutateAsync(g.id)}
                      />
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {editing && <GroupDialog group={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </>
  );
}

function GroupDialog({ group, onClose }: { group: Group | null; onClose: () => void }) {
  const qc = useQueryClient();
  const servers = useServers();
  const [name, setName] = useState(group?.name ?? "");
  const [description, setDescription] = useState(group?.description ?? "");
  const [members, setMembers] = useState<Set<number>>(new Set(group?.server_ids ?? []));
  const [filter, setFilter] = useState("");

  const save = useMutation({
    mutationFn: () => {
      const body = { name, description, server_ids: [...members] };
      return group ? api.patch(`/groups/${group.id}`, body) : api.post("/groups", body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["groups"] });
      qc.invalidateQueries({ queryKey: ["servers"] });
      onClose();
    },
  });

  const visible = (servers.data ?? []).filter((s) => s.name.toLowerCase().includes(filter.toLowerCase()));

  return (
    <Modal title={group ? `Edit ${group.name}` : "Add group"} onClose={onClose} wide>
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
          Description
          <input value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <div className="field">
          <span className="field-label">Servers ({members.size} selected)</span>
          <SearchBox value={filter} onChange={setFilter} placeholder="Filter servers…" />
          <div className="check-grid scroll-box">
            {visible.map((s) => (
              <label key={s.id} className="check">
                <input
                  type="checkbox"
                  checked={members.has(s.id)}
                  onChange={(e) =>
                    setMembers((p) => {
                      const n = new Set(p);
                      if (e.target.checked) n.add(s.id);
                      else n.delete(s.id);
                      return n;
                    })
                  }
                />
                {s.name}
              </label>
            ))}
          </div>
        </div>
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
