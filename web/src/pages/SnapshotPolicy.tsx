// Snapshot policy: whether and how a server is snapshotted before patching.
// A server's own policy overrides its groups' defaults; with neither, the
// mode is "auto" (hypervisor/cloud target, else OS level).
//
// Endpoints (internal/snapshot/policy_http.go, admin):
//   GET/PUT/DELETE /servers/{id}/snapshot-policy
//   GET/PUT/DELETE /groups/{id}/snapshot-policy

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api } from "../api/client";
import type { ServerSnapshotPolicy, SnapshotMode, SnapshotPolicy, SnapshotProvider } from "../api/types";
import { ErrorBox, QueryState } from "../components/ui";
import { kindLabel, useSnapshotProviders } from "./SnapshotProviders";

export const OS_METHODS = ["snapper", "lvm", "zfs", "dnf_history", "package_versions", "restore_point", "kb_uninstall"];

export const MODE_LABEL: Record<SnapshotMode, string> = {
  auto: "Automatic",
  none: "No snapshot",
  hypervisor: "Hypervisor / cloud",
  os: "OS level",
};

const MODE_HELP: Record<SnapshotMode, string> = {
  auto: "The server's hypervisor/cloud target if it has one, else the OS-level provider.",
  none: "Patch without a snapshot. A deployment's \"snapshot required\" does not apply to this server.",
  hypervisor: "Snapshot the VM through a hypervisor or cloud provider only; never fall back to the OS level.",
  os: "Use the OS's own snapshot or rollback tools on the server only.",
};

/** One-line description, e.g. "Hypervisor / cloud: lab-vcenter". */
export function describePolicy(p: SnapshotPolicy, providers: SnapshotProvider[]): string {
  switch (p.mode) {
    case "hypervisor": {
      const prov = providers.find((x) => x.id === p.provider_id);
      return `${MODE_LABEL.hypervisor}: ${prov ? prov.name : p.provider_id ? `#${p.provider_id}` : "the server's own target"}`;
    }
    case "os":
      return `${MODE_LABEL.os}: ${p.method || "best available method"}`;
    default:
      return MODE_LABEL[p.mode];
  }
}

/** Form for one policy. `inheritLabel` adds a "use the default" choice (null). */
export function PolicyForm({
  initial,
  inheritLabel,
  providers,
  busy,
  error,
  onSave,
  onCancel,
}: {
  initial: SnapshotPolicy | null;
  inheritLabel?: string;
  providers: SnapshotProvider[];
  busy: boolean;
  error: unknown;
  onSave: (p: SnapshotPolicy | null) => void;
  onCancel: () => void;
}) {
  const [choice, setChoice] = useState<SnapshotMode | "inherit">(initial ? initial.mode : inheritLabel ? "inherit" : "auto");
  const [providerId, setProviderId] = useState<number | "">(initial?.provider_id ?? "");
  const [method, setMethod] = useState(initial?.method ?? "");
  const hv = providers.filter((p) => p.kind !== "os");
  const modes: SnapshotMode[] = ["auto", "none", "hypervisor", "os"];

  function submit() {
    if (choice === "inherit") return onSave(null);
    const p: SnapshotPolicy = { mode: choice };
    if (choice === "hypervisor" && providerId !== "") p.provider_id = providerId;
    if (choice === "os" && method) p.method = method;
    onSave(p);
  }

  return (
    <form
      className="form"
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      {inheritLabel && (
        <label className="check">
          <input type="radio" name="snap-mode" checked={choice === "inherit"} onChange={() => setChoice("inherit")} />
          {inheritLabel}
        </label>
      )}
      {modes.map((m) => (
        <div key={m}>
          <label className="check">
            <input type="radio" name="snap-mode" checked={choice === m} onChange={() => setChoice(m)} />
            {MODE_LABEL[m]}
          </label>
          <span className="hint" style={{ display: "block", marginLeft: 24 }}>{MODE_HELP[m]}</span>
        </div>
      ))}
      {choice === "hypervisor" && (
        <label>
          Provider
          <select value={providerId} onChange={(e) => setProviderId(e.target.value ? Number(e.target.value) : "")}>
            <option value="">The server's own snapshot target</option>
            {hv.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({kindLabel(p.kind)})
              </option>
            ))}
          </select>
          <span className="hint">With a provider chosen, a server without its own target is matched by address and name.</span>
        </label>
      )}
      {choice === "os" && (
        <label>
          Method
          <select value={method} onChange={(e) => setMethod(e.target.value)}>
            <option value="">Best available</option>
            {OS_METHODS.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
          <span className="hint">A forced method the server does not offer fails the snapshot instead of using another.</span>
        </label>
      )}
      <ErrorBox error={error} />
      <div className="row-right">
        <button type="button" className="btn" onClick={onCancel}>
          Cancel
        </button>
        <button className="btn btn-primary" disabled={busy}>
          Save policy
        </button>
      </div>
    </form>
  );
}

/** Server detail -> Snapshots tab: the effective policy and its override. */
export function ServerPolicyCard({ serverId, groupNames }: { serverId: number; groupNames: Map<number, string> }) {
  const qc = useQueryClient();
  const providers = useSnapshotProviders(true).data?.items ?? [];
  const key = ["snapshot-policy", serverId];
  const q = useQuery({ queryKey: key, queryFn: () => api.get<ServerSnapshotPolicy>(`/servers/${serverId}/snapshot-policy`) });
  const [editing, setEditing] = useState(false);
  const save = useMutation({
    mutationFn: (p: SnapshotPolicy | null) =>
      p ? api.put(`/servers/${serverId}/snapshot-policy`, p) : api.del(`/servers/${serverId}/snapshot-policy`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: key });
      setEditing(false);
    },
  });
  const eff = q.data?.effective;
  const from = !eff
    ? ""
    : eff.source === "server"
      ? "set on this server"
      : eff.source === "group"
        ? `inherited from group ${groupNames.get(eff.group_id ?? 0) ?? `#${eff.group_id}`}`
        : "default (no policy set)";
  return (
    <div className="card">
      <h3>Snapshot policy</h3>
      <QueryState query={q}>
        {editing ? (
          <PolicyForm
            initial={q.data?.override ?? null}
            inheritLabel="Inherit from the server's groups (default: automatic)"
            providers={providers}
            busy={save.isPending}
            error={save.error}
            onSave={(p) => save.mutate(p)}
            onCancel={() => setEditing(false)}
          />
        ) : (
          eff && (
            <>
              <dl className="props">
                <dt>Before patching</dt>
                <dd>
                  <b>{describePolicy(eff, providers)}</b>
                </dd>
                <dt>Source</dt>
                <dd>{from}</dd>
              </dl>
              <button className="btn btn-small" onClick={() => setEditing(true)}>
                Change policy
              </button>
            </>
          )
        )}
      </QueryState>
    </div>
  );
}

/** Groups page cell: the group's default policy, editable by admins. */
export function GroupSnapshotCell({ groupId, canEdit }: { groupId: number; canEdit: boolean }) {
  const qc = useQueryClient();
  const providers = useSnapshotProviders(canEdit).data?.items ?? [];
  const key = ["group-snapshot-policy", groupId];
  const q = useQuery({
    queryKey: key,
    queryFn: async () => {
      try {
        return await api.get<SnapshotPolicy>(`/groups/${groupId}/snapshot-policy`);
      } catch (e) {
        if (e instanceof ApiError && e.status === 404) return null;
        throw e;
      }
    },
    enabled: canEdit,
  });
  const [editing, setEditing] = useState(false);
  const save = useMutation({
    mutationFn: (p: SnapshotPolicy | null) =>
      p ? api.put(`/groups/${groupId}/snapshot-policy`, p) : api.del(`/groups/${groupId}/snapshot-policy`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: key });
      qc.invalidateQueries({ queryKey: ["snapshot-policy"] });
      setEditing(false);
    },
  });
  if (!canEdit) return null;
  if (editing)
    return (
      <PolicyForm
        initial={q.data ?? null}
        inheritLabel="No default"
        providers={providers}
        busy={save.isPending}
        error={save.error}
        onSave={(p) => save.mutate(p)}
        onCancel={() => setEditing(false)}
      />
    );
  return (
    <>
      {q.data ? describePolicy(q.data, providers) : <span className="muted">no default</span>}{" "}
      <button className="btn btn-small" onClick={() => setEditing(true)}>
        Change
      </button>
    </>
  );
}
