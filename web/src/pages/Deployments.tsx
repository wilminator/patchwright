// Phase 2: a deployment is a saved plan over a group of servers:
// snapshot -> install -> reboot -> validate -> (revert on failure).
// Field names are provisional until the deployments API settles.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { useGroups } from "../api/queries";
import type { List, Loose } from "../api/types";
import { useAuth } from "../auth";
import { Ago, ErrorBox, JobStatusBadge, Modal, PageHeader, QueryState } from "../components/ui";

export const STAGES = ["snapshot", "install", "reboot", "validate"] as const;

export default function DeploymentsPage() {
  const { can } = useAuth();
  const groups = useGroups();
  const groupName = (id: unknown) => (groups.data ?? []).find((g) => g.id === id)?.name ?? (id == null ? "—" : `#${id}`);
  const [creating, setCreating] = useState(false);
  const list = useQuery({
    queryKey: ["deployments"],
    queryFn: async () => (await api.get<List<Loose>>("/deployments")).items ?? [],
    refetchInterval: 5000,
  });

  return (
    <>
      <PageHeader title="Deployments">
        {can("operator") && (
          <button className="btn btn-primary" onClick={() => setCreating(true)}>
            New deployment
          </button>
        )}
      </PageHeader>
      <QueryState query={list}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Group</th>
              <th>Stages</th>
              <th>Status</th>
              <th>Created</th>
              <th>By</th>
            </tr>
          </thead>
          <tbody>
            {(list.data ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No deployments.
                </td>
              </tr>
            )}
            {(list.data ?? []).map((d) => (
              <tr key={d.id}>
                <td>
                  <Link to={`/deployments/${d.id}`}>{String(d.name ?? `#${d.id}`)}</Link>
                </td>
                <td>{groupName(d.group_id)}</td>
                <td className="small">{Array.isArray(d.stages) ? (d.stages as string[]).join(" → ") : ""}</td>
                <td>
                  <JobStatusBadge status={String(d.status ?? "")} />
                </td>
                <td>
                  <Ago iso={d.created_at as string} />
                </td>
                <td>{String(d.created_by ?? "")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {creating && <NewDeploymentDialog onClose={() => setCreating(false)} />}
    </>
  );
}

function NewDeploymentDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const groups = useGroups();
  const scripts = useQuery({
    queryKey: ["validation-scripts"],
    queryFn: async () => (await api.get<List<Loose>>("/validation-scripts")).items ?? [],
  });
  const providers = useQuery({
    queryKey: ["snapshot-providers"],
    queryFn: async () => (await api.get<List<Loose>>("/snapshot-providers")).items ?? [],
    retry: false, // viewers/operators may get 403 here; that's fine
  });

  const [name, setName] = useState("");
  const [groupId, setGroupId] = useState("");
  const [stages, setStages] = useState<string[]>(["install", "reboot"]);
  const [securityOnly, setSecurityOnly] = useState(false);
  const [onlyIfRebootRequired, setOnlyIfRebootRequired] = useState(true);
  const [revertOnFailure, setRevertOnFailure] = useState(false);
  const [maxParallel, setMaxParallel] = useState(2);
  const [scriptId, setScriptId] = useState("");
  const [providerId, setProviderId] = useState("");
  const [rebootAt, setRebootAt] = useState("");

  const create = useMutation({
    mutationFn: () =>
      api.post<Loose>("/deployments", {
        name,
        group_id: Number(groupId),
        // Keep canonical order regardless of click order.
        stages: STAGES.filter((s) => stages.includes(s)),
        security_only: securityOnly,
        reboot_only_if_required: onlyIfRebootRequired,
        revert_on_failure: revertOnFailure,
        max_parallel: maxParallel,
        validation_script_id: scriptId ? Number(scriptId) : null,
        snapshot_provider_id: providerId ? Number(providerId) : null,
        reboot_not_before: rebootAt ? new Date(rebootAt).toISOString() : null,
      }),
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ["deployments"] });
      navigate(`/deployments/${d.id}`);
    },
  });

  const has = (s: string) => stages.includes(s);
  return (
    <Modal title="New deployment" onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required placeholder="December patching – web" />
        </label>
        <label>
          Group
          <select value={groupId} onChange={(e) => setGroupId(e.target.value)} required>
            <option value="">Choose…</option>
            {(groups.data ?? []).map((g) => (
              <option key={g.id} value={g.id}>
                {g.name} ({(g.server_ids ?? []).length} servers)
              </option>
            ))}
          </select>
        </label>
        <fieldset>
          <legend>Stages</legend>
          <div className="row">
            {STAGES.map((s) => (
              <label key={s} className="check">
                <input
                  type="checkbox"
                  checked={has(s)}
                  onChange={(e) => setStages((p) => (e.target.checked ? [...p, s] : p.filter((x) => x !== s)))}
                />
                {s}
              </label>
            ))}
          </div>
          <span className="hint">Reboots follow the reboot dependency order between servers.</span>
        </fieldset>
        {has("snapshot") && (
          <label>
            Snapshot provider
            <select value={providerId} onChange={(e) => setProviderId(e.target.value)} required>
              <option value="">Choose…</option>
              {(providers.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {String(p.name)} ({String(p.kind)})
                </option>
              ))}
            </select>
          </label>
        )}
        {has("install") && (
          <label className="check">
            <input type="checkbox" checked={securityOnly} onChange={(e) => setSecurityOnly(e.target.checked)} />
            Security updates only
          </label>
        )}
        {has("reboot") && (
          <>
            <label className="check">
              <input type="checkbox" checked={onlyIfRebootRequired} onChange={(e) => setOnlyIfRebootRequired(e.target.checked)} />
              Reboot only servers that report "reboot required"
            </label>
            <label>
              Don't reboot before (optional)
              <input type="datetime-local" value={rebootAt} onChange={(e) => setRebootAt(e.target.value)} />
              <span className="hint">Install now, reboot in the maintenance window.</span>
            </label>
          </>
        )}
        {has("validate") && (
          <label>
            Validation script
            <select value={scriptId} onChange={(e) => setScriptId(e.target.value)} required>
              <option value="">Choose…</option>
              {(scripts.data ?? []).map((s) => (
                <option key={s.id} value={s.id}>
                  {String(s.name)}
                </option>
              ))}
            </select>
          </label>
        )}
        {has("snapshot") && (
          <label className="check">
            <input type="checkbox" checked={revertOnFailure} onChange={(e) => setRevertOnFailure(e.target.checked)} />
            Revert to snapshot if a stage fails
          </label>
        )}
        <label>
          Max servers in parallel
          <input type="number" min={1} value={maxParallel} onChange={(e) => setMaxParallel(Number(e.target.value))} />
        </label>
        <ErrorBox error={create.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={create.isPending || stages.length === 0}>
            Create (not started)
          </button>
        </div>
      </form>
    </Modal>
  );
}
