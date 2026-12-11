// Server detail -> Snapshots tab: the server's snapshot target, what
// OS-level protection it has, and its snapshots (take / revert / delete).
//
// Endpoints (internal/snapshot/http.go, internal/snapshot/ossnap/api.go):
//   GET/PUT/DELETE /servers/{id}/snapshot-target   admin
//   POST /servers/{id}/snapshot-target/locate      admin
//   GET  /servers/{id}/os-snapshot/capabilities    operator on server
//   GET/POST /servers/{id}/snapshots               viewer / operator on server
//   POST /snapshots/{id}/revert                    operator on server
//   DELETE /snapshots/{id}                         admin

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api } from "../api/client";
import type { List, OSCapabilities, Server, SnapshotProvider, SnapshotRecord, SnapshotTarget, VMRef } from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ConfirmButton, ErrorBox, JobStatusBadge, QueryState } from "../components/ui";
import { kindLabel, useSnapshotProviders } from "./SnapshotProviders";
import { ServerPolicyCard } from "./SnapshotPolicy";
import { useGroups } from "../api/queries";
import { ALL_TARGET_FIELDS, KIND_SCHEMAS, type TargetKey } from "./snapshotKinds";

const BUSY = new Set(["creating", "reverting", "deleting"]);

export default function ServerSnapshotsTab({ server }: { server: Server }) {
  const { can, canOn } = useAuth();
  const isAdmin = can("admin");
  const isOperator = canOn("operator", server.group_ids);
  const providers = useSnapshotProviders(isAdmin);
  const groups = useGroups();
  const groupNames = new Map((groups.data ?? []).map((g) => [g.id, g.name]));

  return (
    <div className="stack">
      {isAdmin && <ServerPolicyCard serverId={server.id} groupNames={groupNames} />}
      {isAdmin ? (
        <TargetCard server={server} providers={providers.data?.items ?? []} />
      ) : (
        <div className="card muted">Only admins can view or change this server's snapshot target.</div>
      )}
      {isOperator && <CapabilitiesCard serverId={server.id} />}
      <SnapshotsList server={server} isOperator={isOperator} isAdmin={isAdmin} providers={providers.data?.items ?? []} />
    </div>
  );
}

// ---- target ----

function TargetCard({ server, providers }: { server: Server; providers: SnapshotProvider[] }) {
  const qc = useQueryClient();
  const key = ["snapshot-target", server.id];
  const target = useQuery({
    queryKey: key,
    // 404 = no target configured.
    queryFn: async () => {
      try {
        return await api.get<SnapshotTarget>(`/servers/${server.id}/snapshot-target`);
      } catch (e) {
        if (e instanceof ApiError && e.status === 404) return null;
        throw e;
      }
    },
  });
  const [editing, setEditing] = useState(false);
  const [located, setLocated] = useState<VMRef | null>(null);
  const locate = useMutation({
    mutationFn: () => api.post<VMRef>(`/servers/${server.id}/snapshot-target/locate`),
    onMutate: () => setLocated(null),
    onSuccess: setLocated,
  });
  const remove = useMutation({
    mutationFn: () => api.del(`/servers/${server.id}/snapshot-target`),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
  });

  const t = target.data;
  const prov = t ? providers.find((p) => p.id === t.provider_id) : undefined;
  const osProvider = providers.find((p) => p.kind === "os");
  const fields = prov && KIND_SCHEMAS[prov.kind] ? KIND_SCHEMAS[prov.kind].target : ALL_TARGET_FIELDS;

  return (
    <div className="card">
      <h3>Snapshot target</h3>
      <QueryState query={target}>
        {editing ? (
          <TargetForm
            server={server}
            initial={t ?? null}
            providers={providers}
            onDone={() => {
              setEditing(false);
              setLocated(null);
            }}
          />
        ) : (
          <>
            {t ? (
              <dl className="props">
                <dt>Provider</dt>
                <dd>
                  {prov ? `${prov.name} (${kindLabel(prov.kind)})` : `#${t.provider_id}`}
                </dd>
                {fields
                  .filter((f) => t[f.key])
                  .map((f) => (
                    <FragmentRow key={f.key} label={f.label} value={t[f.key]} />
                  ))}
                {fields.every((f) => !t[f.key]) && prov?.kind !== "os" && (
                  <FragmentRow label="Match" value={`by address ${server.address} / name ${server.name}`} />
                )}
              </dl>
            ) : (
              <p className="muted">
                No hypervisor/cloud target.{" "}
                {osProvider
                  ? `Snapshots use the OS-level provider "${osProvider.name}".`
                  : "No OS-level provider is configured either, so this server cannot be snapshotted."}
              </p>
            )}
            <div className="row">
              <button className="btn btn-small" onClick={() => setEditing(true)}>
                {t ? "Edit target" : "Set target"}
              </button>
              {(t || osProvider) && (
                <button className="btn btn-small" disabled={locate.isPending} onClick={() => locate.mutate()}>
                  {locate.isPending ? "Locating…" : "Locate"}
                </button>
              )}
              {t && (
                <ConfirmButton
                  className="btn btn-small btn-danger-outline"
                  label="Remove target"
                  title="Remove snapshot target?"
                  message={
                    osProvider
                      ? `The server will fall back to the OS-level provider "${osProvider.name}".`
                      : "The server will have no way to be snapshotted."
                  }
                  confirmLabel="Remove"
                  danger
                  onConfirm={() => remove.mutateAsync()}
                />
              )}
            </div>
            {located && (
              <div className="alert alert-ok" style={{ marginTop: 8 }}>
                Found {located.kind} VM <b>{located.name || located.id}</b> <span className="mono small">({located.id})</span>
                {located.region ? ` in ${located.region}` : ""}.
              </div>
            )}
            <ErrorBox error={locate.error} />
            <ErrorBox error={remove.error} />
          </>
        )}
      </QueryState>
    </div>
  );
}

function FragmentRow({ label, value }: { label: string; value: string }) {
  return (
    <>
      <dt>{label}</dt>
      <dd className="mono small">{value}</dd>
    </>
  );
}

function TargetForm({
  server,
  initial,
  providers,
  onDone,
}: {
  server: Server;
  initial: SnapshotTarget | null;
  providers: SnapshotProvider[];
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const [providerId, setProviderId] = useState<number | "">(initial?.provider_id ?? "");
  const [vals, setVals] = useState<Record<TargetKey, string>>({
    vm_id: initial?.vm_id ?? "",
    vm_name: initial?.vm_name ?? "",
    instance_uuid: initial?.instance_uuid ?? "",
    region: initial?.region ?? "",
    resource_group: initial?.resource_group ?? "",
  });
  const prov = providers.find((p) => p.id === providerId);
  const schema = prov ? KIND_SCHEMAS[prov.kind] : undefined;
  const fields = schema ? schema.target : ALL_TARGET_FIELDS;
  const save = useMutation({
    mutationFn: () => {
      // Only send the fields this kind uses; clear the rest.
      const body: Record<string, unknown> = { provider_id: providerId };
      for (const f of ALL_TARGET_FIELDS) body[f.key] = fields.some((x) => x.key === f.key) ? vals[f.key].trim() : "";
      return api.put<SnapshotTarget>(`/servers/${server.id}/snapshot-target`, body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["snapshot-target", server.id] });
      onDone();
    },
  });

  return (
    <form
      className="form"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <label>
        Provider
        <select value={providerId} onChange={(e) => setProviderId(e.target.value ? Number(e.target.value) : "")} required>
          <option value="">Choose…</option>
          {providers.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} ({kindLabel(p.kind)})
            </option>
          ))}
        </select>
        {providers.length === 0 && <span className="hint">Create a snapshot provider first.</span>}
      </label>
      {fields.map((f) => (
        <label key={f.key}>
          {f.label}
          <input
            value={vals[f.key]}
            placeholder={"placeholder" in f ? (f.placeholder as string | undefined) : undefined}
            onChange={(e) => setVals((v) => ({ ...v, [f.key]: e.target.value }))}
          />
        </label>
      ))}
      {schema?.targetHint && <span className="hint">{schema.targetHint}</span>}
      <ErrorBox error={save.error} />
      <div className="row-right">
        <button type="button" className="btn" onClick={onDone}>
          Cancel
        </button>
        <button className="btn btn-primary" disabled={save.isPending || providerId === ""}>
          Save target
        </button>
      </div>
    </form>
  );
}

// ---- OS-level capabilities ----

function CapabilitiesCard({ serverId }: { serverId: number }) {
  // Probing runs read-only commands on the server, so it runs on request.
  const caps = useQuery({
    queryKey: ["os-snapshot-capabilities", serverId],
    queryFn: () => api.get<OSCapabilities>(`/servers/${serverId}/os-snapshot/capabilities`),
    enabled: false,
    retry: false,
  });
  const c = caps.data;
  return (
    <div className="card">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h3>OS-level snapshot capabilities</h3>
        <button className="btn btn-small" disabled={caps.isFetching} onClick={() => caps.refetch()}>
          {caps.isFetching ? "Probing…" : c ? "Probe again" : "Probe server"}
        </button>
      </div>
      {!c && !caps.error && (
        <p className="muted small">
          Checks (without changing anything) which OS snapshot/rollback method this server supports: snapper, LVM, ZFS,
          dnf history, package versions, System Restore or KB uninstall.
        </p>
      )}
      <ErrorBox error={caps.error} />
      {c && (
        <>
          {c.has_target && (
            <div className="alert alert-info">This server has a hypervisor/cloud target, which deployments use instead.</div>
          )}
          {!c.provider_configured && (
            <div className="alert alert-warn">
              No OS-level provider is configured: this is what you would get (default settings), but no OS snapshot will
              be taken until an admin creates one.
            </div>
          )}
          {c.best ? (
            <dl className="props props-grid">
              <dt>Method</dt>
              <dd className="mono">{c.best.method}</dd>
              <dt>OS family</dt>
              <dd>{c.os_family || "—"}</dd>
              <dt>Full rollback</dt>
              <dd>
                {c.best.full_rollback ? (
                  <Badge tone="ok">yes — whole system volume</Badge>
                ) : (
                  <Badge tone="warn">no — package versions only</Badge>
                )}
              </dd>
              <dt>Revert reboots</dt>
              <dd>{c.best.requires_reboot ? <Badge tone="warn">yes</Badge> : "no"}</dd>
              {c.best.detail && (
                <>
                  <dt>Detail</dt>
                  <dd>{c.best.detail}</dd>
                </>
              )}
            </dl>
          ) : (
            <div className="alert alert-error">No OS-level method is available: this server cannot be protected this way.</div>
          )}
          {(c.methods ?? []).length > 1 && (
            <>
              <div className="small muted">Other usable methods:</div>
              <ul className="small">
                {(c.methods ?? []).slice(1).map((m) => (
                  <li key={m.method}>
                    <span className="mono">{m.method}</span> — {m.full_rollback ? "full rollback" : "package-level"}
                    {m.requires_reboot ? ", reboots" : ""}
                    {m.detail ? `: ${m.detail}` : ""}
                  </li>
                ))}
              </ul>
            </>
          )}
          {(c.notes ?? []).length > 0 && (
            <>
              <div className="small muted">Notes:</div>
              <ul className="small">
                {(c.notes ?? []).map((n, i) => (
                  <li key={i}>{n}</li>
                ))}
              </ul>
            </>
          )}
        </>
      )}
    </div>
  );
}

// ---- snapshots ----

function SnapshotsList({
  server,
  isOperator,
  isAdmin,
  providers,
}: {
  server: Server;
  isOperator: boolean;
  isAdmin: boolean;
  providers: SnapshotProvider[];
}) {
  const qc = useQueryClient();
  const key = ["snapshots", server.id];
  const [label, setLabel] = useState("");
  const [showDeleted, setShowDeleted] = useState(false);
  const list = useQuery({
    queryKey: key,
    queryFn: async () => (await api.get<List<SnapshotRecord>>(`/servers/${server.id}/snapshots`)).items ?? [],
    refetchInterval: (q) => ((q.state.data ?? []).some((s) => BUSY.has(s.status)) ? 3000 : false),
  });
  const refresh = () => qc.invalidateQueries({ queryKey: key });
  const take = useMutation({
    mutationFn: () => api.post<SnapshotRecord>(`/servers/${server.id}/snapshots`, { label: label.trim() || "manual" }),
    onSuccess: () => {
      setLabel("");
      refresh();
    },
  });
  const providerOf = (id: number) => providers.find((p) => p.id === id);
  const rows = (list.data ?? []).filter((s) => showDeleted || s.status !== "deleted");

  return (
    <div className="card">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h3>Snapshots</h3>
        {isOperator && (
          <form
            className="row"
            onSubmit={(e) => {
              e.preventDefault();
              take.mutate();
            }}
          >
            <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Label (default: manual)" />
            <button className="btn btn-primary btn-small" disabled={take.isPending}>
              {take.isPending ? "Starting…" : "Take snapshot now"}
            </button>
          </form>
        )}
      </div>
      <ErrorBox error={take.error} />
      <label className="check small">
        <input type="checkbox" checked={showDeleted} onChange={(e) => setShowDeleted(e.target.checked)} />
        Show deleted
      </label>
      <QueryState query={list}>
        <table className="table">
          <thead>
            <tr>
              <th>#</th>
              <th>Label</th>
              <th>Status</th>
              <th>Provider</th>
              <th>Taken</th>
              <th>By</th>
              <th>Error</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={8} className="empty">
                  No snapshots.
                </td>
              </tr>
            )}
            {rows.map((s) => {
              const p = providerOf(s.provider_id);
              const method = s.ref?.extra?.method;
              return (
                <tr key={s.id}>
                  <td>{s.id}</td>
                  <td>{s.label}</td>
                  <td>
                    <JobStatusBadge status={s.status} />
                    {s.reverted_at && s.status !== "reverted" && <span className="muted small"> (reverted)</span>}
                  </td>
                  <td>
                    {p ? `${p.name}` : `#${s.provider_id}`}
                    {method && <span className="mono small"> · {method}</span>}
                  </td>
                  <td>
                    <Ago iso={s.created_at} />
                  </td>
                  <td>{s.requested_by}</td>
                  <td className="truncate small" title={s.error}>
                    {s.error}
                  </td>
                  <td className="row-actions">
                    {isOperator && (s.status === "ready" || s.status === "reverted") && (
                      <ConfirmButton
                        className="btn btn-small btn-warn"
                        label="Revert…"
                        title={`Revert ${server.name} to snapshot #${s.id}?`}
                        message={
                          <>
                            <p>
                              <b>{server.name}</b> will be <b>rolled back</b> to the state of snapshot "{s.label}" taken{" "}
                              {new Date(s.created_at).toLocaleString()}. Every change made since then on the{" "}
                              {p?.kind === "os" ? "host's protected volume/packages" : "VM's disks"} — including data
                              written by applications — will be lost.
                            </p>
                            <p>
                              The {p?.kind === "os" ? "host" : "VM"} <b>may be powered off and rebooted</b>, so its
                              services will be unavailable during the revert.
                            </p>
                          </>
                        }
                        confirmLabel="Roll back now"
                        danger
                        onConfirm={async () => {
                          await api.post(`/snapshots/${s.id}/revert`);
                          refresh();
                        }}
                      />
                    )}
                    {isAdmin && !["deleted", "deleting", "creating", "reverting"].includes(s.status) && (
                      <ConfirmButton
                        className="btn btn-small btn-danger-outline"
                        label="Delete"
                        title={`Delete snapshot #${s.id}?`}
                        message="The snapshot is removed from the hypervisor/cloud/host. You can no longer revert to it."
                        confirmLabel="Delete snapshot"
                        danger
                        onConfirm={async () => {
                          await api.del(`/snapshots/${s.id}`);
                          refresh();
                        }}
                      />
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </QueryState>
    </div>
  );
}
