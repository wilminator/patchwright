// Deployment plans (saved recipes) and deployments (runs of a plan):
// snapshot -> install -> reboot (in dependency waves) -> validate ->
// (revert on failure). Matches internal/deploy/http.go:
//   /deployment-plans        GET viewer, POST/PATCH/DELETE admin
//   POST /deployments {plan_id}   operator on every target server

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { useGroups, useServers } from "../api/queries";
import type { BuiltinCheck, Deployment, DeploymentPlan, List, Loose, RebootMode, TimeWindow } from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ConfirmButton, ErrorBox, JobStatusBadge, Modal, PageHeader, QueryState } from "../components/ui";

export function usePlans() {
  return useQuery({
    queryKey: ["deployment-plans"],
    queryFn: async () => (await api.get<List<DeploymentPlan>>("/deployment-plans")).items ?? [],
  });
}

/** Effective snapshot_required: omitted/null means true (the safe default). */
export const snapshotRequired = (p: Pick<DeploymentPlan, "snapshot_required">) => p.snapshot_required !== false;

export default function DeploymentsPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const groups = useGroups();
  const plans = usePlans();
  const [editing, setEditing] = useState<DeploymentPlan | "new" | null>(null);
  const runs = useQuery({
    queryKey: ["deployments"],
    queryFn: async () => (await api.get<List<Deployment>>("/deployments")).items ?? [],
    refetchInterval: 5000,
  });
  const start = useMutation({
    mutationFn: (planId: number) => api.post<Deployment>("/deployments", { plan_id: planId }),
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ["deployments"] });
      navigate(`/deployments/${d.id}`);
    },
  });
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/deployment-plans/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["deployment-plans"] }),
  });
  const groupName = (id: number) => groups.data?.find((g) => g.id === id)?.name ?? `#${id}`;
  const targets = (p: DeploymentPlan) =>
    [
      ...(p.target_group_ids ?? []).map((g) => `group ${groupName(g)}`),
      (p.target_server_ids ?? []).length ? `${(p.target_server_ids ?? []).length} server(s)` : "",
    ]
      .filter(Boolean)
      .join(", ");

  return (
    <>
      <PageHeader title="Deployments">
        {can("admin") && (
          <button className="btn btn-primary" onClick={() => setEditing("new")}>
            New plan
          </button>
        )}
      </PageHeader>
      <h2>Plans</h2>
      <ErrorBox error={start.error} />
      <ErrorBox error={del.error} />
      <QueryState query={plans}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Targets</th>
              <th>Snapshot</th>
              <th>Reboot</th>
              <th>Validation</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(plans.data ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No plans yet.
                </td>
              </tr>
            )}
            {(plans.data ?? []).map((p) => (
              <tr key={p.id}>
                <td>
                  {p.name}
                  {p.description && <div className="muted small">{p.description}</div>}
                </td>
                <td className="small">{targets(p)}</td>
                <td>
                  {p.snapshot ? (
                    <>
                      <Badge tone="info">yes</Badge>{" "}
                      {snapshotRequired(p) ? <Badge tone="ok">required</Badge> : <Badge tone="warn">best effort</Badge>}
                      {p.revert_on_failure && <Badge tone="warn">auto-revert</Badge>}
                    </>
                  ) : (
                    <span className="muted">no</span>
                  )}
                </td>
                <td>
                  {p.reboot}
                  {p.reboot_window && <span className="muted small"> (window)</span>}
                </td>
                <td className="small">
                  {(p.validations ?? []).length + (p.checks ?? []).length || <span className="muted">none</span>}
                </td>
                <td className="row-actions">
                  {can("operator") && (
                    <ConfirmButton
                      className="btn btn-small btn-primary"
                      label="Start"
                      title={`Start "${p.name}"?`}
                      message={`Patches ${targets(p) || "the plan's targets"} now${p.reboot !== "never" ? " and reboots them as configured" : ""}.`}
                      confirmLabel="Start deployment"
                      onConfirm={() => start.mutateAsync(p.id)}
                    />
                  )}
                  {can("admin") && (
                    <button className="btn btn-small" onClick={() => setEditing(p)}>
                      Edit
                    </button>
                  )}
                  {can("admin") && (
                    <ConfirmButton
                      className="btn btn-small btn-danger-outline"
                      label="Delete"
                      title={`Delete plan "${p.name}"?`}
                      message="Past deployments keep their own copy of the plan."
                      confirmLabel="Delete"
                      danger
                      onConfirm={() => del.mutateAsync(p.id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>

      <h2>Runs</h2>
      <QueryState query={runs}>
        <table className="table">
          <thead>
            <tr>
              <th>#</th>
              <th>Plan</th>
              <th>Status</th>
              <th>Started by</th>
              <th>Created</th>
              <th>Finished</th>
            </tr>
          </thead>
          <tbody>
            {(runs.data ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No deployments yet.
                </td>
              </tr>
            )}
            {(runs.data ?? []).map((d) => (
              <tr key={d.id}>
                <td>
                  <Link to={`/deployments/${d.id}`}>#{d.id}</Link>
                </td>
                <td>{d.plan?.name}</td>
                <td>
                  <JobStatusBadge status={d.status} />
                </td>
                <td>{d.started_by || (d.schedule_id ? `schedule #${d.schedule_id}` : "")}</td>
                <td>
                  <Ago iso={d.created_at} />
                </td>
                <td>
                  <Ago iso={d.finished_at} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {editing && <PlanDialog plan={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </>
  );
}

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const CHECK_KINDS: { kind: BuiltinCheck["kind"]; label: string; arg?: string }[] = [
  { kind: "host_reachable", label: "Host reachable" },
  { kind: "service_running", label: "Service running", arg: "service name" },
  { kind: "tcp_port", label: "TCP port open", arg: "port" },
  { kind: "http_200", label: "HTTP 200", arg: "URL ({host} = server address)" },
];

function PlanDialog({ plan, onClose }: { plan: DeploymentPlan | null; onClose: () => void }) {
  const qc = useQueryClient();
  const groups = useGroups();
  const servers = useServers();
  const scripts = useQuery({
    queryKey: ["validation-scripts"],
    queryFn: async () => (await api.get<List<Loose>>("/validation-scripts")).items ?? [],
  });

  const [name, setName] = useState(plan?.name ?? "");
  const [description, setDescription] = useState(plan?.description ?? "");
  const [groupIds, setGroupIds] = useState<number[]>(plan?.target_group_ids ?? []);
  const [serverIds, setServerIds] = useState<number[]>(plan?.target_server_ids ?? []);
  const [snapshot, setSnapshot] = useState(plan?.snapshot ?? false);
  const [snapReq, setSnapReq] = useState(plan ? snapshotRequired(plan) : true);
  const [revert, setRevert] = useState(plan?.revert_on_failure ?? false);
  const [securityOnly, setSecurityOnly] = useState(plan?.install?.security_only ?? false);
  const [packages, setPackages] = useState((plan?.install?.packages ?? []).join(", "));
  const [reboot, setReboot] = useState<RebootMode>(plan?.reboot ?? "if_required");
  const [rwin, setRwin] = useState<TimeWindow | null>(plan?.reboot_window ?? null);
  const [validations, setValidations] = useState(plan?.validations ?? []);
  const [captures, setCaptures] = useState(plan?.captures ?? []);
  const [checks, setChecks] = useState<BuiltinCheck[]>(plan?.checks ?? []);
  const [maxParallel, setMaxParallel] = useState(plan?.max_parallel ?? 2);
  const [maxFailures, setMaxFailures] = useState(plan?.max_failures ?? 0);
  const [hcTimeout, setHcTimeout] = useState(plan?.health_check_timeout_sec ?? 0);

  const save = useMutation({
    mutationFn: () => {
      const body = {
        name,
        description,
        target_group_ids: groupIds,
        target_server_ids: serverIds,
        snapshot,
        snapshot_required: snapReq,
        revert_on_failure: snapshot && revert,
        install: {
          security_only: securityOnly,
          packages: packages
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean),
        },
        reboot,
        reboot_window: rwin,
        captures,
        validations,
        checks,
        max_parallel: maxParallel,
        max_failures: maxFailures,
        health_check_timeout_sec: hcTimeout,
      };
      return plan ? api.patch(`/deployment-plans/${plan.id}`, body) : api.post("/deployment-plans", body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["deployment-plans"] });
      onClose();
    },
  });

  const toggle = (list: number[], id: number, on: boolean) => (on ? [...list, id] : list.filter((x) => x !== id));

  return (
    <Modal title={plan ? `Edit plan "${plan.name}"` : "New deployment plan"} onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required placeholder="Monthly patching – web" />
        </label>
        <label>
          Description
          <input value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <fieldset>
          <legend>Targets</legend>
          <div className="row">
            {(groups.data ?? []).map((g) => (
              <label key={g.id} className="check">
                <input type="checkbox" checked={groupIds.includes(g.id)} onChange={(e) => setGroupIds((l) => toggle(l, g.id, e.target.checked))} />
                {g.name} ({(g.server_ids ?? []).length})
              </label>
            ))}
          </div>
          <label>
            Individual servers
            <select
              multiple
              size={Math.min(6, Math.max(3, (servers.data ?? []).length))}
              value={serverIds.map(String)}
              onChange={(e) => setServerIds(Array.from(e.target.selectedOptions, (o) => Number(o.value)))}
            >
              {(servers.data ?? []).map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
            <span className="hint">Ctrl/Cmd-click to pick several. Groups and servers are combined.</span>
          </label>
        </fieldset>

        <fieldset>
          <legend>Snapshot</legend>
          <label className="check">
            <input type="checkbox" checked={snapshot} onChange={(e) => setSnapshot(e.target.checked)} />
            Snapshot each server before installing (per-server policy: Snapshots tab, group defaults: Groups page)
          </label>
          {snapshot && (
            <>
              <label className="check">
                <input type="checkbox" checked={snapReq} onChange={(e) => setSnapReq(e.target.checked)} />
                Snapshot required
              </label>
              <span className="hint">
                {snapReq ? (
                  <>
                    <b>On (recommended):</b> if no snapshot can be taken for a server (no hypervisor/cloud target and no
                    usable OS-level method), that server is <b>skipped (marked failed before anything is installed) instead of being patched unprotected</b>.
                    Servers whose snapshot policy is <b>No snapshot</b> are the exception: they are patched without one.
                  </>
                ) : (
                  <>
                    <b>Off:</b> servers that cannot be snapshotted are patched <b>without</b> a snapshot; the deployment
                    shows why next to each such server.
                  </>
                )}{" "}
                Other snapshot errors (an unreachable vCenter, a failed LVM snapshot) always stop that server.
              </span>
              <label className="check">
                <input type="checkbox" checked={revert} onChange={(e) => setRevert(e.target.checked)} />
                Revert to the snapshot if installing or validation fails
              </label>
            </>
          )}
        </fieldset>

        <fieldset>
          <legend>Install</legend>
          <label className="check">
            <input type="checkbox" checked={securityOnly} onChange={(e) => setSecurityOnly(e.target.checked)} />
            Security updates only
          </label>
          <label>
            Only these packages (optional)
            <input value={packages} onChange={(e) => setPackages(e.target.value)} placeholder="openssl, curl" />
            <span className="hint">Comma-separated. Empty = everything available.</span>
          </label>
        </fieldset>

        <fieldset>
          <legend>Reboot</legend>
          <select value={reboot} onChange={(e) => setReboot(e.target.value as RebootMode)}>
            <option value="if_required">Only servers that report "reboot required"</option>
            <option value="always">Always</option>
            <option value="never">Never (install only)</option>
          </select>
          {reboot !== "never" && (
            <>
              <label className="check">
                <input
                  type="checkbox"
                  checked={rwin !== null}
                  onChange={(e) => setRwin(e.target.checked ? { weekdays: [], start: "22:00", end: "04:00", tz: "" } : null)}
                />
                Hold reboots until a maintenance window
              </label>
              {rwin && (
                <div className="row">
                  {WEEKDAYS.map((d, i) => (
                    <label key={d} className="check">
                      <input
                        type="checkbox"
                        checked={(rwin.weekdays ?? []).includes(i)}
                        onChange={(e) => setRwin({ ...rwin, weekdays: toggle(rwin.weekdays ?? [], i, e.target.checked) })}
                      />
                      {d}
                    </label>
                  ))}
                  <input type="time" value={rwin.start} onChange={(e) => setRwin({ ...rwin, start: e.target.value })} />
                  –
                  <input type="time" value={rwin.end} onChange={(e) => setRwin({ ...rwin, end: e.target.value })} />
                  <input value={rwin.tz} placeholder="Time zone (UTC)" onChange={(e) => setRwin({ ...rwin, tz: e.target.value })} />
                </div>
              )}
            </>
          )}
        </fieldset>

        <fieldset>
          <legend>Validation</legend>
          <div className="row">
            {(scripts.data ?? []).filter((s) => s.role === "validation" || s.role === "").map((s) => (
              <label key={s.id} className="check">
                <input
                  type="checkbox"
                  checked={validations.some((v) => v.script_id === s.id)}
                  onChange={(e) =>
                    setValidations((l) => (e.target.checked ? [...l, { script_id: s.id, version: 0 }] : l.filter((v) => v.script_id !== s.id)))
                  }
                />
                {String(s.name)}
              </label>
            ))}
            {(scripts.data ?? []).length === 0 && <span className="muted small">No validation scripts.</span>}
          </div>
          <div className="muted small">Capture scripts record services and ports on each server before the install, for a validation script to compare with after the reboot (servers that will not reboot are skipped).</div>
          <div className="row">
            {(scripts.data ?? []).filter((s) => s.role === "capture").map((s) => (
              <label key={s.id} className="check">
                <input
                  type="checkbox"
                  checked={captures.some((v) => v.script_id === s.id)}
                  onChange={(e) =>
                    setCaptures((l) => (e.target.checked ? [...l, { script_id: s.id, version: 0 }] : l.filter((v) => v.script_id !== s.id)))
                  }
                />
                capture: {String(s.name).replace(/^Built-in: /, "")}
              </label>
            ))}
          </div>
          {checks.map((c, i) => {
            const meta = CHECK_KINDS.find((k) => k.kind === c.kind);
            return (
              <div key={i} className="row">
                <select
                  value={c.kind}
                  onChange={(e) => setChecks((l) => l.map((x, j) => (j === i ? { kind: e.target.value as BuiltinCheck["kind"] } : x)))}
                >
                  {CHECK_KINDS.map((k) => (
                    <option key={k.kind} value={k.kind}>
                      {k.label}
                    </option>
                  ))}
                </select>
                {meta?.arg && (
                  <input
                    value={c.arg ?? ""}
                    placeholder={meta.arg}
                    onChange={(e) => setChecks((l) => l.map((x, j) => (j === i ? { ...x, arg: e.target.value } : x)))}
                  />
                )}
                <button type="button" className="btn btn-small" onClick={() => setChecks((l) => l.filter((_, j) => j !== i))}>
                  ×
                </button>
              </div>
            );
          })}
          <div>
            <button type="button" className="btn btn-small" onClick={() => setChecks((l) => [...l, { kind: "host_reachable" }])}>
              Add built-in check
            </button>
          </div>
        </fieldset>

        <div className="row">
          <label>
            Max servers in parallel (0 = unlimited)
            <input type="number" min={0} value={maxParallel} onChange={(e) => setMaxParallel(Number(e.target.value))} />
          </label>
          <label>
            Stop after N failures (0 = never)
            <input type="number" min={0} value={maxFailures} onChange={(e) => setMaxFailures(Number(e.target.value))} />
          </label>
          <label>
            Post-reboot health timeout (s, 0 = 600)
            <input type="number" min={0} value={hcTimeout} onChange={(e) => setHcTimeout(Number(e.target.value))} />
          </label>
        </div>
        <ErrorBox error={save.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={save.isPending}>
            Save plan
          </button>
        </div>
      </form>
    </Modal>
  );
}
