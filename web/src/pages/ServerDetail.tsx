// One server: summary, actions, and tabs for updates, packages, apps,
// jobs and reboot dependencies.

import { ServerSelect } from "../components/ServerPicker";
import BaselineTargetPanel from "../components/BaselineTargetPanel";
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, qs } from "../api/client";
import { useArtifacts, useGroups, useServers } from "../api/queries";
import type {
  AppDefinition,
  AppStatus,
  InstallParams,
  Job,
  List,
  Package,
  RebootDependency,
  Server,
  Update,
} from "../api/types";
import { useAuth } from "../auth";
import HostKeyPanel from "../components/HostKeyPanel";
import JobsTable from "../components/JobsTable";
import { ActiveJobBanner } from "../components/JobProgress";
import { DeployAgentDialog } from "./Agents";
import ServerCallbackTab from "./ServerCallback";
import ServerScriptSettingsTab from "./ServerScriptSettings";
import ServerSnapshotsTab from "./ServerSnapshots";
import ServerWinRMTab from "./ServerWinRM";
import ServerDirectUpdatesTab from "./ServerDirectUpdates";
import ServerRemoteAccessTab from "./ServerRemoteAccess";
import { ServerUpdateSourcePanel } from "./WindowsUpdateSource";
import {
  Ago,
  Badge,
  ConfirmButton,
  ErrorBox,
  PageHeader,
  QueryState,
  SearchBox,
  Tabs,
  TriCheckbox,
  fmtTime,
} from "../components/ui";

type Tab =
  | "updates"
  | "packages"
  | "apps"
  | "discovered"
  | "direct"
  | "jobs"
  | "reboot"
  | "snapshots"
  | "baselines"
  | "callback"
  | "settings"
  | "winrm"
  | "access";

export default function ServerDetailPage() {
  const id = Number(useParams().id);
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { can, canOn } = useAuth();
  const [tab, setTab] = useState<Tab>("updates");
  const [deployingAgent, setDeployingAgent] = useState(false);

  const server = useQuery({
    queryKey: ["servers", id],
    queryFn: () => api.get<Server>(`/servers/${id}`),
  });
  const s = server.data;
  const groupNames = new Map(
    (useGroups().data ?? []).map((g) => [g.id, g.name]),
  );
  const isOperator = canOn("operator", s?.group_ids);

  // Every server action returns a Job; we jump to its live output.
  const startJob = useMutation({
    mutationFn: ({ path, body }: { path: string; body?: unknown }) =>
      api.post<Job>(path, body),
    onSuccess: (job) => {
      qc.invalidateQueries({ queryKey: ["jobs"] });
      navigate(`/jobs/${job.id}`);
    },
  });

  const del = useMutation({
    mutationFn: () => api.del(`/servers/${id}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["servers"] });
      navigate("/servers");
    },
  });

  return (
    <QueryState query={server}>
      {s && (
        <>
          <PageHeader
            title={
              <>
                {s.name}{" "}
                {s.reboot_required && (
                  <Badge tone="warn">reboot required</Badge>
                )}
              </>
            }
          >
            {isOperator && (
              <button
                className="btn"
                disabled={startJob.isPending}
                onClick={() => startJob.mutate({ path: `/servers/${id}/scan` })}
              >
                Scan now
              </button>
            )}
            {isOperator && (
              // Reboot is deliberately separate from install (update/reboot
              // decoupling) and always asks for confirmation.
              <ConfirmButton
                className="btn btn-warn"
                label="Reboot…"
                title={`Reboot ${s.name}?`}
                message={
                  <>
                    <p>
                      This queues a reboot of <b>{s.name}</b> ({s.address})
                      immediately. Services on the server will be unavailable
                      until it comes back.
                    </p>
                    {(s.reboot_reasons ?? []).length > 0 && (
                      <p className="muted">
                        Reasons reported: {(s.reboot_reasons ?? []).join(", ")}
                      </p>
                    )}
                  </>
                }
                confirmLabel="Reboot now"
                danger
                onConfirm={() =>
                  startJob.mutateAsync({ path: `/servers/${id}/reboot` })
                }
              />
            )}
            {isOperator &&
              (s.transports ?? []).some(
                (t) => t === "ssh" || t === "winrm" || t === "rpc",
              ) && (
                <button className="btn" onClick={() => setDeployingAgent(true)}>
                  {(s.transports ?? []).includes("agent")
                    ? "Redeploy agent"
                    : "Deploy agent"}
                </button>
              )}
            {can("admin") && (
              <Link className="btn" to={`/servers/${id}/edit`}>
                Edit
              </Link>
            )}
            {can("admin") && (
              <ConfirmButton
                className="btn btn-danger-outline"
                label="Delete"
                title={`Delete ${s.name}?`}
                message="The server, its inventory and its job history will be removed from Patchwright. Nothing on the server itself changes."
                confirmLabel="Delete server"
                danger
                onConfirm={() => del.mutateAsync()}
              />
            )}
          </PageHeader>
          <ErrorBox error={startJob.error} />
          <ActiveJobBanner serverId={id} />
          {deployingAgent && (
            <DeployAgentDialog
              server={s}
              onClose={() => setDeployingAgent(false)}
            />
          )}

          <dl className="props props-grid">
            <dt>Address</dt>
            <dd className="mono">
              {s.address}
              {s.port ? `:${s.port}` : ""}
            </dd>
            <dt>OS</dt>
            <dd>
              {[s.os_name, s.os_version].filter(Boolean).join(" ") ||
                s.os_family ||
                "unknown (not scanned)"}
              {s.support_notice && (
                <div className="small">
                  <Badge tone="warn">unsupported</Badge> {s.support_notice}
                </div>
              )}
            </dd>
            <dt>Driver</dt>
            <dd>{s.driver || "—"}</dd>
            <dt>Transports</dt>
            <dd>{(s.transports ?? []).join(" → ")}</dd>
            {s.credential_group_id && (
              <>
                <dt>Credential</dt>
                <dd>
                  inherited from group{" "}
                  <Link to="/groups">
                    {groupNames.get(s.credential_group_id) ??
                      s.credential_group_id}
                  </Link>
                </dd>
              </>
            )}
            <dt>Last scan</dt>
            <dd>
              {fmtTime(s.last_scan_at)}{" "}
              {s.last_scan_status === "error" && (
                <Badge tone="danger">error</Badge>
              )}
            </dd>
            <dt>Updates</dt>
            <dd>
              {s.pending_updates} pending, {s.security_updates} security
            </dd>
            {s.host_key_fingerprint && (
              <>
                <dt>SSH host key</dt>
                <dd className="mono small">
                  {s.host_key_fingerprint}
                  {s.host_key_ip && (
                    <span className="muted"> (from {s.host_key_ip})</span>
                  )}
                </dd>
              </>
            )}
            {(s.tags ?? []).length > 0 && (
              <>
                <dt>Tags</dt>
                <dd>
                  {(s.tags ?? []).map((t) => (
                    <span key={t} className="tag">
                      {t}
                    </span>
                  ))}
                </dd>
              </>
            )}
          </dl>
          <HostKeyPanel server={s} canAdmin={canOn("admin", s.group_ids)} />
          {s.last_scan_status === "error" && s.last_scan_error && (
            <div className="alert alert-error">
              Last scan failed: {s.last_scan_error}
            </div>
          )}
          {/* Linux servers have no use for it; unscanned ones might be Windows. */}
          {s.os_family !== "linux" && (
            <ServerUpdateSourcePanel
              server={s}
              canEdit={canOn("admin", s.group_ids)}
            />
          )}

          <Tabs<Tab>
            active={tab}
            onChange={setTab}
            tabs={[
              { id: "updates", label: `Updates (${s.pending_updates})` },
              { id: "packages", label: "Packages" },
              { id: "apps", label: "Third-party apps" },
              { id: "discovered", label: "Discovered apps" },
              ...(s.os_family === "linux" || s.os_family === "windows"
                ? [{ id: "direct" as Tab, label: s.os_family === "windows" ? "Offline scan" : "Direct updates and CVEs" }]
                : []),
              { id: "jobs", label: "Jobs" },
              { id: "reboot", label: "Reboot dependencies" },
              { id: "snapshots", label: "Snapshots" },
              { id: "baselines", label: "Baselines and holds" },
              { id: "callback", label: "Reboot callback" },
              { id: "settings", label: "Script settings" },
              // WinRM is Windows only; before the first scan the OS is unknown.
              ...(s.os_family !== "linux" && isOperator
                ? [
                    { id: "access" as Tab, label: "Remote access" },
                    { id: "winrm" as Tab, label: "WinRM HTTPS" },
                  ]
                : []),
            ]}
          />
          <div className="tab-panel">
            {tab === "updates" && (
              <UpdatesTab
                server={s}
                canInstall={isOperator}
                busy={startJob.isPending}
                onInstall={(p) =>
                  startJob.mutate({ path: `/servers/${id}/install`, body: p })
                }
              />
            )}
            {tab === "packages" && <PackagesTab serverId={id} />}
            {tab === "apps" && (
              <AppsTab
                server={s}
                canAct={isOperator}
                onJob={(path, body) => startJob.mutate({ path, body })}
              />
            )}
            {tab === "discovered" && <DiscoveredTab server={s} />}
            {tab === "direct" && <ServerDirectUpdatesTab server={s} />}
            {tab === "jobs" && <JobsTable serverId={id} />}
            {tab === "reboot" && (
              <RebootDepsTab server={s} canEdit={can("admin")} />
            )}
            {tab === "snapshots" && <ServerSnapshotsTab server={s} />}
            {tab === "baselines" && <BaselineTargetPanel serverId={id} canEdit={canOn("admin", s.group_ids)} />}
            {tab === "callback" && <ServerCallbackTab server={s} />}
            {tab === "settings" && <ServerScriptSettingsTab server={s} />}
            {tab === "winrm" && <ServerWinRMTab server={s} />}
            {tab === "access" && <ServerRemoteAccessTab server={s} />}
          </div>
        </>
      )}
    </QueryState>
  );
}

function UpdatesTab({
  server,
  canInstall,
  busy,
  onInstall,
}: {
  server: Server;
  canInstall: boolean;
  busy: boolean;
  onInstall: (p: InstallParams) => void;
}) {
  const updates = useQuery({
    queryKey: ["servers", server.id, "updates"],
    queryFn: async () =>
      (await api.get<List<Update>>(`/servers/${server.id}/updates`)).items ??
      [],
  });
  const rows = updates.data ?? [];
  const [sel, setSel] = useState<Set<string>>(new Set());
  const chosen = rows.filter((u) => sel.has(u.name));

  return (
    <QueryState query={updates}>
      {server.release_notice && (
        <div className="toolbar">
          <span>
            <Badge tone="warn">release</Badge> {server.release_notice}
          </span>
          {canInstall && server.release_target && (
            <button
              className="btn"
              disabled={busy}
              onClick={() => {
                if (window.confirm(`Move this server to ${server.release_target} and install all of that release's updates?`))
                  onInstall({ new_release: true });
              }}
            >
              Move to {server.release_target}
            </button>
          )}
        </div>
      )}
      {canInstall && (
        <div className="toolbar">
          <button
            className="btn btn-primary"
            disabled={busy || chosen.length === 0}
            onClick={() => onInstall({ packages: chosen.map((u) => u.name) })}
          >
            Install selected ({chosen.length})
          </button>
          <button
            className="btn"
            disabled={busy || rows.length === 0}
            onClick={() => onInstall({})}
          >
            Install all
          </button>
          <button
            className="btn"
            disabled={busy || !rows.some((u) => u.security)}
            onClick={() => onInstall({ security_only: true })}
          >
            Security only
          </button>
          <button
            className="btn"
            disabled={busy || rows.length === 0}
            onClick={() => {
              if (window.confirm("Install all updates and reboot this server as often as needed until none are left?"))
                onInstall({ until_caught_up: true });
            }}
          >
            Install until caught up (reboots)
          </button>
          <span className="muted small">
            The other install buttons never reboot; use the Reboot button when ready.
          </span>
        </div>
      )}
      <table className="table">
        <thead>
          <tr>
            <th className="col-check">
              <TriCheckbox
                label="Select all updates"
                checked={rows.length > 0 && chosen.length === rows.length}
                indeterminate={chosen.length > 0 && chosen.length < rows.length}
                onChange={(v) =>
                  setSel(v ? new Set(rows.map((u) => u.name)) : new Set())
                }
              />
            </th>
            <th>Name</th>
            <th>Current</th>
            <th>New</th>
            <th>Severity</th>
            <th>Advisory / KB</th>
            <th>Reboot</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 && (
            <tr>
              <td colSpan={7} className="empty">
                No pending updates
                {server.last_scan_at ? "." : " (server not scanned yet)."}
              </td>
            </tr>
          )}
          {rows.map((u) => (
            <tr
              key={u.name + u.arch}
              className={sel.has(u.name) ? "selected" : ""}
            >
              <td className="col-check">
                <input
                  type="checkbox"
                  aria-label={`Select ${u.name}`}
                  checked={sel.has(u.name)}
                  onChange={() =>
                    setSel((p) => {
                      const n = new Set(p);
                      if (n.has(u.name)) n.delete(u.name);
                      else n.add(u.name);
                      return n;
                    })
                  }
                />
              </td>
              <td>
                {u.name}
                {u.title && u.title !== u.name && (
                  <div className="muted small">{u.title}</div>
                )}
              </td>
              <td className="mono small">{u.current_version || "—"}</td>
              <td className="mono small">{u.new_version}</td>
              <td>
                {u.security && <Badge tone="danger">security</Badge>}{" "}
                {u.severity}
              </td>
              <td className="mono small">
                {[u.advisory, u.kb].filter(Boolean).join(" ")}
              </td>
              <td>
                {u.reboot_likely ? <Badge tone="warn">likely</Badge> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </QueryState>
  );
}

function PackagesTab({ serverId }: { serverId: number }) {
  const [q, setQ] = useState("");
  const pkgs = useQuery({
    queryKey: ["servers", serverId, "packages", q],
    queryFn: async () =>
      (
        await api.get<List<Package>>(
          `/servers/${serverId}/packages${qs({ q })}`,
        )
      ).items ?? [],
  });
  const rows = pkgs.data ?? [];
  return (
    <>
      <div className="toolbar">
        <SearchBox value={q} onChange={setQ} placeholder="Search packages…" />
        <span className="muted small">{rows.length} packages</span>
      </div>
      <QueryState query={pkgs}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Version</th>
              <th>Arch</th>
              <th>Source</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((p) => (
              <tr key={`${p.name}/${p.arch}/${p.version}`}>
                <td>{p.name}</td>
                <td className="mono small">{p.version}</td>
                <td>{p.arch}</td>
                <td>{p.source}</td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={4} className="empty">
                  No packages.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </QueryState>
    </>
  );
}

function AppsTab({
  server,
  canAct,
  onJob,
}: {
  server: Server;
  canAct: boolean;
  onJob: (path: string, body?: unknown) => void;
}) {
  const apps = useQuery({
    queryKey: ["servers", server.id, "apps"],
    queryFn: async () =>
      (await api.get<List<AppStatus>>(`/servers/${server.id}/apps`)).items ??
      [],
  });
  const defs = useQuery({
    queryKey: ["apps"],
    queryFn: async () =>
      (await api.get<List<AppDefinition>>("/apps")).items ?? [],
  });
  const artifacts = useArtifacts(canAct);
  const defName = new Map((defs.data ?? []).map((d) => [d.id, d.name]));
  // Only offer artifacts built for this server's OS (if we know it).
  const matching = (artifacts.data ?? []).filter(
    (a) => !server.os_family || a.os_family === server.os_family,
  );
  const [artifactId, setArtifactId] = useState("");

  return (
    <>
      {canAct && (
        <div className="toolbar">
          <button
            className="btn"
            onClick={() => onJob(`/servers/${server.id}/app-check`)}
          >
            Check app versions
          </button>
          <span className="spacer" />
          <select
            value={artifactId}
            onChange={(e) => setArtifactId(e.target.value)}
          >
            <option value="">Deploy artifact…</option>
            {matching.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} {a.version}
              </option>
            ))}
          </select>
          <button
            className="btn"
            disabled={!artifactId}
            onClick={() =>
              onJob(`/servers/${server.id}/deploy-artifact`, {
                artifact_id: Number(artifactId),
              })
            }
          >
            Deploy
          </button>
        </div>
      )}
      <QueryState query={apps}>
        <table className="table">
          <thead>
            <tr>
              <th>App</th>
              <th>Installed</th>
              <th>Latest</th>
              <th>Status</th>
              <th>Checked</th>
            </tr>
          </thead>
          <tbody>
            {(apps.data ?? []).length === 0 && (
              <tr>
                <td colSpan={5} className="empty">
                  No third-party apps detected. Run "Check app versions".
                </td>
              </tr>
            )}
            {(apps.data ?? []).map((a) => (
              <tr key={a.app_id}>
                <td>{defName.get(a.app_id) ?? a.app_key}</td>
                <td className="mono small">{a.installed_version}</td>
                <td className="mono small">{a.latest_version || "—"}</td>
                <td>
                  {a.update_available ? (
                    <Badge tone="warn">update available</Badge>
                  ) : (
                    <Badge tone="ok">current</Badge>
                  )}
                </td>
                <td>
                  <Ago iso={a.checked_at} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
    </>
  );
}

interface DiscoveredFinding {
  definition_id: number;
  definition_name: string;
  path: string;
  version: string;
  sha256: string;
  managed_by: string;
  managed_name: string;
  last_seen: string;
}

function DiscoveredTab({ server }: { server: Server }) {
  const q = useQuery({
    queryKey: ["servers", server.id, "discovery"],
    queryFn: () =>
      api.get<{
        items: DiscoveredFinding[];
        last_scan: { finished_at: string; complete: boolean; note: string } | null;
      }>(`/servers/${server.id}/discovery`),
  });
  const last = q.data?.last_scan;
  return (
    <>
      <p className="muted">
        Programs found by walking this server's file systems, including ones no package manager or installer put there. Start a scan from{" "}
        <Link to="/discovery">Discover apps</Link>.
        {last && (
          <>
            {" "}
            Last scan <Ago iso={last.finished_at} />
            {!last.complete && <Badge tone="warn">incomplete: {last.note}</Badge>}
          </>
        )}
      </p>
      <QueryState query={q}>
        <table className="table">
          <thead>
            <tr>
              <th>Found</th>
              <th>Path</th>
              <th>Version</th>
              <th>Managed by</th>
              <th>SHA-256</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {(q.data?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  Nothing found yet.
                </td>
              </tr>
            )}
            {(q.data?.items ?? []).map((f) => (
              <tr key={`${f.definition_id}:${f.path}`}>
                <td>{f.definition_name}</td>
                <td className="mono small">{f.path}</td>
                <td className="mono small">{f.version || "—"}</td>
                <td>
                  {f.managed_by === "none" ? (
                    <Badge tone="warn">nothing</Badge>
                  ) : (
                    <span>
                      {f.managed_by} <span className="muted">{f.managed_name}</span>
                    </span>
                  )}
                </td>
                <td className="mono small" title={f.sha256}>
                  {f.sha256.slice(0, 12)}
                </td>
                <td>
                  <Ago iso={f.last_seen} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
    </>
  );
}

function RebootDepsTab({
  server,
  canEdit,
}: {
  server: Server;
  canEdit: boolean;
}) {
  const qc = useQueryClient();
  const deps = useQuery({
    queryKey: ["reboot-deps", server.id],
    queryFn: async () =>
      (
        await api.get<List<RebootDependency>>(
          `/reboot-dependencies${qs({ server_id: server.id })}`,
        )
      ).items ?? [],
  });
  const servers = useServers();
  const names = useMemo(
    () => new Map((servers.data ?? []).map((s) => [s.id, s.name])),
    [servers.data],
  );
  const name = (sid: number) => names.get(sid) ?? `server ${sid}`;

  // This tab edits server-to-server rules. Rules with a group end (which
  // the list endpoint also returns for members) are edited on the graph.
  const all = deps.data ?? [];
  const edges = all.filter((e) => e.before_server_id && e.after_server_id) as {
    before_server_id: number;
    after_server_id: number;
  }[];
  const viaGroups = all.length - edges.length;
  // Edge before→after: "after" reboots only once "before" is back and healthy.
  const waitsFor = edges.filter((e) => e.after_server_id === server.id);
  const blocks = edges.filter((e) => e.before_server_id === server.id);

  const [pick, setPick] = useState("");
  const invalidate = () => qc.invalidateQueries({ queryKey: ["reboot-deps"] });
  const add = useMutation({
    mutationFn: (before: number) =>
      api.post("/reboot-dependencies", {
        before_server_id: before,
        after_server_id: server.id,
      }),
    onSuccess: () => {
      setPick("");
      invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (e: RebootDependency) => api.del("/reboot-dependencies", e),
    onSuccess: invalidate,
  });

  return (
    <QueryState query={deps}>
      <p className="muted">
        A dependency means one server may reboot only after another has rebooted
        and passed its health check. Deployments (Phase 2) use these to order
        reboots.{" "}
        <Link to={`/dependencies${qs({ server: server.id, all: 1 })}`}>
          View on the dependency graph
        </Link>
        {viaGroups > 0 &&
          ` (it also has ${viaGroups} rule${viaGroups === 1 ? "" : "s"} through its groups, shown and edited there).`}
      </p>
      <h3>{server.name} must reboot after</h3>
      <ul className="dep-list">
        {waitsFor.length === 0 && <li className="muted">No dependencies.</li>}
        {waitsFor.map((e) => (
          <li key={e.before_server_id}>
            <Link to={`/servers/${e.before_server_id}`}>
              {name(e.before_server_id)}
            </Link>
            {canEdit && (
              <button
                className="btn btn-small btn-link"
                onClick={() => remove.mutate(e)}
              >
                remove
              </button>
            )}
          </li>
        ))}
      </ul>
      {canEdit && (
        <div className="toolbar">
          <ServerSelect value={pick} onChange={setPick} exclude={(o) => o.id === server.id || waitsFor.some((e) => e.before_server_id === o.id)} />
          <button
            className="btn"
            disabled={!pick || add.isPending}
            onClick={() => add.mutate(Number(pick))}
          >
            Add "must reboot after"
          </button>
        </div>
      )}
      {/* 409 here means the new edge would create a cycle. */}
      <ErrorBox error={add.error ?? remove.error} />

      <h3>Servers that wait for {server.name}</h3>
      <ul className="dep-list">
        {blocks.length === 0 && <li className="muted">None.</li>}
        {blocks.map((e) => (
          <li key={e.after_server_id}>
            <Link to={`/servers/${e.after_server_id}`}>
              {name(e.after_server_id)}
            </Link>
            {canEdit && (
              <button
                className="btn btn-small btn-link"
                onClick={() => remove.mutate(e)}
              >
                remove
              </button>
            )}
          </li>
        ))}
      </ul>
    </QueryState>
  );
}
