// Patchwright agents (internal/agentmgmt/http.go): list, manual install
// commands with enrollment tokens, deploy over SSH/WinRM, remove, revoke,
// stale cleanup, and the gateway addresses agents connect to.
//
// RBAC: list and gateway addresses (read) = viewer (filtered by server
// scope); install-command, deploy, remove and update = operator (on the
// server);
// tokens, revoke, cleanup-stale and changing gateway addresses = global
// admin.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { api, qs } from "../api/client";
import { useGroups, useServers } from "../api/queries";
import type {
  Agent,
  AgentPushResult,
  AgentUpdateResponse,
  EnrollmentToken,
  GatewayAddresses,
  GatewayPushResult,
  Job,
  List,
  Server,
  StaleResult,
} from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ConfirmButton, CopyButton, ErrorBox, JobStatusBadge, Modal, PageHeader, QueryState, fmtTime } from "../components/ui";

export default function AgentsPage() {
  const { can, canOn } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const servers = useServers();
  const serverById = new Map((servers.data ?? []).map((s) => [s.id, s]));
  const [includeRemoved, setIncludeRemoved] = useState(false);
  const [dialog, setDialog] = useState<"install" | "stale" | "addresses" | null>(null);
  const [removing, setRemoving] = useState<Agent | null>(null);
  const [addressing, setAddressing] = useState<Agent | null>(null);
  // Agents ticked for a bulk update, and the agents the update dialog opens with.
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [updating, setUpdating] = useState<Agent[] | null>(null);
  const addresses = useGatewayAddresses();

  const list = useQuery({
    queryKey: ["agents", includeRemoved],
    queryFn: async () => (await api.get<List<Agent>>(`/agents${qs({ include_removed: includeRemoved })}`)).items ?? [],
    refetchInterval: 15000,
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api.post<Agent>(`/agents/${id}/revoke`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["agents"] }),
  });

  const canOperateOn = (a: Agent) => {
    if (a.server_id == null) return can("operator");
    const s = serverById.get(a.server_id);
    return s ? canOn("operator", s.group_ids) : can("operator");
  };

  // An agent can be ticked when an operator may update it and it can do so now.
  const updatable = (a: Agent) => a.outdated && a.connected && a.update_supported === true && canOperateOn(a);
  const outdated = (list.data ?? []).filter((a) => a.outdated && canOperateOn(a));
  const tickable = (list.data ?? []).filter(updatable);
  const pickedAgents = tickable.filter((a) => picked.has(a.id));
  const togglePick = (id: string) =>
    setPicked((prev) => {
      const n = new Set(prev);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });

  return (
    <>
      <PageHeader title="Agents">
        {outdated.length > 0 && (
          <button
            className="btn"
            onClick={() => setUpdating(pickedAgents.length > 0 ? pickedAgents : tickable)}
            title="Push the current agent version to outdated agents, after you confirm"
          >
            {pickedAgents.length > 0 ? `Update ${pickedAgents.length} selected…` : `Update agents… (${outdated.length} outdated)`}
          </button>
        )}
        {can("admin") && (
          <button className="btn" onClick={() => setDialog("addresses")}>
            Gateway addresses…
          </button>
        )}
        {can("admin") && (
          <button className="btn" onClick={() => setDialog("stale")}>
            Clean up stale…
          </button>
        )}
        {canOn("operator", (servers.data ?? []).flatMap((s) => s.group_ids ?? [])) && (
          <button className="btn btn-primary" onClick={() => setDialog("install")}>
            Get install command
          </button>
        )}
      </PageHeader>
      <div className="muted intro">
        The agent connects out to Patchwright's gateway, so servers need no inbound SSH/WinRM. Deploy it from a server's
        page (over SSH/WinRM) or install it by hand with a one-time enrollment token.
        {addresses.data && addresses.data.servers.length > 0 && (
          <>
            {" "}
            Agents connect to <span className="mono">{addresses.data.servers.join(", ")}</span>.
          </>
        )}
      </div>
      {addresses.data && <AddressWarning addrs={addresses.data} />}
      <label className="check small">
        <input type="checkbox" checked={includeRemoved} onChange={(e) => setIncludeRemoved(e.target.checked)} />
        Include removed agents
      </label>
      <ErrorBox error={revoke.error} />
      <QueryState query={list}>
        <table className="table">
          <thead>
            <tr>
              <th>
                {tickable.length > 0 && (
                  <input
                    type="checkbox"
                    aria-label="Select all updatable agents"
                    checked={pickedAgents.length === tickable.length}
                    onChange={(e) => setPicked(e.target.checked ? new Set(tickable.map((a) => a.id)) : new Set())}
                  />
                )}
              </th>
              <th>Status</th>
              <th>Hostname</th>
              <th>OS</th>
              <th>Version</th>
              <th>Last seen</th>
              <th>Server</th>
              <th>Enrolled</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(list.data ?? []).length === 0 && (
              <tr>
                <td colSpan={9} className="empty">
                  No agents.
                </td>
              </tr>
            )}
            {(list.data ?? []).map((a) => (
              <tr key={a.id}>
                <td>
                  {updatable(a) && (
                    <input
                      type="checkbox"
                      aria-label={`Select ${a.hostname || a.id}`}
                      checked={picked.has(a.id)}
                      onChange={() => togglePick(a.id)}
                    />
                  )}
                </td>
                <td>
                  <JobStatusBadge status={a.status} />{" "}
                  {a.connected ? (
                    <Badge tone="ok">connected</Badge>
                  ) : a.status === "active" ? (
                    <Badge>offline</Badge>
                  ) : null}
                </td>
                <td title={a.id}>
                  {a.hostname || <span className="muted">—</span>}
                  {a.remote_addr && <div className="muted small mono">{a.remote_addr}</div>}
                </td>
                <td>
                  {a.os}/{a.arch}
                </td>
                <td className="small">
                  <span className="mono">{a.version}</span> <VersionBadges agent={a} />
                </td>
                <td>
                  <Ago iso={a.last_seen_at} />
                </td>
                <td>
                  {a.server_id != null ? (
                    <Link to={`/servers/${a.server_id}`}>{serverById.get(a.server_id)?.name ?? `#${a.server_id}`}</Link>
                  ) : (
                    <span className="muted">unlinked</span>
                  )}
                </td>
                <td title={fmtTime(a.enrolled_at)}>
                  <Ago iso={a.enrolled_at} />
                </td>
                <td className="row-actions">
                  {a.outdated && canOperateOn(a) && (
                    <button
                      className="btn btn-small btn-primary"
                      disabled={!updatable(a)}
                      title={a.update_unavailable ?? `Update to ${a.latest_version}`}
                      onClick={() => setUpdating([a])}
                    >
                      Update…
                    </button>
                  )}
                  {can("admin") && a.status === "active" && (
                    <button
                      className="btn btn-small"
                      title={
                        a.gateway_servers
                          ? `Own addresses: ${a.gateway_servers.join(", ")}`
                          : "Follows the fleet-wide gateway addresses"
                      }
                      onClick={() => setAddressing(a)}
                    >
                      Addresses…
                    </button>
                  )}
                  {canOperateOn(a) && a.status !== "removed" && (
                    <button className="btn btn-small btn-danger-outline" onClick={() => setRemoving(a)}>
                      Remove…
                    </button>
                  )}
                  {can("admin") && a.status === "active" && (
                    <ConfirmButton
                      className="btn btn-small btn-danger-outline"
                      label="Revoke"
                      title={`Revoke agent on ${a.hostname || a.id}?`}
                      message="Its certificate is revoked and its tunnel closed at once. Files stay on the host; use Remove to uninstall. The server falls back to SSH/WinRM if configured."
                      confirmLabel="Revoke"
                      danger
                      onConfirm={() => revoke.mutateAsync(a.id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {updating && (
        <UpdateAgentsDialog
          initial={updating}
          outdated={outdated}
          onClose={() => {
            setUpdating(null);
            setPicked(new Set());
          }}
        />
      )}
      {dialog === "install" && <InstallCommandDialog servers={servers.data ?? []} onClose={() => setDialog(null)} />}
      {dialog === "stale" && <StaleDialog onClose={() => setDialog(null)} />}
      {dialog === "addresses" && addresses.data && (
        <GatewayAddressesDialog current={addresses.data} onClose={() => setDialog(null)} />
      )}
      {addressing && <AgentAddressesDialog agent={addressing} onClose={() => setAddressing(null)} />}
      {removing && (
        <RemoveDialog
          agent={removing}
          onClose={() => setRemoving(null)}
          onJob={(j) => navigate(`/jobs/${j.id}`)}
        />
      )}
    </>
  );
}

/** The outdated badge and the state of the last update, next to the version. */
function VersionBadges({ agent: a }: { agent: Agent }) {
  const u = a.update;
  return (
    <>
      {a.outdated && !(u?.status === "updating") && (
        <Badge tone="warn">outdated · latest {a.latest_version}</Badge>
      )}
      {u?.status === "updating" && <Badge tone="info">updating to {u.target}…</Badge>}
      {u?.status === "updated" && <Badge tone="ok">updated from {u.from}</Badge>}
      {u?.status === "rolled_back" && (
        <span title={u.message}>
          <Badge tone="danger">update to {u.target} rolled back</Badge>
        </span>
      )}
      {u?.status === "failed" && (
        <span title={u.message}>
          <Badge tone="danger">update to {u.target} failed</Badge>
        </span>
      )}
    </>
  );
}

type UpdateScope = "chosen" | "all" | "group";

/**
 * One dialog for every way to update agents: the agents chosen in the
 * table (or one row's Update button), every outdated agent, or the
 * outdated agents of a server group. Nothing is sent until "Update now".
 */
function UpdateAgentsDialog({ initial, outdated, onClose }: { initial: Agent[]; outdated: Agent[]; onClose: () => void }) {
  const qc = useQueryClient();
  const groups = useGroups();
  const servers = useServers();
  const [scope, setScope] = useState<UpdateScope>(initial.length > 0 ? "chosen" : "all");
  const [groupId, setGroupId] = useState("");
  const serverGroups = new Map((servers.data ?? []).map((s) => [s.id, s.group_ids ?? []]));
  const targets =
    scope === "chosen"
      ? initial
      : scope === "all"
        ? outdated
        : outdated.filter((a) => a.server_id != null && groupId !== "" && (serverGroups.get(a.server_id) ?? []).includes(Number(groupId)));
  const ready = targets.filter((a) => a.connected && a.update_supported === true);
  const run = useMutation({
    mutationFn: () =>
      api.post<AgentUpdateResponse>(
        "/agents/update",
        scope === "group" ? { group_id: Number(groupId) } : { agent_ids: ready.map((a) => a.id) },
      ),
    onSettled: () => qc.invalidateQueries({ queryKey: ["agents"] }),
  });
  const res = run.data;
  return (
    <Modal title="Update agents" onClose={onClose} wide>
      <div className="form">
        {!res && (
          <>
            {initial.length > 0 && (
              <label className="check">
                <input type="radio" checked={scope === "chosen"} onChange={() => setScope("chosen")} />
                {initial.length === 1
                  ? `This agent (${initial[0].hostname || initial[0].id})`
                  : `The ${initial.length} agents that can be updated now`}
              </label>
            )}
            <label className="check">
              <input type="radio" checked={scope === "all"} onChange={() => setScope("all")} />
              Every outdated agent ({outdated.length})
            </label>
            <label className="check">
              <input type="radio" checked={scope === "group"} onChange={() => setScope("group")} />
              Outdated agents on the servers of group
              <select value={groupId} onChange={(e) => { setGroupId(e.target.value); setScope("group"); }} aria-label="Group">
                <option value="">— choose —</option>
                {(groups.data ?? []).map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            </label>
            <table className="table">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>Now</th>
                  <th>Becomes</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                {targets.length === 0 && (
                  <tr>
                    <td colSpan={4} className="empty">
                      No agents match.
                    </td>
                  </tr>
                )}
                {targets.map((a) => (
                  <tr key={a.id}>
                    <td className="nowrap">{a.hostname || a.id}</td>
                    <td className="mono small nowrap">{a.version}</td>
                    <td className="mono small nowrap">{a.latest_version}</td>
                    <td className="small muted">{a.connected && a.update_supported ? "" : (a.update_unavailable ?? "Cannot update now.")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="alert alert-info">
              Each agent downloads nothing: Patchwright sends the new program through the agent's own connection, the agent
              checks its SHA-256 and that it runs, swaps itself in and restarts. If the new version does not reconnect within
              5 minutes, the agent puts the old one back.
            </div>
          </>
        )}
        <ErrorBox error={run.error} />
        {res && (
          <>
            <div className="alert alert-info">
              {res.started} started · {res.skipped} skipped · {res.failed} failed. Started agents restart in a few seconds;
              their rows show "updating" until they reconnect on the new version.
            </div>
            <table className="table">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>Result</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {res.results.map((r) => (
                  <tr key={r.agent_id}>
                    <td>{r.hostname || r.agent_id}</td>
                    <td>
                      <Badge tone={r.status === "started" ? "ok" : r.status === "failed" ? "danger" : "neutral"}>{r.status}</Badge>
                    </td>
                    <td className="small">{r.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            {res ? "Close" : "Cancel"}
          </button>
          {!res && (
            <button
              className="btn btn-primary"
              disabled={run.isPending || (scope === "group" ? groupId === "" : ready.length === 0)}
              onClick={() => run.mutate()}
            >
              {run.isPending ? "Updating…" : `Update ${scope === "group" ? "" : ready.length + " "}agent${ready.length === 1 && scope !== "group" ? "" : "s"} now`}
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}

function InstallCommandDialog({ servers, onClose }: { servers: Server[]; onClose: () => void }) {
  const { can } = useAuth();
  const isAdmin = can("admin");
  const [os, setOs] = useState<"linux" | "windows">("linux");
  const [serverId, setServerId] = useState("");
  const [ttl, setTtl] = useState("24h");
  const [allowLocalhost, setAllowLocalhost] = useState(false);
  const [proxy, setProxy] = useState("");
  const addresses = useGatewayAddresses();
  const loopback = (addresses.data?.loopback ?? []).length > 0;
  // Admins get a real one-time token; operators get the command with a
  // placeholder (tokens are admin-only in the API).
  const token = useMutation({
    mutationFn: () =>
      api.post<EnrollmentToken>("/agents/enrollment-tokens", {
        ttl,
        server_id: serverId ? Number(serverId) : null,
        allow_localhost: allowLocalhost,
        proxy,
      }),
  });
  const template = useQuery({
    queryKey: ["agent-install-command", os, allowLocalhost, proxy],
    queryFn: () =>
      api.get<{ os: string; command: string }>(
        `/agents/install-command${qs({ os, allow_localhost: allowLocalhost || undefined, proxy: proxy || undefined })}`,
      ),
    enabled: !isAdmin,
  });
  const cmd = isAdmin ? token.data?.commands?.[os] : template.data?.command;

  return (
    <Modal title="Install the agent by hand" onClose={onClose} wide>
      <div className="form">
        <label>
          Operating system
          <select value={os} onChange={(e) => setOs(e.target.value as "linux" | "windows")}>
            <option value="linux">Linux (run as root)</option>
            <option value="windows">Windows (elevated PowerShell)</option>
          </select>
        </label>
        {!token.data && (
          <>
            {loopback && (
              <LocalhostCheckbox addrs={addresses.data?.loopback ?? []} checked={allowLocalhost} onChange={setAllowLocalhost} />
            )}
            <label>
              HTTP proxy (optional)
              <input value={proxy} onChange={(e) => setProxy(e.target.value)} placeholder="http://proxy.corp:3128 or env" />
              <span className="hint">
                For hosts that can only reach the gateway through an HTTP proxy. Use <span className="mono">env</span> to take
                HTTPS_PROXY/NO_PROXY from the service's environment. The proxy must not inspect TLS for the gateway host
                (the agent's client certificate cannot pass through an inspecting proxy).
              </span>
            </label>
          </>
        )}
        {isAdmin && !token.data && (
          <>
            <label>
              Link to server (optional)
              <select value={serverId} onChange={(e) => setServerId(e.target.value)}>
                <option value="">— none: agent enrolls unlinked —</option>
                {servers.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.address})
                  </option>
                ))}
              </select>
              <span className="hint">A linked agent becomes that server's transport as soon as it enrolls.</span>
            </label>
            <label>
              Token valid for
              <select value={ttl} onChange={(e) => setTtl(e.target.value)}>
                <option value="1h">1 hour</option>
                <option value="24h">24 hours</option>
                <option value="72h">3 days</option>
                <option value="168h">7 days (maximum)</option>
              </select>
            </label>
            <ErrorBox error={token.error} />
            <div className="row-right">
              <button className="btn btn-primary" disabled={token.isPending} onClick={() => token.mutate()}>
                Create enrollment token
              </button>
            </div>
          </>
        )}
        {!isAdmin && (
          <div className="alert alert-info">
            Replace <span className="mono">&lt;ENROLLMENT_TOKEN&gt;</span> with a token from an admin.
          </div>
        )}
        <ErrorBox error={template.error} />
        {cmd && (
          <>
            {isAdmin && (
              <div className="alert alert-warn">
                This command contains a <b>one-time enrollment token</b> (valid until{" "}
                {fmtTime(token.data?.expires_at)}). Anyone who has it can enroll a machine into your fleet: don't paste it
                into tickets or chat, and close this dialog when done — it will not be shown again.
              </div>
            )}
            <pre className="output">{cmd}</pre>
            <div className="row-right">
              <CopyButton text={cmd} label="Copy command" />
              {isAdmin && token.data && <CopyButton text={token.data.token} label="Copy token only" />}
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}

function RemoveDialog({ agent, onClose, onJob }: { agent: Agent; onClose: () => void; onJob: (j: Job) => void }) {
  const qc = useQueryClient();
  const [mode, setMode] = useState<"graceful" | "force">("graceful");
  const [purge, setPurge] = useState(false);
  const [keepAccount, setKeepAccount] = useState(false);
  const remove = useMutation({
    mutationFn: () => api.post<unknown>(`/agents/${agent.id}/remove`, { mode, purge, keep_account: keepAccount }),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ["agents"] });
      // Linked agents answer with a remove_agent job (202); unlinked ones
      // are removed at once and answer with the result.
      if (res && typeof res === "object" && "kind" in res && "status" in res) onJob(res as Job);
      else onClose();
    },
  });
  return (
    <Modal title={`Remove agent on ${agent.hostname || agent.id}`} onClose={onClose}>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          remove.mutate();
        }}
      >
        <label className="check">
          <input type="radio" checked={mode === "graceful"} onChange={() => setMode("graceful")} />
          Graceful: uninstall it on the host (through its tunnel, or SSH/WinRM), then revoke.
        </label>
        <label className="check">
          <input type="radio" checked={mode === "force"} onChange={() => setMode("force")} />
          Force: revoke now without touching the host (it's gone or unreachable).
        </label>
        <label className="check">
          <input type="checkbox" checked={purge} onChange={(e) => setPurge(e.target.checked)} />
          Purge: also delete the agent's configuration and data on the host
        </label>
        <label className="check">
          <input type="checkbox" checked={keepAccount} onChange={(e) => setKeepAccount(e.target.checked)} />
          Keep the agent's service account
        </label>
        <ErrorBox error={remove.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-danger" disabled={remove.isPending}>
            Remove agent
          </button>
        </div>
      </form>
    </Modal>
  );
}

function StaleDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [days, setDays] = useState(30);
  const [preview, setPreview] = useState<StaleResult | null>(null);
  const [applied, setApplied] = useState<StaleResult | null>(null);
  const run = useMutation({
    mutationFn: (dryRun: boolean) => api.post<StaleResult>("/agents/cleanup-stale", { older_than_days: days, dry_run: dryRun }),
    onSuccess: (r) => {
      if (r.dry_run) setPreview(r);
      else {
        setApplied(r);
        qc.invalidateQueries({ queryKey: ["agents"] });
      }
    },
  });
  const shown = applied ?? preview;
  return (
    <Modal title="Clean up stale agents" onClose={onClose} wide>
      <div className="form">
        <label>
          Not seen for at least (days)
          <input
            type="number"
            min={1}
            value={days}
            disabled={!!applied}
            onChange={(e) => {
              setDays(Number(e.target.value));
              setPreview(null);
            }}
          />
          <span className="hint">
            Matching agents are revoked and marked stale, and "agent" is taken out of their servers' transports so jobs
            fall back to SSH/WinRM. Agents connected right now are never touched.
          </span>
        </label>
        {shown && (
          <>
            <div className={applied ? "alert alert-ok" : "alert alert-info"}>
              {applied ? "Done: revoked" : "Dry run: would revoke"} {(shown.agents ?? []).length} agent(s) not seen since{" "}
              {fmtTime(shown.cutoff)}.
            </div>
            {(shown.agents ?? []).length > 0 && (
              <ul className="small">
                {(shown.agents ?? []).map((a) => (
                  <li key={a.id}>
                    {a.hostname || a.id} — last seen {fmtTime(a.last_seen_at)}
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
        <ErrorBox error={run.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            {applied ? "Close" : "Cancel"}
          </button>
          {!applied && (
            <button className="btn" disabled={run.isPending || days < 1} onClick={() => run.mutate(true)}>
              Dry run
            </button>
          )}
          {!applied && preview && (preview.agents ?? []).length > 0 && (
            <button className="btn btn-danger" disabled={run.isPending} onClick={() => run.mutate(false)}>
              Revoke {(preview.agents ?? []).length} agent(s)
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}

/** Server detail: install the agent over the server's SSH/WinRM/RPC transport. */
export function DeployAgentDialog({ server, onClose }: { server: Server; onClose: () => void }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const isWindows = server.os_family === "windows" || (server.transports ?? []).some((t) => t === "winrm" || t === "rpc");
  const [runAs, setRunAs] = useState("");
  const [sudoMode, setSudoMode] = useState("");
  const [gmsa, setGmsa] = useState("");
  const [allowLocalhost, setAllowLocalhost] = useState(false);
  const addresses = useGatewayAddresses();
  const loopback = addresses.data?.loopback ?? [];
  const deploy = useMutation({
    mutationFn: () =>
      api.post<Job>(`/servers/${server.id}/deploy-agent`, {
        ...(allowLocalhost && { allow_localhost: true }),
        ...(runAs && { run_as: runAs }),
        ...(!isWindows && !runAs && sudoMode && { sudo_mode: sudoMode }),
        ...(isWindows && gmsa && { gmsa }),
      }),
    onSuccess: (job) => {
      qc.invalidateQueries({ queryKey: ["jobs"] });
      navigate(`/jobs/${job.id}`);
    },
  });
  return (
    <Modal title={`Deploy agent to ${server.name}`} onClose={onClose}>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          deploy.mutate();
        }}
      >
        <p>
          Installs the Patchwright agent over {(server.transports ?? []).filter((t) => t !== "agent").join("/")} using a
          short-lived enrollment token, waits for it to connect, then adds "agent" to this server's transports.
        </p>
        <label>
          Run the agent as
          <select value={runAs} onChange={(e) => setRunAs(e.target.value)}>
            <option value="">Dedicated service account (default)</option>
            <option value={isWindows ? "system" : "root"}>{isWindows ? "LocalSystem" : "root"}</option>
          </select>
        </label>
        {!isWindows && runAs === "" && (
          <label>
            sudo rights for the service account
            <select value={sudoMode} onChange={(e) => setSudoMode(e.target.value)}>
              <option value="">Full (default)</option>
              <option value="restricted">Restricted (package managers and reboot only; see docs/agent.md)</option>
            </select>
          </label>
        )}
        {isWindows && (
          <label>
            gMSA (optional)
            <input value={gmsa} onChange={(e) => setGmsa(e.target.value)} placeholder="CORP\svc-pw$" />
          </label>
        )}
        {loopback.length > 0 && (
          <LocalhostCheckbox addrs={loopback} checked={allowLocalhost} onChange={setAllowLocalhost} />
        )}
        <ErrorBox error={deploy.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={deploy.isPending}>
            Deploy agent
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** GET /agents/gateway-addresses, shared by the page and its dialogs. */
function useGatewayAddresses() {
  return useQuery({
    queryKey: ["gateway-addresses"],
    queryFn: () => api.get<GatewayAddresses>("/agents/gateway-addresses"),
  });
}

/** Explains a missing or localhost gateway address, which no remote agent can use. */
function AddressWarning({ addrs }: { addrs: GatewayAddresses }) {
  if (addrs.servers.length === 0) {
    return (
      <div className="alert alert-warn">
        No gateway address is configured, so agents have nowhere to connect. Set{" "}
        <span className="mono">PATCHWRIGHT_GATEWAY_PUBLIC_ADDR</span> (host:port the managed machines can reach) or{" "}
        <span className="mono">PATCHWRIGHT_PUBLIC_URL</span>, or set the addresses with "Gateway addresses…".
      </div>
    );
  }
  if (addrs.loopback.length === 0) return null;
  return (
    <div className="alert alert-warn">
      The gateway address <span className="mono">{addrs.loopback.join(", ")}</span> points at this machine itself
      (localhost). An agent on another machine would try to connect to <i>itself</i> and never reach Patchwright. Set{" "}
      <span className="mono">PATCHWRIGHT_GATEWAY_PUBLIC_ADDR</span> (or <span className="mono">PATCHWRIGHT_PUBLIC_URL</span>)
      to an address the managed machines can reach, or change it with "Gateway addresses…". Install commands and deploys
      are refused until then, unless you allow localhost for an agent on the Patchwright machine itself.
    </div>
  );
}

function LocalhostCheckbox({
  addrs,
  checked,
  onChange,
}: {
  addrs: string[];
  checked: boolean;
  onChange: (v: boolean) => void;
}) {
  return (
    <label className="check">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      Allow localhost ({addrs.join(", ")})
      <span className="hint">
        Only for an agent running on the Patchwright machine itself, e.g. a test lab on your laptop. An agent anywhere
        else given this address connects to itself and never reaches Patchwright.
      </span>
    </label>
  );
}

/** One address per line (commas also work), blanks dropped. */
function parseList(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function GatewayAddressesDialog({ current, onClose }: { current: GatewayAddresses; onClose: () => void }) {
  const qc = useQueryClient();
  const [text, setText] = useState(current.servers.join("\n"));
  const [push, setPush] = useState(true);
  const [allowLocalhost, setAllowLocalhost] = useState(false);
  const save = useMutation({
    mutationFn: () =>
      api.put<GatewayPushResult>("/agents/gateway-addresses", {
        servers: parseList(text),
        push,
        allow_localhost: allowLocalhost,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["gateway-addresses"] });
      qc.invalidateQueries({ queryKey: ["agents"] });
    },
  });
  const r = save.data;
  return (
    <Modal title="Gateway addresses" onClose={onClose} wide>
      <div className="form">
        <p className="muted">
          The host:port addresses agents dial, one per line. The first is the primary; agents try the others in order when
          it cannot be reached, and remember the last one that worked. New install commands and deploys use this list.
          {current.source === "config" ? (
            <>
              {" "}
              It currently comes from <span className="mono">PATCHWRIGHT_GATEWAY_PUBLIC_ADDR</span>; once saved here, the
              saved list wins over that setting.
            </>
          ) : (
            <>
              {" "}
              Saved here; the configured default is{" "}
              <span className="mono">{current.defaults.length ? current.defaults.join(", ") : "(none)"}</span>.
            </>
          )}
        </p>
        <label>
          Addresses
          <textarea
            rows={4}
            className="mono"
            value={text}
            disabled={!!r}
            placeholder={"pw.example.com:8443\nsrv:corp.example.com"}
            onChange={(e) => setText(e.target.value)}
          />
          <span className="hint">
            Changing the address? Add the new one first and keep the old one until every agent has been updated, then remove
            it. <SrvHint />
          </span>
        </label>
        <label className="check">
          <input type="checkbox" checked={push} disabled={!!r} onChange={(e) => setPush(e.target.checked)} />
          Push to connected agents now
          <span className="hint">
            They save the list and use it from their next reconnect; the current connection stays up. Offline agents get it
            when they next connect.
          </span>
        </label>
        <LocalhostCheckbox addrs={["localhost"]} checked={allowLocalhost} onChange={setAllowLocalhost} />
        {r && (
          <div className={r.failed ? "alert alert-warn" : "alert alert-ok"}>
            Saved. Pushed to {r.pushed} agent(s); {r.offline} offline (they update on reconnect)
            {r.skipped > 0 && `; ${r.skipped} skipped (own addresses)`}
            {r.failed > 0 && `; ${r.failed} failed`}.{r.note && <div className="small">{r.note}</div>}
            {r.failures.length > 0 && (
              <ul className="small">
                {r.failures.map((f) => (
                  <li key={f.agent_id}>
                    {f.hostname || f.agent_id}: {f.error}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        <ErrorBox error={save.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            {r ? "Close" : "Cancel"}
          </button>
          {!r && (
            <button className="btn btn-primary" disabled={save.isPending || parseList(text).length === 0} onClick={() => save.mutate()}>
              Save
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}

// SrvHint explains the DNS discovery entry form (docs/agent.md "DNS discovery").
function SrvHint() {
  return (
    <>
      A line <span className="mono">srv:corp.example.com</span> makes agents look up the DNS SRV records{" "}
      <span className="mono">_patchwright._tcp.corp.example.com</span> and dial their targets.
    </>
  );
}

function AgentAddressesDialog({ agent, onClose }: { agent: Agent; onClose: () => void }) {
  const qc = useQueryClient();
  const [text, setText] = useState((agent.gateway_servers ?? []).join("\n"));
  const [allowLocalhost, setAllowLocalhost] = useState(false);
  const save = useMutation({
    mutationFn: () =>
      api.post<AgentPushResult>(`/agents/${agent.id}/set-servers`, {
        servers: parseList(text),
        allow_localhost: allowLocalhost,
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["agents"] }),
  });
  const r = save.data;
  return (
    <Modal title={`Gateway addresses for ${agent.hostname || agent.id}`} onClose={onClose}>
      <div className="form">
        <p className="muted">
          Give this one agent its own addresses (e.g. a branch office that goes through its own relay), one host:port per
          line. Leave empty to follow the fleet-wide list.
          {agent.agent_servers && (
            <>
              {" "}
              The agent currently has <span className="mono">{agent.agent_servers.join(", ")}</span>.
            </>
          )}
        </p>
        <label>
          Addresses
          <textarea
            rows={3}
            className="mono"
            value={text}
            disabled={!!r}
            placeholder={"branch-relay.example.com:8443\nsrv:branch.example.com"}
            onChange={(e) => setText(e.target.value)}
          />
          <span className="hint">
            <SrvHint />
          </span>
        </label>
        <LocalhostCheckbox addrs={["localhost"]} checked={allowLocalhost} onChange={setAllowLocalhost} />
        {r && (
          <div className={r.error ? "alert alert-warn" : "alert alert-ok"}>
            Saved ({r.override ? "own addresses" : "follows the fleet-wide list"}: {r.servers.join(", ")}).{" "}
            {r.pushed
              ? "The agent accepted it and uses it from its next reconnect."
              : r.connected
                ? `Push failed: ${r.error}`
                : "The agent is offline; it gets the list when it next connects."}
          </div>
        )}
        <ErrorBox error={save.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            {r ? "Close" : "Cancel"}
          </button>
          {!r && (
            <button className="btn btn-primary" disabled={save.isPending} onClick={() => save.mutate()}>
              Save
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}
