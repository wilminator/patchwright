// Patchwright agents (internal/agentmgmt/http.go): list, manual install
// commands with enrollment tokens, deploy over SSH/WinRM, remove, revoke
// and stale cleanup.
//
// RBAC: list = viewer (filtered by server scope); install-command, deploy
// and remove = operator (on the server); tokens, revoke and cleanup-stale =
// global admin.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { api, qs } from "../api/client";
import { useServers } from "../api/queries";
import type { Agent, EnrollmentToken, Job, List, Server, StaleResult } from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ConfirmButton, CopyButton, ErrorBox, JobStatusBadge, Modal, PageHeader, QueryState, fmtTime } from "../components/ui";

export default function AgentsPage() {
  const { can, canOn } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const servers = useServers();
  const serverById = new Map((servers.data ?? []).map((s) => [s.id, s]));
  const [includeRemoved, setIncludeRemoved] = useState(false);
  const [dialog, setDialog] = useState<"install" | "stale" | null>(null);
  const [removing, setRemoving] = useState<Agent | null>(null);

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

  return (
    <>
      <PageHeader title="Agents">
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
      </div>
      <label className="check small">
        <input type="checkbox" checked={includeRemoved} onChange={(e) => setIncludeRemoved(e.target.checked)} />
        Include removed agents
      </label>
      <ErrorBox error={revoke.error} />
      <QueryState query={list}>
        <table className="table">
          <thead>
            <tr>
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
                <td colSpan={8} className="empty">
                  No agents.
                </td>
              </tr>
            )}
            {(list.data ?? []).map((a) => (
              <tr key={a.id}>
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
                <td className="mono small">{a.version}</td>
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
      {dialog === "install" && <InstallCommandDialog servers={servers.data ?? []} onClose={() => setDialog(null)} />}
      {dialog === "stale" && <StaleDialog onClose={() => setDialog(null)} />}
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

function InstallCommandDialog({ servers, onClose }: { servers: Server[]; onClose: () => void }) {
  const { can } = useAuth();
  const isAdmin = can("admin");
  const [os, setOs] = useState<"linux" | "windows">("linux");
  const [serverId, setServerId] = useState("");
  const [ttl, setTtl] = useState("24h");
  // Admins get a real one-time token; operators get the command with a
  // placeholder (tokens are admin-only in the API).
  const token = useMutation({
    mutationFn: () =>
      api.post<EnrollmentToken>("/agents/enrollment-tokens", { ttl, server_id: serverId ? Number(serverId) : null }),
  });
  const template = useQuery({
    queryKey: ["agent-install-command", os],
    queryFn: () => api.get<{ os: string; command: string }>(`/agents/install-command${qs({ os })}`),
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
  const deploy = useMutation({
    mutationFn: () =>
      api.post<Job>(`/servers/${server.id}/deploy-agent`, {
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
