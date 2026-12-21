// Version baselines: named lists of exact versions with numbered, never
// edited revisions. Servers and groups follow a baseline's newest revision
// or stay pinned to one; a plan that applies baselines installs exactly
// those versions.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { Baseline, BaselineAlert, BaselineDraft, BaselineAssignment, BaselineLevel, BaselineRevision, BaselineStaging, List, PatchCacheStats } from "../api/types";
import { useServerNames, useServers, useGroups } from "../api/queries";
import { ServerChecklist, ServerFilter, useServerSearch } from "../components/ServerPicker";
import { useAuth } from "../auth";
import { MultiSelect } from "../components/MultiSelect";
import { Badge, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState, Tabs, fmtTime } from "../components/ui";
import { entriesText, parseEntries } from "../lib/baselineEntries";
import { ACTION_TONE, AssignWarnings, useAlerts, useBaselines } from "../components/BaselineTargetPanel";

const ENTRY_HELP: Record<string, string> = {
  standard: "One entry per line: package (or KB number), exact version, and optionally the architecture. A line like @release 2023.6.20241010 pins an Amazon Linux 2023 release.",
  minimum: "One entry per line: package (or KB number), the lowest acceptable version, and optionally the architecture.",
  tracking: "Taken from the source servers; nobody edits these. @ubuntu-24.04 is the release a version is for.",
  deny: "One entry per line: package (or KB number), the versions to keep out (1.24.* or >=1.2,<1.5; * means every version), and optionally the architecture.",
};

const KIND_LABEL: Record<string, string> = { standard: "Standard", minimum: "Minimum", deny: "Do not install", tracking: "Tracking" };

const LEVEL_TONE = { current: "ok", ahead: "info", behind: "warn", unscanned: "neutral", not_applicable: "neutral" } as const;

function levelText(l: BaselineLevel) {
  return `${l.current} of ${l.total} at revision ${l.rev}` + (l.ahead ? `, ${l.ahead} ahead` : "");
}

export default function BaselinesPage() {
  const { can } = useAuth();
  const admin = can("admin");
  const list = useBaselines();
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const alerts = useAlerts();
  const levels = useQuery({
    queryKey: ["baseline-levels"],
    queryFn: async () => (await api.get<List<BaselineLevel>>("/baselines/levels")).items ?? [],
  });
  const level = (id: number) => levels.data?.find((l) => l.baseline_id === id);
  const named = new Map((list.data ?? []).map((b) => [b.name, b.id]));
  const mine = (id: number) => (alerts.data ?? []).filter((a) => named.get(a.baseline.split(" rev ")[0]) === id);
  const alertCount = (id: number) => mine(id).length;
  const alertServers = (id: number) => new Set(mine(id).map((a) => a.server_id)).size;

  return (
    <>
      <PageHeader title="Baselines">
        {admin && (
          <button className="btn btn-primary" onClick={() => setCreating(true)}>
            New baseline
          </button>
        )}
      </PageHeader>
      <div className="muted intro">
        A <b>standard</b> baseline lists the exact versions a set of servers should have, a <b>minimum</b> baseline the
        lowest versions they may run, and a <b>do not install</b> baseline the versions to keep out. Saving a change adds a
        numbered revision; earlier revisions never change. A <b>tracking</b> baseline takes its versions from source servers
        by itself. Assign baselines to groups and servers, then turn on{" "}
        <b>Apply version baselines</b> in a deployment plan.
      </div>
      <QueryState query={list}>
        {(list.data ?? []).length === 0 ? (
          <div className="muted pad">No baselines yet.</div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>OS</th>
                <th>Newest revision</th>
                <th>Assigned to</th>
                <th>Servers at newest revision</th>
                <th>Needs attention</th>
                <th>Changed</th>
              </tr>
            </thead>
            <tbody>
              {list.data!.map((b) => (
                <tr key={b.id}>
                  <td>
                    <button className="link-button" onClick={() => setOpen(b.id)}>
                      {b.name}
                    </button>
                    <div className="muted">{b.description}</div>
                  </td>
                  <td>{KIND_LABEL[b.kind]}</td>
                  <td>{b.os_family || "any"}{b.os_release ? <div className="muted">{b.os_release}</div> : null}</td>
                  <td>
                    {b.latest_rev}
                    {b.pending_revs > 0 && <> <Badge tone="warn">{b.pending_revs} waiting for approval</Badge></>}
                  </td>
                  <td>{b.assigned}</td>
                  <td>{level(b.id) ? levelText(level(b.id)!) : <span className="muted">-</span>}</td>
                  <td>
                    {alertCount(b.id) > 0 ? <Badge tone="danger">{alertServers(b.id)} server(s), {alertCount(b.id)} finding(s)</Badge> : <span className="muted">none</span>}
                  </td>
                  <td>{fmtTime(b.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </QueryState>
      {creating && <CreateDialog onClose={() => setCreating(false)} onCreated={(id) => { setCreating(false); setOpen(id); }} />}
      {open !== null && <BaselineDialog id={open} onClose={() => setOpen(null)} admin={admin} />}
    </>
  );
}

function CreateDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (id: number) => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [os, setOs] = useState("");
  const [kind, setKind] = useState("standard");
  const [release, setRelease] = useState("");
  const [native, setNative] = useState(false);
  const [text, setText] = useState("");
  const [sourceServers, setSourceServers] = useState<number[]>([]);
  const [sourceGroups, setSourceGroups] = useState<number[]>([]);
  const [approval, setApproval] = useState(false);
  const groups = useGroups();
  const tracking = kind === "tracking";
  const create = useMutation({
    mutationFn: () =>
      api.post<Baseline>("/baselines", {
        name, description, os_family: os, os_release: release, native_enforce: kind === "deny" && native, kind,
        ...(tracking
          ? { source_server_ids: sourceServers, source_group_ids: sourceGroups, require_approval: approval }
          : { entries: parseEntries(text) }),
      }),
    onSuccess: (b) => {
      qc.invalidateQueries({ queryKey: ["baselines"] });
      onCreated(b.id);
    },
  });
  return (
    <Modal title="New baseline" onClose={onClose}>
      <form className="form" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required />
        </label>
        <label>
          Description
          <input value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <label>
          Kind
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="standard">Standard: install exactly these versions</option>
            <option value="minimum">Minimum: never below these versions</option>
            <option value="deny">Do not install: keep these versions out</option>
            <option value="tracking">Tracking: follow what source servers have</option>
          </select>
        </label>
        <label>
          Applies to
          <select value={os} onChange={(e) => setOs(e.target.value)}>
            <option value="">Any OS</option>
            <option value="linux">Linux only</option>
            <option value="windows">Windows only</option>
          </select>
        </label>
        <label>
          Releases (optional)
          <input value={release} onChange={(e) => setRelease(e.target.value)} placeholder="ubuntu 24.04, rhel 9*, *Server 2019*" />
          <span className="hint">Limits the baseline to servers running these releases. Leave empty for every release.</span>
        </label>
        {kind === "deny" && (
          <label className="check">
            <input type="checkbox" checked={native} onChange={(e) => setNative(e.target.checked)} />
            Also block these versions in the servers' package managers
          </label>
        )}
        {tracking ? (
          <>
            <p className="muted">
              The baseline takes what these servers have now, and again after every successful deployment that patches one of
              them. Sources are fixed now (a group counts with its members of today): later you can only remove one.
            </p>
            <ServerChecklist label="Source servers" value={sourceServers} onChange={setSourceServers} />
            <MultiSelect label="Source groups (members as of now)" value={sourceGroups} onChange={setSourceGroups}
              options={(groups.data ?? []).map((g) => ({ id: g.id, label: g.name }))} />
            <label className="check">
              <input type="checkbox" checked={approval} onChange={(e) => setApproval(e.target.checked)} />
              Require approval before a later revision is used
            </label>
          </>
        ) : (
          <>
            <DraftPanel
              onDraft={(d) => {
                setText(entriesText(d.entries));
                setKind(d.kind);
                if (d.os_family) setOs(d.os_family);
              }}
            />
            <label>
              Versions
              <textarea rows={8} value={text} onChange={(e) => setText(e.target.value)} placeholder={kind === "deny" ? "nginx 1.24.*\nopenssl >=3.0.0,<3.0.5" : "curl 8.6.0-1 amd64\nnginx 1.26.0-1"} required />
              <span className="hint">{ENTRY_HELP[kind]}</span>
            </label>
          </>
        )}
        <ErrorBox error={create.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={create.isPending || (tracking && sourceServers.length + sourceGroups.length === 0)}>
            Create
          </button>
        </div>
      </form>
    </Modal>
  );
}

type DetailTab = "entries" | "sources" | "levels" | "revisions" | "assigned" | "scope" | "findings" | "staging" | "publishing";

function BaselineDialog({ id, onClose, admin }: { id: number; onClose: () => void; admin: boolean }) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<DetailTab>("entries");
  const b = useQuery({ queryKey: ["baselines", id], queryFn: () => api.get<Baseline>(`/baselines/${id}`) });
  const revs = useQuery({
    queryKey: ["baseline-revisions", id],
    queryFn: async () => (await api.get<List<BaselineRevision>>(`/baselines/${id}/revisions`)).items ?? [],
  });
  const del = useMutation({
    mutationFn: () => api.del(`/baselines/${id}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["baselines"] });
      onClose();
    },
  });
  return (
    <Modal title={b.data ? `Baseline ${b.data.name}` : "Baseline"} onClose={onClose} wide>
      <QueryState query={b}>
        <QueryState query={revs}>
          {b.data && revs.data && (
            <DialogBody baseline={b.data} revs={revs.data} admin={admin} tab={tab} setTab={setTab} onDelete={() => del.mutateAsync()} error={del.error} />
          )}
        </QueryState>
      </QueryState>
    </Modal>
  );
}

function DialogBody({
  baseline,
  revs,
  admin,
  tab,
  setTab,
  onDelete,
  error,
}: {
  baseline: Baseline;
  revs: BaselineRevision[];
  admin: boolean;
  tab: DetailTab;
  setTab: (t: DetailTab) => void;
  onDelete: () => Promise<unknown>;
  error: unknown;
}) {
  return (
    <>
      <Tabs<DetailTab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "entries", label: "Versions" },
          { id: "revisions", label: `Revisions (${revs.length})` },
          { id: "assigned", label: `Assigned to (${baseline.assigned})` },
          ...(baseline.kind === "tracking" ? [{ id: "sources" as DetailTab, label: `Sources (${baseline.sources})` }] : []),
          ...(baseline.kind === "standard" || baseline.kind === "tracking" ? [{ id: "levels" as DetailTab, label: "Servers" }] : []),
          { id: "scope", label: "Scope" },
          { id: "findings", label: "Needs attention" },
          ...(baseline.kind === "standard"
            ? [{ id: "publishing" as DetailTab, label: baseline.pending_revs > 0 ? `Publishing (${baseline.pending_revs} waiting)` : "Publishing" }]
            : []),
          ...(baseline.kind === "standard" || baseline.kind === "tracking" ? [{ id: "staging" as DetailTab, label: "Staging and cache" }] : []),
        ]}
      />
      <div className="tab-panel">
        {tab === "entries" && <EntriesTab key={(revs.find((r) => r.approved) ?? revs[0]).rev} id={baseline.id} kind={baseline.kind} newest={revs.find((r) => r.approved) ?? revs[0]} admin={admin && baseline.kind !== "tracking"} />}
        {tab === "sources" && <SourcesTab baseline={baseline} admin={admin} />}
        {tab === "levels" && <LevelsTab id={baseline.id} />}
        {tab === "revisions" && <RevisionsTab baselineId={baseline.id} revs={revs} admin={admin} />}
        {tab === "scope" && <ScopeTab baseline={baseline} admin={admin} />}
        {tab === "publishing" && <PublishingTab baseline={baseline} revs={revs} admin={admin} />}
        {tab === "findings" && <FindingsTab id={baseline.id} />}
        {tab === "staging" && <StagingTab baseline={baseline} admin={admin} />}
        {tab === "assigned" && <AssignedTab baseline={baseline} revs={revs.filter((r) => r.approved)} admin={admin} />}
      </div>
      <ErrorBox error={error} />
      {admin && (
        <div className="row-right">
          <ConfirmButton
            label="Delete baseline"
            title="Delete baseline"
            message={`Delete ${baseline.name} with all its revisions? Servers and groups stop following it.`}
            confirmLabel="Delete"
            danger
            onConfirm={onDelete}
          />
        </div>
      )}
    </>
  );
}

function EntriesTab({ id, kind, newest, admin }: { id: number; kind: string; newest: BaselineRevision; admin: boolean }) {
  const qc = useQueryClient();
  const [text, setText] = useState(entriesText(newest.entries));
  const [note, setNote] = useState("");
  const save = useMutation({
    mutationFn: () => api.post(`/baselines/${id}/revisions`, { entries: parseEntries(text), note }),
    onSuccess: () => {
      setNote("");
      qc.invalidateQueries({ queryKey: ["baseline-revisions", id] });
      qc.invalidateQueries({ queryKey: ["baselines"] });
    },
  });
  const changed = text.trim() !== entriesText(newest.entries);
  return (
    <div className="form">
      <label>
        Versions in revision {newest.rev}
        <textarea rows={12} value={text} onChange={(e) => setText(e.target.value)} readOnly={!admin} />
        <span className="hint">{ENTRY_HELP[kind]}</span>
      </label>
      {admin && (
        <>
          <label>
            Note for the new revision
            <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="what changed and why" />
          </label>
          <ErrorBox error={save.error} />
          <div className="row-right">
            <button className="btn btn-primary" disabled={!changed || save.isPending} onClick={() => save.mutate()}>
              Save as revision {newest.rev + 1}
            </button>
          </div>
        </>
      )}
    </div>
  );
}

function SourcesTab({ baseline, admin }: { baseline: Baseline; admin: boolean }) {
  const qc = useQueryClient();
  const names = useServerNames();
  const q = useQuery({
    queryKey: ["baseline-sources", baseline.id],
    queryFn: async () => (await api.get<List<number>>(`/baselines/${baseline.id}/sources`)).items ?? [],
  });
  const done = () => {
    qc.invalidateQueries({ queryKey: ["baseline-sources", baseline.id] });
    qc.invalidateQueries({ queryKey: ["baselines"] });
  };
  const remove = useMutation({ mutationFn: (id: number) => api.del(`/baselines/${baseline.id}/sources/${id}`), onSuccess: done });
  const approval = useMutation({
    mutationFn: (on: boolean) => api.patch(`/baselines/${baseline.id}`, { require_approval: on }),
    onSuccess: done,
  });
  return (
    <QueryState query={q}>
      <p className="muted">
        A successful deployment that patches one of these servers saves their versions as the next revision. No source can be
        added; to change sources, create a new baseline.
      </p>
      {(q.data ?? []).length === 0 ? (
        <div className="muted">No sources left: the baseline stays at its last revision.</div>
      ) : (
        <table className="table">
          <tbody>
            {q.data!.map((id) => (
              <tr key={id}>
                <td>{names.get(id) ?? `server ${id}`}</td>
                <td className="row-right">
                  {admin && (
                    <ConfirmButton
                      label="Remove"
                      title="Remove source"
                      message={`Stop taking versions from ${names.get(id) ?? `server ${id}`}? It cannot be added back.`}
                      confirmLabel="Remove"
                      danger
                      onConfirm={() => remove.mutateAsync(id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <label className="check">
        <input type="checkbox" checked={baseline.require_approval} disabled={!admin || approval.isPending} onChange={(e) => approval.mutate(e.target.checked)} />
        Require approval before a published revision is used
      </label>
      <ErrorBox error={remove.error ?? approval.error} />
    </QueryState>
  );
}

function LevelsTab({ id }: { id: number }) {
  const names = useServerNames();
  const q = useQuery({ queryKey: ["baseline-levels", id], queryFn: () => api.get<BaselineLevel>(`/baselines/${id}/levels`) });
  return (
    <QueryState query={q}>
      {q.data && q.data.servers.length > 0 ? (
        <>
          <p>{levelText(q.data)}</p>
          <table className="table">
            <thead>
              <tr>
                <th>Server</th>
                <th>State</th>
                <th>Packages behind</th>
                <th>Packages ahead</th>
              </tr>
            </thead>
            <tbody>
              {q.data.servers.map((s) => (
                <tr key={s.server_id}>
                  <td>
                    {names.get(s.server_id) ?? `server ${s.server_id}`}
                    {s.pinned && <span className="muted"> (pinned to another revision)</span>}
                  </td>
                  <td>
                    <Badge tone={LEVEL_TONE[s.state]}>{s.state.replace("_", " ")}</Badge>
                  </td>
                  <td>{s.behind}</td>
                  <td>{s.ahead}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : (
        <div className="muted">No server follows this baseline yet.</div>
      )}
    </QueryState>
  );
}

function fmtMB(n: number) {
  return n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(1)} GB` : `${(n / (1 << 20)).toFixed(1)} MB`;
}

function StagingTab({ baseline, admin }: { baseline: Baseline; admin: boolean }) {
  const qc = useQueryClient();
  const names = useServerNames();
  const st = useQuery({
    queryKey: ["baseline-staging", baseline.id],
    queryFn: () => api.get<{ items: BaselineStaging[]; latest_rev: number }>(`/baselines/${baseline.id}/staging`),
    refetchInterval: 5000,
  });
  const cache = useQuery({ queryKey: ["patch-cache"], queryFn: () => api.get<PatchCacheStats>("/patch-cache") });
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["baseline-staging", baseline.id] });
    qc.invalidateQueries({ queryKey: ["patch-cache"] });
    qc.invalidateQueries({ queryKey: ["baselines"] });
  };
  const stage = useMutation({
    mutationFn: () => api.post<{ queued: number[]; skipped: string[] }>(`/baselines/${baseline.id}/stage`),
    onSuccess: refresh,
  });
  const mode = useMutation({
    mutationFn: (m: string) => api.patch(`/baselines/${baseline.id}`, { cache_mode: m }),
    onSuccess: refresh,
  });
  const gc = useMutation({ mutationFn: () => api.post<{ files: number; bytes: number }>("/patch-cache/gc"), onSuccess: refresh });
  return (
    <QueryState query={st}>
      <div className="stack">
        <div className="muted">
          Staging downloads the versions of the newest revision onto each server that follows it, without installing
          anything. A new revision is staged automatically.
        </div>
        <table className="table">
          <thead>
            <tr>
              <th>Server</th>
              <th>Revision</th>
              <th>Staged</th>
              <th>Problems</th>
            </tr>
          </thead>
          <tbody>
            {(st.data?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={4} className="muted">
                  Nothing has been staged yet.
                </td>
              </tr>
            )}
            {(st.data?.items ?? []).map((s) => (
              <tr key={s.server_id}>
                <td>{names.get(s.server_id) ?? `server ${s.server_id}`}</td>
                <td>{s.rev}{s.rev !== st.data!.latest_rev ? " (not the newest)" : ""}</td>
                <td>
                  {s.done}/{s.total}
                </td>
                <td>{(s.failures ?? []).join("; ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {admin && (
          <div className="row">
            <button className="btn" disabled={stage.isPending} onClick={() => stage.mutate()}>
              Stage newest revision now
            </button>
            {stage.data && (
              <span className="muted">
                {stage.data.queued.length} server(s) queued; {stage.data.skipped.length} already complete
              </span>
            )}
          </div>
        )}
        <ErrorBox error={stage.error} />

        <h3>Patch cache</h3>
        {cache.data?.enabled ? (
          <div className="muted">
            {cache.data.files} file(s), {fmtMB(cache.data.bytes ?? 0)} of {fmtMB(cache.data.max_bytes ?? 0)}. Files of each
            baseline's newest {cache.data.keep_revisions} revisions are kept.
          </div>
        ) : (
          <div className="muted">The patch cache is not available.</div>
        )}
        <label>
          Where installs come from
          <select value={baseline.cache_mode} disabled={!admin} onChange={(e) => mode.mutate(e.target.value)}>
            <option value="repo_first">Repositories first, patch cache as the fallback</option>
            <option value="cache_only">Always from the patch cache</option>
          </select>
        </label>
        {admin && (
          <div className="row">
            <button className="btn" disabled={gc.isPending} onClick={() => gc.mutate()}>
              Clean up unused files
            </button>
            {gc.data && (
              <span className="muted">
                Removed {gc.data.files} file(s), {fmtMB(gc.data.bytes)}.
              </span>
            )}
          </div>
        )}
        <ErrorBox error={mode.error ?? gc.error} />
      </div>
    </QueryState>
  );
}

function FindingsTab({ id }: { id: number }) {
  const names = useServerNames();
  const q = useQuery({
    queryKey: ["baseline-alerts", id],
    queryFn: async () => (await api.get<List<BaselineAlert>>(`/baselines/${id}/alerts`)).items ?? [],
  });
  return (
    <QueryState query={q}>
      {(q.data ?? []).length === 0 ? (
        <div className="muted">No server needs attention for this baseline.</div>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>Server</th>
              <th>Package</th>
              <th>Wants</th>
              <th>Installed</th>
              <th>Finding</th>
            </tr>
          </thead>
          <tbody>
            {q.data!.map((a) => (
              <tr key={a.server_id + a.decision.name + (a.decision.arch ?? "")}>
                <td>{names.get(a.server_id) ?? `server ${a.server_id}`}</td>
                <td>{a.decision.name}</td>
                <td>{a.decision.want}</td>
                <td>{a.decision.installed ?? ""}</td>
                <td>
                  <Badge tone={ACTION_TONE[a.decision.action]}>{a.decision.action}</Badge> {a.decision.reason} {a.decision.notice}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </QueryState>
  );
}

function RevisionsTab({ baselineId, revs, admin }: { baselineId: number; revs: BaselineRevision[]; admin: boolean }) {
  const [shown, setShown] = useState<number | null>(null);
  const decide = useDecision(baselineId);
  return (
    <>
    <table className="table">
      <thead>
        <tr>
          <th>Revision</th>
          <th>Saved</th>
          <th>By</th>
          <th>Note</th>
          <th>Versions</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        {revs.map((r) => (
          <tr key={r.rev}>
            <td>{r.rev}</td>
            <td>{fmtTime(r.created_at)}</td>
            <td>{r.created_by}</td>
            <td>
              {r.note}
              {r.source_deployment_id ? ` (deployment ${r.source_deployment_id})` : ""}
            </td>
            <td>
              <button className="link-button" onClick={() => setShown(shown === r.rev ? null : r.rev)}>
                {r.entries.length} entries
              </button>
              {shown === r.rev && <pre>{entriesText(r.entries)}</pre>}
            </td>
            <td>
              {r.approved ? (
                <span className="muted">{r.approved_by && r.approved_by !== "deployment" ? `approved by ${r.approved_by}` : "in use"}</span>
              ) : (
                <>
                  <Badge tone="warn">waiting for approval</Badge>
                  {admin && (
                    <div className="row-right">
                      <button className="btn" disabled={decide.isPending} onClick={() => decide.mutate({ rev: r.rev, approve: true })}>
                        Approve
                      </button>
                      <button className="btn" disabled={decide.isPending} onClick={() => decide.mutate({ rev: r.rev, approve: false })}>
                        Reject
                      </button>
                    </div>
                  )}
                </>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
    <ErrorBox error={decide.error} />
    </>
  );
}

function ScopeTab({ baseline, admin }: { baseline: Baseline; admin: boolean }) {
  const qc = useQueryClient();
  const [release, setRelease] = useState(baseline.os_release);
  const [native, setNative] = useState(baseline.native_enforce);
  const save = useMutation({
    mutationFn: () => api.patch(`/baselines/${baseline.id}`, { os_release: release, native_enforce: baseline.kind === "deny" ? native : false }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["baselines"] });
      qc.invalidateQueries({ queryKey: ["native-locks"] });
    },
  });
  return (
    <div className="form">
      <label>
        Releases
        <input value={release} onChange={(e) => setRelease(e.target.value)} disabled={!admin} placeholder="ubuntu 24.04, rhel 9*, *Server 2019*" />
        <span className="hint">
          Comma-separated patterns, matched against the OS id and version (<code>ubuntu 24.04</code>) and against the OS name
          (<code>*Server 2019*</code>). Servers on other releases are shown as "not applicable". Empty means every release.
        </span>
      </label>
      {baseline.kind === "deny" ? (
        <label className="check">
          <input type="checkbox" checked={native} disabled={!admin} onChange={(e) => setNative(e.target.checked)} />
          Also block these versions in the servers' package managers
        </label>
      ) : (
        <p className="muted">Only a do-not-install baseline can be enforced in the servers' package managers.</p>
      )}
      {baseline.kind === "deny" && (
        <span className="hint">
          Version patterns such as <code>1.24.*</code> become an apt pin, a dnf version lock exclusion or a hidden Windows update. Ranges cannot be written
          there and stay enforced by Patchwright only. Each server's page lists the locks that were set.
        </span>
      )}
      {admin && (
        <div className="row-right">
          <button className="btn btn-primary" disabled={save.isPending} onClick={() => save.mutate()}>
            Save scope and enforcement
          </button>
        </div>
      )}
      <ErrorBox error={save.error} />
    </div>
  );
}

function useDecision(baselineId: number) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ rev, approve }: { rev: number; approve: boolean }) =>
      approve ? api.post(`/baselines/${baselineId}/revisions/${rev}/approve`, {}) : api.del(`/baselines/${baselineId}/revisions/${rev}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["baselines"] });
      qc.invalidateQueries({ queryKey: ["baseline-revisions"] });
      qc.invalidateQueries({ queryKey: ["baseline-staging"] });
    },
  });
}

function PublishingTab({ baseline, revs, admin }: { baseline: Baseline; revs: BaselineRevision[]; admin: boolean }) {
  const qc = useQueryClient();
  const groups = useGroups();
  const [group, setGroup] = useState(baseline.source_group_id ? String(baseline.source_group_id) : "");
  const [approval, setApproval] = useState(baseline.require_approval);
  const decide = useDecision(baseline.id);
  const save = useMutation({
    mutationFn: () =>
      api.patch(`/baselines/${baseline.id}`, { auto_publish: { source_group_id: group ? Number(group) : null, require_approval: approval } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["baselines"] }),
  });
  const pending = revs.filter((r) => !r.approved);
  return (
    <div className="form">
      <p className="muted">
        A successful deployment to the source group saves what it installed as the next revision of this baseline, and the servers that follow it
        download the new versions ahead of time. With approval required, the revision waits until someone approves it.
      </p>
      <label>
        Source group
        <select value={group} onChange={(e) => setGroup(e.target.value)} disabled={!admin}>
          <option value="">None: revisions are saved by hand</option>
          {groups.data?.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      <label className="check">
        <input type="checkbox" checked={approval} disabled={!admin || !group} onChange={(e) => setApproval(e.target.checked)} />
        Require approval before a published revision is used
      </label>
      {admin && (
        <div className="row-right">
          <button className="btn btn-primary" disabled={save.isPending} onClick={() => save.mutate()}>
            Save publishing settings
          </button>
        </div>
      )}
      <ErrorBox error={save.error} />
      <h4>Waiting for approval</h4>
      {pending.length === 0 ? (
        <p className="muted">No revision is waiting.</p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>Revision</th>
              <th>Published</th>
              <th>Note</th>
              <th>Versions</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {pending.map((r) => (
              <tr key={r.rev}>
                <td>{r.rev}</td>
                <td>{fmtTime(r.created_at)}</td>
                <td>{r.note}</td>
                <td>{r.entries.length}</td>
                <td>
                  {admin && (
                    <div className="row-right">
                      <button className="btn" disabled={decide.isPending} onClick={() => decide.mutate({ rev: r.rev, approve: true })}>
                        Approve
                      </button>
                      <button className="btn" disabled={decide.isPending} onClick={() => decide.mutate({ rev: r.rev, approve: false })}>
                        Reject
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <ErrorBox error={decide.error} />
    </div>
  );
}

const DRAFT_MODES = [
  { id: "", label: "Type the versions" },
  { id: "capture", label: "Servers as they are now" },
  { id: "rule", label: "A rule against available updates" },
  { id: "screen", label: "Screen hosts for a minimum" },
  { id: "import", label: "Import CSV or JSON" },
];

/** Proposes the entries of a new baseline from servers, a rule, a screening or a file. */
function DraftPanel({ onDraft }: { onDraft: (d: BaselineDraft) => void }) {
  const groups = useGroups();
  const [mode, setMode] = useState("");
  const [targets, setTargets] = useState<string[]>([]);
  const search = useServerSearch();
  const [rule, setRule] = useState("latest");
  const [packages, setPackages] = useState("");
  const [names, setNames] = useState("");
  const [format, setFormat] = useState("csv");
  const [data, setData] = useState("");
  const [result, setResult] = useState<BaselineDraft | null>(null);
  const propose = useMutation({
    mutationFn: () => {
      const list = (t: string) => t.split(/[\s,]+/).filter(Boolean);
      return api.post<BaselineDraft>("/baselines/draft", {
        mode,
        server_ids: targets.filter((t) => t.startsWith("s:")).map((t) => Number(t.slice(2))),
        group_ids: targets.filter((t) => t.startsWith("g:")).map((t) => Number(t.slice(2))),
        names: list(names),
        rule,
        packages: list(packages),
        format,
        data,
      });
    },
    onSuccess: (d) => {
      setResult(d);
      onDraft(d);
    },
  });
  return (
    <fieldset>
      <legend>Start from</legend>
      <select value={mode} onChange={(e) => { setMode(e.target.value); setResult(null); }} aria-label="Where the versions come from">
        {DRAFT_MODES.map((m) => (
          <option key={m.id} value={m.id}>
            {m.label}
          </option>
        ))}
      </select>
      {mode && mode !== "import" && (
        <>
          <label>
            Servers and groups
            <ServerFilter search={search} />
            <select
              multiple
              size={5}
              value={targets}
              onChange={(e) => {
                // Picks hidden by the current filter stay picked.
                const shown = new Set([...e.target.options].map((o) => o.value));
                setTargets([...targets.filter((t) => !shown.has(t)), ...[...e.target.selectedOptions].map((o) => o.value)]);
              }}
            >
              <optgroup label="Groups">
                {groups.data?.map((g) => (
                  <option key={g.id} value={`g:${g.id}`}>
                    {g.name}
                  </option>
                ))}
              </optgroup>
              <optgroup label="Servers">
                {search.servers.map((s) => (
                  <option key={s.id} value={`s:${s.id}`}>
                    {s.name}
                  </option>
                ))}
              </optgroup>
            </select>
          </label>
          {mode === "rule" && (
            <label>
              Rule
              <select value={rule} onChange={(e) => setRule(e.target.value)}>
                <option value="latest">Newest offered version of every package with an update</option>
                <option value="security">Security updates only</option>
                <option value="packages">Only the packages listed below</option>
              </select>
            </label>
          )}
          {mode === "rule" && rule === "packages" && (
            <label>
              Packages
              <input value={packages} onChange={(e) => setPackages(e.target.value)} placeholder="nginx openssl=3.0.13-0ubuntu3.1" />
              <span className="hint">A name takes the newest offered version; name=version takes exactly that one if it is offered.</span>
            </label>
          )}
          {mode !== "rule" && (
            <label>
              Only these packages (optional)
              <input value={names} onChange={(e) => setNames(e.target.value)} placeholder="openssl* nginx" />
            </label>
          )}
        </>
      )}
      {mode === "import" && (
        <>
          <label>
            Format
            <select value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="csv">CSV: name,version,arch</option>
              <option value="json">JSON: a list of name, version, arch</option>
            </select>
          </label>
          <label>
            Contents
            <textarea rows={5} value={data} onChange={(e) => setData(e.target.value)} placeholder={format === "csv" ? "name,version,arch\ncurl,8.5.0-2,amd64" : '[{"name": "curl", "version": "8.5.0-2"}]'} />
          </label>
        </>
      )}
      {mode && (
        <div className="row-right">
          <button type="button" className="btn" disabled={propose.isPending} onClick={() => propose.mutate()}>
            Propose versions
          </button>
        </div>
      )}
      <ErrorBox error={propose.error} />
      {result && <DraftReport d={result} />}
    </fieldset>
  );
}

function DraftReport({ d }: { d: BaselineDraft }) {
  return (
    <div className="hint">
      <p>
        {d.entries.length} version(s) proposed{d.servers ? ` from ${d.servers} server(s)` : ""}; they are in the box below, ready to edit.
        {d.kind === "minimum" && " The kind was set to Minimum."}
      </p>
      {d.skipped.length > 0 && (
        <p>
          Left out: {d.skipped.map((s) => `${s.name} (${s.reason})`).join("; ")}
        </p>
      )}
      {d.shortfalls.length > 0 && (
        <>
          <p>{d.shortfalls.length} host(s) are below this minimum:</p>
          <table className="table">
            <thead>
              <tr>
                <th>Server</th>
                <th>Package</th>
                <th>Installed</th>
                <th>Minimum</th>
              </tr>
            </thead>
            <tbody>
              {d.shortfalls.slice(0, 50).map((s) => (
                <tr key={`${s.server_id}/${s.name}`}>
                  <td>{s.server}</td>
                  <td>{s.name}</td>
                  <td>{s.installed}</td>
                  <td>{s.floor}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}

function AssignedTab({ baseline, revs, admin }: { baseline: Baseline; revs: BaselineRevision[]; admin: boolean }) {
  const qc = useQueryClient();
  const servers = useServers();
  const groups = useGroups();
  const asg = useQuery({
    queryKey: ["baseline-assignments", baseline.id],
    queryFn: async () => (await api.get<List<BaselineAssignment>>(`/baselines/${baseline.id}/assignments`)).items ?? [],
  });
  const [target, setTarget] = useState("");
  const search = useServerSearch();
  const [pin, setPin] = useState("");
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["baseline-assignments"] });
    qc.invalidateQueries({ queryKey: ["baselines"] });
    qc.invalidateQueries({ queryKey: ["baseline-target"] });
  };
  const [warnings, setWarnings] = useState<string[]>([]);
  const put = useMutation({
    mutationFn: (b: { group_id?: number; server_id?: number; pinned_rev: number | null }) =>
      api.put<{ warnings?: string[] }>(`/baselines/${baseline.id}/assignments`, b),
    onSuccess: (r) => {
      setWarnings(r?.warnings ?? []);
      setTarget("");
      setPin("");
      refresh();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/baseline-assignments/${id}`),
    onSuccess: refresh,
  });
  const groupName = (id: number | null) => groups.data?.find((g) => g.id === id)?.name ?? `group ${id}`;
  const serverName = (id: number | null) => servers.data?.find((s) => s.id === id)?.name ?? `server ${id}`;
  const add = () => {
    const [kind, id] = target.split(":");
    put.mutate({ [kind === "g" ? "group_id" : "server_id"]: Number(id), pinned_rev: pin ? Number(pin) : null });
  };
  return (
    <QueryState query={asg}>
      <div className="stack">
        <AssignWarnings warnings={warnings} onDismiss={() => setWarnings([])} />
        {(asg.data ?? []).length === 0 ? (
          <div className="muted">Nothing follows this baseline yet.</div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Assigned to</th>
                <th>Revision</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {asg.data!.map((a) => (
                <tr key={a.id}>
                  <td>{a.group_id ? `Group ${groupName(a.group_id)}` : `Server ${serverName(a.server_id)}`}</td>
                  <td>
                    {admin ? (
                      <select
                        value={a.pinned_rev ?? ""}
                        aria-label="Revision"
                        onChange={(e) =>
                          put.mutate({
                            ...(a.group_id ? { group_id: a.group_id } : { server_id: a.server_id! }),
                            pinned_rev: e.target.value ? Number(e.target.value) : null,
                          })
                        }
                      >
                        <option value="">Follow newest</option>
                        {revs.map((r) => (
                          <option key={r.rev} value={r.rev}>
                            Pinned to revision {r.rev}
                          </option>
                        ))}
                      </select>
                    ) : a.pinned_rev ? (
                      `pinned to ${a.pinned_rev}`
                    ) : (
                      "follows newest"
                    )}
                  </td>
                  <td>
                    {admin && (
                      <button className="btn" onClick={() => remove.mutate(a.id)}>
                        Remove
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {admin && (
          <div className="row">
            <ServerFilter search={search} />
            <select value={target} onChange={(e) => setTarget(e.target.value)} aria-label="Group or server to add">
              <option value="">Add a group or server…</option>
              <optgroup label="Groups">
                {(groups.data ?? []).map((g) => (
                  <option key={g.id} value={`g:${g.id}`}>
                    {g.name}
                  </option>
                ))}
              </optgroup>
              <optgroup label="Servers">
                {search.servers.map((s) => (
                  <option key={s.id} value={`s:${s.id}`}>
                    {s.name}
                  </option>
                ))}
              </optgroup>
            </select>
            <select value={pin} onChange={(e) => setPin(e.target.value)} aria-label="Revision to use">
              <option value="">Follow newest</option>
              {revs.map((r) => (
                <option key={r.rev} value={r.rev}>
                  Pinned to revision {r.rev}
                </option>
              ))}
            </select>
            <button className="btn" disabled={!target || put.isPending} onClick={add}>
              Assign
            </button>
          </div>
        )}
        <ErrorBox error={put.error ?? remove.error} />
      </div>
    </QueryState>
  );
}
