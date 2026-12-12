// Version baselines: named lists of exact versions with numbered, never
// edited revisions. Servers and groups follow a baseline's newest revision
// or stay pinned to one; a plan that applies baselines installs exactly
// those versions.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { Baseline, BaselineAlert, BaselineAssignment, BaselineRevision, BaselineStaging, List, PatchCacheStats } from "../api/types";
import { useServerNames, useServers, useGroups } from "../api/queries";
import { useAuth } from "../auth";
import { Badge, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState, Tabs, fmtTime } from "../components/ui";
import { entriesText, parseEntries } from "../lib/baselineEntries";
import { ACTION_TONE, useAlerts, useBaselines } from "../components/BaselineTargetPanel";

const ENTRY_HELP: Record<string, string> = {
  standard: "One entry per line: package (or KB number), exact version, and optionally the architecture.",
  minimum: "One entry per line: package (or KB number), the lowest acceptable version, and optionally the architecture.",
  deny: "One entry per line: package (or KB number), the versions to keep out (1.24.* or >=1.2,<1.5; * means every version), and optionally the architecture.",
};

const KIND_LABEL: Record<string, string> = { standard: "Standard", minimum: "Minimum", deny: "Do not install" };

export default function BaselinesPage() {
  const { can } = useAuth();
  const admin = can("admin");
  const list = useBaselines();
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const alerts = useAlerts();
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
        numbered revision; earlier revisions never change. Assign baselines to groups and servers, then turn on{" "}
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
                  <td>{b.os_family || "any"}</td>
                  <td>{b.latest_rev}</td>
                  <td>{b.assigned}</td>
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
  const [text, setText] = useState("");
  const create = useMutation({
    mutationFn: () =>
      api.post<Baseline>("/baselines", { name, description, os_family: os, kind, entries: parseEntries(text) }),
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
          Versions
          <textarea rows={8} value={text} onChange={(e) => setText(e.target.value)} placeholder={kind === "deny" ? "nginx 1.24.*\nopenssl >=3.0.0,<3.0.5" : "curl 8.6.0-1 amd64\nnginx 1.26.0-1"} required />
          <span className="hint">{ENTRY_HELP[kind]}</span>
        </label>
        <ErrorBox error={create.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={create.isPending}>
            Create
          </button>
        </div>
      </form>
    </Modal>
  );
}

type DetailTab = "entries" | "revisions" | "assigned" | "findings" | "staging";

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
          { id: "findings", label: "Needs attention" },
          ...(baseline.kind === "standard" ? [{ id: "staging" as DetailTab, label: "Staging and cache" }] : []),
        ]}
      />
      <div className="tab-panel">
        {tab === "entries" && <EntriesTab id={baseline.id} kind={baseline.kind} newest={revs[0]} admin={admin} />}
        {tab === "revisions" && <RevisionsTab revs={revs} />}
        {tab === "findings" && <FindingsTab id={baseline.id} />}
        {tab === "staging" && <StagingTab baseline={baseline} admin={admin} />}
        {tab === "assigned" && <AssignedTab baseline={baseline} revs={revs} admin={admin} />}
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

function RevisionsTab({ revs }: { revs: BaselineRevision[] }) {
  const [shown, setShown] = useState<number | null>(null);
  return (
    <table className="table">
      <thead>
        <tr>
          <th>Revision</th>
          <th>Saved</th>
          <th>By</th>
          <th>Note</th>
          <th>Versions</th>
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
          </tr>
        ))}
      </tbody>
    </table>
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
  const [pin, setPin] = useState("");
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["baseline-assignments"] });
    qc.invalidateQueries({ queryKey: ["baselines"] });
    qc.invalidateQueries({ queryKey: ["baseline-target"] });
  };
  const put = useMutation({
    mutationFn: (b: { group_id?: number; server_id?: number; pinned_rev: number | null }) =>
      api.put(`/baselines/${baseline.id}/assignments`, b),
    onSuccess: () => {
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
                {(servers.data ?? []).map((s) => (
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
