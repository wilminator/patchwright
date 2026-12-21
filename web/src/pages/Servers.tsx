// Server inventory: filters, a dense table, and bulk scan.

import { useCallback, useMemo, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { useCredentials, useGroups, useServers } from "../api/queries";
import type { Group, Job, List, Server, Transport } from "../api/types";
import { useAuth } from "../auth";
import { familyChoices, matchesOS, releaseChoices } from "../lib/osFilter";
import { Ago, Badge, ErrorBox, Modal, PageHeader, QueryState, SearchBox, TriCheckbox, splitList } from "../components/ui";

export default function ServersPage() {
  const { can, canOn } = useAuth();
  const qc = useQueryClient();

  // Filters live in the URL so a filtered view can be bookmarked or shared.
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const osFamily = params.get("os_family") ?? "";
  const reboot = params.get("reboot_required") === "true";
  const hasUpdates = params.get("has_updates") === "true";
  const setParam = useCallback(
    (key: string, value: string) =>
      setParams(
        (p) => {
          if (value) p.set(key, value);
          else p.delete(key);
          return p;
        },
        { replace: true },
      ),
    [setParams],
  );

  const osRelease = params.get("os_release") ?? "";
  // The OS filters are applied here (not by the API) so the dropdowns can be
  // built from the whole inventory and offer only families/releases that exist.
  const servers = useServers({ q, reboot_required: reboot, has_updates: hasUpdates });
  const everyone = useServers();
  const all = useMemo(() => everyone.data ?? [], [everyone.data]);
  const families = useMemo(() => familyChoices(all), [all]);
  const releases = useMemo(() => (osFamily ? releaseChoices(all, osFamily) : []), [all, osFamily]);
  const rows = useMemo(
    () => (servers.data ?? []).filter((s) => matchesOS(s, osFamily, osRelease)),
    [servers.data, osFamily, osRelease],
  );

  const [selected, setSelected] = useState<Set<number>>(new Set());
  const visibleSelected = rows.filter((s) => selected.has(s.id));
  const toggle = (id: number) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const [notice, setNotice] = useState("");
  const [tagging, setTagging] = useState(false);
  const scan = useMutation({
    mutationFn: (ids: number[]) => api.post<List<Job>>("/servers/scan", { server_ids: ids }),
    onSuccess: (res) => {
      setNotice(`Queued ${res.items?.length ?? 0} scan job(s).`);
      setSelected(new Set());
      qc.invalidateQueries({ queryKey: ["jobs"] });
    },
  });

  // Bulk scan is allowed if the user can scan every selected server.
  const canScanSelected =
    visibleSelected.length > 0 && visibleSelected.every((s) => canOn("operator", s.group_ids));

  return (
    <>
      <PageHeader title="Servers">
        {can("operator") || rows.some((s) => canOn("operator", s.group_ids)) ? (
          <button
            className="btn"
            disabled={!canScanSelected || scan.isPending}
            onClick={() => scan.mutate(visibleSelected.map((s) => s.id))}
          >
            Scan selected{visibleSelected.length ? ` (${visibleSelected.length})` : ""}
          </button>
        ) : null}
        {visibleSelected.length > 0 && visibleSelected.every((s) => canOn("admin", s.group_ids)) && (
          <button className="btn" onClick={() => setTagging(true)}>
            Edit selected ({visibleSelected.length})
          </button>
        )}
        {can("admin") && (
          <Link className="btn btn-primary" to="/servers/new">
            Add server
          </Link>
        )}
      </PageHeader>

      <div className="toolbar">
        <SearchBox value={q} onChange={(v) => setParam("q", v)} placeholder="Search name, address, tag…" />
        <select
          aria-label="OS family"
          value={osFamily}
          onChange={(e) =>
            setParams(
              (p) => {
                if (e.target.value) p.set("os_family", e.target.value);
                else p.delete("os_family");
                p.delete("os_release"); // releases belong to the family
                return p;
              },
              { replace: true },
            )
          }
        >
          <option value="">All OS families</option>
          {families.map((f) => (
            <option key={f.value} value={f.value}>{f.label}</option>
          ))}
        </select>
        {releases.length > 0 && (
          <select aria-label="OS release" value={osRelease} onChange={(e) => setParam("os_release", e.target.value)}>
            <option value="">All releases</option>
            {releases.map((r) => (
              <option key={r} value={r}>{r}</option>
            ))}
          </select>
        )}
        <label className="check">
          <input type="checkbox" checked={reboot} onChange={(e) => setParam("reboot_required", e.target.checked ? "true" : "")} />
          Reboot required
        </label>
        <label className="check">
          <input type="checkbox" checked={hasUpdates} onChange={(e) => setParam("has_updates", e.target.checked ? "true" : "")} />
          Has updates
        </label>
      </div>

      <ErrorBox error={scan.error} />
      {notice && <div className="alert alert-ok">{notice} <Link to="/jobs">View jobs</Link></div>}

      <QueryState query={servers}>
        <table className="table">
          <thead>
            <tr>
              <th className="col-check">
                <TriCheckbox
                  label="Select all"
                  checked={rows.length > 0 && visibleSelected.length === rows.length}
                  indeterminate={visibleSelected.length > 0 && visibleSelected.length < rows.length}
                  onChange={(v) => setSelected(v ? new Set(rows.map((s) => s.id)) : new Set())}
                />
              </th>
              <th>Name</th>
              <th>Address</th>
              <th>OS</th>
              <th className="num">Pending</th>
              <th className="num">Security</th>
              <th>Reboot</th>
              <th>Last scan</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={8} className="empty">
                  No servers match.
                </td>
              </tr>
            )}
            {rows.map((s) => (
              <tr key={s.id} className={selected.has(s.id) ? "selected" : ""}>
                <td className="col-check">
                  <input type="checkbox" aria-label={`Select ${s.name}`} checked={selected.has(s.id)} onChange={() => toggle(s.id)} />
                </td>
                <td>
                  <Link to={`/servers/${s.id}`}>{s.name}</Link>
                  {(s.tags ?? []).map((t) => (
                    <span key={t} className="tag">
                      {t}
                    </span>
                  ))}
                </td>
                <td className="mono">{s.address}</td>
                <td>
                  {s.os_name || s.os_family || <span className="muted">unknown</span>}
                  {s.support_notice && (
                    <>
                      {" "}
                      <span title={s.support_notice}>
                        <Badge tone="warn">unsupported</Badge>
                      </span>
                    </>
                  )}
                </td>
                <td className="num">{s.pending_updates || <span className="muted">0</span>}</td>
                <td className="num">
                  {s.security_updates ? <Badge tone="danger">{s.security_updates}</Badge> : <span className="muted">0</span>}
                </td>
                <td>{s.reboot_required ? <Badge tone="warn">required</Badge> : null}</td>
                <td>
                  <Ago iso={s.last_scan_at} />
                  {s.last_scan_status === "error" && (
                    <span title={s.last_scan_error}>
                      {" "}
                      <Badge tone="danger">error</Badge>
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {tagging && (
        <BulkTagsDialog
          servers={visibleSelected}
          onClose={(changed) => {
            setTagging(false);
            if (changed) {
              setNotice(`Updated ${changed} server(s).`);
              qc.invalidateQueries({ queryKey: ["servers"] });
              qc.invalidateQueries({ queryKey: ["groups"] });
            }
          }}
        />
      )}
    </>
  );
}

/** Adds and removes tags on several servers at once. */
function BulkTagsDialog({ servers, onClose }: { servers: Server[]; onClose: (changed: number) => void }) {
  const { can } = useAuth();
  const groups = useGroups();
  const credentials = useCredentials(can("admin"));
  // Connection settings (global admins only, as when editing one server).
  const [transportChoice, setTransportChoice] = useState("");
  const [credentialChoice, setCredentialChoice] = useState(""); // "" leave, "inherit", or an id
  // Group membership is stored on the group; only global admins may edit groups.
  const [addGroups, setAddGroups] = useState<Set<number>>(new Set());
  const [removeGroups, setRemoveGroups] = useState<Set<number>>(new Set());
  const [add, setAdd] = useState("");
  const [remove, setRemove] = useState("");
  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState<string[]>([]);
  const [changed, setChanged] = useState(0);
  const [done, setDone] = useState(false);

  const toAdd = splitList(add);
  const toRemove = splitList(remove);
  const newTags = (s: Server) => {
    const set = new Set([...(s.tags ?? []), ...toAdd]);
    toRemove.forEach((t) => set.delete(t));
    return [...set];
  };
  const wantTransports = transportChoice ? (transportChoice.split(",") as Transport[]) : null;
  // The fields to send for one server: only what would change.
  const patchFor = (s: Server): Record<string, unknown> => {
    const body: Record<string, unknown> = {};
    const next = newTags(s);
    const cur = s.tags ?? [];
    if (next.length !== cur.length || next.some((t) => !cur.includes(t))) body.tags = next;
    if (wantTransports && wantTransports.join(",") !== (s.transports ?? []).join(",")) body.transports = wantTransports;
    if (credentialChoice === "inherit" && s.credential_id !== null) body.credential_id = null;
    if (credentialChoice && credentialChoice !== "inherit" && s.credential_id !== Number(credentialChoice)) {
      body.credential_id = Number(credentialChoice);
    }
    return body;
  };
  const affected = servers.filter((s) => Object.keys(patchFor(s)).length > 0);
  const groupChanges = addGroups.size + removeGroups.size;
  const flip = (set: Set<number>, other: Set<number>, setSet: (s: Set<number>) => void, setOther: (s: Set<number>) => void, id: number) => {
    const next = new Set(set);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSet(next);
    if (other.has(id)) {
      const o = new Set(other);
      o.delete(id);
      setOther(o);
    }
  };

  // Tags seen on the selection, as one-click choices for the remove box.
  const counts = new Map<string, number>();
  servers.forEach((s) => (s.tags ?? []).forEach((t) => counts.set(t, (counts.get(t) ?? 0) + 1)));

  const apply = async () => {
    setBusy(true);
    setErrors([]);
    const errs: string[] = [];
    let ok = 0;
    // Groups first: read each group fresh so a stale list never drops members.
    const ids = servers.map((s) => s.id);
    for (const gid of new Set([...addGroups, ...removeGroups])) {
      try {
        const g = await api.get<Group>(`/groups/${gid}`);
        const members = new Set(g.server_ids ?? []);
        if (addGroups.has(gid)) ids.forEach((i) => members.add(i));
        else ids.forEach((i) => members.delete(i));
        await api.patch(`/groups/${gid}`, { server_ids: [...members] });
      } catch (e) {
        errs.push(`group ${(groups.data ?? []).find((x) => x.id === gid)?.name ?? gid}: ${(e as Error).message}`);
      }
    }
    // Five at a time: each server is its own request, so each one is checked
    // against the caller's rights on that server.
    for (let i = 0; i < affected.length; i += 5) {
      await Promise.all(
        affected.slice(i, i + 5).map(async (s) => {
          try {
            await api.patch(`/servers/${s.id}`, patchFor(s));
            ok++;
          } catch (e) {
            errs.push(`${s.name}: ${(e as Error).message}`);
          }
        }),
      );
    }
    setChanged(Math.max(ok, groupChanges > 0 ? servers.length : 0));
    setErrors(errs);
    setBusy(false);
    setDone(true);
  };

  return (
    <Modal title={`Edit ${servers.length} selected server(s)`} onClose={() => !busy && onClose(changed)}>
      {!done ? (
        <div className="form">
          <label>
            Add these tags (comma separated)
            <input value={add} onChange={(e) => setAdd(e.target.value)} placeholder="prod, dc" autoFocus />
          </label>
          <label>
            Remove these tags (comma separated)
            <input value={remove} onChange={(e) => setRemove(e.target.value)} />
          </label>
          {counts.size > 0 && (
            <div className="hint">
              On the selection:{" "}
              {[...counts.entries()].map(([t, n]) => (
                <button
                  key={t}
                  type="button"
                  className="tag"
                  title="Add to the remove list"
                  onClick={() => setRemove((r) => (splitList(r).includes(t) ? r : [r.trim(), t].filter(Boolean).join(", ")))}
                >
                  {t} ({n})
                </button>
              ))}
            </div>
          )}
          {can("admin") && (
            <fieldset>
              <legend>Connection</legend>
              <label>
                How Patchwright connects (tried in this order)
                <select value={transportChoice} onChange={(e) => setTransportChoice(e.target.value)}>
                  <option value="">Leave as it is</option>
                  <option value="ssh">SSH only</option>
                  <option value="winrm">WinRM only</option>
                  <option value="ssh,winrm">SSH, then WinRM</option>
                  <option value="winrm,ssh">WinRM, then SSH</option>
                  <option value="rpc">RPC (SMB) only</option>
                  <option value="agent">Agent only</option>
                </select>
              </label>
              <label>
                Credential
                <select value={credentialChoice} onChange={(e) => setCredentialChoice(e.target.value)}>
                  <option value="">Leave as it is</option>
                  <option value="inherit">None: use the group&rsquo;s credential</option>
                  {(credentials.data ?? []).map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name}
                    </option>
                  ))}
                </select>
              </label>
            </fieldset>
          )}
          {can("admin") && (groups.data ?? []).length > 0 && (
            <div className="form-row">
              <fieldset>
                <legend>Add to groups</legend>
                {(groups.data ?? []).map((g) => (
                  <label key={g.id} className="check">
                    <input
                      type="checkbox"
                      checked={addGroups.has(g.id)}
                      onChange={() => flip(addGroups, removeGroups, setAddGroups, setRemoveGroups, g.id)}
                    />
                    {g.name}
                  </label>
                ))}
              </fieldset>
              <fieldset>
                <legend>Remove from groups</legend>
                {(groups.data ?? []).map((g) => (
                  <label key={g.id} className="check">
                    <input
                      type="checkbox"
                      checked={removeGroups.has(g.id)}
                      onChange={() => flip(removeGroups, addGroups, setRemoveGroups, setAddGroups, g.id)}
                    />
                    {g.name}
                  </label>
                ))}
              </fieldset>
            </div>
          )}
          <p className="hint">
            {affected.length} of {servers.length} server(s) would change.
            {groupChanges > 0 && ` ${groupChanges} group(s) change membership.`}
          </p>
          <div className="form-actions">
            <button className="btn btn-primary" disabled={busy || (affected.length === 0 && groupChanges === 0)} onClick={apply}>
              {busy ? "Updating…" : "Apply to " + servers.length + " server(s)"}
            </button>
            <button className="btn" disabled={busy} onClick={() => onClose(changed)}>
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <div>
          <p>Done for {changed} server(s).</p>
          {errors.length > 0 && (
            <ErrorBox error={new Error(`${errors.length} failed:\n${errors.join("\n")}`)} />
          )}
          <button className="btn btn-primary" onClick={() => onClose(changed)}>
            Close
          </button>
        </div>
      )}
    </Modal>
  );
}
