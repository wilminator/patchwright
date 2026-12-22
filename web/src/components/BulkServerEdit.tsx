// Edits several servers at once. It mirrors the single-server form (same
// sections, same order, same wording) with "leave unchanged" where a field
// needs one. Each server is its own PATCH, so every change is checked against
// the caller's rights exactly as a single edit is.

import { useState } from "react";
import { api } from "../api/client";
import { useCredentials, useGroups } from "../api/queries";
import type { Group, Server, Transport } from "../api/types";
import { useAuth } from "../auth";
import { TransportsField } from "./TransportsField";
import { ErrorBox, Modal, splitList } from "./ui";

type Keep = "" | "on" | "off"; // "" leaves the setting as it is
type GroupAction = "add" | "remove";
interface GroupRow {
  group: string; // "" until one is picked
  action: GroupAction;
}

export function BulkServerEdit({ servers, onClose }: { servers: Server[]; onClose: (changed: number) => void }) {
  const { can } = useAuth();
  const admin = can("admin"); // connection fields and groups are global-admin only
  const credentials = useCredentials(admin);
  const groups = useGroups();
  // A dynamic group (one with a rule) takes its members from the rule, so it is not offered here.
  const fixedGroups = (groups.data ?? []).filter((g) => !g.rule);

  const [changeTransports, setChangeTransports] = useState(false);
  const [transports, setTransports] = useState<Transport[]>(["ssh"]);
  const [credential, setCredential] = useState(""); // "" leave, "none", or an id
  const [https, setHttps] = useState<Keep>("");
  const [insecure, setInsecure] = useState<Keep>("");
  const [add, setAdd] = useState("");
  const [remove, setRemove] = useState("");
  // One row per group to change; the last row is always an empty chooser.
  const [groupRows, setGroupRows] = useState<GroupRow[]>([{ group: "", action: "add" }]);
  // A new group made from the selection, optionally with a default credential
  // that its members use when they have none of their own.
  const [newGroup, setNewGroup] = useState("");
  const [newGroupCred, setNewGroupCred] = useState("");

  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState<string[]>([]);
  const [changed, setChanged] = useState(0);
  const [done, setDone] = useState(false);

  const toAdd = splitList(add);
  const toRemove = splitList(remove);
  const changedGroups: [string, GroupAction][] = groupRows.filter((r) => r.group !== "").map((r) => [r.group, r.action]);

  // The fields to send for one server: only what would change.
  const patchFor = (s: Server): Record<string, unknown> => {
    const body: Record<string, unknown> = {};
    const set = new Set([...(s.tags ?? []), ...toAdd]);
    toRemove.forEach((t) => set.delete(t));
    const cur = s.tags ?? [];
    if (set.size !== cur.length || [...set].some((t) => !cur.includes(t))) body.tags = [...set];
    if (admin) {
      if (changeTransports && transports.length > 0 && transports.join(",") !== (s.transports ?? []).join(",")) {
        body.transports = transports;
      }
      if (credential === "none" && s.credential_id !== null) body.credential_id = null;
      if (credential && credential !== "none" && s.credential_id !== Number(credential)) body.credential_id = Number(credential);
      if (https && s.winrm_https !== (https === "on")) body.winrm_https = https === "on";
      if (insecure && s.winrm_insecure !== (insecure === "on")) body.winrm_insecure = insecure === "on";
    }
    return body;
  };
  const affected = servers.filter((s) => Object.keys(patchFor(s)).length > 0);
  const nothing = affected.length === 0 && changedGroups.length === 0 && !newGroup.trim();
  const tagsOnSelection = new Map<string, number>();
  servers.forEach((s) => (s.tags ?? []).forEach((t) => tagsOnSelection.set(t, (tagsOnSelection.get(t) ?? 0) + 1)));

  const apply = async () => {
    setBusy(true);
    const errs: string[] = [];
    let ok = 0;
    // Groups first; read each fresh so a stale list never drops members.
    const ids = servers.map((s) => s.id);
    if (newGroup.trim()) {
      try {
        await api.post("/groups", {
          name: newGroup.trim(),
          server_ids: ids,
          ...(newGroupCred ? { default_credential_id: Number(newGroupCred) } : {}),
        });
      } catch (e) {
        errs.push(`new group ${newGroup.trim()}: ${(e as Error).message}`);
      }
    }
    for (const [gid, change] of changedGroups) {
      try {
        const g = await api.get<Group>(`/groups/${gid}`);
        const members = new Set(g.server_ids ?? []);
        ids.forEach((i) => (change === "add" ? members.add(i) : members.delete(i)));
        await api.patch(`/groups/${gid}`, { server_ids: [...members] });
      } catch (e) {
        errs.push(`group ${(groups.data ?? []).find((x) => x.id === Number(gid))?.name ?? gid}: ${(e as Error).message}`);
      }
    }
    // Five servers at a time.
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
    setChanged(Math.max(ok, changedGroups.length > 0 || newGroup.trim() ? servers.length : 0));
    setErrors(errs);
    setBusy(false);
    setDone(true);
  };

  const keep = (v: Keep, set: (k: Keep) => void, label: string) => (
    <label>
      {label}
      <select value={v} onChange={(e) => set(e.target.value as Keep)}>
        <option value="">Leave as it is</option>
        <option value="on">On</option>
        <option value="off">Off</option>
      </select>
    </label>
  );

  return (
    <Modal wide title={`Edit ${servers.length} selected server(s)`} onClose={() => !busy && onClose(changed)}>
      {done ? (
        <div>
          <p>Done for {changed} server(s).</p>
          {errors.length > 0 && <ErrorBox error={new Error(`${errors.length} failed:\n${errors.join("\n")}`)} />}
          <button className="btn btn-primary" onClick={() => onClose(changed)}>
            Close
          </button>
        </div>
      ) : (
        <div className="form">
          {admin && (
            <fieldset>
              <legend>Connection</legend>
              <label className="check">
                <input type="checkbox" checked={changeTransports} onChange={(e) => setChangeTransports(e.target.checked)} />
                Change how Patchwright connects
              </label>
              {changeTransports && <TransportsField value={transports} onChange={setTransports} />}
              <label>
                Credential
                <select value={credential} onChange={(e) => setCredential(e.target.value)}>
                  <option value="">Leave as it is</option>
                  <option value="none">(none: a group&rsquo;s default, else agent only)</option>
                  {(credentials.data ?? []).map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name} ({c.kind}, {c.username})
                    </option>
                  ))}
                </select>
              </label>
              {keep(https, setHttps, "WinRM over HTTPS")}
              {keep(insecure, setInsecure, "Skip TLS certificate verification (lab only)")}
            </fieldset>
          )}

          <fieldset>
            <legend>Organization</legend>
            <label>
              Add these tags
              <input value={add} onChange={(e) => setAdd(e.target.value)} placeholder="comma separated, e.g. prod, web" autoFocus />
            </label>
            <label>
              Remove these tags
              <input value={remove} onChange={(e) => setRemove(e.target.value)} />
            </label>
            {tagsOnSelection.size > 0 && (
              <div className="hint">
                On the selection (click to remove):{" "}
                {[...tagsOnSelection.entries()].map(([t, n]) => (
                  <button
                    key={t}
                    type="button"
                    className="tag"
                    onClick={() => setRemove((r) => (splitList(r).includes(t) ? r : [r.trim(), t].filter(Boolean).join(", ")))}
                  >
                    {t} ({n})
                  </button>
                ))}
              </div>
            )}
            {admin && (
              <div className="field">
                <span className="field-label">New group from the selection</span>
                <label>
                  Name (leave empty for none)
                  <input value={newGroup} onChange={(e) => setNewGroup(e.target.value)} placeholder="e.g. Prod domain controllers" />
                </label>
                {newGroup.trim() && (
                  <label>
                    Default credential for its members (optional)
                    <select value={newGroupCred} onChange={(e) => setNewGroupCred(e.target.value)}>
                      <option value="">None</option>
                      {(credentials.data ?? []).map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} ({c.kind}, {c.username})
                        </option>
                      ))}
                    </select>
                    <span className="hint">Members without a credential of their own connect with it.</span>
                  </label>
                )}
              </div>
            )}
            {admin && fixedGroups.length > 0 && (
              <div className="field">
                <span className="field-label">Add to or remove from existing groups</span>
                {groupRows.map((row, i) => {
                  const taken = new Set(groupRows.filter((_, j) => j !== i).map((r) => r.group));
                  const options = fixedGroups.filter((g) => !taken.has(String(g.id)));
                  return (
                    <div className="row" key={i}>
                      <select
                        aria-label="Group"
                        value={row.group}
                        onChange={(e) =>
                          setGroupRows((rows) => {
                            const next = rows.map((r, j) => (j === i ? { ...r, group: e.target.value } : r));
                            // Keep one empty chooser at the end while groups remain.
                            const used = new Set(next.map((r) => r.group).filter(Boolean));
                            if (next.every((r) => r.group !== "") && used.size < fixedGroups.length) {
                              next.push({ group: "", action: "add" });
                            }
                            return next.filter((r, j) => r.group !== "" || j === next.length - 1);
                          })
                        }
                      >
                        <option value="">Choose a group…</option>
                        {options.map((g) => (
                          <option key={g.id} value={g.id}>
                            {g.name}
                          </option>
                        ))}
                      </select>
                      {row.group !== "" && (
                        <>
                          <select
                            aria-label="Add or remove"
                            value={row.action}
                            onChange={(e) =>
                              setGroupRows((rows) => rows.map((r, j) => (j === i ? { ...r, action: e.target.value as GroupAction } : r)))
                            }
                          >
                            <option value="add">Add the selected servers</option>
                            <option value="remove">Remove the selected servers</option>
                          </select>
                          <button
                            type="button"
                            className="btn btn-small"
                            aria-label="Do not change this group"
                            onClick={() =>
                              setGroupRows((rows) => {
                                const next = rows.filter((_, j) => j !== i);
                                if (next.length === 0 || next[next.length - 1].group !== "") next.push({ group: "", action: "add" });
                                return next;
                              })
                            }
                          >
                            ×
                          </button>
                        </>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </fieldset>

          <p className="hint">
            {affected.length} of {servers.length} server(s) would change
            {changedGroups.length > 0 && `, and ${changedGroups.length} group(s) change membership`}
            {newGroup.trim() && `, and group "${newGroup.trim()}" is created`}.
          </p>
          <div className="row">
            <button className="btn btn-primary" disabled={busy || nothing} onClick={apply}>
              {busy ? "Saving…" : "Save changes"}
            </button>
            <button className="btn" disabled={busy} onClick={() => onClose(changed)}>
              Cancel
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}
