// Server groups. One kind of group serves four purposes (docs/groups.md):
//   - shared settings: a default credential for members without their own
//   - HA cluster: members reboot rolling while the redundancy rule holds
//   - dependencies: a group can be either end of a reboot dependency
//   - targets and access: deployment plans and scoped roles name groups
// The "Used for" column shows which of these each group does, so it is
// clear what editing or deleting it affects.

import BaselineTargetPanel from "../components/BaselineTargetPanel";
import { useEffect, useMemo, useState } from "react";
import { ScriptSettings, type ParamDef } from "../components/ScriptSettings";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useCredentials, useGroups, useServers } from "../api/queries";
import { ServerChecklist } from "../components/ServerPicker";
import type {
  DeploymentPlan,
  Group,
  List,
  RebootDependency,
  Server,
  User,
} from "../api/types";
import { useAuth } from "../auth";
import {
  Badge,
  ConfirmButton,
  ErrorBox,
  Modal,
  PageHeader,
  QueryState,
} from "../components/ui";
import {
  haSummary,
  parseRedundancy,
  redundancyLabel,
  redundancyParts,
  redundancyRule,
  type RedundancyMode,
} from "../graph/redundancy";
import { GroupSnapshotCell } from "./SnapshotPolicy";
import {
  GroupUpdateSourceCell,
  useGroupUpdateSources,
} from "./WindowsUpdateSource";

interface Usage {
  rules: number;
  plans: string[];
  users: number;
}

export default function GroupsPage() {
  const { can } = useAuth();
  const isAdmin = can("admin");
  const qc = useQueryClient();
  const groups = useGroups();
  const servers = useServers();
  const creds = useCredentials(isAdmin);
  const byId = useMemo(
    () => new Map((servers.data ?? []).map((s) => [s.id, s])),
    [servers.data],
  );
  const credName = new Map((creds.data ?? []).map((c) => [c.id, c.name]));
  const deps = useQuery({
    queryKey: ["reboot-deps", "all"],
    queryFn: async () =>
      (await api.get<List<RebootDependency>>("/reboot-dependencies")).items ??
      [],
  });
  const plans = useQuery({
    queryKey: ["deployment-plans"],
    queryFn: async () =>
      (await api.get<List<DeploymentPlan>>("/deployment-plans")).items ?? [],
  });
  const users = useQuery({
    queryKey: ["users"],
    queryFn: async () => (await api.get<List<User>>("/users")).items ?? [],
    enabled: isAdmin,
  });
  const usage = (g: Group): Usage => ({
    rules: (deps.data ?? []).filter(
      (d) => d.before_group_id === g.id || d.after_group_id === g.id,
    ).length,
    plans: (plans.data ?? [])
      .filter((p) => (p.target_group_ids ?? []).includes(g.id))
      .map((p) => p.name),
    users: (users.data ?? []).filter((u) =>
      (u.group_roles ?? []).some((b) => b.group_id === g.id),
    ).length,
  });
  const sources = new Map(
    (useGroupUpdateSources().data ?? []).map((g) => [g.group_id, g.source]),
  );
  const [editing, setEditing] = useState<Group | "new" | null>(null);
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/groups/${id}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["groups"] });
      qc.invalidateQueries({ queryKey: ["reboot-deps"] });
      qc.invalidateQueries({ queryKey: ["servers"] });
    },
  });

  return (
    <>
      <PageHeader title="Groups">
        <Link className="btn" to="/dependencies?view=groups">
          Dependency graph
        </Link>
        {isAdmin && (
          <button className="btn btn-primary" onClick={() => setEditing("new")}>
            Add group
          </button>
        )}
      </PageHeader>
      <p className="intro muted">
        A group is a named set of servers. The same group can share settings, be
        an HA cluster, be an end of reboot dependencies, and be a deployment
        target or access scope. See the operator guide (docs/groups.md).
      </p>
      <ErrorBox error={del.error} />
      <QueryState query={groups}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Description</th>
              <th>Servers</th>
              <th>Used for</th>
              <th title="Where Windows servers in this group get updates; a server's own setting wins">
                Windows update source
              </th>
              <th title="Default for the group's servers; a server's own snapshot policy wins">
                Pre-patch snapshot
              </th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(groups.data ?? []).length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  No groups.
                </td>
              </tr>
            )}
            {(groups.data ?? []).map((g) => {
              const u = usage(g);
              const ha = g.ha_cluster ? haSummary(g, byId) : null;
              return (
                <tr key={g.id}>
                  <td>{g.name}</td>
                  <td>{g.description}</td>
                  <td>
                    {g.rule && (
                      <div>
                        <Badge tone="info">rule</Badge> <code>{g.rule}</code>
                      </div>
                    )}
                    {(g.server_ids ?? []).map((id, i) => (
                      <span key={id}>
                        {i > 0 && ", "}
                        <Link to={`/servers/${id}`}>
                          {byId.get(id)?.name ?? id}
                        </Link>
                      </span>
                    ))}
                  </td>
                  <td className="badges">
                    {g.default_credential_id && (
                      <Badge tone="neutral">
                        credential:{" "}
                        {credName.get(g.default_credential_id) ?? "set"}
                      </Badge>
                    )}
                    {ha && (
                      <span title={ha.text}>
                        <Badge tone={ha.maxDown > 0 ? "info" : "warn"}>
                          HA {redundancyLabel(g.redundancy)}
                        </Badge>
                      </span>
                    )}
                    {u.rules > 0 && (
                      <Link to={`/dependencies?view=groups`}>
                        <Badge tone="info">
                          {u.rules} dependenc{u.rules === 1 ? "y" : "ies"}
                        </Badge>
                      </Link>
                    )}
                    {u.plans.length > 0 && (
                      <span title={u.plans.join(", ")}>
                        <Badge tone="neutral">
                          {u.plans.length} plan{u.plans.length === 1 ? "" : "s"}
                        </Badge>
                      </span>
                    )}
                    {u.users > 0 && (
                      <Badge tone="neutral">
                        access: {u.users} user{u.users === 1 ? "" : "s"}
                      </Badge>
                    )}
                  </td>
                  <td>
                    <GroupUpdateSourceCell
                      groupId={g.id}
                      source={sources.get(g.id) ?? "inherit"}
                      canEdit={isAdmin}
                    />
                  </td>
                  <td>
                    <GroupSnapshotCell groupId={g.id} canEdit={isAdmin} />
                  </td>
                  <td className="row-actions">
                    {isAdmin && (
                      <>
                        <button
                          className="btn btn-small"
                          onClick={() => setEditing(g)}
                        >
                          Edit
                        </button>
                        <ConfirmButton
                          className="btn btn-small btn-danger-outline"
                          label="Delete"
                          title={`Delete group ${g.name}?`}
                          message={<DeleteWarning g={g} u={u} />}
                          confirmLabel="Delete"
                          danger
                          onConfirm={() => del.mutateAsync(g.id)}
                        />
                      </>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </QueryState>
      {editing && (
        <GroupDialog
          group={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  );
}

function DeleteWarning({ g, u }: { g: Group; u: Usage }) {
  const items = [
    u.rules > 0 &&
      `${u.rules} reboot dependenc${u.rules === 1 ? "y" : "ies"} on this group will be deleted.`,
    u.plans.length > 0 &&
      `Deployment plan${u.plans.length === 1 ? "" : "s"} ${u.plans.join(", ")} target${u.plans.length === 1 ? "s" : ""} it and will fail to start until edited.`,
    u.users > 0 &&
      `${u.users} user${u.users === 1 ? " loses" : "s lose"} the access granted through it.`,
    g.default_credential_id &&
      "Members without their own credential lose the shared credential.",
    g.ha_cluster &&
      "Its members stop being treated as an HA cluster (they may reboot together).",
  ].filter(Boolean) as string[];
  return (
    <>
      <p>The servers themselves stay.</p>
      {items.length > 0 && (
        <ul>
          {items.map((t) => (
            <li key={t}>{t}</li>
          ))}
        </ul>
      )}
    </>
  );
}

interface Script {
  id: number;
  name: string;
  role: string;
  os_family: string;
  builtin: boolean;
  params?: ParamDef[];
}

function GroupDialog({
  group,
  onClose,
}: {
  group: Group | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const servers = useServers();
  const creds = useCredentials();
  const scripts = useQuery({
    queryKey: ["validation-scripts"],
    queryFn: async () =>
      (await api.get<List<Script>>("/validation-scripts")).items ?? [],
  });
  // The group's values for its scripts' settings, by script id.
  const [settings, setSettings] = useState<Record<number, Record<string, string>>>({});
  const saved = useQuery({
    queryKey: ["script-settings", "group", group?.id],
    enabled: !!group,
    queryFn: async () =>
      (await api.get<List<{ script_id: number; params: Record<string, string> }>>(`/script-settings/group/${group!.id}`)).items ?? [],
  });
  useEffect(() => {
    if (saved.data) setSettings(Object.fromEntries(saved.data.map((r) => [r.script_id, r.params ?? {}])));
  }, [saved.data]);
  const [name, setName] = useState(group?.name ?? "");
  const [description, setDescription] = useState(group?.description ?? "");
  const [members, setMembers] = useState<Set<number>>(
    new Set(group?.server_ids ?? []),
  );
  // A group is either a fixed list or a rule (a Servers search expression).
  const [byRule, setByRule] = useState(!!group?.rule);
  const [rule, setRule] = useState(group?.rule ?? "");
  const ruleText = rule.trim();
  const ruleMatches = useQuery({
    queryKey: ["servers", "rule-preview", ruleText],
    enabled: byRule && ruleText !== "",
    retry: false,
    queryFn: async () =>
      (await api.get<List<Server>>(`/servers?q=${encodeURIComponent(ruleText)}`)).items ?? [],
  });
  const memberIds = byRule ? (ruleMatches.data ?? []).map((s) => s.id) : [...members];
  const [cred, setCred] = useState<number | null>(
    group?.default_credential_id ?? null,
  );
  const [ha, setHa] = useState(group?.ha_cluster ?? false);
  const initial = redundancyParts(group?.redundancy ?? "N+1");
  const [mode, setMode] = useState<RedundancyMode>(initial.mode);
  const [dial, setDial] = useState(initial.n);
  const redundancy = redundancyRule(mode, dial);
  const [settleMin, setSettleMin] = useState(
    String((group?.settle_seconds ?? 300) / 60),
  );
  const [drain, setDrain] = useState<number | null>(
    group?.drain_script_id ?? null,
  );
  const [validation, setValidation] = useState<number | null>(
    group?.validation_script_id ?? null,
  );
  const [resume, setResume] = useState<number | null>(
    group?.resume_script_id ?? null,
  );

  const red = parseRedundancy(redundancy);
  const byId = new Map((servers.data ?? []).map((s) => [s.id, s]));
  const preview =
    ha && typeof red !== "string"
      ? haSummary(
          {
            server_ids: memberIds,
            redundancy: red.text,
            settle_seconds: Number(settleMin) * 60,
            drain_script_id: drain,
            validation_script_id: validation,
            resume_script_id: resume,
          },
          byId,
        )
      : null;

  const save = useMutation({
    mutationFn: () => {
      const body = {
        name,
        description,
        ...(byRule ? { rule: ruleText } : { rule: "", server_ids: [...members] }),
        default_credential_id: cred,
        ha_cluster: ha,
        redundancy: typeof red === "string" ? redundancy : red.text,
        settle_seconds: Math.max(1, Math.round(Number(settleMin) * 60)),
        drain_script_id: drain,
        validation_script_id: validation,
        resume_script_id: resume,
      };
      return (group
        ? api.patch<Group>(`/groups/${group.id}`, body)
        : api.post<Group>("/groups", body)
      ).then(async (g) => {
        // Settings of the scripts this group uses are saved with the group.
        const id = g?.id ?? group?.id;
        if (ha && id) {
          for (const sid of new Set([drain, validation, resume])) {
            const sc = (scripts.data ?? []).find((x) => x.id === sid);
            if (sid && sc && (sc.params ?? []).length > 0) {
              await api.put(`/script-settings/group/${id}/${sid}`, { params: settings[sid] ?? {} });
            }
          }
        }
        return g;
      });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["script-settings"] });
      qc.invalidateQueries({ queryKey: ["groups"] });
      qc.invalidateQueries({ queryKey: ["servers"] });
      onClose();
    },
  });

  const scriptSelect = (
    value: number | null,
    set: (v: number | null) => void,
    label: string,
    role: string,
  ) => (
    <select
      value={value ?? ""}
      onChange={(e) => set(e.target.value ? Number(e.target.value) : null)}
      aria-label={label}
    >
      <option value="">None</option>
      {(scripts.data ?? [])
        .filter((s) => s.role === role || s.role === "")
        .map((s) => (
          <option key={s.id} value={s.id}>
            {s.name.replace(/^Built-in: /, "")}
            {s.builtin ? " (built-in)" : ""}
          </option>
        ))}
    </select>
  );

  const settingsFor = (id: number | null) => {
    const sc = (scripts.data ?? []).find((x) => x.id === id);
    if (!sc || (sc.params ?? []).length === 0) return null;
    return (
      <details className="script-settings-box">
        <summary>Settings: {sc.name.replace(/^Built-in: /, "")}</summary>
        <ScriptSettings
          script={sc}
          values={settings[sc.id] ?? {}}
          onChange={(v) => setSettings((m) => ({ ...m, [sc.id]: v }))}
          serverId={[...members][0]}
        />
      </details>
    );
  };

  return (
    <Modal
      title={group ? `Edit ${group.name}` : "Add group"}
      onClose={onClose}
      wide
    >
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <label>
          Name
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
        </label>
        <label>
          Description
          <input
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </label>
        <div className="field">
          <span className="field-label">Members</span>
          <div className="check-grid">
            <label className="check">
              <input type="radio" name="membership" checked={!byRule} onChange={() => setByRule(false)} />
              Fixed list
            </label>
            <label className="check">
              <input type="radio" name="membership" checked={byRule} onChange={() => setByRule(true)} />
              By rule
            </label>
          </div>
        </div>
        {byRule ? (
          <div className="field">
            <span className="field-label">
              Rule: servers matching this search ({ruleText ? (ruleMatches.data ?? []).length : 0} now)
            </span>
            <input
              value={rule}
              onChange={(e) => setRule(e.target.value)}
              placeholder='tag:prod os:windows -name:test'
              aria-label="Rule"
              required
            />
            <p className="hint">
              Same syntax as the Servers search box (name, addr, tag, os; AND, OR, NOT, parentheses; not group:).
              Servers join and leave on their own as they are added, retagged or rescanned.
            </p>
            {ruleMatches.error && <ErrorBox error={ruleMatches.error} />}
            {ruleMatches.data && (
              <p className="hint">{ruleMatches.data.map((s) => s.name).join(", ") || "No servers match."}</p>
            )}
          </div>
        ) : (
          <ServerChecklist
            value={[...members]}
            onChange={(ids) => setMembers(new Set(ids))}
        />
        )}

        <fieldset>
          <legend>Shared settings</legend>
          <label>
            Default credential
            <select
              value={cred ?? ""}
              onChange={(e) =>
                setCred(e.target.value ? Number(e.target.value) : null)
              }
            >
              <option value="">None</option>
              {(creds.data ?? []).map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.kind}, {c.username})
                </option>
              ))}
            </select>
            <span className="hint">
              Used by members that have no credential of their own. If a server
              is in several groups with a default, the first group by name wins;
              the server page shows which one.
            </span>
          </label>
        </fieldset>

        <fieldset>
          <legend>HA cluster</legend>
          <label className="check">
            <input
              type="checkbox"
              checked={ha}
              onChange={(e) => setHa(e.target.checked)}
            />
            These servers are nodes of one highly available service
          </label>
          {ha && (
            <>
              <div className="field">
                <span className="field-label">Redundancy</span>
                <div className="row">
                  <select
                    value={mode}
                    onChange={(e) => setMode(e.target.value as RedundancyMode)}
                    aria-label="Redundancy mode"
                  >
                    <option value="spares">N+ (spare members)</option>
                    <option value="majority">Majority</option>
                    <option value="minimum">Minimum online</option>
                  </select>
                  {mode !== "majority" && (
                    <input
                      type="number"
                      min={0}
                      step={1}
                      className="dial"
                      value={dial}
                      onChange={(e) =>
                        setDial(
                          Math.max(0, Math.floor(Number(e.target.value) || 0)),
                        )
                      }
                      aria-label={
                        mode === "spares"
                          ? "Spare members"
                          : "Minimum members online"
                      }
                    />
                  )}
                </div>
                <span className="hint">
                  {mode === "spares" &&
                    `N+${dial}: ${dial} spare${dial === 1 ? "" : "s"}, so at most ${dial} member${dial === 1 ? "" : "s"} down at a time.`}
                  {mode === "majority" &&
                    "Majority: more than half of the members stay online (quorum), for example 2 of 3 or 3 of 5."}
                  {mode === "minimum" &&
                    `At least ${dial} member${dial === 1 ? "" : "s"} must stay online, however many there are.`}
                </span>
              </div>
              <div className="field">
                <span className="field-label">
                  What happens to each node, in order
                </span>
                <ol className="steps">
                  <li>
                    <b>1. Drain</b> (optional script, before the reboot): move
                    roles away, enter standby.
                    {scriptSelect(drain, setDrain, "Drain script", "drain")}
                    {settingsFor(drain)}
                  </li>
                  <li>
                    <b>2. Reboot</b> the node (the deployment does this).
                  </li>
                  <li>
                    <b>3. Settle:</b> the node must stay up for
                    <input
                      type="number"
                      min="0.1"
                      step="any"
                      className="dial"
                      value={settleMin}
                      onChange={(e) => setSettleMin(e.target.value)}
                      aria-label="Minutes up before a node counts as online"
                    />
                    minutes.
                  </li>
                  <li>
                    <b>4. Validate:</b>{" "}
                    <span>
                      the deployment plan&apos;s own checks always run (see{" "}
                      <Link to="/deployments">Deployments</Link>). Optionally
                      add a cluster health check:
                    </span>
                    {scriptSelect(
                      validation,
                      setValidation,
                      "Cluster validation script",
                      "validation",
                    )}
                    {settingsFor(validation)}
                    <span className="hint">
                      Must pass before the node counts as online. Use it to ask
                      the cluster itself, for example &ldquo;node is Up and
                      resynchronized&rdquo;.
                    </span>
                  </li>
                  <li>
                    <b>5. Resume</b> (optional script, after validation): rejoin
                    the cluster.
                    {scriptSelect(resume, setResume, "Resume script", "resume")}
                    {settingsFor(resume)}
                  </li>
                </ol>
                <span className="hint">
                  Only then does the node count as online and the next one may
                  start. Scripts come from{" "}
                  <Link to="/validation-scripts">Validation scripts</Link> and
                  exit 0 on success.
                </span>
              </div>
              {typeof red === "string" ? (
                <div className="alert alert-error">{red}</div>
              ) : (
                preview && (
                  <div
                    className={
                      preview.maxDown > 0
                        ? "alert alert-info"
                        : "alert alert-warn"
                    }
                  >
                    {preview.text}
                  </div>
                )
              )}
            </>
          )}
        </fieldset>

        {group && (
          <fieldset>
            <legend>Baselines and holds</legend>
            <BaselineTargetPanel groupId={group.id} canEdit />
          </fieldset>
        )}

        <ErrorBox error={save.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn btn-primary"
            disabled={save.isPending || (ha && typeof red === "string")}
          >
            Save
          </button>
        </div>
      </form>
    </Modal>
  );
}
