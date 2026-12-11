// Windows update source: where a Windows server's Update Agent looks for
// updates when Patchwright scans or installs. The default ("inherit") ends
// up as "device": whatever the server is configured for (WSUS by policy,
// or Windows/Microsoft Update). A server or a group can instead bypass
// WSUS. See docs/windows-update-source.md.

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { GroupUpdateSource, List, Server, ServerUpdateSource, UpdateSource } from "../api/types";
import { Badge, ErrorBox, fmtTime } from "../components/ui";

export const SOURCE_LABELS: Record<UpdateSource, string> = {
  inherit: "Inherit (groups, else device)",
  device: "Device configuration (WSUS if set)",
  microsoft_update: "Microsoft Update (bypass WSUS)",
  windows_update: "Windows Update only (bypass WSUS)",
};

const SHORT: Record<UpdateSource, string> = {
  inherit: "inherit",
  device: "device configuration",
  microsoft_update: "Microsoft Update",
  windows_update: "Windows Update",
};

function SourceSelect({
  value,
  onChange,
  disabled,
  inheritLabel,
}: {
  value: UpdateSource;
  onChange: (v: UpdateSource) => void;
  disabled?: boolean;
  inheritLabel?: string;
}) {
  return (
    <select value={value} disabled={disabled} onChange={(e) => onChange(e.target.value as UpdateSource)}>
      {(Object.keys(SOURCE_LABELS) as UpdateSource[]).map((k) => (
        <option key={k} value={k}>
          {k === "inherit" && inheritLabel ? inheritLabel : SOURCE_LABELS[k]}
        </option>
      ))}
    </select>
  );
}

/** Card on the server page: setting, effective source, detected config. */
export function ServerUpdateSourcePanel({ server, canEdit }: { server: Server; canEdit: boolean }) {
  const qc = useQueryClient();
  const key = ["servers", server.id, "windows-update"];
  const q = useQuery({ queryKey: key, queryFn: () => api.get<ServerUpdateSource>(`/servers/${server.id}/windows-update`) });
  const save = useMutation({
    mutationFn: (source: UpdateSource) => api.put<ServerUpdateSource>(`/servers/${server.id}/windows-update`, { source }),
    onSuccess: (v) => qc.setQueryData(key, v),
  });
  const v = q.data;
  if (!v) return null;
  const d = v.detected;

  return (
    <div className="card">
      <h3>Windows update source</h3>
      <dl className="props props-grid">
        <dt>Setting</dt>
        <dd>
          {canEdit ? (
            <SourceSelect value={v.source} disabled={save.isPending} onChange={(s) => save.mutate(s)} />
          ) : (
            SOURCE_LABELS[v.source]
          )}
        </dd>
        <dt>Used by jobs</dt>
        <dd>
          <Badge tone={v.effective === "device" ? "neutral" : "info"}>{SHORT[v.effective]}</Badge>{" "}
          <span className="muted small">{v.effective_reason}</span>
        </dd>
        <dt>Device configuration</dt>
        <dd>
          {d ? (
            <>
              {d.use_wsus && d.wsus_server ? (
                <>
                  WSUS <span className="mono small">{d.wsus_server}</span>
                </>
              ) : (
                (d.default_service || "Windows Update") + " (no WSUS policy)"
              )}
              {d.no_internet && (
                <>
                  {" "}
                  <Badge tone="warn">internet update locations blocked by policy</Badge>
                </>
              )}
              {d.microsoft_update_registered && (
                <>
                  {" "}
                  <Badge>Microsoft Update registered</Badge>
                </>
              )}
              <span className="muted small"> · detected {fmtTime(v.detected_at)}</span>
            </>
          ) : (
            <span className="muted">not detected yet (scan the server)</span>
          )}
        </dd>
      </dl>
      {v.warning && <div className="alert alert-warn">{v.warning}</div>}
      <ErrorBox error={save.error} />
    </div>
  );
}

/** All groups' settings, for the Groups page column. */
export function useGroupUpdateSources() {
  return useQuery({
    queryKey: ["windows-update", "groups"],
    queryFn: async () => (await api.get<List<GroupUpdateSource>>("/windows-update/groups")).items ?? [],
  });
}

/** Per-group select (admins) or label (everyone else) on the Groups page. */
export function GroupUpdateSourceCell({ groupId, source, canEdit }: { groupId: number; source: UpdateSource; canEdit: boolean }) {
  const qc = useQueryClient();
  const save = useMutation({
    mutationFn: (s: UpdateSource) => api.put(`/groups/${groupId}/windows-update`, { source: s }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["windows-update"] });
      qc.invalidateQueries({ queryKey: ["servers"] }); // server panels show group settings
    },
  });
  if (!canEdit) return <span>{source === "inherit" ? <span className="muted">no preference</span> : SHORT[source]}</span>;
  return (
    <>
      <SourceSelect value={source} disabled={save.isPending} onChange={(s) => save.mutate(s)} inheritLabel="No preference" />
      <ErrorBox error={save.error} />
    </>
  );
}
