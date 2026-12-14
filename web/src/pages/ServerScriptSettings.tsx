// "Script settings" tab of the server page (docs/builtin-scripts.md).
//   GET /script-settings/server/{id}, PUT /script-settings/server/{id}/{script}
// Values set here are this server's own: they win over the values of a
// plan or a group for the same script, so a web server and a database
// server can share one validation script and still be checked against
// their own services.

import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { List, Server } from "../api/types";
import { useAuth } from "../auth";
import { ScriptSettings, withSettings, type ScriptWithParams } from "../components/ScriptSettings";
import { ErrorBox } from "../components/ui";

export default function ServerScriptSettingsTab({ server }: { server: Server }) {
  const { canOn } = useAuth();
  const canEdit = canOn("admin", server.group_ids);
  const qc = useQueryClient();
  const scripts = useQuery({
    queryKey: ["validation-scripts"],
    queryFn: async () => (await api.get<List<ScriptWithParams>>("/validation-scripts")).items ?? [],
  });
  const key = ["script-settings", "server", server.id];
  const saved = useQuery({
    queryKey: key,
    queryFn: async () => (await api.get<List<{ script_id: number; params: Record<string, string> }>>(`/script-settings/server/${server.id}`)).items ?? [],
  });
  const usable = withSettings(scripts.data);
  const [sid, setSid] = useState<number | "">("");
  const [values, setValues] = useState<Record<string, string>>({});
  const chosen = usable.find((s) => s.id === sid);
  useEffect(() => {
    const row = (saved.data ?? []).find((r) => r.script_id === sid);
    setValues(row?.params ?? {});
  }, [sid, saved.data]);
  const save = useMutation({
    mutationFn: (p: Record<string, string>) => api.put(`/script-settings/server/${server.id}/${sid}`, { params: p }),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
  });
  const withValues = (saved.data ?? []).filter((r) => Object.keys(r.params ?? {}).length > 0);

  return (
    <div>
      <p>
        Settings of a validation, capture, drain or resume script that apply to <b>{server.name}</b> only. They win over the
        values of a deployment plan or an HA group for the same script. A blank field uses the plan&apos;s, the group&apos;s or the
        script&apos;s own value.
      </p>
      {withValues.length > 0 && (
        <table className="table">
          <thead>
            <tr>
              <th>Script</th>
              <th>Values for this server</th>
            </tr>
          </thead>
          <tbody>
            {withValues.map((r) => (
              <tr key={r.script_id}>
                <td>{String(usable.find((s) => s.id === r.script_id)?.name ?? `script ${r.script_id}`).replace(/^Built-in: /, "")}</td>
                <td className="mono small">
                  {Object.entries(r.params)
                    .map(([k, v]) => `${k} = ${v}`)
                    .join("; ")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <ErrorBox error={save.error} />
      <div className="field">
        <span className="field-label">Script</span>
        <select value={sid} onChange={(e) => setSid(e.target.value ? Number(e.target.value) : "")} aria-label="Script to set values for">
          <option value="">Choose a script...</option>
          {usable
            .filter((s) => !s.os_family || !server.os_family || s.os_family === server.os_family)
            .map((s) => (
              <option key={s.id} value={s.id}>
                {s.name.replace(/^Built-in: /, "")} ({s.role || "any role"})
              </option>
            ))}
        </select>
      </div>
      {chosen && (
        <>
          <ScriptSettings script={chosen} values={values} onChange={setValues} serverId={server.id} />
          {canEdit && (
            <div className="row">
              <button className="btn btn-primary" disabled={save.isPending} onClick={() => save.mutate(values)}>
                Save for this server
              </button>
              <button
                className="btn"
                disabled={save.isPending}
                onClick={() => {
                  setValues({});
                  save.mutate({});
                }}
              >
                Clear
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
