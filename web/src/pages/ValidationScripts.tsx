// Phase 2: health-check scripts run after patching/reboot. Scripts are
// versioned: editing the content creates a new version instead of
// overwriting, so a deployment can record exactly what it ran.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { List, Loose } from "../api/types";
import { useAuth } from "../auth";
import { col, ResourcePage } from "../components/ResourcePage";
import { ErrorBox, Modal, QueryState, fmtTime } from "../components/ui";

export default function ValidationScriptsPage() {
  const { can } = useAuth();
  const [versionsOf, setVersionsOf] = useState<Loose | null>(null);
  return (
    <>
      <ResourcePage
        title="Validation scripts"
        path="/validation-scripts"
        queryKey="validation-scripts"
        intro="Scripts run on a server after updates or a reboot; a non-zero exit code fails validation. Only admins can edit them because they execute on servers."
        canEdit={can("admin")}
        defaults={{ os_family: "linux", timeout_seconds: 300 }}
        fields={[
          { name: "name", label: "Name", required: true },
          { name: "description", label: "Description" },
          { name: "os_family", label: "OS family", type: "select", options: ["linux", "windows"], required: true },
          { name: "timeout_seconds", label: "Timeout (seconds)", type: "number" },
          {
            name: "content",
            label: "Script (initial version)",
            type: "textarea",
            placeholder: "#!/bin/sh\nsystemctl is-active nginx",
            // Shown on create only; later edits go through "Versions".
            when: (v) => v.id === undefined,
          },
        ]}
        columns={[
          col("Name", "name"),
          col("OS", "os_family"),
          col("Latest version", "latest_version"),
          col("Description", "description"),
        ]}
        rowActions={(r) => (
          <button className="btn btn-small" onClick={() => setVersionsOf(r)}>
            Versions
          </button>
        )}
      />
      {versionsOf && <VersionsDialog script={versionsOf} canEdit={can("admin")} onClose={() => setVersionsOf(null)} />}
    </>
  );
}

function VersionsDialog({ script, canEdit, onClose }: { script: Loose; canEdit: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const path = `/validation-scripts/${script.id}/versions`;
  const versions = useQuery({
    queryKey: ["validation-scripts", script.id, "versions"],
    queryFn: async () => (await api.get<List<Loose>>(path)).items ?? [],
  });
  const rows = versions.data ?? [];
  const [shown, setShown] = useState<Loose | null>(null);
  const latest = rows.reduce<Loose | null>((a, b) => (!a || Number(b.version) > Number(a.version) ? b : a), null);
  const [draft, setDraft] = useState<string | null>(null);

  const add = useMutation({
    mutationFn: (content: string) => api.post(path, { content }),
    onSuccess: () => {
      setDraft(null);
      qc.invalidateQueries({ queryKey: ["validation-scripts"] });
    },
  });

  return (
    <Modal title={`Versions of ${String(script.name)}`} onClose={onClose} wide>
      <QueryState query={versions}>
        <table className="table">
          <thead>
            <tr>
              <th>Version</th>
              <th>Created</th>
              <th>By</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((v) => (
              <tr key={String(v.version ?? v.id)}>
                <td>v{String(v.version ?? v.id)}</td>
                <td>{fmtTime(v.created_at as string)}</td>
                <td>{String(v.created_by ?? "")}</td>
                <td>
                  <button className="btn btn-small" onClick={() => setShown(v)}>
                    View
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {shown && <pre className="output">{String(shown.content ?? "")}</pre>}
        {canEdit && draft === null && (
          <button className="btn" onClick={() => setDraft(String(latest?.content ?? ""))}>
            New version…
          </button>
        )}
        {draft !== null && (
          <div className="form">
            <label>
              New version content
              <textarea rows={12} className="mono" spellCheck={false} value={draft} onChange={(e) => setDraft(e.target.value)} />
            </label>
            <ErrorBox error={add.error} />
            <div className="row-right">
              <button className="btn" onClick={() => setDraft(null)}>
                Cancel
              </button>
              <button className="btn btn-primary" disabled={add.isPending} onClick={() => add.mutate(draft)}>
                Save as new version
              </button>
            </div>
          </div>
        )}
      </QueryState>
    </Modal>
  );
}
