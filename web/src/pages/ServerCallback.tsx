// Reboot callback tab of the server page (docs/reboot-callback.md).
//   GET/PUT /servers/{id}/reboot-callback   viewer reads, admin on the server changes
// Off by default. "Follow the global setting" lets Settings decide; "On"
// and "Off" override it for this one server.

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { RebootCallbackChoice, RebootCallbackMode, Server } from "../api/types";
import { useAuth } from "../auth";
import { ErrorBox } from "../components/ui";

export default function ServerCallbackTab({ server }: { server: Server }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const key = ["reboot-callback", server.id];
  const q = useQuery({ queryKey: key, queryFn: () => api.get<RebootCallbackChoice>(`/servers/${server.id}/reboot-callback`) });
  const save = useMutation({
    mutationFn: (mode: RebootCallbackMode) => api.put<RebootCallbackChoice>(`/servers/${server.id}/reboot-callback`, { mode }),
    onSuccess: (v) => qc.setQueryData(key, v),
  });
  const c = q.data;
  return (
    <div>
      <p>
        When on, a reboot job leaves a one-time script on this server that reports back after the restart, so Patchwright
        continues as soon as the server is up. Nothing stays installed. If the report never arrives, Patchwright polls as usual.
      </p>
      <ErrorBox error={q.error ?? save.error} />
      {c && (
        <>
          <label>
            Reboot callback for this server
            <select value={c.mode} disabled={!can("admin") || save.isPending} onChange={(e) => save.mutate(e.target.value as RebootCallbackMode)}>
              <option value="default">Follow the global setting</option>
              <option value="on">On</option>
              <option value="off">Off</option>
            </select>
          </label>
          <p className="muted small">
            {c.available
              ? c.effective
                ? "Reboots of this server use the callback."
                : "Reboots of this server do not use the callback."
              : "Not available: PATCHWRIGHT_PUBLIC_URL is not an https address, so a script on the server could not report back."}
          </p>
        </>
      )}
    </div>
  );
}
