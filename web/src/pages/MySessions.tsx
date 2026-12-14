// Your command-line logins (pwctl and similar tools). Each can be ended here.

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { CliSession } from "../api/types";
import { Ago, ConfirmButton, ErrorBox, fmtTime, PageHeader, QueryState } from "../components/ui";

export default function MySessionsPage() {
  const qc = useQueryClient();
  const sessions = useQuery({
    queryKey: ["cli-sessions"],
    queryFn: async () => (await api.get<{ items: CliSession[] }>("/auth/sessions")).items,
  });
  const revoke = useMutation({
    mutationFn: (id: number) => api.del(`/auth/sessions/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["cli-sessions"] }),
  });
  return (
    <>
      <PageHeader title="My sessions" />
      <p className="muted">
        Command-line tools you signed in with, for example <span className="mono">pwctl login</span>. Each acts as you with all your roles. End
        any you do not recognise.
      </p>
      <ErrorBox error={revoke.error} />
      <QueryState query={sessions}>
        <table className="table">
          <thead>
            <tr>
              <th>Tool</th>
              <th>Signed in</th>
              <th>Last used</th>
              <th>Ends unless used again</th>
              <th>Ends at the latest</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(sessions.data ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No command-line sign-ins.
                </td>
              </tr>
            )}
            {(sessions.data ?? []).map((s) => (
              <tr key={s.id}>
                <td>{s.client_name}</td>
                <td>
                  <Ago iso={s.created_at} />
                </td>
                <td>{s.last_used_at ? <Ago iso={s.last_used_at} /> : "never"}</td>
                <td>{fmtTime(s.expires_at)}</td>
                <td>{fmtTime(s.ends_at)}</td>
                <td className="row-actions">
                  <ConfirmButton
                    className="btn btn-small btn-danger-outline"
                    label="End"
                    title={`End ${s.client_name}?`}
                    message="The tool is signed out at once."
                    confirmLabel="End session"
                    danger
                    onConfirm={() => revoke.mutateAsync(s.id)}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
    </>
  );
}
