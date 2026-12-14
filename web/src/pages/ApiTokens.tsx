// API tokens: bearer tokens for external programs, such as the tool that
// downloads error bundles. The secret is shown once, when the token is made.

import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { ApiToken } from "../api/types";
import { Ago, ConfirmButton, CopyButton, ErrorBox, fmtTime, PageHeader, QueryState } from "../components/ui";

export default function ApiTokensPage() {
  const qc = useQueryClient();
  const tokens = useQuery({
    queryKey: ["api-tokens"],
    queryFn: async () => (await api.get<{ items: ApiToken[] }>("/api-tokens")).items,
  });
  const [name, setName] = useState("");
  const [days, setDays] = useState(90);
  const [fresh, setFresh] = useState<ApiToken | null>(null);

  const create = useMutation({
    mutationFn: () => api.post<ApiToken>("/api-tokens", { name, expiry_days: days, scopes: ["bundles:read"] }),
    onSuccess: (t) => {
      setFresh(t);
      setName("");
      qc.invalidateQueries({ queryKey: ["api-tokens"] });
    },
  });
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/api-tokens/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["api-tokens"] }),
  });

  return (
    <>
      <PageHeader title="API tokens" />
      <p className="muted">
        A token lets a program such as <span className="mono">patchwright-forensics</span> list and download error bundles for the servers you
        can operate. It cannot do anything else, and it stops working when it expires or you revoke it.
      </p>
      {fresh?.token && (
        <div className="alert alert-warn" data-testid="new-token">
          <p>
            Copy the token for <b>{fresh.name}</b> now. It is not shown again.
          </p>
          <p>
            <span className="mono">{fresh.token}</span> <CopyButton text={fresh.token} />
          </p>
        </div>
      )}
      <form
        className="form"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <div className="row">
          <label>
            Name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="lab test runner" required maxLength={100} />
          </label>
          <label>
            Expires after (days)
            <input type="number" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} />
          </label>
          <button className="btn btn-primary" disabled={create.isPending || !name.trim()}>
            Create token
          </button>
        </div>
        <ErrorBox error={create.error} />
      </form>
      <ErrorBox error={del.error} />
      <QueryState query={tokens}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Ends in</th>
              <th>Allows</th>
              <th>Created</th>
              <th>Expires</th>
              <th>Last used</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(tokens.data ?? []).length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  No API tokens.
                </td>
              </tr>
            )}
            {(tokens.data ?? []).map((t) => (
              <tr key={t.id}>
                <td>{t.name}</td>
                <td className="mono">…{t.last_chars}</td>
                <td>{t.scopes.includes("bundles:read") ? "Download error bundles" : t.scopes.join(", ")}</td>
                <td>
                  <Ago iso={t.created_at} />
                </td>
                <td>{fmtTime(t.expires_at)}</td>
                <td>{t.last_used_at ? <Ago iso={t.last_used_at} /> : "never"}</td>
                <td className="row-actions">
                  <ConfirmButton
                    className="btn btn-small btn-danger-outline"
                    label="Revoke"
                    title={`Revoke ${t.name}?`}
                    message="Programs using this token stop working at once."
                    confirmLabel="Revoke"
                    danger
                    onConfirm={() => del.mutateAsync(t.id)}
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
