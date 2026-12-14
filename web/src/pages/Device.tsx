// Approve a command-line login. A tool such as pwctl shows a code; the
// person signs in here (SSO included) and approves it. The tool then acts
// as that person, with all their roles.

import { useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { useAuth } from "../auth";
import { ErrorBox, fmtTime, PageHeader } from "../components/ui";

interface Lookup {
  client_name: string;
  user_code: string;
  expires_at: string;
}

export default function DevicePage() {
  const { user } = useAuth();
  const [params] = useSearchParams();
  const [code, setCode] = useState(params.get("code") ?? "");
  const [found, setFound] = useState<Lookup | null>(null);
  const [result, setResult] = useState<"approved" | "denied" | null>(null);

  const lookup = useMutation({
    mutationFn: () => api.get<Lookup>(`/auth/device/${encodeURIComponent(code.trim())}`),
    onSuccess: setFound,
  });
  const decide = useMutation({
    mutationFn: (approve: boolean) => api.post("/auth/device/approve", { user_code: found!.user_code, approve }).then(() => approve),
    onSuccess: (approved) => setResult(approved ? "approved" : "denied"),
  });

  return (
    <>
      <PageHeader title="Command-line sign-in" />
      {result ? (
        <div className={result === "approved" ? "alert alert-ok" : "alert alert-warn"} data-testid="device-result">
          {result === "approved"
            ? "Approved. You can return to your terminal: it signs in on its own."
            : "Denied. The command-line tool was not signed in."}
        </div>
      ) : found ? (
        <div className="stack">
          <dl className="props">
            <dt>Tool</dt>
            <dd>{found.client_name}</dd>
            <dt>Code</dt>
            <dd className="mono">{found.user_code}</dd>
            <dt>Valid until</dt>
            <dd>{fmtTime(found.expires_at)}</dd>
          </dl>
          <div className="alert alert-warn">
            Approve only if you started this sign-in just now and the code above is the one your terminal shows. The tool will act as{" "}
            <b>{user.username}</b> with all your roles until you end it on My sessions.
          </div>
          <ErrorBox error={decide.error} />
          <div className="row">
            <button className="btn btn-primary" disabled={decide.isPending} onClick={() => decide.mutate(true)}>
              Approve
            </button>
            <button className="btn" disabled={decide.isPending} onClick={() => decide.mutate(false)}>
              Deny
            </button>
          </div>
        </div>
      ) : (
        <form
          className="form"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            lookup.mutate();
          }}
        >
          <p className="muted">Enter the code your command-line tool shows, for example from <span className="mono">pwctl login</span>.</p>
          <label>
            Code
            <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="BCDF-GHJK" autoFocus required />
          </label>
          <ErrorBox error={lookup.error} />
          <div className="row">
            <button className="btn btn-primary" disabled={lookup.isPending || !code.trim()}>
              Continue
            </button>
          </div>
        </form>
      )}
    </>
  );
}
