// Sign-in page: local username/password, plus an SSO button when the
// server reports an enabled OIDC provider.

import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { API_BASE, api, qs } from "../api/client";
import type { Providers, User } from "../api/types";
import { useMeQuery } from "../auth";
import { ErrorBox } from "../components/ui";
import { SLOGAN } from "../brand";

/** Only allow same-site relative paths, so return_to can't bounce users off-site. */
function safeReturnTo(v: string | null): string {
  return v && v.startsWith("/") && !v.startsWith("//") && !v.startsWith("/login") ? v : "/servers";
}

export default function LoginPage() {
  const [params] = useSearchParams();
  const returnTo = safeReturnTo(params.get("return_to"));
  const navigate = useNavigate();
  const qc = useQueryClient();
  const me = useMeQuery();
  const providers = useQuery({
    queryKey: ["providers"],
    queryFn: () => api.get<Providers>("/auth/providers"),
  });

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  // Already signed in (e.g. after the OIDC callback): skip the form.
  if (me.data) return <Navigate to={returnTo} replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const user = await api.post<User>("/auth/login", { username, password });
      qc.setQueryData(["me"], user);
      navigate(returnTo, { replace: true });
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  }

  const oidc = providers.data?.oidc;
  const showLocal = providers.data?.local !== false;

  return (
    <div className="login-wrap">
      <div className="login-card">
        <h1 className="brand">Patchwright</h1>
        <p className="login-slogan">{SLOGAN}</p>
        {showLocal && (
          <form onSubmit={submit} className="stack">
            <label>
              Username
              <input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
            </label>
            <label>
              Password
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </label>
            <ErrorBox error={err} />
            <button className="btn btn-primary" disabled={busy}>
              {busy ? "Signing in…" : "Sign in"}
            </button>
          </form>
        )}
        {oidc?.enabled && (
          <>
            {showLocal && <div className="divider">or</div>}
            {/* A full-page navigation, not fetch: the IdP flow needs real redirects. */}
            <a className="btn btn-block" href={`${API_BASE}/auth/oidc/login${qs({ return_to: returnTo })}`}>
              Sign in with {oidc.name || "SSO"}
            </a>
          </>
        )}
      </div>
    </div>
  );
}
