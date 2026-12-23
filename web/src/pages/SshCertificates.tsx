// SSH certificates: Patchwright's own certificate authority. Servers that
// trust it accept short-lived certificates, so a Linux sign-in needs no
// stored password or key. The CA's private key is sealed and never shown.

import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { SshCaKey, SshCaSettings, SshCaStatus } from "../api/types";
import { useAuth } from "../auth";
import { useCredentials, useServers } from "../api/queries";
import { ServerChecklist } from "../components/ServerPicker";
import { Ago, Badge, ConfirmButton, CopyButton, ErrorBox, fmtTime, PageHeader, QueryState } from "../components/ui";

const useSshCa = (enabled: boolean) =>
  useQuery({ queryKey: ["ssh-ca"], queryFn: () => api.get<SshCaStatus>("/ssh-ca"), enabled });

const STATE_LABEL: Record<SshCaKey["state"], string> = {
  active: "Signing",
  pending: "Next (published, not signing yet)",
  previous: "Previous (still published)",
  retired: "Retired",
};
const STATE_TONE: Record<SshCaKey["state"], string> = { active: "ok", pending: "info", previous: "warn", retired: "neutral" };

function keyDates(k: SshCaKey) {
  switch (k.state) {
    case "pending":
      return <>starts signing {fmtTime(k.activate_at)}</>;
    case "previous":
      return <>retired {fmtTime(k.retire_at)}</>;
    case "retired":
      return <>retired {fmtTime(k.retired_at)}</>;
    default:
      return <>since {fmtTime(k.activated_at ?? k.created_at)}</>;
  }
}

export default function SshCertificatesPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const ca = useSshCa(can("admin"));
  const rotate = useMutation({
    mutationFn: (immediately: boolean) => api.post("/ssh-ca/rotate", { immediately }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ssh-ca"] }),
  });
  if (!can("admin")) return <div className="alert alert-error">Only admins can manage SSH certificates.</div>;
  const rotating = ca.data?.keys.some((k) => k.state === "pending");

  return (
    <>
      <PageHeader title="SSH certificates">
        <ConfirmButton
          className="btn btn-primary"
          label="Rotate CA"
          title="Rotate the certificate authority?"
          message="A new CA key is published now and starts signing after the overlap. Servers fetch it with their hourly refresh, so none loses access."
          confirmLabel="Rotate"
          disabled={rotating}
          onConfirm={() => rotate.mutateAsync(false)}
        />
        <ConfirmButton
          className="btn btn-small btn-danger-outline"
          label="Rotate now (leak)"
          title="Replace the CA immediately?"
          message="The new key signs at once and every older key is retired at once. Use this only if the CA key may have leaked: servers that have not fetched the new key refuse Patchwright until they do."
          confirmLabel="Replace now"
          danger
          onConfirm={() => rotate.mutateAsync(true)}
        />
      </PageHeader>
      <p className="muted">
        Linux servers that trust this certificate authority accept a certificate Patchwright signs for each connection,
        valid for a few minutes. Nothing is stored for the account, and the CA&apos;s private key is encrypted and can
        never be displayed. Set a credential's <em>SSH signs in with</em> to <em>Patchwright certificate</em> to sign in this way.
      </p>
      <ErrorBox error={rotate.error} />
      <QueryState query={ca}>
        {ca.data && (
          <>
            <h3>Set up a server</h3>
            <p className="muted">Run this on a Linux server. It asks what it needs and can also run unattended.</p>
            <pre className="output">{ca.data.setup_command}</pre>
            <div className="row-right">
              <CopyButton text={ca.data.setup_command} label="Copy command" />
            </div>
            <h3>CA keys</h3>
            <table className="table">
              <thead>
                <tr>
                  <th>State</th>
                  <th>Fingerprint</th>
                  <th>Created</th>
                  <th>Dates</th>
                </tr>
              </thead>
              <tbody>
                {ca.data.keys.length === 0 && (
                  <tr>
                    <td colSpan={4} className="empty">
                      The CA key is created the first time a server fetches it or a certificate is signed.
                    </td>
                  </tr>
                )}
                {ca.data.keys.map((k) => (
                  <tr key={k.id}>
                    <td>
                      <Badge tone={STATE_TONE[k.state]}>{STATE_LABEL[k.state]}</Badge>
                    </td>
                    <td className="mono">{k.fingerprint}</td>
                    <td>
                      <Ago iso={k.created_at} />
                    </td>
                    <td>{keyDates(k)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <SetupServers />
            <SettingsForm settings={ca.data.settings} />
          </>
        )}
      </QueryState>
    </>
  );
}

function SettingsForm({ settings }: { settings: SshCaSettings }) {
  const qc = useQueryClient();
  const [s, setS] = useState(settings);
  const save = useMutation({
    mutationFn: () => api.put("/ssh-ca/settings", s),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ssh-ca"] }),
  });
  const num = (k: keyof SshCaSettings) => (e: React.ChangeEvent<HTMLInputElement>) => setS({ ...s, [k]: Number(e.target.value) });
  return (
    <form
      className="form"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <h3>Settings</h3>
      <label className="check">
        <input type="checkbox" checked={s.auto_rotate} onChange={(e) => setS({ ...s, auto_rotate: e.target.checked })} />
        Rotate the CA automatically
      </label>
      <label>
        Rotate every (days)
        <input type="number" min={1} value={s.rotate_days} onChange={num("rotate_days")} />
      </label>
      <label>
        Overlap (days): a new key is published this long before it signs, and the old one stays published this long after
        <input type="number" min={1} value={s.overlap_days} onChange={num("overlap_days")} />
      </label>
      <label>
        Certificate lifetime (minutes)
        <input type="number" min={1} max={1440} value={s.cert_minutes} onChange={num("cert_minutes")} />
      </label>
      <label>
        Only accept certificates from these addresses (optional)
        <input
          value={s.source_address}
          placeholder="10.0.0.5, 10.1.0.0/16"
          onChange={(e) => setS({ ...s, source_address: e.target.value })}
        />
      </label>
      <ErrorBox error={save.error} />
      <div className="row-right">
        <button className="btn btn-primary" disabled={save.isPending}>
          Save
        </button>
      </div>
    </form>
  );
}

interface BootstrapStep {
  name: string;
  status: string;
  detail?: string;
}
interface BootstrapResult {
  server_id: number;
  ok: boolean;
  applied: boolean;
  steps: BootstrapStep[];
}

/** Bootstraps Patchwright's own access to chosen servers, Linux and Windows. */
function SetupServers() {
  const servers = useServers();
  const creds = useCredentials(true);
  const certCreds = (creds.data ?? []).filter((c) => c.ssh_auth === "cert");
  const [ids, setIds] = useState<number[]>([]);
  const [oneTime, setOneTime] = useState(false);
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [credId, setCredId] = useState(0);
  const [apply, setApply] = useState(false);
  const [account, setAccount] = useState("");
  const [group, setGroup] = useState(false);
  const [sudoRule, setSudoRule] = useState(true);
  const [refresh, setRefresh] = useState(true);
  const [winrm, setWinrm] = useState(false);
  const [results, setResults] = useState<BootstrapResult[] | null>(null);
  const names = new Map((servers.data ?? []).map((s) => [s.id, s.name]));
  const run = useMutation({
    mutationFn: () =>
      api.post<{ items: BootstrapResult[] }>("/bootstrap", {
        server_ids: ids,
        login: oneTime ? { username: user, password: pass } : null,
        credential_id: credId,
        apply: apply && credId !== 0,
        account: sudoRule ? account : "",
        group,
        refresh,
        winrm,
      }),
    onSuccess: (r) => {
      setResults(r.items);
      setPass("");
    },
  });
  return (
    <form
      className="form"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        run.mutate();
      }}
    >
      <h3>Bootstrap access to servers</h3>
      <p className="muted">
        Sets up Patchwright&apos;s own ongoing access on Linux and Windows servers in one pass. Linux servers trust the CA
        above (and can get a sudo rule); Windows servers get OpenSSH Server, a firewall rule and the CA. Up to 50 servers at
        a time.
      </p>
      <ServerChecklist value={ids} onChange={setIds} />
      <label className="check">
        <input type="checkbox" checked={oneTime} onChange={(e) => setOneTime(e.target.checked)} />
        Use a one-time login instead of each server&apos;s stored credential
      </label>
      {oneTime && (
        <>
          <label>
            Login (a sudo-capable account on Linux, an administrator on Windows)
            <input value={user} onChange={(e) => setUser(e.target.value)} placeholder={"CORP\\admin"} required />
          </label>
          <label>
            Password (used for this run only, never stored)
            <input type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} required />
          </label>
        </>
      )}
      <label className="check">
        <input type="checkbox" checked={sudoRule} onChange={(e) => setSudoRule(e.target.checked)} />
        Linux: let an account use sudo without a password
      </label>
      {sudoRule && (
        <>
          <label>
            Account or group
            <input value={account} onChange={(e) => setAccount(e.target.value)} placeholder={"CORP\\svc-patch"} required />
          </label>
          <label className="check">
            <input type="checkbox" checked={group} onChange={(e) => setGroup(e.target.checked)} />
            That is a group
          </label>
        </>
      )}
      <label className="check">
        <input type="checkbox" checked={refresh} onChange={(e) => setRefresh(e.target.checked)} />
        Linux: fetch the CA keys every hour
      </label>
      <label className="check">
        <input type="checkbox" checked={winrm} onChange={(e) => setWinrm(e.target.checked)} />
        Windows: also enable WinRM
      </label>
      <label>
        Then sign in with this certificate credential (checked after the setup)
        <select value={credId} onChange={(e) => setCredId(Number(e.target.value))}>
          <option value={0}>None: only set the servers up</option>
          {certCreds.map((c) => (
            <option key={c.id} value={c.id}>
              {c.name} ({c.username})
            </option>
          ))}
        </select>
      </label>
      {credId !== 0 && (
        <label className="check">
          <input type="checkbox" checked={apply} onChange={(e) => setApply(e.target.checked)} />
          Switch each server that passes the check to this credential over SSH (replaces its credential and transports)
        </label>
      )}
      <ErrorBox error={run.error} />
      <div className="row-right">
        <button className="btn btn-primary" disabled={run.isPending || ids.length === 0}>
          {run.isPending ? "Working…" : `Bootstrap ${ids.length} server${ids.length === 1 ? "" : "s"}`}
        </button>
      </div>
      {results && (
        <table className="table">
          <thead>
            <tr>
              <th>Server</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody>
            {results.map((r) => (
              <tr key={r.server_id}>
                <td>{names.get(r.server_id) ?? `#${r.server_id}`}</td>
                <td>
                  <Badge tone={r.ok ? "ok" : "danger"}>{r.ok ? (r.applied ? "Set up and switched" : "Set up") : "Failed"}</Badge>
                  {r.steps
                    .filter((st) => st.status === "failed")
                    .map((st) => (
                      <div key={st.name} className="muted">
                        {st.name}: {st.detail}
                      </div>
                    ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </form>
  );
}
