// SSH certificates: Patchwright's own certificate authority. Servers that
// trust it accept short-lived certificates, so a Linux sign-in needs no
// stored password or key. The CA's private key is sealed and never shown.

import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { SshCaKey, SshCaSettings, SshCaStatus } from "../api/types";
import { useAuth } from "../auth";
import { useServers } from "../api/queries";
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
        never be displayed. Use a credential of kind <em>SSH certificate</em> to sign in this way.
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

interface SetupResult {
  server_id: number;
  ok: boolean;
  message: string;
  output?: string;
}

/** Runs the host setup on chosen servers through their own credentials. */
function SetupServers() {
  const servers = useServers();
  const [ids, setIds] = useState<number[]>([]);
  const [account, setAccount] = useState("");
  const [group, setGroup] = useState(false);
  const [sudoRule, setSudoRule] = useState(true);
  const [refresh, setRefresh] = useState(true);
  const [sudoPassword, setSudoPassword] = useState("");
  const [results, setResults] = useState<SetupResult[] | null>(null);
  const names = new Map((servers.data ?? []).map((s) => [s.id, s.name]));
  const run = useMutation({
    mutationFn: () =>
      api.post<{ items: SetupResult[] }>("/ssh-ca/setup", {
        server_ids: ids,
        account: sudoRule ? account : "",
        group,
        refresh,
        sudo_password: sudoPassword,
      }),
    onSuccess: (r) => {
      setResults(r.items);
      setSudoPassword("");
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
      <h3>Set up servers from here</h3>
      <p className="muted">
        Signs in to each server with its own credential, answers sudo with that credential&apos;s password (or the one
        typed below, used once and never stored) and runs the setup script. Up to 50 servers at a time.
      </p>
      <ServerChecklist value={ids} onChange={setIds} />
      <label className="check">
        <input type="checkbox" checked={sudoRule} onChange={(e) => setSudoRule(e.target.checked)} />
        Let an account use sudo without a password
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
        Fetch the CA keys every hour
      </label>
      <label>
        Sudo password (optional: only if it differs from the credential&apos;s password)
        <input type="password" autoComplete="new-password" value={sudoPassword} onChange={(e) => setSudoPassword(e.target.value)} />
      </label>
      <ErrorBox error={run.error} />
      <div className="row-right">
        <button className="btn btn-primary" disabled={run.isPending || ids.length === 0}>
          {run.isPending ? "Setting up…" : `Set up ${ids.length} server${ids.length === 1 ? "" : "s"}`}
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
                  <Badge tone={r.ok ? "ok" : "danger"}>{r.ok ? "Set up" : "Failed"}</Badge>{" "}
                  {!r.ok && <span className="muted">{r.message}</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </form>
  );
}
