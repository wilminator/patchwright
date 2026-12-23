// Remote access tab of the server page (docs/clients/windows-remote-access.md).
//
// Endpoints (internal/winaccess/api.go):
//   GET  /servers/{id}/remote-access            operator on server: check, changes nothing
//   POST /servers/{id}/remote-access/configure  admin on server: what_if previews, otherwise applies
//   GET  /windows-remote-access/script          the same tool, to run by hand or from a GPO
//
// The tool runs as SYSTEM on the server over any transport that works, and
// over RPC (SMB 445) when none does. After a real run Patchwright logs on
// over what was set up, and only then offers to add it to the server's
// transports, so a click can never cut Patchwright off the server.

import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { API_BASE, api } from "../api/client";
import type {
  RemoteAccessAction,
  RemoteAccessFinding,
  RemoteAccessInput,
  RemoteAccessResult,
  RemoteAccessVerified,
  Server,
} from "../api/types";
import { useAuth } from "../auth";
import { Badge, ConfirmButton, ErrorBox, splitList } from "../components/ui";

const TONE: Record<string, string> = { ok: "ok", warn: "warn", fail: "danger", info: "info" };
const ACTION_TONE: Record<RemoteAccessAction["status"], string> = { done: "ok", whatif: "info", unchanged: "neutral", failed: "danger" };

export default function ServerRemoteAccessTab({ server: s }: { server: Server }) {
  const { canOn } = useAuth();
  const isOperator = canOn("operator", s.group_ids);
  const isAdmin = canOn("admin", s.group_ids);
  const [result, setResult] = useState<RemoteAccessResult | null>(null);
  const [winrm, setWinrm] = useState(false);
  const [openssh, setOpenssh] = useState(true);
  const [trustCA, setTrustCA] = useState(true);
  const [firewall, setFirewall] = useState(true);
  const [remote, setRemote] = useState("");
  const [psShell, setPsShell] = useState(false);
  const [msiUrl, setMsiUrl] = useState("");
  const [msiSha, setMsiSha] = useState("");

  const check = useMutation({
    mutationFn: () => api.get<RemoteAccessResult>(`/servers/${s.id}/remote-access`),
    onSuccess: setResult,
  });
  const body = (whatIf: boolean): RemoteAccessInput => ({
    winrm,
    openssh,
    trust_ca: trustCA,
    open_firewall: firewall,
    firewall_remote_address: splitList(remote),
    powershell_shell: psShell,
    msi_url: msiUrl.trim() || undefined,
    msi_sha256: msiSha.trim() || undefined,
    what_if: whatIf,
  });
  const configure = useMutation({
    mutationFn: (whatIf: boolean) => api.post<RemoteAccessResult>(`/servers/${s.id}/remote-access/configure`, body(whatIf)),
    onSuccess: setResult,
  });
  const nothing = !winrm && !openssh && !trustCA && !psShell;

  return (
    <div className="stack">
      <div className="card">
        <h3>Remote access</h3>
        <p className="muted small">
          Installs and checks what Patchwright needs to manage this Windows server: WinRM, or OpenSSH Server that trusts
          Patchwright's SSH certificate authority so sign-in uses a short-lived certificate. It runs as SYSTEM over the
          transport that works today ({(s.transports ?? []).join(", ") || "inferred from the credential"}), and over
          RPC (SMB, port 445) when none does. The credential needs administrator rights and a password.
        </p>
        <div className="toolbar">
          {isOperator && (
            <button className="btn btn-primary" disabled={check.isPending} onClick={() => check.mutate()}>
              {check.isPending ? "Checking… (about 10-30 s)" : result ? "Check again" : "Run check"}
            </button>
          )}
          <a className="btn" href={`${API_BASE}/windows-remote-access/script`} download>
            Download script
          </a>
        </div>
        <ErrorBox error={check.error} />
      </div>

      {isAdmin && (
        <div className="card">
          <h3>Set up</h3>
          <div className="stack">
            <label className="check">
              <input type="checkbox" checked={openssh} onChange={(e) => setOpenssh(e.target.checked)} /> Install OpenSSH
              Server and start it
            </label>
            <label className="check">
              <input type="checkbox" checked={trustCA} onChange={(e) => setTrustCA(e.target.checked)} /> Trust the
              Patchwright SSH certificate authority (certificate sign-in)
            </label>
            <label className="check">
              <input type="checkbox" checked={winrm} onChange={(e) => setWinrm(e.target.checked)} /> Enable WinRM (HTTP on
              5985; switch to HTTPS afterwards on the WinRM HTTPS tab)
            </label>
            <label className="check">
              <input type="checkbox" checked={firewall} onChange={(e) => setFirewall(e.target.checked)} /> Open the
              Windows Firewall port
            </label>
            {firewall && (
              <label className="small">
                Only from these addresses (optional, comma or space separated){" "}
                <input value={remote} placeholder="10.0.5.0/24" onChange={(e) => setRemote(e.target.value)} />
              </label>
            )}
            <label className="check">
              <input type="checkbox" checked={psShell} onChange={(e) => setPsShell(e.target.checked)} /> Make PowerShell
              the default OpenSSH shell
            </label>
            {openssh && (
              <details>
                <summary className="small">Older Windows without the OpenSSH capability (Server 2016 and earlier)</summary>
                <p className="muted small">
                  The server downloads the Win32-OpenSSH MSI from this https address and installs it only if its SHA-256
                  matches.
                </p>
                <label className="small">
                  MSI address <input value={msiUrl} onChange={(e) => setMsiUrl(e.target.value)} />
                </label>
                <label className="small">
                  SHA-256 <input value={msiSha} onChange={(e) => setMsiSha(e.target.value)} />
                </label>
              </details>
            )}
          </div>
          <div className="toolbar">
            <button className="btn" disabled={configure.isPending || nothing} onClick={() => configure.mutate(true)}>
              Preview (changes nothing)
            </button>
            <ConfirmButton
              className="btn btn-primary"
              label="Apply"
              title={`Set up remote access on ${s.name}?`}
              message={<p>This changes {s.address}: services, firewall rules and the SSH configuration, as previewed.</p>}
              confirmLabel="Apply"
              disabled={nothing}
              onConfirm={() => configure.mutateAsync(false)}
            />
            {configure.isPending && <span className="small">Working… (installing OpenSSH can take a few minutes)</span>}
          </div>
          <ErrorBox error={configure.error} />
        </div>
      )}

      {result && <ResultView server={s} result={result} isAdmin={isAdmin} />}
    </div>
  );
}

function ResultView({ server: s, result: r, isAdmin }: { server: Server; result: RemoteAccessResult; isAdmin: boolean }) {
  const rep = r.report;
  return (
    <>
      <div className="card">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h3>
            {rep.computer?.os} {rep.what_if && <Badge tone="info">preview</Badge>}
          </h3>
          <span className="muted small">
            {rep.summary.ok} ok, {rep.summary.warn} warnings · ran over {r.transport_used}
          </span>
        </div>
        <Verify label="OpenSSH" v={r.ssh} />
        <Verify label="WinRM" v={r.winrm} />
        {isAdmin && <UseButtons server={s} result={r} />}
      </div>
      {rep.actions.length > 0 && (
        <div className="card">
          <h3>{rep.what_if ? "Would change" : "Changes"}</h3>
          <ul className="plain">
            {rep.actions.map((a, i) => (
              <li key={i}>
                <Badge tone={ACTION_TONE[a.status]}>{a.status}</Badge> <span className="mono">{a.action}</span> {a.detail}
              </li>
            ))}
          </ul>
        </div>
      )}
      <FindingsCard findings={rep.findings} />
    </>
  );
}

function Verify({ label, v }: { label: string; v: RemoteAccessVerified }) {
  if (!v.tested) return null;
  return (
    <div className={`alert ${v.ok ? "alert-ok" : "alert-error"}`}>
      {v.ok
        ? `Patchwright can sign in over ${label} with this server's credential.`
        : `Patchwright cannot sign in over ${label} yet: ${v.error}`}
    </div>
  );
}

function FindingsCard({ findings }: { findings: RemoteAccessFinding[] }) {
  return (
    <div className="card">
      <h3>Checks</h3>
      <table className="table">
        <tbody>
          {findings.map((f) => (
            <tr key={f.id}>
              <td>
                <Badge tone={TONE[f.status]}>{f.status}</Badge>
              </td>
              <td className="mono">{f.id}</td>
              <td>
                {f.message}
                {f.fix && f.status !== "ok" && <div className="muted small">{f.fix}</div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// UseButtons adds a verified transport to the server. SSH goes first when
// it works with a certificate credential; otherwise it is appended.
function UseButtons({ server: s, result: r }: { server: Server; result: RemoteAccessResult }) {
  const qc = useQueryClient();
  const patch = useMutation({
    mutationFn: (body: Partial<Server>) => api.patch<Server>(`/servers/${s.id}`, body),
    onSuccess: (updated) => {
      qc.setQueryData(["servers", s.id], updated);
      qc.invalidateQueries({ queryKey: ["servers"] });
    },
  });
  const have = r.transports as Server["transports"];
  const add = (k: "ssh" | "winrm"): Partial<Server> => ({ transports: have.includes(k) ? have : [...have, k] });
  const offerSSH = r.ssh.ok && !have.includes("ssh");
  const offerWinRM = r.winrm.ok && !have.includes("winrm");
  if (!offerSSH && !offerWinRM) return null;
  return (
    <div className="toolbar">
      {offerSSH && (
        <ConfirmButton
          className="btn btn-primary"
          label="Use SSH for this server"
          title={`Add SSH to ${s.name}?`}
          message={<p>Jobs will also be able to connect over SSH. The sign-in test just succeeded.</p>}
          confirmLabel="Add SSH"
          onConfirm={() => patch.mutateAsync(add("ssh"))}
        />
      )}
      {offerWinRM && (
        <ConfirmButton
          className="btn"
          label="Use WinRM for this server"
          title={`Add WinRM to ${s.name}?`}
          message={<p>Jobs will also be able to connect over WinRM (HTTP). The sign-in test just succeeded.</p>}
          confirmLabel="Add WinRM"
          onConfirm={() => patch.mutateAsync(add("winrm"))}
        />
      )}
      <ErrorBox error={patch.error} />
    </div>
  );
}
