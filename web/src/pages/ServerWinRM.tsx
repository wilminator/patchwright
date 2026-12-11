// WinRM HTTPS tab of the server page (docs/clients/winrm-https.md).
//
// Endpoints (internal/winrmhttps/api.go):
//   GET  /servers/{id}/winrm-https            operator on server: check, changes nothing
//   POST /servers/{id}/winrm-https/configure  admin on server: what_if previews, otherwise applies
//   GET  /winrm-https/script                  the same tool, to run by hand or from a GPO
//
// The check runs winrm-https.ps1 on the server (as SYSTEM, over whatever
// transport already works) and then looks at the listener from
// Patchwright's side: TLS handshake, certificate trust and name, and a
// real WinRM login over HTTPS. Only when that login works does the page
// offer to switch the server to HTTPS.

import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { API_BASE, api, qs } from "../api/client";
import type {
  Server,
  WinRMAction,
  WinRMCertificate,
  WinRMConfigureInput,
  WinRMFinding,
  WinRMFindingStatus,
  WinRMHttpsResult,
} from "../api/types";
import { useAuth } from "../auth";
import { Badge, ConfirmButton, ErrorBox, fmtTime, splitList } from "../components/ui";

const STATUS_TONE: Record<WinRMFindingStatus, string> = { ok: "ok", warn: "warn", fail: "danger", info: "info" };
const ALERT: Record<WinRMFindingStatus, string> = { ok: "alert-ok", warn: "alert-warn", fail: "alert-error", info: "alert-info" };
const ACTION_TONE: Record<WinRMAction["status"], string> = {
  done: "ok",
  whatif: "info",
  chosen: "neutral",
  unchanged: "neutral",
  skipped: "neutral",
  blocked: "warn",
  failed: "danger",
};
const AREAS = ["service", "listener", "certificate", "auth", "firewall", "policy", "tool"];
const SOURCE_LABEL: Record<string, string> = { gpo: "Group Policy", local: "local", default: "default", compatibility: "compatibility" };

export default function ServerWinRMTab({ server: s }: { server: Server }) {
  const { canOn } = useAuth();
  const isOperator = canOn("operator", s.group_ids);
  const isAdmin = canOn("admin", s.group_ids);
  const [port, setPort] = useState("");
  const [result, setResult] = useState<WinRMHttpsResult | null>(null);

  const check = useMutation({
    mutationFn: () => api.get<WinRMHttpsResult>(`/servers/${s.id}/winrm-https${qs({ port })}`),
    onSuccess: setResult,
  });

  return (
    <div className="stack">
      <div className="card">
        <h3>WinRM over HTTPS</h3>
        <p className="muted small">
          Checks the WinRM service, HTTPS listener, certificate, authentication settings, Windows Firewall and certificate
          autoenrollment on the server, shows which settings come from Group Policy, then tests the listener from
          Patchwright itself (TLS and a real login). The check changes nothing. It runs over the transport that works
          today ({(s.transports ?? []).join(", ") || "inferred from the credential"}).
        </p>
        <div className="toolbar">
          {isOperator && (
            <button className="btn btn-primary" disabled={check.isPending} onClick={() => check.mutate()}>
              {check.isPending ? "Checking… (about 10-30 s)" : result ? "Check again" : "Run check"}
            </button>
          )}
          <label className="small">
            HTTPS port{" "}
            <input
              className="input-narrow"
              placeholder="5986"
              value={port}
              onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))}
            />
          </label>
          <a className="btn" href={`${API_BASE}/winrm-https/script`} download>
            Download script
          </a>
        </div>
        <p className="muted small">
          No working transport yet? Run the script on the server in an elevated PowerShell:{" "}
          <span className="mono">.\winrm-https.ps1</span> (check),{" "}
          <span className="mono">.\winrm-https.ps1 -Mode Configure -OpenFirewall -WhatIf</span> (preview).
        </p>
        <ErrorBox error={check.error} />
      </div>

      {result && <ResultView server={s} result={result} isAdmin={isAdmin} />}
      {result && isAdmin && <ConfigureCard server={s} last={result} port={port} onResult={setResult} />}
    </div>
  );
}

function ResultView({ server: s, result: r, isAdmin }: { server: Server; result: WinRMHttpsResult; isAdmin: boolean }) {
  const rep = r.report;
  return (
    <>
      <div className="card">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h3>
            {r.ready ? <Badge tone="ok">ready</Badge> : <Badge tone="danger">not ready</Badge>}{" "}
            {rep.computer?.fqdn || s.address} port {r.port}
          </h3>
          <span className="muted small">
            {rep.summary.ok} ok, {rep.summary.warn} warnings, {rep.summary.fail} failures · ran over {r.transport_used}
          </span>
        </div>
        <p className="muted small">
          {rep.computer?.os} {rep.computer?.version} · PowerShell {rep.computer?.ps_version} ·{" "}
          {rep.computer?.part_of_domain ? `domain ${rep.computer.domain}` : "workgroup"} · names checked:{" "}
          {(rep.names ?? []).join(", ")}
        </p>
        {r.advice.map((a, i) => (
          <div key={i} className={`alert ${ALERT[a.level]}`}>
            {a.message}
          </div>
        ))}
        {isAdmin && <SwitchButtons server={s} result={r} />}
      </div>

      {rep.actions.length > 0 && <ActionsCard actions={rep.actions} whatIf={rep.what_if} />}
      <FindingsCard findings={rep.findings} />
      {r.tls && <ProbeCard result={r} />}
      <ListenersCard result={r} />
      <CertificatesCard certs={rep.certificates ?? []} />
    </>
  );
}

// SwitchButtons change how Patchwright connects, only once a real HTTPS
// login has worked, so a click can never cut Patchwright off the server.
function SwitchButtons({ server: s, result: r }: { server: Server; result: WinRMHttpsResult }) {
  const qc = useQueryClient();
  const patch = useMutation({
    mutationFn: (body: Partial<Server>) => api.patch<Server>(`/servers/${s.id}`, body),
    onSuccess: (updated) => {
      qc.setQueryData(["servers", s.id], updated);
      qc.invalidateQueries({ queryKey: ["servers"] });
    },
  });
  const p = r.patchwright;
  const transports: Server["transports"] = p.transports.length > 0 ? p.transports : ["winrm"];
  const switchBody = (): Partial<Server> => {
    const t: Server["transports"] = transports.includes("winrm") ? transports : [...transports, "winrm"];
    const body: Partial<Server> = { winrm_https: true, transports: t };
    // The server's single port field applies to its first transport only.
    if (t[0] === "winrm") body.port = r.port === 5986 ? 0 : r.port;
    return body;
  };
  const canDropInsecure = r.ready && p.winrm_insecure && r.tls?.trusted && r.tls?.name_match;
  if (!(r.ready && !p.uses_https) && !canDropInsecure) return null;
  return (
    <div className="toolbar">
      {r.ready && !p.uses_https && (
        <ConfirmButton
          className="btn btn-primary"
          label="Switch this server to WinRM over HTTPS"
          title={`Use WinRM over HTTPS for ${s.name}?`}
          message={
            <p>
              Jobs will connect to {s.address}:{r.port} over HTTPS
              {p.winrm_insecure ? " (TLS verification stays off)" : " with certificate verification"}. The login test just
              succeeded with this server's credential. Transports: {switchBody().transports?.join(", ")}.
            </p>
          }
          confirmLabel="Switch to HTTPS"
          onConfirm={() => patch.mutateAsync(switchBody())}
        />
      )}
      {canDropInsecure && (
        <button className="btn" disabled={patch.isPending} onClick={() => patch.mutate({ winrm_insecure: false })}>
          Turn on TLS verification
        </button>
      )}
      {patch.isSuccess && <span className="small">Saved. Run the check again to confirm.</span>}
      <ErrorBox error={patch.error} />
    </div>
  );
}

function ActionsCard({ actions, whatIf }: { actions: WinRMAction[]; whatIf: boolean }) {
  return (
    <div className="card">
      <h3>{whatIf ? "Planned changes (preview, nothing was changed)" : "Changes"}</h3>
      <table className="table small">
        <tbody>
          {actions.map((a, i) => (
            <tr key={i}>
              <td>
                <Badge tone={ACTION_TONE[a.status] ?? "neutral"}>{a.status === "whatif" ? "would do" : a.status}</Badge>
              </td>
              <td className="mono">{a.action}</td>
              <td>{a.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {actions.some((a) => a.status === "blocked") && (
        <p className="muted small">
          "blocked" means Group Policy owns the setting: a local change would be ignored or reverted at the next policy
          refresh, so change the GPO instead (sample settings in the docs).
        </p>
      )}
    </div>
  );
}

function FindingsCard({ findings }: { findings: WinRMFinding[] }) {
  const [showOk, setShowOk] = useState(false);
  const shown = findings.filter((f) => showOk || f.status !== "ok");
  const sorted = [...shown].sort((a, b) => AREAS.indexOf(a.area) - AREAS.indexOf(b.area));
  return (
    <div className="card">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h3>Checks on the server</h3>
        <label className="check small">
          <input type="checkbox" checked={showOk} onChange={(e) => setShowOk(e.target.checked)} /> show passed checks
        </label>
      </div>
      <table className="table small">
        <thead>
          <tr>
            <th>Status</th>
            <th>Area</th>
            <th>Set by</th>
            <th>Finding</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((f, i) => (
            <tr key={i}>
              <td>
                <Badge tone={STATUS_TONE[f.status]}>{f.status}</Badge>
              </td>
              <td title={f.id}>{f.area}</td>
              <td>{f.source && <Badge tone={f.source === "gpo" ? "info" : "neutral"}>{SOURCE_LABEL[f.source] ?? f.source}</Badge>}</td>
              <td>
                {f.message}
                {f.fix && f.status !== "ok" && (
                  <div className="muted">
                    Fix: {f.fix} {f.fixable && <Badge tone="ok">Configure can fix</Badge>}
                  </div>
                )}
              </td>
            </tr>
          ))}
          {sorted.length === 0 && (
            <tr>
              <td colSpan={4} className="muted">
                All checks passed.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

function YesNo({ ok, yes = "yes", no = "no" }: { ok: boolean; yes?: string; no?: string }) {
  return <Badge tone={ok ? "ok" : "danger"}>{ok ? yes : no}</Badge>;
}

function ProbeCard({ result: r }: { result: WinRMHttpsResult }) {
  const p = r.tls!;
  return (
    <div className="card">
      <h3>Seen from Patchwright</h3>
      {!p.reachable ? (
        <div className="alert alert-error">
          Cannot connect to {p.address}:{p.port}: {p.error}
        </div>
      ) : (
        <dl className="props props-grid">
          <dt>Subject</dt>
          <dd className="mono small">{p.subject}</dd>
          <dt>Issuer</dt>
          <dd className="mono small">{p.issuer}</dd>
          <dt>Names (SAN)</dt>
          <dd className="mono small">{[...(p.dns_names ?? []), ...(p.ip_addresses ?? [])].join(", ") || "none"}</dd>
          <dt>Valid until</dt>
          <dd>
            {fmtTime(p.not_after)} {p.expired && <Badge tone="danger">expired</Badge>}
          </dd>
          <dt>Trusted by Patchwright</dt>
          <dd>
            <YesNo ok={p.trusted} /> {p.self_signed && <Badge tone="warn">self-signed</Badge>}{" "}
            {!p.trusted && <span className="small muted">{p.trust_error}</span>}
          </dd>
          <dt>Covers "{p.address}"</dt>
          <dd>
            <YesNo ok={p.name_match} /> {!p.name_match && <span className="small muted">{p.name_error}</span>}
          </dd>
          <dt>Thumbprint</dt>
          <dd className="mono small">{p.thumbprint}</dd>
          <dt>WinRM login</dt>
          <dd>
            {r.login.tested ? (
              <>
                <YesNo ok={r.login.ok} yes="works" no="failed" />{" "}
                {r.login.insecure && <span className="small muted">(TLS verification off)</span>}{" "}
                <span className="small muted">{r.login.error}</span>
              </>
            ) : (
              <span className="muted small">not tried: the certificate must be trusted first</span>
            )}
          </dd>
        </dl>
      )}
    </div>
  );
}

function ListenersCard({ result: r }: { result: WinRMHttpsResult }) {
  const ls = r.report.listeners ?? [];
  if (ls.length === 0) return null;
  return (
    <div className="card">
      <h3>Listeners</h3>
      <table className="table small">
        <thead>
          <tr>
            <th>Transport</th>
            <th>Port</th>
            <th>Address</th>
            <th>Hostname</th>
            <th>Certificate</th>
            <th>Set by</th>
          </tr>
        </thead>
        <tbody>
          {ls.map((l, i) => (
            <tr key={i}>
              <td>
                {l.transport} {!l.enabled && <Badge tone="danger">disabled</Badge>}
              </td>
              <td>{l.port}</td>
              <td className="mono">{l.address}</td>
              <td className="mono">{l.hostname}</td>
              <td className="mono">{l.thumbprint || (l.transport === "HTTPS" ? "(chosen by host name)" : "")}</td>
              <td>{l.source === "GPO" ? <Badge tone="info">Group Policy</Badge> : l.source || "local"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function CertificatesCard({ certs }: { certs: WinRMCertificate[] }) {
  if (certs.length === 0) return null;
  return (
    <div className="card">
      <h3>Certificates in LocalMachine\My</h3>
      <table className="table small">
        <thead>
          <tr>
            <th>Thumbprint</th>
            <th>Subject / SAN</th>
            <th>Issuer</th>
            <th>Expires</th>
            <th>Usable for TLS server</th>
          </tr>
        </thead>
        <tbody>
          {certs.map((c) => (
            <tr key={c.thumbprint}>
              <td className="mono">{c.thumbprint}</td>
              <td>
                {c.subject}
                <div className="mono muted">{(c.dns_names ?? []).join(", ") || "no SAN"}</div>
              </td>
              <td>
                {c.self_signed ? <Badge tone="warn">self-signed</Badge> : c.issuer}
                {c.template && <div className="muted">{c.template}</div>}
              </td>
              <td>{fmtTime(c.not_after)}</td>
              <td>
                {!c.has_private_key ? (
                  <Badge tone="neutral">no private key</Badge>
                ) : !c.server_auth ? (
                  <Badge tone="neutral">no Server Auth EKU</Badge>
                ) : (c.dns_names ?? []).length === 0 ? (
                  <Badge tone="warn">no SAN: Patchwright ignores the CN</Badge>
                ) : (
                  <Badge tone="ok">yes</Badge>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ConfigureCard({
  server: s,
  last,
  port,
  onResult,
}: {
  server: Server;
  last: WinRMHttpsResult;
  port: string;
  onResult: (r: WinRMHttpsResult) => void;
}) {
  const certs = (last.report.certificates ?? []).filter((c) => c.has_private_key && c.server_auth);
  const [cert, setCert] = useState(""); // "" automatic, "self" create, else thumbprint
  const [openFw, setOpenFw] = useState(true);
  const [remote, setRemote] = useState("");
  const [harden, setHarden] = useState(false);
  const [renewal, setRenewal] = useState<"" | "install" | "remove">("");

  const body = (whatIf: boolean): WinRMConfigureInput => ({
    port: port ? Number(port) : undefined,
    thumbprint: cert && cert !== "self" ? cert : undefined,
    create_self_signed: cert === "self",
    open_firewall: openFw,
    firewall_remote_address: splitList(remote),
    harden_auth: harden,
    install_renewal_task: renewal === "install",
    remove_renewal_task: renewal === "remove",
    what_if: whatIf,
  });
  const run = useMutation({
    mutationFn: (whatIf: boolean) => api.post<WinRMHttpsResult>(`/servers/${s.id}/winrm-https/configure`, body(whatIf)),
    onSuccess: onResult,
  });

  return (
    <div className="card">
      <h3>Configure</h3>
      <p className="muted small">
        Makes only the local changes that are missing: starts WinRM, creates or re-points the HTTPS listener, and
        optionally adds a firewall rule. Settings owned by Group Policy are reported as "blocked" and left alone. Preview
        first; every applied run is audited.
      </p>
      <div className="form">
        <label>
          Certificate
          <select value={cert} onChange={(e) => setCert(e.target.value)}>
            <option value="">Automatic: best valid certificate whose SAN matches {s.address}</option>
            {certs.map((c) => (
              <option key={c.thumbprint} value={c.thumbprint}>
                {c.thumbprint.slice(0, 12)}… {c.subject} (until {c.not_after.slice(0, 10)})
              </option>
            ))}
            <option value="self">Create a self-signed certificate (lab only)</option>
          </select>
        </label>
        <label className="check">
          <input type="checkbox" checked={openFw} onChange={(e) => setOpenFw(e.target.checked)} /> Allow the port in
          Windows Firewall
        </label>
        {openFw && (
          <label>
            Only from (comma separated: IPs, CIDR ranges, LocalSubnet; empty = any)
            <input placeholder="10.0.5.0/24" value={remote} onChange={(e) => setRemote(e.target.value)} />
          </label>
        )}
        <label className="check">
          <input type="checkbox" checked={harden} onChange={(e) => setHarden(e.target.checked)} /> Turn off Basic
          authentication and unencrypted traffic (check other tools first, e.g. Ansible over HTTP)
        </label>
        <label>
          Renewal task (re-points the listener after autoenrollment renews the certificate)
          <select value={renewal} onChange={(e) => setRenewal(e.target.value as typeof renewal)}>
            <option value="">Leave as is</option>
            <option value="install">Install / update the daily task</option>
            <option value="remove">Remove the task</option>
          </select>
        </label>
        <div className="toolbar">
          <button className="btn" disabled={run.isPending} onClick={() => run.mutate(true)}>
            {run.isPending ? "Working…" : "Preview changes"}
          </button>
          <ConfirmButton
            className="btn btn-primary"
            label="Apply"
            title={`Configure WinRM HTTPS on ${s.name}?`}
            message={
              <p>
                This changes WinRM and firewall settings on {s.address}. Existing HTTP listeners are kept, so the current
                connection keeps working. Preview first if you have not.
              </p>
            }
            confirmLabel="Apply"
            disabled={run.isPending}
            onConfirm={() => run.mutateAsync(false)}
          />
        </div>
        <ErrorBox error={run.error} />
      </div>
    </div>
  );
}
