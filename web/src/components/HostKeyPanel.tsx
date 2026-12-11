// SSH host key panel for the server page (docs/maintenance/ssh-host-keys.md).
//
// Patchwright pins a server's SSH host key the first time it connects. If
// the key later changes, every SSH job fails before any credential is
// sent, and the key the server presented (plus the IP it came from) is
// saved on the server. This panel shows that next to the pinned key and
// lets an admin of the server accept exactly that key, pin a fingerprint
// read on the host ahead of a planned rotation, or reset to trust on
// first use. Every action is audited with old and new fingerprint and IP.

import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { Server } from "../api/types";
import { Badge, ConfirmButton, ErrorBox, fmtTime } from "./ui";

const VERIFY_HELP = (
  <>
    <p>Check the fingerprint on the host itself (console, hypervisor or cloud serial console), not over the network:</p>
    <pre className="mono small">
      {`# Linux
for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done
# Windows (OpenSSH Server), in PowerShell
Get-ChildItem C:\\ProgramData\\ssh\\ssh_host_*_key.pub | % { ssh-keygen -lf $_.FullName }`}
    </pre>
  </>
);

function ipText(ip: string) {
  return ip || "unknown IP";
}

export default function HostKeyPanel({ server: s, canAdmin }: { server: Server; canAdmin: boolean }) {
  const qc = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [fp, setFp] = useState("");
  const done = (updated: Server) => {
    qc.setQueryData(["servers", s.id], updated);
    qc.invalidateQueries({ queryKey: ["servers"] });
    setEditing(false);
    setFp("");
  };
  const accept = useMutation({
    mutationFn: (fingerprint: string) =>
      api.post<Server>(`/servers/${s.id}/host-key/accept`, { fingerprint, previous: s.host_key_fingerprint }),
    onSuccess: done,
  });
  const reset = useMutation({
    mutationFn: () => api.del<Server>(`/servers/${s.id}/host-key`),
    onSuccess: done,
  });

  const mismatch = s.host_key_presented !== "";
  const ipChanged = mismatch && s.host_key_ip !== "" && s.host_key_ip !== s.host_key_presented_ip;
  const usesSSH = (s.transports ?? []).includes("ssh");
  if (!usesSSH && !s.host_key_fingerprint && !mismatch) return null;

  return (
    <div className="stack">
      {mismatch && (
        <div className="alert alert-error">
          <p>
            <b>SSH host key changed.</b> Jobs over SSH are blocked for this server until an admin decides. Patchwright
            sent no credentials to it. First seen {fmtTime(s.host_key_mismatch_at)}.
          </p>
          <table className="table small">
            <tbody>
              <tr>
                <th>Pinned</th>
                <td className="mono">{s.host_key_fingerprint}</td>
                <td className="mono">{ipText(s.host_key_ip)}</td>
              </tr>
              <tr>
                <th>Now presented</th>
                <td className="mono">{s.host_key_presented}</td>
                <td className="mono">
                  {ipText(s.host_key_presented_ip)} {ipChanged && <Badge tone="danger">IP changed</Badge>}
                </td>
              </tr>
            </tbody>
          </table>
          {ipChanged && (
            <p>
              The key now comes from a <b>different IP address</b> than the pinned one. Unless {s.address} was
              re-addressed on purpose, treat this as possible DNS spoofing or a different machine.
            </p>
          )}
          {canAdmin ? (
            <div className="toolbar">
              <ConfirmButton
                className="btn btn-warn"
                label="Verify and trust new key…"
                title={`Trust the new SSH host key of ${s.name}?`}
                message={
                  <>
                    <p>
                      Only continue if the host itself shows <span className="mono">{s.host_key_presented}</span>.
                    </p>
                    {VERIFY_HELP}
                    <p className="muted">
                      Old: {s.host_key_fingerprint} ({ipText(s.host_key_ip)})
                      <br />
                      New: {s.host_key_presented} ({ipText(s.host_key_presented_ip)})
                    </p>
                  </>
                }
                confirmLabel="I verified it, trust this key"
                danger
                onConfirm={() => accept.mutateAsync(s.host_key_presented)}
              />
            </div>
          ) : (
            <p className="muted">Ask an admin of this server to verify and accept the new key.</p>
          )}
        </div>
      )}

      {canAdmin && !editing && (
        <div className="toolbar">
          <button type="button" className="btn btn-small" onClick={() => setEditing(true)}>
            Change SSH host key…
          </button>
        </div>
      )}
      {canAdmin && editing && (
        <div className="hostkey-box stack">
          <p>
            Pin a fingerprint you read on the host, for example before a planned key rotation. You can paste a whole{" "}
            <span className="mono">ssh-keygen -lf</span> line.
          </p>
          {VERIFY_HELP}
          <input
            className="mono"
            value={fp}
            onChange={(e) => setFp(e.target.value)}
            placeholder="SHA256:… or 256 SHA256:… root@host (ED25519)"
          />
          <div className="toolbar">
            <button
              type="button"
              className="btn btn-primary"
              disabled={!fp.trim() || accept.isPending}
              onClick={() => accept.mutate(fp)}
            >
              Pin this fingerprint
            </button>
            {(s.host_key_fingerprint || mismatch) && (
              <ConfirmButton
                className="btn btn-danger-outline"
                label="Reset to trust on first use…"
                title={`Forget the SSH host key of ${s.name}?`}
                message="The next connection will trust whatever key it sees, without checking. Prefer pinning a verified fingerprint; use this only when you cannot read the new key on the host."
                confirmLabel="Reset pin"
                danger
                onConfirm={() => reset.mutateAsync()}
              />
            )}
            <button type="button" className="btn" onClick={() => setEditing(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}
      <ErrorBox error={accept.error ?? reset.error} />
    </div>
  );
}
