// Credentials: metadata is visible to admins, secrets are write-only.
// You can replace a secret but never read it back.

import { useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useCredentials } from "../api/queries";
import { CREDENTIAL_KINDS, type Credential, type CredentialKind, type Secret } from "../api/types";
import { useAuth } from "../auth";
import { Ago, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState } from "../components/ui";

const KIND_LABEL: Record<CredentialKind, string> = {
  ssh_key: "SSH private key",
  ssh_password: "SSH password",
  winrm_password: "Windows password (NTLM; WinRM and RPC)",
  winrm_kerberos: "Windows domain account (Kerberos; WinRM and RPC)",
};

// Windows credentials never use sudo.
const isWindowsKind = (k: CredentialKind) => k === "winrm_password" || k === "winrm_kerberos";

const USERNAME_HINT: Record<CredentialKind, string> = {
  ssh_key: "root or a sudo user",
  ssh_password: "root or a sudo user",
  winrm_password: "DOMAIN\\user or user@domain",
  // Kerberos needs the realm, i.e. the DNS domain name, not NetBIOS.
  winrm_kerberos: "user@corp.example.com",
};

export default function CredentialsPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const creds = useCredentials(can("admin"));
  const [editing, setEditing] = useState<Credential | "new" | null>(null);
  const [replacing, setReplacing] = useState<Credential | null>(null);

  const del = useMutation({
    mutationFn: (id: number) => api.del(`/credentials/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["credentials"] }),
  });

  if (!can("admin")) return <div className="alert alert-error">Only admins can manage credentials.</div>;

  return (
    <>
      <PageHeader title="Credentials">
        <button className="btn btn-primary" onClick={() => setEditing("new")}>
          Add credential
        </button>
      </PageHeader>
      <p className="muted">
        Secrets are encrypted at rest and are write-only: they can be replaced but never displayed.
      </p>
      <ErrorBox error={del.error} />
      <QueryState query={creds}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Kind</th>
              <th>Username</th>
              <th>Sudo</th>
              <th>Created by</th>
              <th>Updated</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(creds.data ?? []).length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  No credentials.
                </td>
              </tr>
            )}
            {(creds.data ?? []).map((c) => (
              <tr key={c.id}>
                <td>{c.name}</td>
                <td>{KIND_LABEL[c.kind] ?? c.kind}</td>
                <td className="mono">{c.username}</td>
                <td>{isWindowsKind(c.kind) ? "—" : c.sudo ? "yes" : "no"}</td>
                <td>{c.created_by}</td>
                <td>
                  <Ago iso={c.updated_at} />
                </td>
                <td className="row-actions">
                  <button className="btn btn-small" onClick={() => setEditing(c)}>
                    Edit
                  </button>
                  <button className="btn btn-small" onClick={() => setReplacing(c)}>
                    Replace secret
                  </button>
                  <ConfirmButton
                    className="btn btn-small btn-danger-outline"
                    label="Delete"
                    title={`Delete ${c.name}?`}
                    message="Servers that use this credential will block the delete (409)."
                    confirmLabel="Delete"
                    danger
                    onConfirm={() => del.mutateAsync(c.id)}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {editing && <CredentialDialog cred={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
      {replacing && <ReplaceSecretDialog cred={replacing} onClose={() => setReplacing(null)} />}
    </>
  );
}

/** The secret inputs differ per credential kind. */
function SecretFields({ kind, secret, onChange }: { kind: CredentialKind; secret: Secret; onChange: (s: Secret) => void }) {
  if (kind === "ssh_key") {
    return (
      <>
        <label>
          Private key
          <textarea
            rows={6}
            className="mono"
            value={secret.private_key ?? ""}
            onChange={(e) => onChange({ ...secret, private_key: e.target.value })}
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            autoComplete="off"
            spellCheck={false}
            required
          />
        </label>
        <label>
          Passphrase (optional)
          <input
            type="password"
            autoComplete="new-password"
            value={secret.passphrase ?? ""}
            onChange={(e) => onChange({ ...secret, passphrase: e.target.value })}
          />
        </label>
      </>
    );
  }
  return (
    <label>
      Password
      <input
        type="password"
        autoComplete="new-password"
        value={secret.password ?? ""}
        onChange={(e) => onChange({ ...secret, password: e.target.value })}
        required
      />
    </label>
  );
}

function CredentialDialog({ cred, onClose }: { cred: Credential | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState(cred?.name ?? "");
  const [kind, setKind] = useState<CredentialKind>(cred?.kind ?? "ssh_key");
  const [username, setUsername] = useState(cred?.username ?? "");
  const [sudo, setSudo] = useState(cred?.sudo ?? true);
  const [secret, setSecret] = useState<Secret>({});

  const save = useMutation({
    mutationFn: () =>
      cred
        ? api.patch(`/credentials/${cred.id}`, { name, username, sudo })
        : api.post("/credentials", { name, kind, username, sudo, secret }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["credentials"] });
      onClose();
    },
  });

  return (
    <Modal title={cred ? `Edit ${cred.name}` : "Add credential"} onClose={onClose}>
      <form
        className="form"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required />
        </label>
        <label>
          Kind
          {/* Kind decides the secret's shape, so it's fixed after creation. */}
          <select value={kind} disabled={!!cred} onChange={(e) => setKind(e.target.value as CredentialKind)}>
            {CREDENTIAL_KINDS.map((k) => (
              <option key={k} value={k}>
                {KIND_LABEL[k]}
              </option>
            ))}
          </select>
        </label>
        <label>
          Username
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder={USERNAME_HINT[kind]}
            required
          />
        </label>
        {kind === "winrm_kerberos" && (
          <p className="muted">
            Kerberos needs the server&apos;s DNS name (not an IP), DNS that can find the domain controllers, and a clock
            within 5 minutes of them. See docs/deployment/kerberos.md.
          </p>
        )}
        {!isWindowsKind(kind) && (
          <label className="check">
            <input type="checkbox" checked={sudo} onChange={(e) => setSudo(e.target.checked)} />
            Use sudo for privileged commands (sudo -n)
          </label>
        )}
        {!cred && <SecretFields kind={kind} secret={secret} onChange={setSecret} />}
        <ErrorBox error={save.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={save.isPending}>
            Save
          </button>
        </div>
      </form>
    </Modal>
  );
}

function ReplaceSecretDialog({ cred, onClose }: { cred: Credential; onClose: () => void }) {
  const qc = useQueryClient();
  const [secret, setSecret] = useState<Secret>({});
  const save = useMutation({
    mutationFn: () => api.patch(`/credentials/${cred.id}`, { secret }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["credentials"] });
      onClose();
    },
  });
  return (
    <Modal title={`Replace secret for ${cred.name}`} onClose={onClose}>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <p className="muted">The current secret is overwritten. It cannot be recovered afterwards.</p>
        <SecretFields kind={cred.kind} secret={secret} onChange={setSecret} />
        <ErrorBox error={save.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={save.isPending}>
            Replace secret
          </button>
        </div>
      </form>
    </Modal>
  );
}
