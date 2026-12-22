// Credentials: metadata is visible to admins, secrets are write-only.
// You can replace a secret but never read it back.

import { useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useCredentialRotations, useCredentials } from "../api/queries";
import {
  CREDENTIAL_KINDS,
  type Credential,
  type CredentialKind,
  type CredentialRotation,
  type RotationOutcome,
  type Secret,
} from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState } from "../components/ui";

const KIND_LABEL: Record<CredentialKind, string> = {
  ssh_key: "SSH private key",
  ssh_cert: "SSH certificate (signed by Patchwright)",
  ssh_password: "SSH password",
  winrm_password: "Windows password (NTLM; WinRM and RPC)",
  winrm_kerberos: "Windows domain account (Kerberos; WinRM and RPC)",
};

// Windows credentials never use sudo.
const isWindowsKind = (k: CredentialKind) => k === "winrm_password" || k === "winrm_kerberos";

const USERNAME_HINT: Record<CredentialKind, string> = {
  ssh_key: "root or a sudo user",
  ssh_cert: "svc-patch, CORP\\svc-patch or svc-patch@corp.example.com",
  ssh_password: "root or a sudo user",
  winrm_password: "DOMAIN\\user or user@domain",
  // Kerberos needs the realm, i.e. the DNS domain name, not NetBIOS.
  winrm_kerberos: "user@corp.example.com",
};

/** Only password credentials for a domain account (DOMAIN\\user or user@domain) can be rotated. */
const canRotate = (c: Credential) => c.kind !== "ssh_key" && c.kind !== "ssh_cert" && (c.username.includes("\\") || c.username.includes("@"));

const ROTATION_TONE: Record<string, string> = { ok: "ok", waiting: "warn", failed: "danger", needs_attention: "danger", never: "neutral" };
const ROTATION_LABEL: Record<string, string> = {
  ok: "Rotated",
  waiting: "Waiting for policy",
  failed: "Failed, retrying",
  needs_attention: "Needs attention",
  never: "Not rotated yet",
};

function RotationCell({ rot }: { rot: CredentialRotation | undefined }) {
  if (!rot) return <span className="muted">Off</span>;
  return (
    <>
      <Badge tone={ROTATION_TONE[rot.status] ?? "neutral"}>{ROTATION_LABEL[rot.status] ?? rot.status}</Badge>{" "}
      {rot.auto_rotate && <span className="muted">every {rot.interval_days} d</span>}
      {rot.last_rotated_at && (
        <div className="muted">
          rotated <Ago iso={rot.last_rotated_at} />
        </div>
      )}
      {rot.status !== "ok" && rot.status !== "never" && rot.message && <div className="muted rotation-message">{rot.message}</div>}
    </>
  );
}

export default function CredentialsPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const creds = useCredentials(can("admin"));
  const rotations = useCredentialRotations(can("admin"));
  const rotationOf = new Map((rotations.data ?? []).map((r) => [r.credential_id, r]));
  const [editing, setEditing] = useState<Credential | "new" | null>(null);
  const [replacing, setReplacing] = useState<Credential | null>(null);
  const [rotating, setRotating] = useState<Credential | null>(null);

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
              <th>Password rotation</th>
              <th>Created by</th>
              <th>Updated</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(creds.data ?? []).length === 0 && (
              <tr>
                <td colSpan={8} className="empty">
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
                <td>{canRotate(c) ? <RotationCell rot={rotationOf.get(c.id)} /> : <span className="muted">—</span>}</td>
                <td>{c.created_by}</td>
                <td>
                  <Ago iso={c.updated_at} />
                </td>
                <td className="row-actions">
                  <button className="btn btn-small" onClick={() => setEditing(c)}>
                    Edit
                  </button>
                  {(c.kind !== "ssh_cert" || c.sudo_password) && (
                    <button className="btn btn-small" onClick={() => setReplacing(c)}>
                      Replace secret
                    </button>
                  )}
                  {canRotate(c) && (
                    <button className="btn btn-small" onClick={() => setRotating(c)}>
                      Rotation
                    </button>
                  )}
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
      {rotating && <RotationDialog cred={rotating} current={rotationOf.get(rotating.id)} onClose={() => setRotating(null)} />}
    </>
  );
}

/** The secret inputs differ per credential kind. */
function SudoPasswordField({ secret, onChange }: { secret: Secret; onChange: (s: Secret) => void }) {
  return (
    <label>
      Sudo password
      <input
        type="password"
        autoComplete="new-password"
        value={secret.sudo_password ?? ""}
        onChange={(e) => onChange({ ...secret, sudo_password: e.target.value })}
        required
      />
    </label>
  );
}

function SecretFields({
  kind,
  secret,
  onChange,
  sudoPassword,
}: {
  kind: CredentialKind;
  secret: Secret;
  onChange: (s: Secret) => void;
  sudoPassword?: boolean;
}) {
  if (kind === "ssh_cert") return sudoPassword ? <SudoPasswordField secret={secret} onChange={onChange} /> : null;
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
        {sudoPassword && <SudoPasswordField secret={secret} onChange={onChange} />}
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
  const [sshUsername, setSshUsername] = useState(cred?.ssh_username ?? "");
  const [sudoPassword, setSudoPassword] = useState(cred?.sudo_password ?? false);
  const [secret, setSecret] = useState<Secret>({});

  const save = useMutation({
    mutationFn: () =>
      cred
        ? api.patch(`/credentials/${cred.id}`, { name, username, ssh_username: sshUsername, sudo, sudo_password: sudo && sudoPassword })
        : api.post("/credentials", { name, kind, username, ssh_username: sshUsername, sudo, sudo_password: sudo && sudoPassword, secret }),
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
        {kind !== "ssh_cert" && kind !== "ssh_key" && (
          <label>
            SSH login name (only if it differs)
            <input
              value={sshUsername}
              onChange={(e) => setSshUsername(e.target.value)}
              placeholder={"CORP\\svc-patch"}
            />
            <span className="muted small">
              One account for Kerberos, WinRM and a Linux host: the username above is used everywhere except SSH, which
              signs in with this name.
            </span>
          </label>
        )}
        {kind === "winrm_kerberos" && (
          <p className="muted">
            Kerberos needs the server&apos;s DNS name (not an IP), DNS that can find the domain controllers, and a clock
            within 5 minutes of them. See docs/deployment/kerberos.md.
          </p>
        )}
        {!isWindowsKind(kind) && (
          <label className="check">
            <input type="checkbox" checked={sudo} onChange={(e) => setSudo(e.target.checked)} />
            Use sudo for privileged commands
          </label>
        )}
        {!isWindowsKind(kind) && sudo && (
          <label className="check">
            <input
              type="checkbox"
              checked={sudoPassword}
              disabled={!!cred && cred.kind === "ssh_key" && !cred.sudo_password}
              onChange={(e) => setSudoPassword(e.target.checked)}
            />
            Sudo asks for a password: answer it with the stored one (otherwise sudo -n, which needs a NOPASSWD rule)
          </label>
        )}
        {kind === "ssh_cert" && (
          <p className="muted">
            No key or password is stored for signing in. For each connection Patchwright signs a certificate that is valid for
            a few minutes. The server must trust Patchwright&apos;s certificate authority: see Administration &gt; SSH
            certificates.
          </p>
        )}
        {!cred && <SecretFields kind={kind} secret={secret} onChange={setSecret} sudoPassword={sudo && sudoPassword} />}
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
  const [result, setResult] = useState<RotationOutcome | null>(null);
  const save = useMutation({
    mutationFn: () => api.patch<{ rotation?: RotationOutcome }>(`/credentials/${cred.id}`, { secret }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["credentials"] });
      qc.invalidateQueries({ queryKey: ["credential-rotation"] });
      // When rotation ran, show what it did instead of closing at once.
      if (r?.rotation) setResult(r.rotation);
      else onClose();
    },
  });
  if (result) {
    return (
      <Modal title={`Secret replaced for ${cred.name}`} onClose={onClose}>
        <p className="muted">The password you entered was stored, and rotation ran on it right away.</p>
        <OutcomeView outcome={result} />
        <div className="row-right">
          <button className="btn btn-primary" onClick={onClose}>
            Close
          </button>
        </div>
      </Modal>
    );
  }
  return (
    <Modal title={`Replace secret for ${cred.name}`} onClose={onClose}>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <p className="muted">
          The current secret is overwritten. It cannot be recovered afterwards.
          {canRotate(cred) && " If password rotation is set up for this credential, Patchwright changes the new password to a random one right away."}
        </p>
        <SecretFields kind={cred.kind} secret={secret} onChange={setSecret} sudoPassword={cred.sudo && cred.sudo_password} />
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

const FINDING_TONE: Record<string, string> = { blocker: "danger", warning: "warn", info: "neutral" };

/** What a check or a rotation found or did. */
function OutcomeView({ outcome }: { outcome: RotationOutcome }) {
  return (
    <div className="rotation-outcome">
      <p>
        <Badge tone={ROTATION_TONE[outcome.status] ?? "ok"}>{ROTATION_LABEL[outcome.status] ?? outcome.status}</Badge> {outcome.message}
      </p>
      {(outcome.findings ?? []).map((f) => (
        <p key={f.code} className="rotation-finding">
          <Badge tone={FINDING_TONE[f.level] ?? "neutral"}>{f.level}</Badge> {f.message}
        </p>
      ))}
      {outcome.next_attempt_at && (
        <p className="muted">
          Next attempt: {new Date(outcome.next_attempt_at).toLocaleString()}
        </p>
      )}
    </div>
  );
}

function RotationDialog({ cred, current, onClose }: { cred: Credential; current: CredentialRotation | undefined; onClose: () => void }) {
  const qc = useQueryClient();
  const [url, setUrl] = useState(current?.ldap.url ?? "");
  const [ca, setCa] = useState(current?.ldap.ca_cert_pem ?? "");
  const [insecure, setInsecure] = useState(current?.ldap.insecure ?? false);
  const [auto, setAuto] = useState(current?.auto_rotate ?? true);
  const [days, setDays] = useState(current?.interval_days ?? 30);
  const [onSubmit, setOnSubmit] = useState(current?.rotate_on_submit ?? true);
  const [dn, setDn] = useState(current?.user_dn ?? "");
  const [outcome, setOutcome] = useState<RotationOutcome | null>(null);

  const body = () => ({
    auto_rotate: auto,
    interval_days: days,
    rotate_on_submit: onSubmit,
    ldap: { url, ca_cert_pem: ca, insecure },
    user_dn: dn,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["credential-rotation"] });
  const save = useMutation({
    mutationFn: (rotateNow: boolean) =>
      api.put<{ result?: RotationOutcome }>(`/credentials/${cred.id}/rotation`, { ...body(), rotate_now: rotateNow }),
    onSuccess: (r, rotateNow) => {
      refresh();
      if (rotateNow && r?.result) setOutcome(r.result);
      else onClose();
    },
  });
  const check = useMutation({
    // Save first so the check uses the settings on screen.
    mutationFn: async () => {
      await api.put(`/credentials/${cred.id}/rotation`, body());
      return api.post<RotationOutcome>(`/credentials/${cred.id}/rotation/check`, {});
    },
    onSuccess: (r) => {
      refresh();
      setOutcome(r);
    },
  });
  const remove = useMutation({
    mutationFn: () => api.del(`/credentials/${cred.id}/rotation`),
    onSuccess: () => {
      refresh();
      onClose();
    },
  });
  const busy = save.isPending || check.isPending || remove.isPending;

  return (
    <Modal title={`Password rotation for ${cred.name}`} onClose={onClose}>
      <form
        className="form"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          save.mutate(false);
        }}
      >
        <p className="muted">
          The account changes its own password in Active Directory, using the old one, over LDAPS. The new password is random, is checked
          with a real sign-in before it replaces the old one, and is never shown. If the domain&apos;s password policy blocks a change,
          Patchwright tries again later.
        </p>
        <label>
          Domain controller (LDAPS)
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="ldaps://dc1.corp.example.com" />
        </label>
        <p className="muted">Leave empty for user@domain accounts to use ldaps:// plus the domain name.</p>
        <label>
          CA certificate (PEM, optional)
          <textarea rows={3} className="mono" value={ca} onChange={(e) => setCa(e.target.value)} spellCheck={false} />
        </label>
        <label className="check">
          <input type="checkbox" checked={insecure} onChange={(e) => setInsecure(e.target.checked)} />
          Do not verify the domain controller&apos;s certificate (lab only)
        </label>
        <label className="check">
          <input type="checkbox" checked={onSubmit} onChange={(e) => setOnSubmit(e.target.checked)} />
          Rotate right away when a password is submitted here
        </label>
        <label className="check">
          <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
          Rotate automatically
        </label>
        {auto && (
          <label>
            Every (days)
            <input type="number" min={1} max={3650} value={days} onChange={(e) => setDays(Number(e.target.value))} />
          </label>
        )}
        <label>
          Account distinguishedName (only for accounts set to change password at next logon)
          <input value={dn} onChange={(e) => setDn(e.target.value)} placeholder="CN=svc-patch,OU=Service,DC=corp,DC=example,DC=com" />
        </label>
        {current && (
          <p className="muted">
            Status: <Badge tone={ROTATION_TONE[current.status]}>{ROTATION_LABEL[current.status]}</Badge>
            {current.message && ` ${current.message}`}
          </p>
        )}
        {outcome && <OutcomeView outcome={outcome} />}
        <ErrorBox error={save.error ?? check.error ?? remove.error} />
        <div className="row-right">
          {current && (
            <button type="button" className="btn btn-danger-outline" disabled={busy} onClick={() => remove.mutate()}>
              Remove rotation
            </button>
          )}
          <button type="button" className="btn" disabled={busy} onClick={() => check.mutate()}>
            Check
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => save.mutate(true)}>
            Save and rotate now
          </button>
          <button className="btn btn-primary" disabled={busy}>
            Save
          </button>
        </div>
      </form>
    </Modal>
  );
}
