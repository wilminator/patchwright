// Uploaded update packages (MSI, EXE, .deb, .rpm, scripts) that can be
// deployed to servers from the server detail page. Windows updates can
// also be imported straight from the Microsoft Update Catalog.

import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useArtifacts } from "../api/queries";
import type { Artifact } from "../api/types";
import { useAuth } from "../auth";
import { Ago, ConfirmButton, ErrorBox, Modal, PageHeader, QueryState, fmtBytes } from "../components/ui";
import { CatalogImportDialog, CatalogImports } from "./MicrosoftCatalog";

export default function ArtifactsPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [uploading, setUploading] = useState(false);
  const [importing, setImporting] = useState(false);
  const list = useArtifacts();
  const del = useMutation({
    mutationFn: (id: number) => api.del(`/artifacts/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["artifacts"] }),
  });

  return (
    <>
      <PageHeader title="Artifacts">
        {can("admin") && (
          <button className="btn" onClick={() => setImporting(true)}>
            Import from Microsoft Update Catalog
          </button>
        )}
        {can("admin") && (
          <button className="btn btn-primary" onClick={() => setUploading(true)}>
            Upload artifact
          </button>
        )}
      </PageHeader>
      <ErrorBox error={del.error} />
      <QueryState query={list}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Version</th>
              <th>OS</th>
              <th>File</th>
              <th className="num">Size</th>
              <th>SHA-256</th>
              <th>Install command</th>
              <th>Uploaded</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(list.data ?? []).length === 0 && (
              <tr>
                <td colSpan={9} className="empty">
                  No artifacts.
                </td>
              </tr>
            )}
            {(list.data ?? []).map((a) => (
              <tr key={a.id}>
                <td title={a.notes}>{a.name}</td>
                <td className="mono">{a.version}</td>
                <td>{a.os_family}</td>
                <td className="mono small">{a.file_name}</td>
                <td className="num">{fmtBytes(a.size)}</td>
                <td className="mono small" title={a.sha256}>
                  {a.sha256.slice(0, 12)}…
                </td>
                <td className="mono small truncate" title={a.install_command}>
                  {a.install_command}
                </td>
                <td>
                  <Ago iso={a.created_at} /> <span className="muted small">by {a.uploaded_by}</span>
                </td>
                <td className="row-actions">
                  {can("admin") && (
                    <ConfirmButton
                      className="btn btn-small btn-danger-outline"
                      label="Delete"
                      title={`Delete ${a.name} ${a.version}?`}
                      message="The stored file is removed. Past deploy jobs keep their history."
                      confirmLabel="Delete"
                      danger
                      onConfirm={() => del.mutateAsync(a.id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      <CatalogImports />
      {uploading && <UploadDialog onClose={() => setUploading(false)} />}
      {importing && <CatalogImportDialog onClose={() => setImporting(false)} />}
    </>
  );
}

function UploadDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [version, setVersion] = useState("");
  const [osFamily, setOsFamily] = useState("windows");
  const [cmd, setCmd] = useState("");
  const [notes, setNotes] = useState("");

  const upload = useMutation({
    mutationFn: () => {
      // multipart/form-data: the file plus its metadata fields.
      const fd = new FormData();
      fd.append("file", file!);
      fd.append("name", name);
      fd.append("version", version);
      fd.append("os_family", osFamily);
      fd.append("install_command", cmd);
      fd.append("notes", notes);
      return api.post<Artifact>("/artifacts", fd);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["artifacts"] });
      onClose();
    },
  });

  const placeholder =
    osFamily === "windows" ? "msiexec /i {file} /qn /norestart" : "sudo dpkg -i {file}";

  return (
    <Modal title="Upload artifact" onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          upload.mutate();
        }}
      >
        <label>
          File
          <input type="file" required onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        </label>
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="acme-agent" required />
        </label>
        <label>
          Version
          <input value={version} onChange={(e) => setVersion(e.target.value)} placeholder="1.2.3" required />
        </label>
        <label>
          OS family
          <select value={osFamily} onChange={(e) => setOsFamily(e.target.value)}>
            <option value="windows">windows</option>
            <option value="linux">linux</option>
          </select>
        </label>
        <label>
          Install command
          <input className="mono" value={cmd} onChange={(e) => setCmd(e.target.value)} placeholder={placeholder} required />
          <span className="hint">
            <code>{"{file}"}</code> is replaced with the uploaded file's path on the server.
          </span>
        </label>
        <label>
          Notes
          <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </label>
        <ErrorBox error={upload.error} />
        <div className="row-right">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={upload.isPending || !file}>
            {upload.isPending ? "Uploading…" : "Upload"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
