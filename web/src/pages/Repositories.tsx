// Vendor repositories Patchwright reads directly (internal/repoindex/http.go)
// and the CVE advisory import (internal/cveindex/http.go).
//
// RBAC: listing = viewer; add, remove, sync now = admin.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { List } from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ConfirmButton, ErrorBox, PageHeader, QueryState } from "../components/ui";

interface RepoSource {
  id: number;
  name: string;
  kind: string;
  base_url: string;
  suite: string;
  components: string[];
  arch: string;
  os_id: string;
  os_version: string;
  last_sync: string | null;
  last_error: string;
  packages: number;
}

interface CveSync {
  ecosystem: string;
  synced_at: string;
  fix_count: number;
  last_error: string;
}

const UBUNTU_DEFAULT = {
  name: "Ubuntu 24.04 security",
  base_url: "https://archive.ubuntu.com/ubuntu",
  suite: "noble-security",
  components: "main, universe",
  arch: "amd64",
  os_id: "ubuntu",
  os_version: "24.04",
};

const RPM_DEFAULT = {
  name: "AlmaLinux 9 BaseOS",
  base_url: "https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os",
  arch: "x86_64",
  os_id: "almalinux",
  os_version: "9",
  keyring_pem: "",
};

export default function RepositoriesPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const isAdmin = can("admin");
  const [form, setForm] = useState(UBUNTU_DEFAULT);
  const [rpm, setRpm] = useState(RPM_DEFAULT);

  const sources = useQuery({
    queryKey: ["repo-sources"],
    queryFn: async () => (await api.get<List<RepoSource>>("/repo-sources")).items ?? [],
    refetchInterval: 10000,
  });
  const cve = useQuery({
    queryKey: ["cve-sync"],
    queryFn: async () => (await api.get<List<CveSync>>("/cve-sync")).items ?? [],
    refetchInterval: 15000,
  });
  const add = useMutation({
    mutationFn: () =>
      api.post("/repo-sources", {
        name: form.name,
        base_url: form.base_url,
        suite: form.suite,
        components: form.components.split(",").map((c) => c.trim()).filter(Boolean),
        arch: form.arch,
        os_id: form.os_id,
        os_version: form.os_version,
        keyring: "ubuntu",
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["repo-sources"] }),
  });
  const addRpm = useMutation({
    mutationFn: () => api.post("/repo-sources", { kind: "rpm", ...rpm }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["repo-sources"] }),
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/repo-sources/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["repo-sources"] }),
  });
  const sync = useMutation({
    mutationFn: (id: number) => api.post(`/repo-sources/${id}/sync`),
    onSuccess: () => setTimeout(() => qc.invalidateQueries({ queryKey: ["repo-sources"] }), 3000),
  });
  const advisories = useMutation({
    mutationFn: () => api.post("/cve-sync", { ecosystems: [`Ubuntu:${form.os_version}${isLts(form.os_version) ? ":LTS" : ""}`] }),
    onSuccess: () => setTimeout(() => qc.invalidateQueries({ queryKey: ["cve-sync"] }), 3000),
  });
  const rpmAdvisories = useMutation({
    mutationFn: () => api.post("/cve-sync", { ecosystems: [rpmEcosystem(rpm.os_id, rpm.os_version)] }),
    onSuccess: () => setTimeout(() => qc.invalidateQueries({ queryKey: ["cve-sync"] }), 3000),
  });
  const exploits = useMutation({ mutationFn: () => api.post("/cve-sync", { exploit_db: true }) });
  const msrc = useMutation({ mutationFn: () => api.post("/cve-sync", { msrc_months: 12 }) });
  const set = (k: keyof typeof UBUNTU_DEFAULT) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm({ ...form, [k]: e.target.value });

  return (
    <>
      <PageHeader title="Repositories" />
      <p className="muted">
        Patchwright can read a vendor's public package repository itself, check the signed index, and list the updates a server could get
        without asking the server's own updater. Each source serves the servers of one OS release. Sources are synced every night and with{" "}
        <b>Sync now</b>.
      </p>
      <QueryState query={sources}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Serves</th>
              <th>Suite</th>
              <th>Packages</th>
              <th>Last sync</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(sources.data ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No repository sources yet.
                </td>
              </tr>
            )}
            {(sources.data ?? []).map((s) => (
              <tr key={s.id}>
                <td>{s.name}</td>
                <td>
                  {s.os_id} {s.os_version} ({s.arch})
                </td>
                <td className="mono small">
                  {s.kind === "rpm" ? "yum/dnf repository" : `${s.suite} / ${s.components.join(", ")}`}
                </td>
                <td>{s.packages}</td>
                <td>
                  {s.last_error ? <Badge tone="error">failed</Badge> : s.last_sync ? <Ago iso={s.last_sync} /> : "never"}
                  {s.last_error && <div className="small muted">{s.last_error}</div>}
                </td>
                <td>
                  {isAdmin && (
                    <>
                      <button className="btn" disabled={sync.isPending} onClick={() => sync.mutate(s.id)}>
                        Sync now
                      </button>{" "}
                      <ConfirmButton label="Remove" title="Remove repository" message={`Remove ${s.name} and its package list?`} confirmLabel="Remove" danger onConfirm={() => remove.mutate(s.id)} />
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      <ErrorBox error={remove.error ?? sync.error} />

      {isAdmin && (
        <div className="card pad">
          <h3>Add an Ubuntu repository</h3>
          <div className="form-grid">
            <label>
              Name <input value={form.name} onChange={set("name")} />
            </label>
            <label>
              Mirror URL <input value={form.base_url} onChange={set("base_url")} />
            </label>
            <label>
              Suite <input value={form.suite} onChange={set("suite")} />
            </label>
            <label>
              Components <input value={form.components} onChange={set("components")} />
            </label>
            <label>
              Architecture <input value={form.arch} onChange={set("arch")} />
            </label>
            <label>
              Ubuntu release <input value={form.os_version} onChange={set("os_version")} />
            </label>
          </div>
          <button className="btn btn-primary" disabled={add.isPending} onClick={() => add.mutate()}>
            Add source
          </button>
          <ErrorBox error={add.error} />
        </div>
      )}

      {isAdmin && (
        <div className="card pad">
          <h3>Add an AlmaLinux or Rocky Linux repository</h3>
          <p className="muted small">
            Give the repository's directory (the one that holds <span className="mono">repodata</span>) and the vendor's public signing key. Patchwright
            only trusts an index signed by that key.
          </p>
          <div className="form-grid">
            <label>
              Name <input value={rpm.name} onChange={(e) => setRpm({ ...rpm, name: e.target.value })} />
            </label>
            <label>
              Repository URL <input value={rpm.base_url} onChange={(e) => setRpm({ ...rpm, base_url: e.target.value })} />
            </label>
            <label>
              Architecture <input value={rpm.arch} onChange={(e) => setRpm({ ...rpm, arch: e.target.value })} />
            </label>
            <label>
              Distribution
              <select value={rpm.os_id} onChange={(e) => setRpm({ ...rpm, os_id: e.target.value })}>
                <option value="almalinux">AlmaLinux</option>
                <option value="rocky">Rocky Linux</option>
              </select>
            </label>
            <label>
              Major release <input value={rpm.os_version} onChange={(e) => setRpm({ ...rpm, os_version: e.target.value })} />
            </label>
          </div>
          <label>
            Public signing key (armored)
            <textarea rows={4} className="mono small" value={rpm.keyring_pem} onChange={(e) => setRpm({ ...rpm, keyring_pem: e.target.value })} placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----" />
          </label>
          <button className="btn btn-primary" disabled={addRpm.isPending} onClick={() => addRpm.mutate()}>
            Add source
          </button>
          <ErrorBox error={addRpm.error} />
        </div>
      )}

      <h2>Security advisories (CVEs)</h2>
      <p className="muted">
        Ubuntu's published advisories say which package version fixed which CVE. Importing them lets each server's page list the CVEs that
        affect its installed packages.
      </p>
      <QueryState query={cve}>
        <table className="table">
          <thead>
            <tr>
              <th>Release</th>
              <th>Fixes known</th>
              <th>Imported</th>
            </tr>
          </thead>
          <tbody>
            {(cve.data ?? []).length === 0 && (
              <tr>
                <td colSpan={3} className="empty">
                  Nothing imported yet.
                </td>
              </tr>
            )}
            {(cve.data ?? []).map((c) => (
              <tr key={c.ecosystem}>
                <td>{c.ecosystem}</td>
                <td>{c.fix_count}</td>
                <td>{c.last_error ? <Badge tone="error">{c.last_error}</Badge> : <Ago iso={c.synced_at} />}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {isAdmin && (
        <button className="btn" disabled={advisories.isPending} onClick={() => advisories.mutate()}>
          Import advisories for Ubuntu {form.os_version}
        </button>
      )}
      {isAdmin && (
        <button className="btn" disabled={rpmAdvisories.isPending} onClick={() => rpmAdvisories.mutate()}>
          Import advisories for {rpmEcosystem(rpm.os_id, rpm.os_version)}
        </button>
      )}
      {isAdmin && (
        <>
          {" "}
          <button className="btn" disabled={exploits.isPending} onClick={() => exploits.mutate()}>
            Update the public exploit index
          </button>
          <button className="btn" disabled={msrc.isPending} onClick={() => msrc.mutate()}>
            Update Microsoft CVE data (12 months)
          </button>{" "}
          {msrc.isSuccess && <span className="muted small"> Updating in the background.</span>}
          {exploits.isSuccess && <span className="muted small"> Updating in the background.</span>}
        </>
      )}
      <ErrorBox error={advisories.error ?? rpmAdvisories.error ?? exploits.error ?? msrc.error} />
    </>
  );
}

function isLts(v: string): boolean {
  const [y, m] = v.split(".");
  return m === "04" && Number(y) % 2 === 0;
}

function rpmEcosystem(osId: string, version: string): string {
  return `${osId === "rocky" ? "Rocky Linux" : "AlmaLinux"}:${version.split(".")[0]}`;
}
