// "Direct updates and CVEs" tab: what Patchwright finds from vendor
// repositories and advisories alone (GET /servers/{id}/repo-updates and
// /servers/{id}/cves). Read-only, viewer.

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import type { Job, Server } from "../api/types";
import { useAuth } from "../auth";
import { Ago, Badge, ErrorBox, QueryState } from "../components/ui";

interface DirectUpdate {
  name: string;
  arch: string;
  installed: string;
  available: string;
  repository: string;
  size_bytes: number;
}

interface ServerCve {
  cve: string;
  advisory: string;
  package: string;
  installed: string;
  fixed_in: string;
  cvss: number;
  description: string;
  exploits?: { edb_id: string; description: string }[];
}

interface DirectResult {
  scanned_at: string;
  source: string;
  updates: { name: string; kb?: string; severity?: string; security: boolean; cves?: { cve: string; cvss: number; exploited: boolean; title: string }[] }[];
}

export default function ServerDirectUpdatesTab({ server }: { server: Server }) {
  return server.os_family === "windows" ? <WindowsOfflineScan server={server} /> : <LinuxDirectUpdates server={server} />;
}

function WindowsOfflineScan({ server }: { server: Server }) {
  const { canOn } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const result = useQuery({
    queryKey: ["servers", server.id, "direct-scan"],
    queryFn: async () => (await api.get<{ result: DirectResult | null }>(`/servers/${server.id}/direct-scan`)).result,
  });
  const scan = useMutation({
    mutationFn: () => api.post<Job>(`/servers/${server.id}/direct-scan`),
    onSuccess: (j) => {
      qc.invalidateQueries({ queryKey: ["servers", server.id, "direct-scan"] });
      navigate(`/jobs/${j.id}`);
    },
  });
  const r = result.data;
  return (
    <>
      <p className="muted">
        Finds the updates this server needs without asking WSUS, Windows Update or Microsoft Update: Patchwright copies Microsoft's signed
        offline scan package to the server, and the server's Windows Update Agent checks itself against it. The package is large; Patchwright
        downloads it once a day at most.
      </p>
      {canOn("operator", server.group_ids) && (
        <p>
          <button className="btn btn-primary" disabled={scan.isPending} onClick={() => scan.mutate()}>
            Scan with the offline package
          </button>
        </p>
      )}
      <ErrorBox error={scan.error} />
      <QueryState query={result}>
        {r ? (
          <>
            <p className="muted small">
              Last offline scan <Ago iso={r.scanned_at} />.
            </p>
            <table className="table">
              <thead>
                <tr>
                  <th>Update</th>
                  <th>KB</th>
                  <th>Severity</th>
                  <th>Security</th>
                  <th>CVEs fixed</th>
                </tr>
              </thead>
              <tbody>
                {r.updates.length === 0 && (
                  <tr>
                    <td colSpan={5} className="empty">
                      No updates are missing according to the package.
                    </td>
                  </tr>
                )}
                {r.updates.map((u) => (
                  <tr key={`${u.kb}:${u.name}`}>
                    <td>{u.name}</td>
                    <td className="mono small">{u.kb || "—"}</td>
                    <td>{u.severity || "—"}</td>
                    <td>{u.security ? <Badge tone="warn">security</Badge> : ""}</td>
                    <td title={(u.cves ?? []).map((c) => `${c.cve} (${c.cvss.toFixed(1)}) ${c.title}`).join("\n")}>
                      {(u.cves ?? []).length > 0 ? (
                        <>
                          {u.cves!.length}{" "}
                          {u.cves!.some((c) => c.exploited) && <Badge tone="error">exploited</Badge>}
                        </>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        ) : (
          <p className="empty">No offline scan has been run on this server yet.</p>
        )}
      </QueryState>
    </>
  );
}

function LinuxDirectUpdates({ server }: { server: Server }) {
  const { canOn } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const install = useMutation({
    mutationFn: () => api.post<Job>(`/servers/${server.id}/repo-updates/install`, { packages: [...picked] }),
    onSuccess: (j) => {
      qc.invalidateQueries({ queryKey: ["servers", server.id] });
      navigate(`/jobs/${j.id}`);
    },
  });
  const toggle = (name: string) => {
    const n = new Set(picked);
    if (n.has(name)) n.delete(name);
    else n.add(name);
    setPicked(n);
  };
  const updates = useQuery({
    queryKey: ["servers", server.id, "repo-updates"],
    queryFn: async () => (await api.get<{ items: DirectUpdate[] }>(`/servers/${server.id}/repo-updates`)).items,
  });
  const cves = useQuery({
    queryKey: ["servers", server.id, "cves"],
    queryFn: () => api.get<{ items: ServerCve[]; details_pending: number }>(`/servers/${server.id}/cves`),
  });
  return (
    <>
      <p className="muted">
        Found without this server's own updater, from the repositories and advisories set up under{" "}
        <Link to="/repositories">Repositories</Link>. Based on the last scan of installed packages.
      </p>
      <h3>Updates in the vendor repository</h3>
      <QueryState query={updates}>
        <table className="table">
          <thead>
            <tr>
              <th />
              <th>Package</th>
              <th>Installed</th>
              <th>Available</th>
              <th>Repository</th>
            </tr>
          </thead>
          <tbody>
            {(updates.data ?? []).length === 0 && (
              <tr>
                <td colSpan={5} className="empty">
                  Nothing newer found (or no repository source serves this server's OS).
                </td>
              </tr>
            )}
            {(updates.data ?? []).map((u) => (
              <tr key={`${u.name}:${u.arch}`}>
                <td>
                  {canOn("operator", server.group_ids) && (
                    <input type="checkbox" aria-label={`Select ${u.name}`} checked={picked.has(u.name)} onChange={() => toggle(u.name)} />
                  )}
                </td>
                <td>
                  {u.name} <span className="muted small">{u.arch}</span>
                </td>
                <td className="mono small">{u.installed}</td>
                <td className="mono small">{u.available}</td>
                <td className="small">{u.repository}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {canOn("operator", server.group_ids) && (
        <p>
          <button className="btn btn-primary" disabled={picked.size === 0 || install.isPending} onClick={() => install.mutate()}>
            Install {picked.size || ""} selected from Patchwright
          </button>{" "}
          <span className="muted small">
            Patchwright downloads the files from the vendor, checks them, copies them to the server and installs them with its package manager.
          </span>
        </p>
      )}
      <ErrorBox error={install.error} />
      <h3>CVEs affecting installed packages</h3>
      <QueryState query={cves}>
        <table className="table">
          <thead>
            <tr>
              <th>CVE</th>
              <th>Score</th>
              <th>Package</th>
              <th>Installed</th>
              <th>Fixed in</th>
              <th>Advisory</th>
            </tr>
          </thead>
          <tbody>
            {(cves.data?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No known CVEs (or advisories have not been imported for this release).
                </td>
              </tr>
            )}
            {(cves.data?.items ?? []).map((c) => (
              <tr key={`${c.cve}:${c.package}`} title={c.description}>
                <td className="mono small">
                  {c.cve}{" "}
                  {(c.exploits ?? []).length > 0 && (
                    <a href={`https://www.exploit-db.com/exploits/${c.exploits![0].edb_id}`} target="_blank" rel="noreferrer" title={c.exploits![0].description}>
                      <Badge tone="error">public exploit</Badge>
                    </a>
                  )}
                </td>
                <td>{c.cvss > 0 ? <Badge tone={c.cvss >= 9 ? "error" : c.cvss >= 7 ? "warn" : "neutral"}>{c.cvss.toFixed(1)}</Badge> : "…"}</td>
                <td>{c.package}</td>
                <td className="mono small">{c.installed}</td>
                <td className="mono small">{c.fixed_in}</td>
                <td className="small">{c.advisory}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </QueryState>
      {(cves.data?.details_pending ?? 0) > 0 && <p className="muted small">Scores are being fetched; reload in a moment.</p>}
    </>
  );
}
