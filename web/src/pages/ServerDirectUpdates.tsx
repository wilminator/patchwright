// "Direct updates and CVEs" tab: what Patchwright finds from vendor
// repositories and advisories alone (GET /servers/{id}/repo-updates and
// /servers/{id}/cves). Read-only, viewer.

import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { Server } from "../api/types";
import { Badge, QueryState } from "../components/ui";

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
}

export default function ServerDirectUpdatesTab({ server }: { server: Server }) {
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
              <th>Package</th>
              <th>Installed</th>
              <th>Available</th>
              <th>Repository</th>
            </tr>
          </thead>
          <tbody>
            {(updates.data ?? []).length === 0 && (
              <tr>
                <td colSpan={4} className="empty">
                  Nothing newer found (or no repository source serves this server's OS).
                </td>
              </tr>
            )}
            {(updates.data ?? []).map((u) => (
              <tr key={`${u.name}:${u.arch}`}>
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
                <td className="mono small">{c.cve}</td>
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
