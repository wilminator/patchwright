// Reports: an index of available reports, and one page per report
// (/reports/:key) rendered from its definition in reports/defs.tsx.

import { Link, useNavigate, useParams } from "react-router-dom";
import { useAuth } from "../auth";
import { PageHeader, Tabs } from "../components/ui";
import { ReportView } from "../components/ReportView";
import { REPORTS, findReport } from "./reports/defs";

export function ReportsIndexPage() {
  const { can } = useAuth();
  // Only the first report of a tab group gets a card.
  const seen = new Set<string>();
  const cards = REPORTS.filter((r) => {
    if (r.adminOnly && !can("admin")) return false;
    if (!r.tabGroup) return true;
    if (seen.has(r.tabGroup)) return false;
    seen.add(r.tabGroup);
    return true;
  });
  return (
    <>
      <PageHeader title="Reports" />
      <p className="intro muted">
        Point-in-time and historical views of what Patchwright knows about your fleet. Every report can be filtered and downloaded as CSV.
      </p>
      <div className="report-cards">
        {cards.map((r) => (
          <Link key={r.key} to={`/reports/${r.key}`} className="report-card">
            <div className="report-card-title">{r.title}</div>
            <div className="muted small">{r.description}</div>
          </Link>
        ))}
      </div>
    </>
  );
}

export function ReportPage() {
  const { key } = useParams();
  const { can } = useAuth();
  const navigate = useNavigate();
  const def = findReport(key);

  if (!def) return <div className="pad">Unknown report.</div>;
  if (def.adminOnly && !can("admin")) return <div className="alert alert-error">Only admins can view this report.</div>;

  const siblings = def.tabGroup ? REPORTS.filter((r) => r.tabGroup === def.tabGroup) : [];

  return (
    <>
      <div className="breadcrumb small">
        <Link to="/reports">Reports</Link> /
      </div>
      <PageHeader title={def.title} />
      {siblings.length > 1 && (
        <div className="report-tabs">
          <Tabs
            tabs={siblings.map((s) => ({ id: s.key, label: s.tabLabel ?? s.title }))}
            active={def.key}
            onChange={(k) => navigate(`/reports/${k}`)}
          />
        </div>
      )}
      {/* key: reset sort state and query when switching reports */}
      <ReportView key={def.key} def={def} />
    </>
  );
}
