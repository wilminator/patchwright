// The reports, described once: endpoint, filters, columns, tiles, charts.
// Endpoints are documented in docs/api.md ("Reports"); each one also
// serves CSV with ?format=csv, which the page links as "Download CSV".

import { Link } from "react-router-dom";
import { Badge, JobStatusBadge, fmtTime } from "../../components/ui";
import { HBarChart, StackedBarChart, type Segment } from "../../components/BarChart";
import { SortableTable, Tiles, dateDaysAgo, num, str, type Column, type ReportDef, type Row } from "../../components/ReportView";

// ---- Shared cells ----

const serverCol: Column = {
  key: "server_name",
  label: "Server",
  render: (r) => (r.server_id ? <Link to={`/servers/${num(r.server_id)}`}>{str(r.server_name) || `#${num(r.server_id)}`}</Link> : str(r.server_name)),
};

const timeCol = (key: string, label: string): Column => ({
  key,
  label,
  render: (r) => <span className="nowrap">{fmtTime(r[key] as string | null)}</span>,
});

const monoCol = (key: string, label: string): Column => ({
  key,
  label,
  render: (r) => <span className="mono">{str(r[key])}</span>,
});

const numCol = (key: string, label: string): Column => ({ key, label, num: true, sortValue: (r) => num(r[key]) });

const yesNo = (v: unknown, yesTone = "warn") => (v ? <Badge tone={yesTone}>yes</Badge> : <span className="muted">no</span>);

const distinct = (rows: Row[], key: string) => new Set(rows.map((r) => str(r[key]))).size;
const count = (rows: Row[], pred: (r: Row) => boolean) => rows.filter(pred).length;

function fmtDuration(secs: unknown): string {
  if (secs === null || secs === undefined || secs === "") return "—";
  const s = Math.round(num(secs));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

function median(xs: number[]): number | null {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

const pct = (a: number, b: number) => (b === 0 ? "—" : `${Math.round((a / b) * 100)}%`);

const CHANGE_TONE: Record<string, string> = { installed: "info", upgraded: "ok", downgraded: "warn", removed: "danger" };
const SEVERITY_TONE: Record<string, string> = { critical: "danger", important: "danger", high: "danger", moderate: "warn", medium: "warn", low: "neutral" };

const JOB_KINDS = ["scan", "install", "reboot", "deploy_agent", "app_check", "deploy_artifact", "discovery_scan"];
const JOB_STATUSES = ["queued", "running", "succeeded", "incomplete", "failed", "cancelled"];

// Status colors reuse the theme's status variables (separate light/dark
// values in styles.css) and always come with a text legend.
const JOB_SEGMENTS: Segment[] = [
  { key: "succeeded", label: "Succeeded", color: "var(--ok)" },
  { key: "incomplete", label: "Incomplete", color: "var(--warn)" },
  { key: "failed", label: "Failed", color: "var(--danger)" },
  { key: "cancelled", label: "Cancelled", color: "var(--border-strong)" },
  { key: "running", label: "Running", color: "var(--info)" },
  { key: "queued", label: "Queued", color: "var(--muted)" },
];

const MISCONFIG_KINDS: [string, string][] = [
  ["baseline_not_applicable", "Baseline outside server's OS scope"],
  ["baseline_entries_foreign", "Baseline versions built for another release"],
  ["baseline_applies_to_nobody", "Baseline fits none of its servers"],
  ["baseline_unscoped", "Baseline without a release scope"],
  ["baseline_no_revision", "Baseline without an approved revision"],
  ["baseline_pin_unapproved", "Pin to an unapproved revision"],
  ["ha_redundancy", "HA cluster that cannot reboot a node"],
  ["server_no_credential", "Server without a credential"],
];
const MISCONFIG_LABEL = Object.fromEntries(MISCONFIG_KINDS);

const last30 = () => ({ since: dateDaysAgo(30) });

// ---- Reports ----

export const REPORTS: ReportDef[] = [
  {
    key: "software",
    title: "Software inventory",
    tabGroup: "software",
    tabLabel: "Per server",
    description: "Installed packages and tracked third-party apps on every server, with the latest known version where one is tracked.",
    path: "/reports/software",
    filters: [
      { kind: "search", param: "q", placeholder: "Package or app name" },
      { kind: "group" },
      { kind: "server" },
      { kind: "select", param: "os_family", label: "OS", options: [{ value: "linux", label: "Linux" }, { value: "windows", label: "Windows" }] },
    ],
    defaultSort: { key: "name" },
    columns: [
      serverCol,
      { key: "name", label: "Name" },
      monoCol("version", "Version"),
      { key: "arch", label: "Arch" },
      { key: "source", label: "Source" },
      { key: "kind", label: "Kind", render: (r) => <Badge tone={r.kind === "app" ? "info" : "neutral"}>{str(r.kind)}</Badge> },
      monoCol("latest_version", "Latest"),
      { key: "update_available", label: "Update", render: (r) => yesNo(r.update_available) },
    ],
    tiles: (rows) => [
      { label: "Entries", value: rows.length },
      { label: "Servers", value: distinct(rows, "server_id") },
      { label: "Distinct names", value: distinct(rows, "name") },
      { label: "Apps with updates", value: count(rows, (r) => !!r.update_available), tone: count(rows, (r) => !!r.update_available) ? "warn" : undefined },
    ],
  },
  {
    key: "software-summary",
    title: "Software inventory",
    tabGroup: "software",
    tabLabel: "Version summary",
    description: "Each distinct name and version, with how many servers have it installed. Useful for spotting version drift across the fleet.",
    path: "/reports/software/summary",
    filters: [{ kind: "search", param: "q", placeholder: "Package or app name" }],
    defaultSort: { key: "server_count", desc: true },
    columns: [{ key: "name", label: "Name" }, monoCol("version", "Version"), numCol("server_count", "Servers")],
    tiles: (rows) => {
      const names = new Map<string, number>();
      rows.forEach((r) => names.set(str(r.name), (names.get(str(r.name)) ?? 0) + 1));
      const drift = [...names.values()].filter((n) => n > 1).length;
      return [
        { label: "Name/version pairs", value: rows.length },
        { label: "Distinct names", value: names.size },
        { label: "Names with >1 version", value: drift, tone: drift ? "warn" : undefined },
      ];
    },
  },
  {
    key: "discovery",
    title: "Discovered apps",
    tabGroup: "discovery",
    tabLabel: "Per server",
    description:
      "Executables and libraries found by walking servers' file systems, including ones no package manager or installer put there. Run a scan from Software > Discover apps.",
    path: "/reports/discovery",
    filters: [
      { kind: "search", param: "q", placeholder: "Name, path or version" },
      { kind: "group" },
      { kind: "server" },
      { kind: "select", param: "os_family", label: "OS", options: [{ value: "linux", label: "Linux" }, { value: "windows", label: "Windows" }] },
      {
        kind: "select",
        param: "managed",
        label: "Managed by",
        options: [
          { value: "none", label: "Nothing (not managed)" },
          { value: "managed", label: "A package manager or installer" },
        ],
      },
      {
        kind: "select",
        param: "risk",
        label: "Known CVEs",
        options: [
          { value: "cve", label: "Has CVEs (CVSS 7+)" },
          { value: "kev", label: "Known exploited" },
        ],
      },
    ],
    defaultSort: { key: "name" },
    columns: [
      { key: "name", label: "Found" },
      serverCol,
      monoCol("path", "Path"),
      monoCol("version", "Version"),
      {
        key: "managed_by",
        label: "Managed by",
        render: (r) =>
          r.managed_by === "none" ? <Badge tone="warn">nothing</Badge> : <span>{str(r.managed_by)}{r.managed_name ? <span className="muted"> {str(r.managed_name)}</span> : null}</span>,
      },
      { key: "sha256", label: "SHA-256", render: (r) => <span className="mono small" title={str(r.sha256)}>{str(r.sha256).slice(0, 12)}</span> },
      numCol("cve_count", "CVEs"),
      { key: "max_cvss", label: "Highest CVSS", num: true, sortValue: (r) => num(r.max_cvss), render: (r) => (num(r.max_cvss) ? num(r.max_cvss).toFixed(1) : "") },
      { key: "kev_count", label: "Known exploited", num: true, sortValue: (r) => num(r.kev_count), render: (r) => (num(r.kev_count) ? <Badge tone="danger">{num(r.kev_count)}</Badge> : "") },
      timeCol("modified_at", "Modified"),
      timeCol("last_seen", "Last seen"),
    ],
    tiles: (rows) => [
      { label: "Files found", value: rows.length },
      { label: "With known CVEs", value: count(rows, (r) => num(r.cve_count) > 0), tone: count(rows, (r) => num(r.cve_count) > 0) ? "warn" : "ok" },
      { label: "Not managed", value: count(rows, (r) => r.managed_by === "none"), tone: count(rows, (r) => r.managed_by === "none") ? "warn" : "ok" },
      { label: "Servers", value: distinct(rows, "server_id") },
      { label: "Distinct versions", value: new Set(rows.map((r) => str(r.name) + " " + str(r.version))).size },
    ],
  },
  {
    key: "discovery-summary",
    title: "Discovered apps",
    tabGroup: "discovery",
    tabLabel: "Version summary",
    description: "Each discovered program and version, with how many servers and files have it and how many are not managed by anything.",
    path: "/reports/discovery/summary",
    filters: [
      { kind: "search", param: "q", placeholder: "Name or version" },
      { kind: "group" },
      { kind: "select", param: "os_family", label: "OS", options: [{ value: "linux", label: "Linux" }, { value: "windows", label: "Windows" }] },
      {
        kind: "select",
        param: "managed",
        label: "Managed by",
        options: [
          { value: "none", label: "Nothing (not managed)" },
          { value: "managed", label: "A package manager or installer" },
        ],
      },
      {
        kind: "select",
        param: "risk",
        label: "Known CVEs",
        options: [
          { value: "cve", label: "Has CVEs (CVSS 7+)" },
          { value: "kev", label: "Known exploited" },
        ],
      },
    ],
    defaultSort: { key: "name" },
    columns: [{ key: "name", label: "Found" }, { key: "category", label: "Category" }, monoCol("version", "Version"), numCol("servers", "Servers"), numCol("instances", "Files"), numCol("unmanaged", "Not managed"), numCol("cve_count", "CVEs"), { key: "max_cvss", label: "Highest CVSS", num: true, sortValue: (r) => num(r.max_cvss), render: (r) => (num(r.max_cvss) ? num(r.max_cvss).toFixed(1) : "") }, numCol("kev_count", "Known exploited")],
    tiles: (rows) => [
      { label: "Name/version pairs", value: rows.length },
      { label: "Programs", value: distinct(rows, "name") },
    ],
  },
  {
    key: "update-history",
    title: "Update history",
    description: "Package installs, upgrades, downgrades and removals that Patchwright detected between scans, with the job that caused them when known.",
    path: "/reports/update-history",
    defaults: last30,
    filters: [{ kind: "dateRange" }, { kind: "search", param: "q", placeholder: "Package name" }, { kind: "group" }, { kind: "server" }],
    defaultSort: { key: "detected_at", desc: true },
    columns: [
      timeCol("detected_at", "Detected"),
      serverCol,
      { key: "name", label: "Package" },
      { key: "arch", label: "Arch" },
      monoCol("old_version", "From"),
      monoCol("new_version", "To"),
      { key: "change", label: "Change", render: (r) => <Badge tone={CHANGE_TONE[str(r.change)] ?? "neutral"}>{str(r.change)}</Badge> },
      { key: "job_id", label: "Job", sortValue: (r) => (r.job_id ? num(r.job_id) : null), render: (r) => (r.job_id ? <Link to={`/jobs/${num(r.job_id)}`}>#{num(r.job_id)}</Link> : <span className="muted">—</span>) },
    ],
    tiles: (rows) => [
      { label: "Changes", value: rows.length },
      { label: "Upgraded", value: count(rows, (r) => r.change === "upgraded"), tone: "ok" },
      { label: "Installed", value: count(rows, (r) => r.change === "installed"), tone: "info" },
      { label: "Downgraded", value: count(rows, (r) => r.change === "downgraded"), tone: "warn" },
      { label: "Removed", value: count(rows, (r) => r.change === "removed"), tone: "danger" },
      { label: "Servers affected", value: distinct(rows, "server_id") },
    ],
  },
  {
    key: "available-updates",
    title: "Available updates",
    description: "Updates pending on each server as of its last scan.",
    path: "/reports/available-updates",
    filters: [{ kind: "group" }, { kind: "check", param: "security_only", label: "Security only" }],
    defaultSort: { key: "server_name" },
    columns: [
      serverCol,
      { key: "name", label: "Package" },
      monoCol("current_version", "Current"),
      monoCol("new_version", "Available"),
      { key: "security", label: "Security", render: (r) => yesNo(r.security, "danger") },
      { key: "severity", label: "Severity", render: (r) => (r.severity ? <Badge tone={SEVERITY_TONE[str(r.severity).toLowerCase()] ?? "neutral"}>{str(r.severity)}</Badge> : null) },
      monoCol("advisory", "Advisory"),
      monoCol("kb", "KB"),
    ],
    tiles: (rows) => {
      const sec = count(rows, (r) => !!r.security);
      return [
        { label: "Pending updates", value: rows.length },
        { label: "Security updates", value: sec, tone: sec ? "danger" : "ok" },
        { label: "Servers with updates", value: distinct(rows, "server_id") },
        { label: "Distinct packages", value: distinct(rows, "name") },
      ];
    },
  },
  {
    key: "jobs",
    title: "Processing history",
    description: "Every job Patchwright ran (scans, installs, reboots, deployments of agents and artifacts), with outcome and duration.",
    path: "/reports/jobs",
    defaults: last30,
    filters: [
      { kind: "dateRange" },
      { kind: "select", param: "kind", label: "Kind", options: JOB_KINDS.map((k) => ({ value: k, label: k })) },
      { kind: "select", param: "status", label: "Status", options: JOB_STATUSES.map((k) => ({ value: k, label: k })) },
      { kind: "server" },
      { kind: "search", param: "requested_by", placeholder: "Requested by" },
    ],
    defaultSort: { key: "id", desc: true },
    columns: [
      { key: "id", label: "Job", sortValue: (r) => num(r.id), render: (r) => <Link to={`/jobs/${num(r.id)}`}>#{num(r.id)}</Link> },
      monoCol("kind", "Kind"),
      serverCol,
      { key: "status", label: "Status", render: (r) => <JobStatusBadge status={str(r.status)} /> },
      { key: "requested_by", label: "Requested by" },
      timeCol("created_at", "Created"),
      timeCol("finished_at", "Finished"),
      { key: "duration_seconds", label: "Duration", num: true, sortValue: (r) => (r.duration_seconds == null ? null : num(r.duration_seconds)), render: (r) => fmtDuration(r.duration_seconds) },
      { key: "error", label: "Error", render: (r) => <span className="small truncate" title={str(r.error)}>{str(r.error)}</span> },
    ],
    summary: {
      path: "/reports/jobs/summary",
      render: (rows) => <JobsSummary rows={rows} />,
    },
    tiles: (rows) => {
      const done = count(rows, (r) => r.status === "succeeded" || r.status === "incomplete" || r.status === "failed");
      const ok = count(rows, (r) => r.status === "succeeded");
      const durations = rows.filter((r) => r.duration_seconds != null).map((r) => num(r.duration_seconds));
      return [
        { label: "Jobs", value: rows.length },
        { label: "Succeeded", value: ok, tone: "ok" },
        { label: "Incomplete", value: count(rows, (r) => r.status === "incomplete"), tone: count(rows, (r) => r.status === "incomplete") ? "warn" : undefined },
        { label: "Failed", value: count(rows, (r) => r.status === "failed"), tone: count(rows, (r) => r.status === "failed") ? "danger" : undefined },
        { label: "Success rate", value: pct(ok, done) },
        { label: "Median duration", value: fmtDuration(median(durations)) },
      ];
    },
  },
  {
    key: "deployments",
    title: "Deployments",
    description: "Deployment plan runs: who started them, when, and how many servers succeeded or failed.",
    path: "/reports/deployments",
    defaults: last30,
    filters: [{ kind: "dateRange" }],
    defaultSort: { key: "started_at", desc: true },
    columns: [
      { key: "id", label: "Run", sortValue: (r) => num(r.id), render: (r) => <Link to={`/deployments/${num(r.id)}`}>#{num(r.id)}</Link> },
      { key: "plan_name", label: "Plan" },
      { key: "status", label: "Status", render: (r) => <JobStatusBadge status={str(r.status)} /> },
      { key: "started_by", label: "Started by" },
      timeCol("started_at", "Started"),
      timeCol("finished_at", "Finished"),
      numCol("servers_total", "Servers"),
      numCol("servers_succeeded", "Succeeded"),
      { ...numCol("servers_failed", "Failed"), render: (r) => (num(r.servers_failed) ? <span className="text-danger">{num(r.servers_failed)}</span> : "0") },
    ],
    tiles: (rows) => {
      const total = rows.reduce((s, r) => s + num(r.servers_total), 0);
      const ok = rows.reduce((s, r) => s + num(r.servers_succeeded), 0);
      const failed = rows.reduce((s, r) => s + num(r.servers_failed), 0);
      return [
        { label: "Runs", value: rows.length },
        { label: "Server deployments", value: total },
        { label: "Succeeded", value: ok, tone: "ok" },
        { label: "Failed", value: failed, tone: failed ? "danger" : undefined },
        { label: "Server success rate", value: pct(ok, ok + failed) },
      ];
    },
  },
  {
    key: "compliance",
    title: "Compliance",
    description:
      "Whether each server meets the patch policy: scanned recently, no more than the allowed number of security updates pending, and no reboot outstanding. Leave thresholds empty to use the server defaults.",
    path: "/reports/compliance",
    filters: [
      { kind: "group" },
      { kind: "number", param: "max_scan_age_hours", label: "Max scan age (h)", placeholder: "default" },
      { kind: "number", param: "max_security", label: "Max security updates", placeholder: "default" },
    ],
    defaultSort: { key: "compliant" },
    columns: [
      serverCol,
      { key: "compliant", label: "Compliant", render: (r) => (r.compliant ? <Badge tone="ok">compliant</Badge> : <Badge tone="danger">not compliant</Badge>) },
      timeCol("last_scan_at", "Last scan"),
      { key: "scan_age_hours", label: "Scan age (h)", num: true, sortValue: (r) => (r.scan_age_hours == null ? null : num(r.scan_age_hours)), render: (r) => (r.scan_age_hours == null ? "never" : Math.round(num(r.scan_age_hours))) },
      numCol("security_updates", "Security"),
      numCol("pending_updates", "Pending"),
      { key: "reboot_required", label: "Reboot", render: (r) => yesNo(r.reboot_required) },
    ],
    tiles: (rows) => {
      const ok = count(rows, (r) => !!r.compliant);
      return [
        { label: "Servers", value: rows.length },
        { label: "Compliant", value: ok, tone: "ok" },
        { label: "Not compliant", value: rows.length - ok, tone: rows.length - ok ? "danger" : undefined },
        { label: "Compliance", value: pct(ok, rows.length) },
      ];
    },
    chart: (rows) => (
      <HBarChart
        title="Servers by condition"
        data={[
          { label: "Compliant", value: count(rows, (r) => !!r.compliant) },
          { label: "Not compliant", value: count(rows, (r) => !r.compliant) },
          { label: "Never scanned", value: count(rows, (r) => !r.last_scan_at) },
          { label: "Security updates pending", value: count(rows, (r) => num(r.security_updates) > 0) },
          { label: "Reboot required", value: count(rows, (r) => !!r.reboot_required) },
        ]}
      />
    ),
  },
  {
    key: "misconfigurations",
    title: "Misconfigurations",
    description:
      "Settings that cannot work or do nothing: a baseline that does not fit the servers that follow it, a server with no credential, an HA cluster that can never reboot a node, a pin to a revision that is not approved.",
    path: "/reports/misconfigurations",
    filters: [
      { kind: "group" },
      { kind: "select", param: "severity", label: "Severity", options: [{ value: "error", label: "Cannot work" }, { value: "warning", label: "Probably not intended" }] },
      { kind: "select", param: "kind", label: "Problem", options: MISCONFIG_KINDS.map(([value, label]) => ({ value, label })) },
    ],
    defaultSort: { key: "severity" },
    columns: [
      { key: "severity", label: "Severity", render: (r) => (r.severity === "error" ? <Badge tone="danger">cannot work</Badge> : <Badge tone="warn">check</Badge>), sortValue: (r) => (r.severity === "error" ? 0 : 1) },
      { key: "kind", label: "Problem", render: (r) => MISCONFIG_LABEL[str(r.kind)] ?? str(r.kind) },
      { key: "server_name", label: "Server", render: (r) => (r.server_id ? <Link to={`/servers/${num(r.server_id)}`}>{str(r.server_name)}</Link> : <span className="muted">—</span>) },
      { key: "group_name", label: "Group", render: (r) => (r.group_id ? <Link to={`/groups`}>{str(r.group_name)}</Link> : <span className="muted">—</span>) },
      { key: "baseline_name", label: "Baseline", render: (r) => (r.baseline_id ? <Link to="/baselines">{str(r.baseline_name)}</Link> : <span className="muted">—</span>) },
      { key: "message", label: "What is wrong", render: (r) => <>{str(r.message)} <div className="muted small">{str(r.fix)}</div></> },
    ],
    tiles: (rows) => [
      { label: "Problems", value: rows.length },
      { label: "Cannot work", value: count(rows, (r) => r.severity === "error"), tone: count(rows, (r) => r.severity === "error") ? "danger" : undefined },
      { label: "Check", value: count(rows, (r) => r.severity !== "error") },
    ],
  },
  {
    key: "user-activity",
    title: "User activity",
    adminOnly: true,
    description: "What users did in Patchwright, from the audit log: sign-ins, changes, jobs started and approvals.",
    path: "/reports/user-activity",
    defaults: last30,
    filters: [
      { kind: "dateRange" },
      { kind: "search", param: "actor", placeholder: "Actor" },
      { kind: "search", param: "action", placeholder: "Action, e.g. server.create" },
    ],
    defaultSort: { key: "at", desc: true },
    columns: [
      timeCol("at", "Time"),
      { key: "actor", label: "Actor" },
      monoCol("action", "Action"),
      monoCol("target", "Target"),
      {
        key: "details",
        label: "Details",
        sortValue: (r) => (r.details == null ? null : JSON.stringify(r.details)),
        render: (r) => (r.details == null ? "" : <span className="mono small truncate" title={JSON.stringify(r.details)}>{JSON.stringify(r.details)}</span>),
      },
    ],
    summary: {
      path: "/reports/user-activity/summary",
      render: (rows) => <ActivitySummary rows={rows} />,
    },
  },
];

export function findReport(key: string | undefined): ReportDef | undefined {
  return REPORTS.find((r) => r.key === key);
}

// ---- Summary sections ----

function JobsSummary({ rows }: { rows: Row[] }) {
  const byDay = new Map<string, Record<string, number>>();
  const byKind = new Map<string, number>();
  for (const r of rows) {
    const day = str(r.day).slice(0, 10);
    const v = byDay.get(day) ?? {};
    v[str(r.status)] = (v[str(r.status)] ?? 0) + num(r.count);
    byDay.set(day, v);
    byKind.set(str(r.kind), (byKind.get(str(r.kind)) ?? 0) + num(r.count));
  }
  const data = [...byDay.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([day, values]) => ({ label: day.slice(5), values }));
  return (
    <div className="report-split">
      <StackedBarChart title="Jobs per day by outcome" data={data} segments={JOB_SEGMENTS} />
      <div>
        <div className="chart-title">Jobs by kind</div>
        <SortableTable
          columns={[monoCol("kind", "Kind"), numCol("count", "Jobs")]}
          rows={[...byKind.entries()].map(([kind, c]) => ({ kind, count: c }))}
          defaultSort={{ key: "count", desc: true }}
        />
      </div>
    </div>
  );
}

function ActivitySummary({ rows }: { rows: Row[] }) {
  const perActor = new Map<string, number>();
  rows.forEach((r) => perActor.set(str(r.actor), (perActor.get(str(r.actor)) ?? 0) + num(r.count)));
  const top = [...perActor.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  return (
    <>
      <Tiles tiles={[{ label: "Actions in range", value: rows.reduce((s, r) => s + num(r.count), 0) }, { label: "Active users", value: perActor.size }, { label: "Distinct actions", value: new Set(rows.map((r) => str(r.action))).size }]} />
      <div className="report-split">
        <HBarChart title="Most active users" data={top.map(([label, value]) => ({ label, value }))} />
        <div>
          <div className="chart-title">Actions by user</div>
          <SortableTable columns={[{ key: "actor", label: "Actor" }, monoCol("action", "Action"), numCol("count", "Count")]} rows={rows} defaultSort={{ key: "count", desc: true }} />
        </div>
      </div>
    </>
  );
}
