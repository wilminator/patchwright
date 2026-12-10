// Phase 2: recurring scans / installs / deployments for a group.
// Field names are provisional until the schedules API settles.

import { useGroups } from "../api/queries";
import { useAuth } from "../auth";
import { col, ResourcePage } from "../components/ResourcePage";
import { Ago, Badge } from "../components/ui";

export default function SchedulesPage() {
  const { can } = useAuth();
  const groups = useGroups();
  const groupName = (id: unknown) => (groups.data ?? []).find((g) => g.id === id)?.name ?? (id == null ? "—" : `#${id}`);
  return (
    <ResourcePage
      title="Schedules"
      path="/schedules"
      queryKey="schedules"
      intro="Run scans, installs or deployments on a group automatically. Cron uses the server's time zone unless one is set."
      canEdit={can("admin")}
      defaults={{ enabled: true, action: "scan", cron: "0 2 * * 0" }}
      fields={[
        { name: "name", label: "Name", required: true },
        { name: "group_id", label: "Group", type: "group", required: true },
        { name: "action", label: "Action", type: "select", options: ["scan", "install", "install_security", "reboot", "deployment"], required: true },
        { name: "deployment_template", label: "Deployment template (JSON)", type: "json", when: (v) => v.action === "deployment", hint: "Same shape as the body of POST /deployments." },
        { name: "cron", label: "Cron expression", required: true, placeholder: "0 2 * * 0", hint: "min hour day month weekday" },
        { name: "timezone", label: "Time zone", placeholder: "UTC" },
        { name: "enabled", label: "Enabled", type: "checkbox" },
      ]}
      columns={[
        col("Name", "name"),
        { label: "Group", render: (r) => groupName(r.group_id) },
        col("Action", "action"),
        { label: "Cron", render: (r) => <span className="mono">{String(r.cron ?? "")}</span> },
        { label: "Next run", render: (r) => <Ago iso={r.next_run_at as string | undefined} /> },
        { label: "Last run", render: (r) => <Ago iso={r.last_run_at as string | undefined} /> },
        { label: "Enabled", render: (r) => (r.enabled ? <Badge tone="ok">on</Badge> : <Badge>off</Badge>) },
      ]}
    />
  );
}
