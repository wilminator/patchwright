// Phase 2: hypervisor / cloud connections used to snapshot servers before
// patching. Credentials are write-only, like server credentials.

import { useAuth } from "../auth";
import { col, ResourcePage } from "../components/ResourcePage";
import { Badge } from "../components/ui";

const CONFIG_HINTS: Record<string, string> = {
  vmware: '{"url": "https://vcenter.example.com/sdk", "insecure": false, "datacenter": "DC1", "memory": false, "quiesce": true}',
  nutanix: '{"url": "https://prism.example.com:9440", "insecure": false}',
  aws: '{"region": "us-east-1"}',
  azure: '{"subscription_id": "...", "tenant_id": "..."}',
};
const SECRET_HINTS: Record<string, string> = {
  vmware: '{"username": "...", "password": "..."}',
  nutanix: '{"username": "...", "password": "..."}',
  aws: '{"access_key_id": "...", "secret_access_key": "..."}',
  azure: '{"client_id": "...", "client_secret": "..."}',
};

export default function SnapshotProvidersPage() {
  const { can } = useAuth();
  if (!can("admin")) return <div className="alert alert-error">Only admins can manage snapshot providers.</div>;
  return (
    <ResourcePage
      title="Snapshot providers"
      path="/snapshot-providers"
      queryKey="snapshot-providers"
      intro="Deployments can snapshot each VM before installing updates and revert if validation fails."
      canEdit
      defaults={{ kind: "vmware", enabled: true, retention_hours: 72 }}
      fields={[
        { name: "name", label: "Name", required: true },
        { name: "kind", label: "Kind", type: "select", options: ["vmware", "nutanix", "aws", "azure"], required: true },
        ...["vmware", "nutanix", "aws", "azure"].flatMap((k) => [
          {
            name: "config",
            label: "Settings (JSON)",
            type: "json" as const,
            placeholder: CONFIG_HINTS[k],
            when: (v: Record<string, unknown>) => v.kind === k,
          },
          {
            name: "secret",
            label: "Credentials (JSON, write-only)",
            type: "secret" as const,
            placeholder: SECRET_HINTS[k],
            when: (v: Record<string, unknown>) => v.kind === k,
          },
        ]),
        { name: "retention_hours", label: "Delete snapshots after (hours)", type: "number" },
        { name: "enabled", label: "Enabled", type: "checkbox" },
      ]}
      columns={[
        col("Name", "name"),
        col("Kind", "kind"),
        col("Retention (h)", "retention_hours"),
        { label: "Enabled", render: (r) => (r.enabled ? <Badge tone="ok">on</Badge> : <Badge>off</Badge>) },
      ]}
    />
  );
}
