// Third-party app definitions: how to detect an app on a server and where
// to learn its latest version. Built-in definitions can be toggled but not
// deleted.

import { col, ResourcePage, type Field } from "../components/ResourcePage";
import { Badge } from "../components/ui";
import { useAuth } from "../auth";

const FIELDS: Field[] = [
  { name: "name", label: "Name", required: true, placeholder: "Google Chrome" },
  { name: "key", label: "Key", required: true, placeholder: "google-chrome", hint: "Stable slug; can't contain spaces." },
  { name: "enabled", label: "Enabled", type: "checkbox" },
  { name: "os_family", label: "OS family", type: "select", options: ["linux", "windows"], required: true },
  {
    name: "detect_kind",
    label: "Detect by",
    type: "select",
    options: ["registry_display_name", "package_name", "file_version", "command"],
    required: true,
  },
  { name: "detect_target", label: "Detect target", hint: "Regex, package name, file path, or script, depending on Detect by." },
  { name: "version_regex", label: "Version regex (optional)", hint: "Extracts the version from command output." },
  {
    name: "latest_kind",
    label: "Latest version from",
    type: "select",
    options: ["github_release", "url_regex", "json_path", "manual"],
    required: true,
  },
  { name: "latest_source", label: "Latest source", hint: "owner/repo or URL", when: (v) => v.latest_kind !== "manual" },
  { name: "latest_expr", label: "Latest expression", hint: "Regex or JSON path", when: (v) => v.latest_kind === "url_regex" || v.latest_kind === "json_path" },
  { name: "latest_manual", label: "Latest version", when: (v) => v.latest_kind === "manual" },
  { name: "artifact_name", label: "Installer artifact name (optional)", hint: "Links to an uploaded artifact by name." },
];

export default function AppsPage() {
  const { can } = useAuth();
  return (
    <ResourcePage
      title="Third-party apps"
      path="/apps"
      queryKey="apps"
      intro="Apps Patchwright looks for on servers (beyond OS packages) and how it learns the newest version. Run a check from a server's Third-party apps tab."
      canEdit={can("admin")}
      canDeleteRow={(r) => !r.built_in}
      defaults={{ enabled: true, os_family: "windows", detect_kind: "registry_display_name", latest_kind: "github_release" }}
      fields={FIELDS}
      columns={[
        { label: "Name", render: (r) => <>{String(r.name)} {r.built_in ? <Badge>built-in</Badge> : null}</> },
        col("Key", "key"),
        col("OS", "os_family"),
        col("Detect", "detect_kind"),
        col("Latest from", "latest_kind"),
        { label: "Enabled", render: (r) => (r.enabled ? <Badge tone="ok">enabled</Badge> : <Badge>disabled</Badge>) },
      ]}
    />
  );
}
