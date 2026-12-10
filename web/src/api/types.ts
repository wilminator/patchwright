// TypeScript mirrors of the JSON forms of internal/model (Go). Times are
// RFC 3339 strings; Go pointers (*T) become `T | null`.

export type Role = "viewer" | "operator" | "admin";
export const ROLES: Role[] = ["viewer", "operator", "admin"];

export type Transport = "ssh" | "winrm" | "agent";
export const TRANSPORTS: Transport[] = ["ssh", "winrm", "agent"];

export interface Server {
  id: number;
  name: string;
  address: string;
  port: number; // 0 = transport default
  transports: Transport[];
  credential_id: number | null;
  host_key_fingerprint: string;
  winrm_https: boolean;
  winrm_insecure: boolean;
  os_family: string; // linux | windows | ""
  os_id: string;
  os_version: string;
  os_name: string;
  driver: string;
  tags: string[] | null;
  group_ids: number[] | null;
  last_scan_at: string | null;
  last_scan_status: string;
  last_scan_error: string;
  reboot_required: boolean;
  reboot_reasons: string[] | null;
  pending_updates: number;
  security_updates: number;
  created_at: string;
  updated_at: string;
}

/** Body for POST /servers and PATCH /servers/{id}. */
export interface ServerInput {
  name: string;
  address: string;
  port: number;
  transports: Transport[];
  credential_id: number | null;
  winrm_https: boolean;
  winrm_insecure: boolean;
  tags: string[];
  host_key_fingerprint?: string; // "" resets the SSH pin
}

export type CredentialKind = "ssh_key" | "ssh_password" | "winrm_password";
export const CREDENTIAL_KINDS: CredentialKind[] = ["ssh_key", "ssh_password", "winrm_password"];

export interface Credential {
  id: number;
  name: string;
  kind: CredentialKind;
  username: string;
  sudo: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
}

/** Write-only secret material. Never returned by the API. */
export interface Secret {
  password?: string;
  private_key?: string;
  passphrase?: string;
}

export interface Package {
  name: string;
  version: string;
  arch: string;
  source: string;
}

export interface Update {
  name: string;
  current_version: string;
  new_version: string;
  arch: string;
  security: boolean;
  severity: string;
  advisory: string;
  kb: string;
  title: string;
  reboot_likely: boolean;
}

export type JobKind =
  | "scan"
  | "install"
  | "reboot"
  | "deploy_agent"
  | "app_check"
  | "deploy_artifact"
  | (string & {}); // allow future kinds without breaking the build

export type JobStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";

export interface InstallParams {
  packages?: string[];
  security_only?: boolean;
}

export interface Job {
  id: number;
  kind: JobKind;
  server_id: number;
  status: JobStatus;
  params: unknown;
  result: unknown;
  error: string;
  output?: string; // only on GET /jobs/{id}
  requested_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface RebootDependency {
  before_server_id: number;
  after_server_id: number;
}

export interface RoleBinding {
  role: Role;
  group_id: number | null;
}

export interface User {
  id: number;
  username: string;
  display_name: string;
  email: string;
  source: string; // local | oidc | saml
  disabled: boolean;
  roles: Role[] | null;
  group_roles: RoleBinding[] | null;
  last_login_at: string | null;
  created_at: string;
}

export interface RoleMapping {
  id: number;
  provider: string;
  claim_value: string;
  role: Role;
  scope: string; // "" = global; "group:<name>"
}

export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  details: unknown;
}

export interface Group {
  id: number;
  name: string;
  description: string;
  server_ids: number[] | null;
  created_at: string;
}

export interface AppDefinition {
  id: number;
  key: string;
  name: string;
  built_in: boolean;
  enabled: boolean;
  os_family: string;
  detect_kind: string; // registry_display_name | package_name | file_version | command
  detect_target: string;
  version_regex: string;
  latest_kind: string; // github_release | url_regex | json_path | manual
  latest_source: string;
  latest_expr: string;
  latest_manual: string;
  artifact_name: string;
  created_at: string;
}

export interface AppStatus {
  server_id: number;
  app_id: number;
  app_key: string;
  installed_version: string;
  latest_version: string;
  update_available: boolean;
  checked_at: string;
}

export interface Artifact {
  id: number;
  name: string;
  version: string;
  os_family: string;
  file_name: string;
  sha256: string;
  size: number;
  install_command: string;
  notes: string;
  uploaded_by: string;
  created_at: string;
}

export interface Providers {
  local: boolean;
  oidc?: { enabled: boolean; name: string };
}

export interface List<T> {
  items: T[] | null;
  next_cursor?: string;
}

// ---- Phase 2 (APIs designed concurrently; kept deliberately loose) ----

/** A loose record: Phase 2 shapes may gain fields we don't know about yet. */
export type Loose = { id: number; [key: string]: unknown };
