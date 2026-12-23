// TypeScript mirrors of the JSON forms of internal/model (Go). Times are
// RFC 3339 strings; Go pointers (*T) become `T | null`.

export type Role = "viewer" | "operator" | "admin" | "service_admin";
/** The ladder: each role includes the ones before it. */
export const ROLES: Role[] = ["viewer", "operator", "admin"];
/** service_admin is outside the ladder: it only manages service accounts. */
export const ALL_ROLES: Role[] = [...ROLES, "service_admin"];

export type Transport = "ssh" | "winrm" | "rpc" | "agent";
export const TRANSPORTS: Transport[] = ["ssh", "winrm", "rpc", "agent"];

export interface Server {
  id: number;
  name: string;
  address: string;
  port: number; // 0 = transport default
  transports: Transport[];
  credential_id: number | null;
  /** What connections use: credential_id, or a group's default (credential_group_id). */
  effective_credential_id: number | null;
  credential_group_id: number | null;
  host_key_fingerprint: string; // pinned SSH key, "" = trust on first use
  host_key_ip: string; // IP that presented the pinned key, "" = unknown
  // A key the server presented that did NOT match the pin ("" = none).
  // Jobs over SSH fail until an admin accepts or resets it.
  host_key_presented: string;
  host_key_presented_ip: string;
  host_key_mismatch_at: string | null;
  winrm_https: boolean;
  winrm_insecure: boolean;
  os_family: string; // linux | windows | ""
  os_id: string;
  os_version: string;
  os_name: string;
  timezone: string; // IANA name from the last scan, "" = unknown
  driver: string;
  tags: string[] | null;
  group_ids: number[] | null;
  last_scan_at: string | null;
  last_scan_status: string;
  last_scan_error: string;
  reboot_required: boolean;
  release_notice?: string;
  release_target?: string;
  /** Set when the OS is not one Patchwright is developed against: it might work. */
  support_notice?: string;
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
  host_key_fingerprint?: string; // prefer POST /servers/{id}/host-key/accept and DELETE /servers/{id}/host-key
}

/** Where an account lives: it decides how the one login name is written. */
export type AccountType = "directory" | "windows_local" | "linux_local";
export const ACCOUNT_TYPES: AccountType[] = ["directory", "windows_local", "linux_local"];
/** How SSH signs in: the stored password, a stored private key, or a certificate Patchwright signs per connection. */
export type SshAuth = "password" | "key" | "cert";
/** How WinRM and SMB sign in with the password. */
export type WindowsAuth = "kerberos" | "ntlm";

/** One key of Patchwright's SSH certificate authority (no private half). */
export interface SshCaKey {
  id: number;
  public_key: string;
  fingerprint: string;
  state: "pending" | "active" | "previous" | "retired";
  created_at: string;
  activate_at: string | null;
  activated_at: string | null;
  retire_at: string | null;
  retired_at: string | null;
}

export interface SshCaSettings {
  auto_rotate: boolean;
  rotate_days: number;
  overlap_days: number;
  cert_minutes: number;
  source_address: string;
}

export interface SshCaStatus {
  settings: SshCaSettings;
  keys: SshCaKey[];
  setup_command: string;
}

export interface Credential {
  id: number;
  name: string;
  account_type: AccountType;
  /** The one login name: user@domain for a directory account, the bare name for a local one. */
  username: string;
  ssh_auth: SshAuth;
  windows_auth: WindowsAuth;
  sudo: boolean;
  /** Answer sudo's password prompt with the stored password (sudo -S) instead of needing a NOPASSWD rule. */
  sudo_password: boolean;
  /** Login name over SSH when a directory account's Linux hosts want another spelling (DOMAIN\\user). */
  ssh_username: string;
  /** The name SSH will sign in with (read-only). */
  ssh_login: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

/** Rotation settings and state of a domain credential (no password in it). */
export interface CredentialRotation {
  credential_id: number;
  auto_rotate: boolean;
  interval_days: number;
  rotate_on_submit: boolean;
  ldap: { url: string; start_tls?: boolean; ca_cert_pem?: string; insecure?: boolean };
  user_dn: string;
  last_rotated_at: string | null;
  last_attempt_at: string | null;
  next_attempt_at: string | null;
  status: "never" | "ok" | "waiting" | "failed" | "needs_attention";
  message: string;
  failures: number;
  pending_since: string | null;
}

export interface RotationFinding {
  level: "blocker" | "warning" | "info";
  code: string;
  message: string;
}

/** What one rotation or check did. */
export interface RotationOutcome {
  status: string;
  message: string;
  findings?: RotationFinding[];
  next_attempt_at?: string;
}

/** Write-only secret material. Never returned by the API. */
export interface Secret {
  password?: string;
  private_key?: string;
  passphrase?: string;
  /** The password sudo asks for, for a key or certificate login that uses one. */
  sudo_password?: string;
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
  | "discovery_scan"
  | (string & {}); // allow future kinds without breaking the build

export type JobStatus = "queued" | "running" | "succeeded" | "incomplete" | "failed" | "cancelled";

export interface InstallParams {
  packages?: string[];
  security_only?: boolean;
  /** Repeat install, reboot and scan until nothing is left (reboots as needed). */
  until_caught_up?: boolean;
  new_release?: boolean;
}

/** Live progress of a running job (model.JobProgress). */
export interface JobProgress {
  phase: string;
  current?: number;
  total?: number;
  item?: string;
  /** 0-100 of the current step, when the OS reports it. */
  percent?: number;
  phase_since: string;
  updated_at: string;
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
  progress?: JobProgress;
  requested_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

/** One end of each side is set: a server id or a group id (all members). */
export interface RebootDependency {
  before_server_id?: number;
  after_server_id?: number;
  before_group_id?: number;
  after_group_id?: number;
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
  /** A Servers search expression: members are the servers it matches (read-only list). null = fixed list. */
  rule: string | null;
  /** Shared setting: members without their own credential connect with it. */
  default_credential_id: number | null;
  /** HA cluster: deployments reboot members rolling while `redundancy` holds. */
  ha_cluster: boolean;
  /** "N+1", "50%+1", "3" (minimum online); see graph/redundancy.ts. */
  redundancy: string;
  /** A rebooted node counts as online only after this long (and validated). */
  settle_seconds: number;
  drain_script_id: number | null;
  /** Cluster health check, run after settling in addition to the plan's validation. */
  validation_script_id: number | null;
  resume_script_id: number | null;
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

// ---- Snapshots (internal/snapshot) ----

/** GET /snapshot-providers item. The secret is write-only: only has_secret is returned. */
export interface SnapshotProvider {
  id: number;
  name: string;
  kind: string;
  settings: Record<string, unknown> | null;
  retention_hours: number; // 0 = keep until deleted by hand
  has_secret: boolean;
  created_at: string;
  updated_at: string;
}

/** GET /snapshot-providers also lists the kinds this server build supports. */
export interface SnapshotProviderList extends List<SnapshotProvider> {
  kinds: string[];
}

/** POST /snapshot-providers/{id}/test: a failed check is 200 with ok=false. */
export interface ProviderTestResult {
  ok: boolean;
  error?: string;
}

/** GET/PUT /servers/{id}/snapshot-target. Field meaning depends on the provider kind. */
export interface SnapshotTarget {
  server_id: number;
  provider_id: number;
  vm_id: string;
  vm_name: string;
  instance_uuid: string;
  region: string;
  resource_group: string;
  updated_at?: string;
}

/** POST /servers/{id}/snapshot-target/locate */
export interface VMRef {
  kind: string;
  id: string;
  name?: string;
  region?: string;
  extra?: Record<string, string>;
}

export type SnapshotStatus = "creating" | "ready" | "reverting" | "reverted" | "deleting" | "deleted" | "failed";

export interface SnapshotRecord {
  id: number;
  server_id: number;
  provider_id: number;
  label: string;
  status: SnapshotStatus;
  ref: { kind: string; id: string; name: string; created_at: string; vm?: VMRef; extra?: Record<string, string> } | null;
  error: string;
  requested_by: string;
  created_at: string;
  updated_at: string;
  reverted_at: string | null;
  deleted_at: string | null;
}

export interface OSMethodInfo {
  method: string;
  full_rollback: boolean;
  requires_reboot: boolean;
  detail: string;
}

/** GET /servers/{id}/os-snapshot/capabilities (502 probe_failed when unreachable). */
export interface OSCapabilities {
  server_id: number;
  os_family: string;
  methods: OSMethodInfo[] | null;
  best: OSMethodInfo | null;
  notes: string[] | null;
  provider_configured: boolean;
  has_target: boolean;
}

// ---- Agents (internal/agentmgmt) ----

export type AgentStatus = "active" | "stale" | "revoked" | "removed";

export interface Agent {
  id: string;
  server_id: number | null;
  hostname: string;
  os: string;
  arch: string;
  version: string;
  cert_serial: string;
  cert_not_after: string | null;
  enrolled_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
  removed_at: string | null;
  status: AgentStatus;
  /** This agent's own gateway address list; null = follows the fleet-wide list. */
  gateway_servers: string[] | null;
  connected: boolean;
  remote_addr?: string;
  /** The list the connected agent reports having (absent for old agents). */
  agent_servers?: string[];
  /** Version of the agent binary this server would push; absent when it has none for this OS. */
  latest_version?: string;
  /** The agent runs an older version than latest_version. */
  outdated: boolean;
  /** Whether the agent can update itself; absent when it is not active. */
  update_supported?: boolean;
  /** Why an outdated agent cannot be updated right now (offline, too old). */
  update_unavailable?: string;
  /** The last update an operator started, and how it went. */
  update?: AgentUpdateInfo;
}

export interface AgentUpdateInfo {
  status: "updating" | "updated" | "rolled_back" | "failed";
  from?: string;
  target: string;
  message?: string;
  requested_at?: string;
  requested_by?: string;
}

/** One agent's outcome in POST /agents/update and POST /agents/{id}/update. */
export interface AgentUpdateResult {
  agent_id: string;
  hostname: string;
  status: "started" | "skipped" | "failed";
  message?: string;
  from?: string;
  to?: string;
}

export interface AgentUpdateResponse {
  results: AgentUpdateResult[];
  started: number;
  skipped: number;
  failed: number;
}

/** GET /agents/gateway-addresses */
export interface GatewayAddresses {
  servers: string[]; // what agents get now, primary first
  source: "stored" | "config";
  defaults: string[]; // from PATCHWRIGHT_GATEWAY_PUBLIC_ADDR / PUBLIC_URL
  loopback: string[]; // entries of servers that point at localhost
}

/** PUT /agents/gateway-addresses */
export interface GatewayPushResult {
  servers: string[];
  pushed: number;
  failed: number;
  offline: number;
  skipped: number;
  failures: { agent_id: string; hostname: string; error: string }[];
  note?: string;
}

/** POST /agents/{id}/set-servers */
export interface AgentPushResult {
  agent_id: string;
  servers: string[];
  override: boolean;
  connected: boolean;
  pushed: boolean;
  error?: string;
}

/** POST /agents/enrollment-tokens. The token is shown once. */
export interface EnrollmentToken {
  token: string;
  server_id: number | null;
  expires_at: string;
  commands: Record<string, string>; // os -> one-liner with the token filled in
}

export interface StaleResult {
  dry_run: boolean;
  cutoff: string;
  agents: Agent[] | null;
}

// ---- Deployments (internal/deploy) ----

export type RebootMode = "never" | "if_required" | "always";

export type PlanSnapshotMode = "default" | "all" | "skip";

/** A window's tz of "server" means each server's own local time zone. */
export const TZ_SERVER = "server";

export interface Schedule {
  id: number;
  plan_id: number;
  name: string;
  cron: string;
  tz: string;
  enabled: boolean;
  maintenance_window: TimeWindow | null;
  /** When set, replace the plan's targets for runs this schedule starts. */
  target_group_ids: number[] | null;
  target_server_ids: number[] | null;
  next_run_at: string | null;
  last_run_at: string | null;
  last_deployment_id: number | null;
}

export interface PlanDefaults {
  max_parallel: number;
  max_failures: number;
  health_check_timeout_sec: number;
  snapshot_mode: PlanSnapshotMode;
  snapshot_required: boolean;
  reboot: RebootMode;
  security_only: boolean;
}

export interface Settings {
  plan_defaults: PlanDefaults;
  reboot_callback: { enabled: boolean };
  error_bundles: { enabled: boolean; retention_days: number };
}

export interface ApiKey {
  id: number;
  service_account_id: number;
  name: string;
  last_chars: string;
  scopes: string[];
  created_by: string;
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
  /** Only in the response that creates the key. */
  key?: string;
}

export interface ServiceAccount {
  id: number;
  name: string;
  description: string;
  disabled: boolean;
  roles: Role[];
  group_roles: RoleBinding[];
  created_at: string;
  keys: ApiKey[];
}

export type RebootCallbackMode = "default" | "on" | "off";

export interface RebootCallbackChoice {
  mode: RebootCallbackMode;
  effective: boolean;
  available: boolean;
}

export interface TimeWindow {
  weekdays: number[] | null; // 0 = Sunday; empty = every day
  start: string; // HH:MM
  end: string;
  tz: string;
}

export interface BuiltinCheck {
  kind: "host_reachable" | "service_running" | "tcp_port" | "http_200";
  arg?: string;
}

/** A plan's use of a script; params are its settings (blank = the script's own). */
export interface ScriptRef {
  script_id: number;
  version: number;
  params?: Record<string, string>;
}

export interface DeploymentPlan {
  id: number;
  name: string;
  description: string;
  target_group_ids: number[] | null;
  target_server_ids: number[] | null;
  snapshot: boolean;
  /** Plan-level override of the per-server/group snapshot policies. */
  snapshot_mode?: PlanSnapshotMode;
  /** Omitted/null = true: a server that cannot be snapshotted fails instead of being patched unprotected. */
  snapshot_required?: boolean | null;
  install: InstallParams;
  /** Install exactly the versions each server's baselines name. */
  apply_baselines?: boolean;
  reboot: RebootMode;
  reboot_window: TimeWindow | null;
  captures?: ScriptRef[] | null;
  validations: ScriptRef[] | null;
  checks: BuiltinCheck[] | null;
  revert_on_failure: boolean;
  max_parallel: number;
  max_failures: number;
  health_check_timeout_sec: number;
  created_at: string;
  updated_at: string;
}

export interface ServerRun {
  server_id: number;
  stage: string;
  wave: number;
  snapshot_id: number | null;
  install_job_id: number | null;
  catchup_job_id?: number | null;
  scan_job_id: number | null;
  reboot_job_id: number | null;
  rebooted: boolean;
  reverted: boolean;
  error: string;
  output: string;
  /** Output of the plan's capture scripts, run before the install. */
  capture_output?: string;
  captured?: boolean;
  /** Why there is no snapshot (plan snapshot_required=false). */
  snapshot_note: string;
  /** When the server last changed stage. */
  updated_at: string;
  /** Live progress of the job behind the current stage. */
  progress?: JobProgress;
}

/** Answer of POST /deployment-plans/{id}/undo-check. */
export interface UndoCheck {
  /** Servers that need a snapshot but whose updates could not be undone. */
  problems: { server_id: number; reason: string; packages?: string[] }[];
  /** Servers that could not be asked. */
  unchecked: number[];
}

export interface Deployment {
  id: number;
  plan_id: number | null;
  plan: DeploymentPlan;
  status: "pending" | "running" | "cancelling" | "succeeded" | "incomplete" | "failed" | "cancelled";
  started_by: string;
  schedule_id: number | null;
  waves: number[][] | null;
  error: string;
  servers?: ServerRun[] | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

// ---- Windows update source and Microsoft Update Catalog (internal/winupdate) ----

/** Where the Windows Update Agent looks for updates (model.UpdateSource). */
export type UpdateSource = "inherit" | "device" | "microsoft_update" | "windows_update";

/** What the last scan found on the device (osdriver.WindowsUpdateSource). */
export interface DetectedUpdateSource {
  wsus_server: string;
  wsus_status_server: string;
  use_wsus: boolean;
  no_internet: boolean;
  default_service: string;
  microsoft_update_registered: boolean;
}

/** GET /servers/{id}/windows-update */
export interface ServerUpdateSource {
  server_id: number;
  source: UpdateSource;
  detected: DetectedUpdateSource | null;
  detected_at: string | null;
  groups: { group_id: number; group_name: string; source: UpdateSource }[] | null;
  effective: UpdateSource;
  effective_reason: string;
  warning?: string;
}

/** GET /windows-update/groups item. */
export interface GroupUpdateSource {
  group_id: number;
  name: string;
  source: UpdateSource;
}

/** GET /artifacts item: one artifact name with every uploaded version. */
export interface ArtifactGroup {
  name: string;
  latest: string;
  versions: Artifact[] | null;
}

/** GET /microsoft-catalog/search item. */
export interface CatalogUpdate {
  id: string;
  title: string;
  products: string;
  classification: string;
  last_updated: string;
  version: string;
  size: number;
  kb: string;
  /** Only when searching for a server: does this row cover its Windows? Absent = unknown. */
  applies?: boolean;
}

export interface CatalogSuggestion {
  name: string;
  version: string;
  install_command: string;
  notes: string;
}

/** GET /microsoft-catalog/updates/{id} */
export interface CatalogFiles {
  id: string;
  title: string;
  files: { url: string; file_name: string; sha256: string; sha1: string; suggested: CatalogSuggestion }[] | null;
}

/** /microsoft-catalog/imports item. */
export interface CatalogImport {
  id: number;
  update_id: string;
  title: string;
  file_name: string;
  status: "queued" | "downloading" | "succeeded" | "failed";
  bytes_done: number;
  bytes_total: number;
  artifact_name: string;
  artifact_version: string;
  artifact_id: number | null;
  error: string;
  requested_by: string;
  created_at: string;
  finished_at: string | null;
}

// ---- WinRM HTTPS setup and check (internal/winrmhttps) ----

export type WinRMFindingStatus = "ok" | "warn" | "fail" | "info";

export interface WinRMFinding {
  id: string;
  area: string;
  status: WinRMFindingStatus;
  source: string; // gpo | local | default | compatibility | registry | ""
  message: string;
  fix: string;
  fixable: boolean;
}

export interface WinRMAction {
  action: string;
  status: "done" | "whatif" | "chosen" | "unchanged" | "skipped" | "blocked" | "failed";
  detail: string;
}

export interface WinRMCertificate {
  thumbprint: string;
  subject: string;
  issuer: string;
  dns_names: string[] | null;
  not_after: string;
  has_private_key: boolean;
  server_auth: boolean;
  self_signed: boolean;
  template: string;
}

export interface WinRMListener {
  address: string;
  transport: string;
  port: number;
  hostname: string;
  enabled: boolean;
  thumbprint: string;
  source: string;
}

export interface WinRMReport {
  tool_version: string;
  mode: string;
  what_if: boolean;
  error: string;
  computer: { name: string; fqdn: string; domain: string; part_of_domain: boolean; os: string; version: string; product_type: number; ps_version: string };
  names: string[] | null;
  port: number;
  findings: WinRMFinding[];
  before?: WinRMFinding[] | null;
  actions: WinRMAction[];
  summary: { ok: number; warn: number; fail: number; info: number; healthy: boolean };
  certificates: WinRMCertificate[] | null;
  listeners: WinRMListener[] | null;
}

export interface WinRMTLSProbe {
  address: string;
  port: number;
  reachable: boolean;
  error: string;
  subject: string;
  issuer: string;
  dns_names: string[] | null;
  ip_addresses: string[] | null;
  not_before: string;
  not_after: string;
  self_signed: boolean;
  thumbprint: string;
  sha256: string;
  trusted: boolean;
  trust_error: string;
  name_match: boolean;
  name_error: string;
  expired: boolean;
}

export interface WinRMHttpsResult {
  server_id: number;
  address: string;
  port: number;
  transport_used: string;
  report: WinRMReport;
  tls: WinRMTLSProbe | null;
  login: { tested: boolean; ok: boolean; insecure: boolean; error: string };
  patchwright: { transports: Transport[]; port: number; winrm_https: boolean; winrm_insecure: boolean; uses_https: boolean };
  advice: { level: WinRMFindingStatus; message: string }[];
  ready: boolean;
}

export interface WinRMConfigureInput {
  port?: number;
  thumbprint?: string;
  create_self_signed?: boolean;
  open_firewall?: boolean;
  firewall_remote_address?: string[];
  harden_auth?: boolean;
  install_renewal_task?: boolean;
  remove_renewal_task?: boolean;
  what_if?: boolean;
}

// ---- Snapshot policy (internal/snapshot/policy.go) ----

export type SnapshotMode = "auto" | "none" | "hypervisor" | "os";

/** How a server is snapshotted before patching. */
export interface SnapshotPolicy {
  mode: SnapshotMode;
  /** mode "hypervisor": the provider; omitted = the server's own snapshot target. */
  provider_id?: number;
  /** mode "os": force one OS-level method; omitted = best available. */
  method?: string;
}

/** GET /servers/{id}/snapshot-policy */
export interface ServerSnapshotPolicy {
  override: (SnapshotPolicy & { server_id: number }) | null;
  effective: SnapshotPolicy & { source: "server" | "group" | "default"; group_id?: number };
}

// --- version baselines ---

export interface BaselineEntry {
  name: string;
  arch?: string;
  version: string;
  /** Release the version is for, such as "ubuntu-24.04"; absent = any. */
  os?: string;
}

export interface Baseline {
  id: number;
  name: string;
  description: string;
  kind: "standard" | "minimum" | "deny" | "tracking";
  os_family: "" | "linux" | "windows";
  os_release: string;
  native_enforce: boolean;
  cache_mode: "repo_first" | "cache_only";
  latest_rev: number;
  pending_revs: number;
  source_group_id: number | null;
  require_approval: boolean;
  assigned: number;
  /** Source servers a tracking baseline still has. */
  sources: number;
  created_at: string;
  updated_at: string;
}

export interface BaselineLevel {
  baseline_id: number;
  rev: number;
  current: number;
  ahead: number;
  behind: number;
  total: number;
  servers: {
    server_id: number;
    state: "current" | "ahead" | "behind" | "unscanned" | "not_applicable";
    pinned: boolean;
    behind: number;
    ahead: number;
  }[];
}

export interface BaselineDraft {
  mode: "capture" | "rule" | "screen" | "import";
  kind: "standard" | "minimum";
  entries: BaselineEntry[];
  os_family: "" | "linux" | "windows";
  servers: number;
  shortfalls: { server_id: number; server: string; name: string; installed: string; floor: string }[];
  skipped: { name: string; reason: string }[];
}

export interface BaselineRevision {
  baseline_id: number;
  rev: number;
  entries: BaselineEntry[];
  note: string;
  created_by: string;
  source_deployment_id: number | null;
  created_at: string;
  approved: boolean;
  approved_by: string;
  approved_at: string | null;
}

export interface BaselineAssignment {
  id: number;
  baseline_id: number;
  baseline_name?: string;
  latest_rev?: number;
  group_id: number | null;
  server_id: number | null;
  pinned_rev: number | null;
}

export interface BaselineHold {
  id: number;
  group_id: number | null;
  server_id: number | null;
  name: string;
  version_glob: string;
  reason: string;
  native: boolean;
  created_by: string;
}

export interface NativeLockItem {
  kind: "hold" | "deny";
  name: string;
  arch?: string;
  version?: string;
}

export interface NativeLocks {
  applied: (NativeLockItem & { applied_at: string })[];
  plan: { set: NativeLockItem[]; clear: NativeLockItem[]; unsupported: string[] };
}

export interface BaselineDecision {
  name: string;
  arch?: string;
  want: string;
  installed?: string;
  offered?: string;
  baseline: string;
  from?: "repo" | "cache";
  action: "install" | "ok" | "held" | "newer" | "blocked" | "denied" | "mismatch";
  reason?: string;
  notice?: string;
  alert?: boolean;
}

export interface EffectiveBaselines {
  baselines: { name: string; rev: number; kind: string; via: string; pinned: boolean; not_applicable: boolean }[];
  holds: BaselineHold[];
  decisions: BaselineDecision[];
}

export interface BaselineRun {
  deployment_id: number;
  server_id: number;
  revisions: Record<string, number>;
  decisions: BaselineDecision[];
}

export interface BaselineAlert {
  server_id: number;
  baseline: string;
  decision: BaselineDecision;
}

export interface BaselineStaging {
  server_id: number;
  baseline_id: number;
  rev: number;
  total: number;
  done: number;
  failures: string[] | null;
}

export interface PatchCacheStats {
  enabled: boolean;
  files?: number;
  bytes?: number;
  max_bytes?: number;
  keep_revisions?: number;
}

/** A command-line login of the signed-in user (pwctl and similar tools). */
export interface CliSession {
  id: number;
  client_name: string;
  created_at: string;
  last_used_at: string | null;
  /** Ends here unless the tool refreshes it again. */
  expires_at: string;
  /** The latest it can last. */
  ends_at: string;
}

/** GET /saved-searches item: a named Servers search expression. */
export interface SavedSearch {
  id: number;
  name: string;
  query: string;
  created_by: string;
}

// ---- Windows remote access: WinRM / OpenSSH push install (internal/winaccess) ----

export interface RemoteAccessFinding {
  id: string;
  area: "winrm" | "ssh";
  status: WinRMFindingStatus;
  message: string;
  fix: string;
  fixable: boolean;
}

export interface RemoteAccessAction {
  action: string;
  status: "done" | "whatif" | "unchanged" | "failed";
  detail: string;
}

export interface RemoteAccessVerified {
  tested: boolean;
  ok: boolean;
  error: string;
  port: number;
}

export interface RemoteAccessResult {
  server_id: number;
  address: string;
  transport_used: string;
  transports: string[];
  winrm: RemoteAccessVerified;
  ssh: RemoteAccessVerified;
  report: {
    what_if: boolean;
    computer: { name: string; os: string; version: string; ps_version: string; capability_install: boolean };
    findings: RemoteAccessFinding[];
    actions: RemoteAccessAction[];
    facts: { ssh: { installed: boolean; ca_keys: number; port: number } };
    summary: { ok: number; warn: number; fail: number; info: number };
  };
}

export interface RemoteAccessInput {
  winrm?: boolean;
  openssh?: boolean;
  open_firewall?: boolean;
  firewall_remote_address?: string[];
  trust_ca?: boolean;
  remove_ca?: boolean;
  powershell_shell?: boolean;
  msi_url?: string;
  msi_sha256?: string;
  what_if?: boolean;
}
