// Package model holds the domain types shared by the store, jobs, API and
// auth packages. It has no dependencies so every package can import it.
package model

import (
	"encoding/json"
	"time"
)

// Role is an access level. Roles are ordered: admin > operator > viewer.
type Role string

const (
	RoleViewer   Role = "viewer"   // read everything except secrets
	RoleOperator Role = "operator" // + scan, install, reboot
	RoleAdmin    Role = "admin"    // + servers, credentials, users, settings
)

// Rank orders roles for "at least" checks.
func (r Role) Rank() int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	}
	return 0
}

// Server is a managed host.
type Server struct {
	ID                 int64    `json:"id"`
	Name               string   `json:"name"`
	Address            string   `json:"address"`
	Port               int      `json:"port"`       // 0 = transport default (22 / 5986)
	Transports         []string `json:"transports"` // ordered: "ssh", "winrm", "rpc", "agent"
	CredentialID       *int64   `json:"credential_id"`
	HostKeyFingerprint string   `json:"host_key_fingerprint"` // SSH SHA256:..., pinned on first use
	HostKeyIP          string   `json:"host_key_ip"`          // IP that presented the pinned key ("" = unknown)
	// HostKeyPresented is the fingerprint the server last offered that did
	// NOT match HostKeyFingerprint ("" = no unresolved mismatch), from
	// HostKeyPresentedIP, recorded at HostKeyMismatchAt. Read-only;
	// cleared when a pin is set.
	HostKeyPresented   string     `json:"host_key_presented"`
	HostKeyPresentedIP string     `json:"host_key_presented_ip"`
	HostKeyMismatchAt  *time.Time `json:"host_key_mismatch_at"`
	WinRMHTTPS         bool       `json:"winrm_https"`
	WinRMInsecure      bool       `json:"winrm_insecure"` // skip TLS verify (lab only)
	OSFamily           string     `json:"os_family"`      // linux | windows | "" before first scan
	OSID               string     `json:"os_id"`
	OSVersion          string     `json:"os_version"`
	OSName             string     `json:"os_name"`
	Driver             string     `json:"driver"` // apt | dnf | yum | zypper | windows
	Tags               []string   `json:"tags"`
	GroupIDs           []int64    `json:"group_ids"`
	LastScanAt         *time.Time `json:"last_scan_at"`
	LastScanStatus     string     `json:"last_scan_status"` // ok | error | ""
	LastScanError      string     `json:"last_scan_error"`
	RebootRequired     bool       `json:"reboot_required"`
	RebootReasons      []string   `json:"reboot_reasons"`
	PendingUpdates     int        `json:"pending_updates"`
	SecurityUpdates    int        `json:"security_updates"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// CredentialKind says what a credential's secret contains.
type CredentialKind string

const (
	CredSSHKey        CredentialKind = "ssh_key"        // private key (+ optional passphrase)
	CredSSHPassword   CredentialKind = "ssh_password"   // password
	CredWinRMPassword CredentialKind = "winrm_password" // DOMAIN\user or user@domain + password (NTLM)
	// CredWinRMKerberos is a domain account (user@corp.example.com +
	// password) that WinRM authenticates with Kerberos instead of NTLM.
	CredWinRMKerberos CredentialKind = "winrm_kerberos"
)

// Credential is credential metadata. The secret is never in this struct.
type Credential struct {
	ID        int64          `json:"id"`
	Name      string         `json:"name"`
	Kind      CredentialKind `json:"kind"`
	Username  string         `json:"username"`
	Sudo      bool           `json:"sudo"` // Linux: prefix privileged commands with sudo -n
	CreatedBy string         `json:"created_by"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// Secret is the decrypted secret material, only ever held in memory by
// workers at job time. It is never serialized to API responses.
type Secret struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"` // PEM / OpenSSH format
	Passphrase string `json:"passphrase,omitempty"`
}

// Package is one installed package or application on a server.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	Source  string `json:"source"` // dpkg | rpm | registry | hotfix
}

// Update is one available update on a server.
type Update struct {
	Name           string `json:"name"`
	CurrentVersion string `json:"current_version"`
	NewVersion     string `json:"new_version"`
	Arch           string `json:"arch"`
	Security       bool   `json:"security"`
	Severity       string `json:"severity"` // Critical | Important | Moderate | Low | ""
	Advisory       string `json:"advisory"` // RHSA-..., USN-..., ALAS-..., ""
	KB             string `json:"kb"`       // Windows KB number, e.g. "KB5034441"
	Title          string `json:"title"`
	RebootLikely   bool   `json:"reboot_likely"`
}

// JobKind is the type of work a job does.
type JobKind string

const (
	JobScan        JobKind = "scan"
	JobInstall     JobKind = "install"
	JobReboot      JobKind = "reboot"
	JobDeployAgent JobKind = "deploy_agent"
)

// JobStatus is a job's lifecycle state.
type JobStatus string

const (
	JobQueued    JobStatus = "queued"
	JobRunning   JobStatus = "running"
	JobSucceeded JobStatus = "succeeded"
	JobFailed    JobStatus = "failed"
	JobCancelled JobStatus = "cancelled"
)

// InstallParams selects what an install job installs. Empty Packages and
// SecurityOnly=false means "everything available".
type InstallParams struct {
	Packages     []string `json:"packages,omitempty"`
	SecurityOnly bool     `json:"security_only,omitempty"`
}

// Job is one unit of work against one server.
type Job struct {
	ID          int64           `json:"id"`
	Kind        JobKind         `json:"kind"`
	ServerID    int64           `json:"server_id"`
	Status      JobStatus       `json:"status"`
	Params      json.RawMessage `json:"params"`
	Result      json.RawMessage `json:"result"`
	Error       string          `json:"error"`
	Output      string          `json:"output,omitempty"` // only on GET /jobs/{id}
	RequestedBy string          `json:"requested_by"`
	CreatedAt   time.Time       `json:"created_at"`
	StartedAt   *time.Time      `json:"started_at"`
	FinishedAt  *time.Time      `json:"finished_at"`
}

// RebootDependency is an edge: After may reboot only once Before has
// rebooted and is healthy.
type RebootDependency struct {
	BeforeServerID int64 `json:"before_server_id"`
	AfterServerID  int64 `json:"after_server_id"`
}

// User is a local, OIDC or SAML user.
type User struct {
	ID          int64         `json:"id"`
	Username    string        `json:"username"`
	DisplayName string        `json:"display_name"`
	Email       string        `json:"email"`
	Source      string        `json:"source"` // local | oidc | saml
	Subject     string        `json:"-"`      // IdP subject for oidc/saml
	Disabled    bool          `json:"disabled"`
	Roles       []Role        `json:"roles"`       // global roles
	GroupRoles  []RoleBinding `json:"group_roles"` // roles scoped to groups
	LastLoginAt *time.Time    `json:"last_login_at"`
	CreatedAt   time.Time     `json:"created_at"`
}

// RoleMapping maps an IdP claim value to a role (docs/architecture.md §7.2).
type RoleMapping struct {
	ID         int64  `json:"id"`
	Provider   string `json:"provider"` // "oidc" (later "saml")
	ClaimValue string `json:"claim_value"`
	Role       Role   `json:"role"`
	Scope      string `json:"scope"` // "" = global; "group:<name>" in Phase 2
}

// AuditEntry is one append-only audit record.
type AuditEntry struct {
	ID      int64           `json:"id"`
	At      time.Time       `json:"at"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"` // e.g. "server.create", "job.install", "credential.update"
	Target  string          `json:"target"` // e.g. "server:12"
	Details json.RawMessage `json:"details"`
}

// Group is a named set of servers. Groups drive RBAC scopes now and update
// groups / scheduling in Phase 2. A server can be in many groups.
type Group struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	ServerIDs   []int64   `json:"server_ids"`
	CreatedAt   time.Time `json:"created_at"`
}

// RoleBinding grants a role to a user, either globally (GroupID nil) or on
// one group's servers only.
type RoleBinding struct {
	Role    Role   `json:"role"`
	GroupID *int64 `json:"group_id"`
}

// AppDefinition describes a third-party application to detect and check
// for updates (stretch goal; docs/decisions.md). Built-in definitions ship
// with Patchwright; admins can add their own.
type AppDefinition struct {
	ID       int64  `json:"id"`
	Key      string `json:"key"` // stable slug, e.g. "google-chrome"
	Name     string `json:"name"`
	BuiltIn  bool   `json:"built_in"`
	Enabled  bool   `json:"enabled"`
	OSFamily string `json:"os_family"` // linux | windows
	// Detect: how to find the installed version on a server.
	DetectKind   string `json:"detect_kind"`   // registry_display_name | package_name | file_version | command
	DetectTarget string `json:"detect_target"` // regex / package name / file path / script
	VersionRegex string `json:"version_regex"` // optional: extract version from command output
	// Latest: where to learn the newest version.
	LatestKind   string `json:"latest_kind"`   // github_release | url_regex | json_path | manual
	LatestSource string `json:"latest_source"` // owner/repo, URL, ...
	LatestExpr   string `json:"latest_expr"`   // regex or JSON path
	LatestManual string `json:"latest_manual"` // for latest_kind=manual
	// Optional link to an uploaded artifact that installs this app.
	ArtifactName string    `json:"artifact_name"`
	CreatedAt    time.Time `json:"created_at"`
}

// AppStatus is one detected third-party app on one server.
type AppStatus struct {
	ServerID         int64     `json:"server_id"`
	AppID            int64     `json:"app_id"`
	AppKey           string    `json:"app_key"`
	InstalledVersion string    `json:"installed_version"`
	LatestVersion    string    `json:"latest_version"`
	UpdateAvailable  bool      `json:"update_available"`
	CheckedAt        time.Time `json:"checked_at"`
}

// Artifact is one version of an uploaded update package (MSI, EXE, MSU,
// .deb, .rpm, script bundle) that can be deployed to servers.
type Artifact struct {
	ID             int64     `json:"id"`
	Name           string    `json:"name"`    // logical name, e.g. "acme-agent"
	Version        string    `json:"version"` // semver-ish, unique per name
	OSFamily       string    `json:"os_family"`
	FileName       string    `json:"file_name"`
	SHA256         string    `json:"sha256"`
	Size           int64     `json:"size"`
	InstallCommand string    `json:"install_command"` // {file} is replaced with the remote path
	Notes          string    `json:"notes"`
	UploadedBy     string    `json:"uploaded_by"`
	CreatedAt      time.Time `json:"created_at"`
}

// Extra job kinds for the stretch goals.
const (
	JobAppCheck       JobKind = "app_check"       // detect third-party app versions on a server
	JobDeployArtifact JobKind = "deploy_artifact" // copy + run an uploaded artifact
)
