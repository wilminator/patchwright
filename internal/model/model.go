// Package model holds the domain types shared by the store, jobs, API and
// auth packages. It has no dependencies so every package can import it.
package model

import (
	"encoding/json"
	"slices"
	"time"
)

// Role is an access level. Roles are ordered: admin > operator > viewer.
type Role string

const (
	RoleViewer   Role = "viewer"   // read everything except secrets
	RoleOperator Role = "operator" // + scan, install, reboot
	RoleAdmin    Role = "admin"    // + servers, credentials, users, settings
	// RoleServiceAdmin is outside the ladder above: it only allows making
	// and managing service accounts and their API keys. Plain admins do not
	// have it.
	RoleServiceAdmin Role = "service_admin"
)

// Valid reports whether r is a role that can be granted.
func (r Role) Valid() bool { return r.Rank() > 0 || r == RoleServiceAdmin }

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
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Address      string   `json:"address"`
	Port         int      `json:"port"`       // 0 = transport default (22 / 5986)
	Transports   []string `json:"transports"` // ordered: "ssh", "winrm", "rpc", "agent"
	CredentialID *int64   `json:"credential_id"`
	// EffectiveCredentialID is what connections use: CredentialID, or else
	// the default credential of the first group (by name) that sets one,
	// named by CredentialGroupID. Read-only.
	EffectiveCredentialID *int64 `json:"effective_credential_id"`
	CredentialGroupID     *int64 `json:"credential_group_id"`
	HostKeyFingerprint    string `json:"host_key_fingerprint"` // SSH SHA256:..., pinned on first use
	HostKeyIP             string `json:"host_key_ip"`          // IP that presented the pinned key ("" = unknown)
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
	Timezone           string     `json:"timezone"` // IANA name from the last scan, "" = unknown
	Driver             string     `json:"driver"`   // apt | dnf | yum | zypper | windows
	Tags               []string   `json:"tags"`
	GroupIDs           []int64    `json:"group_ids"`
	LastScanAt         *time.Time `json:"last_scan_at"`
	LastScanStatus     string     `json:"last_scan_status"` // ok | error | ""
	LastScanError      string     `json:"last_scan_error"`
	RebootRequired     bool       `json:"reboot_required"`
	RebootReasons      []string   `json:"reboot_reasons"`
	PendingUpdates     int        `json:"pending_updates"`
	// ReleaseNotice says what holds the server on an older release (see
	// osdriver.CheckRelease); ReleaseTarget is the release it can move to.
	ReleaseNotice string `json:"release_notice"`
	ReleaseTarget string `json:"release_target"`
	// SupportNotice warns that the OS is not one Patchwright is developed and
	// tested against (osdriver.SupportFor): it might work. Empty when it is.
	SupportNotice   string    `json:"support_notice,omitempty"`
	SecurityUpdates int       `json:"security_updates"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// ConnCredentialID is the credential to connect with: the server's own, or
// the group default the store resolved into EffectiveCredentialID.
func (s Server) ConnCredentialID() *int64 {
	if s.CredentialID != nil {
		return s.CredentialID
	}
	return s.EffectiveCredentialID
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
	// CredSSHCert signs in to Linux with a short-lived SSH certificate
	// that Patchwright's own CA signs for each connection (internal/sshca).
	// There is no stored secret: the username is the account to log in as.
	CredSSHCert CredentialKind = "ssh_cert"
)

// Credential is credential metadata. The secret is never in this struct.
type Credential struct {
	ID       int64          `json:"id"`
	Name     string         `json:"name"`
	Kind     CredentialKind `json:"kind"`
	Username string         `json:"username"`
	Sudo     bool           `json:"sudo"` // Linux: prefix privileged commands with sudo
	// SudoPassword answers sudo's password prompt (sudo -S) with the stored
	// password instead of requiring a NOPASSWD rule (sudo -n). Needs Sudo.
	SudoPassword bool `json:"sudo_password"`
	// SSHUsername is the login name over SSH when it differs from Username,
	// so one credential can serve Kerberos (user@realm) and a Linux host.
	SSHUsername string `json:"ssh_username"`
	// AccountType is where the account lives (directory, windows_local,
	// linux_local). Auth, WindowsName and SSHName are derived from Kind,
	// Username and SSHUsername (see Derive) and are read-only.
	AccountType AccountType `json:"account_type"`
	Auth        string      `json:"auth"`
	WindowsName string      `json:"windows_login"`
	SSHName     string      `json:"ssh_login"`
	CreatedBy   string      `json:"created_by"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

// Secret is the decrypted secret material, only ever held in memory by
// workers at job time. It is never serialized to API responses.
type Secret struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"` // PEM / OpenSSH format
	Passphrase string `json:"passphrase,omitempty"`
	// SudoPassword is the password sudo asks for, for a credential with
	// SudoPassword set whose login has no password (a key or certificate).
	// Password credentials use Password.
	SudoPassword string `json:"sudo_password,omitempty"`
	// Certificate is the SSH certificate for PrivateKey. It is filled in
	// in memory for each connection of an ssh_cert credential, and is
	// never stored or serialized.
	Certificate string `json:"-"`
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
	JobStage       JobKind = "stage" // download package versions without installing
	JobLock        JobKind = "lock"  // set or clear native package-manager locks
	JobDeployAgent JobKind = "deploy_agent"
)

// JobStatus is a job's lifecycle state.
type JobStatus string

const (
	JobQueued    JobStatus = "queued"
	JobRunning   JobStatus = "running"
	JobSucceeded JobStatus = "succeeded"
	// JobIncomplete: an install in which some updates went in and some did
	// not. "succeeded" would hide the failures, "failed" the changes.
	JobIncomplete JobStatus = "incomplete"
	JobFailed     JobStatus = "failed"
	JobCancelled  JobStatus = "cancelled"
)

// Finished reports whether s is a final state.
func (s JobStatus) Finished() bool {
	switch s {
	case JobSucceeded, JobIncomplete, JobFailed, JobCancelled:
		return true
	}
	return false
}

// InstallParams selects what an install job installs. Empty Packages and
// SecurityOnly=false means "everything available".
type InstallParams struct {
	Packages     []string `json:"packages,omitempty"`
	SecurityOnly bool     `json:"security_only,omitempty"`
	// UntilCaughtUp repeats install, reboot and scan until nothing is left
	// to install, so updates that only appear after another one are applied
	// too. It stops when a round installs nothing or after MaxCatchUpRounds.
	// The job reboots the server as needed, unless NoReboot.
	UntilCaughtUp bool `json:"until_caught_up,omitempty"`
	NoReboot      bool `json:"no_reboot,omitempty"`
	// NewRelease moves the server to the newest release of its operating
	// system first, where updates are gated by release (Amazon Linux 2023).
	// It installs everything that release offers, so Packages and
	// SecurityOnly are ignored.
	NewRelease bool `json:"new_release,omitempty"`
	// Release moves the server to exactly this release (an Amazon Linux 2023
	// releasever such as 2023.6.20241010) and installs everything it offers.
	// A version baseline's release pin sets it; it wins over NewRelease.
	Release string `json:"release,omitempty"`
	// Files are package files from the patch cache to install (Linux). When
	// Files is set and Packages is empty, only the files are installed.
	Files []InstallFile `json:"files,omitempty"`
}

// InstallFile names one cached package file.
type InstallFile struct {
	SHA256  string `json:"sha256"`
	Name    string `json:"name"` // file name, e.g. curl_8.6.0-1_amd64.deb
	Package string `json:"package"`
	Version string `json:"version"`
	Arch    string `json:"arch,omitempty"`
}

// MaxCatchUpRounds bounds InstallParams.UntilCaughtUp.
const MaxCatchUpRounds = 5

// Job phases reported in JobProgress.Phase.
const (
	PhasePreparing   = "preparing"   // connecting, detecting the OS
	PhaseScanning    = "scanning"    // listing installed packages and pending updates
	PhaseDownloading = "downloading" // fetching update packages
	PhaseInstalling  = "installing"  // applying them
	PhaseVerifying   = "verifying"   // re-scanning after the change
	PhaseRebooting   = "rebooting"   // reboot issued
	PhaseWaitingBoot = "waiting_for_boot"
)

// JobProgress is the live, structured progress of a running job: which
// phase it is in, which update it is on, and how far along that step is.
// Handlers and drivers report it; the UI shows it next to the job's start
// and end times, so "time in this phase" and "total time" need no field
// beyond PhaseSince.
type JobProgress struct {
	Phase string `json:"phase"`
	// Current of Total counts updates (1-based) within the phase. Total is
	// 0 when the package manager has not said how many there are.
	Current int `json:"current,omitempty"`
	Total   int `json:"total,omitempty"`
	// Item names the update being worked on.
	Item string `json:"item,omitempty"`
	// Percent (0-100) is how far the current step is, where the OS reports
	// it (Windows Update, apt); nil otherwise.
	Percent *int `json:"percent,omitempty"`
	// PhaseSince is when Phase last changed; UpdatedAt when anything did.
	PhaseSince time.Time `json:"phase_since"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Job is one unit of work against one server.
type Job struct {
	ID       int64           `json:"id"`
	Kind     JobKind         `json:"kind"`
	ServerID int64           `json:"server_id"`
	Status   JobStatus       `json:"status"`
	Params   json.RawMessage `json:"params"`
	Result   json.RawMessage `json:"result"`
	Error    string          `json:"error"`
	Output   string          `json:"output,omitempty"` // only on GET /jobs/{id}
	// Progress is what the job is doing right now; nil until a handler
	// reports something. It stays at its last value when the job ends.
	Progress    *JobProgress `json:"progress,omitempty"`
	RequestedBy string       `json:"requested_by"`
	CreatedAt   time.Time    `json:"created_at"`
	StartedAt   *time.Time   `json:"started_at"`
	FinishedAt  *time.Time   `json:"finished_at"`
}

// RebootDependency is an edge: After may reboot only once Before has
// rebooted and is healthy.
//
// Each end is either a server or a group: exactly one of BeforeServerID /
// BeforeGroupID is non-zero, and likewise for After. A group end means
// "every current member of the group", so a rule follows membership
// changes. Use ExpandRebootDependencies to turn a mixed list into plain
// server edges for planning.
type RebootDependency struct {
	BeforeServerID int64 `json:"before_server_id,omitempty"`
	AfterServerID  int64 `json:"after_server_id,omitempty"`
	BeforeGroupID  int64 `json:"before_group_id,omitempty"`
	AfterGroupID   int64 `json:"after_group_id,omitempty"`
}

// HasGroup reports whether either end is a group.
func (d RebootDependency) HasGroup() bool { return d.BeforeGroupID != 0 || d.AfterGroupID != 0 }

// Valid reports whether each end names exactly one server or group.
func (d RebootDependency) Valid() bool {
	one := func(s, g int64) bool { return (s > 0) != (g > 0) && s >= 0 && g >= 0 }
	return one(d.BeforeServerID, d.BeforeGroupID) && one(d.AfterServerID, d.AfterGroupID)
}

// Group "ports" used by ExpandRebootDependencies. They are negative so they
// can never collide with a real server id.
func groupOutNode(g int64) int64 { return -2 * g }   // "every member of g has rebooted"
func groupInNode(g int64) int64  { return -2*g - 1 } // "members of g may now reboot"

// IsVirtualNode reports whether an id from ExpandRebootDependencies is a
// group port rather than a server.
func IsVirtualNode(id int64) bool { return id < 0 }

// ExpandRebootDependencies turns server and group rules into server edges
// the planner understands, in size linear to the input.
//
// A group end is not expanded into every member pair (a 100-server group
// depending on another would be 10,000 edges). Instead each group used as
// a "before" end gets one virtual node that all its members point to, and
// each group used as an "after" end gets one virtual node that points to
// all its members:
//
//	server  -> group : server -> in(g) -> each member
//	group   -> server: each member -> out(g) -> server
//	group   -> group : members(g) -> out(g) -> in(h) -> members(h)
//
// Virtual nodes are never deployment targets, and the planner already
// carries order through servers that are not in a deployment, so this
// needs no planner change. A server on both ends of a rule (say it is in
// both groups of a group -> group rule) becomes a cycle through its own
// virtual nodes, which the planner reports.
func ExpandRebootDependencies(deps []RebootDependency, groups map[int64][]int64) []RebootDependency {
	out := make([]RebootDependency, 0, len(deps))
	usedOut := map[int64]bool{}
	usedIn := map[int64]bool{}
	for _, d := range deps {
		if !d.HasGroup() {
			out = append(out, RebootDependency{BeforeServerID: d.BeforeServerID, AfterServerID: d.AfterServerID})
			continue
		}
		before, after := d.BeforeServerID, d.AfterServerID
		if d.BeforeGroupID != 0 {
			before = groupOutNode(d.BeforeGroupID)
			usedOut[d.BeforeGroupID] = true
		}
		if d.AfterGroupID != 0 {
			after = groupInNode(d.AfterGroupID)
			usedIn[d.AfterGroupID] = true
		}
		out = append(out, RebootDependency{BeforeServerID: before, AfterServerID: after})
	}
	for _, g := range sortedKeys(usedOut) {
		for _, m := range groups[g] {
			out = append(out, RebootDependency{BeforeServerID: m, AfterServerID: groupOutNode(g)})
		}
	}
	for _, g := range sortedKeys(usedIn) {
		for _, m := range groups[g] {
			out = append(out, RebootDependency{BeforeServerID: groupInNode(g), AfterServerID: m})
		}
	}
	return out
}

func sortedKeys(m map[int64]bool) []int64 {
	ks := make([]int64, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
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
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	ServerIDs   []int64 `json:"server_ids"`
	// Rule, when set, makes the group dynamic: its members are the servers
	// this Servers search expression matches, and ServerIDs is read-only.
	Rule *string `json:"rule"`
	// DefaultCredentialID is a shared setting: members without a
	// credential of their own connect with it.
	DefaultCredentialID *int64 `json:"default_credential_id"`
	// HACluster marks the members as nodes of one highly available
	// service: deployments reboot them rolling while Redundancy holds,
	// and stop rebooting the rest once one fails.
	HACluster bool `json:"ha_cluster"`
	// Redundancy is how many members must stay online ("N+1", "Majority",
	// "3"; see ParseRedundancy). Only used when HACluster.
	Redundancy string `json:"redundancy"`
	// SettleSeconds: a rebooted node counts as online again only after
	// answering for this long (and passing validation). Default 300.
	SettleSeconds int `json:"settle_seconds"`
	// Optional validation scripts run on a node right before its reboot
	// (drain: move roles/VMs away, enter standby) and after it validated
	// (resume). nil = none. The latest version is pinned at deployment start.
	DrainScriptID *int64 `json:"drain_script_id"`
	// ValidationScriptID is the cluster health check: runs on a node after
	// it has settled, in addition to the deployment plan's own validation,
	// and must pass before the node counts as online.
	ValidationScriptID *int64    `json:"validation_script_id"`
	ResumeScriptID     *int64    `json:"resume_script_id"`
	CreatedAt          time.Time `json:"created_at"`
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

// APIKey is a key for a script. It belongs to a service account and is
// limited to Scopes; the secret is shown once, at creation (Key).
type APIKey struct {
	ID               int64      `json:"id"`
	ServiceAccountID int64      `json:"service_account_id"`
	Name             string     `json:"name"`
	LastChars        string     `json:"last_chars"` // last 4 characters, to tell keys apart
	Scopes           []string   `json:"scopes"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	LastUsedAt       *time.Time `json:"last_used_at"`
	Key              string     `json:"key,omitempty"` // only in the create response
}

// CLISession is one command-line login of a user (pwctl and similar tools).
// It is what the "My sessions" page lists and revokes.
type CLISession struct {
	ID                int64      `json:"id"`
	UserID            int64      `json:"-"`
	ClientName        string     `json:"client_name"`
	CreatedAt         time.Time  `json:"created_at"`
	LastUsedAt        *time.Time `json:"last_used_at"`
	AccessExpiresAt   time.Time  `json:"-"`
	RefreshExpiresAt  time.Time  `json:"expires_at"` // when it ends unless refreshed again
	AbsoluteExpiresAt time.Time  `json:"ends_at"`    // the latest it can last
}

// DeviceCode is a pending command-line login awaiting approval in the browser.
type DeviceCode struct {
	ID         int64
	DeviceHash string
	UserCode   string
	ClientName string
	Status     string // pending | approved | denied
	UserID     *int64
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastPollAt *time.Time
}
