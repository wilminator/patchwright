// Package store is Patchwright's persistence layer (Postgres via pgx v5).
// Store is the contract every other package codes against; *PG implements it.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// Sentinel errors. Callers use errors.Is.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict") // unique violation, in-use, cycle...
)

// ServerFilter narrows ListServers.
type ServerFilter struct {
	Query          string // search expression (internal/search); matches name, address or tag
	OSFamily       string
	RebootRequired *bool
	HasUpdates     *bool
	GroupIDs       []int64 // non-nil: only servers in any of these groups (RBAC filtering)
}

// ScanResult is everything a scan job learned about a server.
type ScanResult struct {
	OSFamily, OSID, OSVersion, OSName, Driver, Timezone string
	Packages                                            []model.Package
	Updates                                             []model.Update
	RebootRequired                                      bool
	RebootReasons                                       []string
	ReleaseNotice, ReleaseTarget                        string
	// SupportNotice warns that the OS is not one Patchwright is developed
	// against (osdriver.SupportFor); empty when it is.
	SupportNotice string
}

// JobFilter narrows ListJobs. Cursor is an opaque string from a previous page.
type JobFilter struct {
	ServerID *int64
	Status   model.JobStatus
	// Statuses, when set, matches any of them (Status is then ignored).
	Statuses []model.JobStatus
	// FinishedAfter keeps only jobs that finished after this time.
	FinishedAfter *time.Time
	Limit         int
	Cursor        string
}

// AuditFilter narrows ListAudit.
type AuditFilter struct {
	Actor, Target string
	Limit         int
	Cursor        string
}

// Session is a server-side login session.
type Session struct {
	ID        string // random, stored hashed (SHA-256) in the DB
	UserID    int64
	ExpiresAt int64 // unix seconds
}

// Store is the full persistence contract.
type Store interface {
	// Servers
	ListServers(ctx context.Context, f ServerFilter) ([]model.Server, error)
	GetServer(ctx context.Context, id int64) (model.Server, error)
	CreateServer(ctx context.Context, s model.Server) (model.Server, error)
	UpdateServer(ctx context.Context, s model.Server) (model.Server, error) // full replace of editable fields
	DeleteServer(ctx context.Context, id int64) error
	SetHostKeyFingerprint(ctx context.Context, id int64, fp, ip string) error                          // pins (or "" resets) and clears a recorded mismatch
	ReplaceHostKeyFingerprint(ctx context.Context, id int64, previous, fp, ip string) error            // compare-and-swap; ErrConflict if the pin is no longer previous
	RecordHostKeyMismatch(ctx context.Context, id int64, presented, ip string) (isNew bool, err error) // never changes the pin
	SaveScanResult(ctx context.Context, serverID int64, r ScanResult) error                            // replaces packages+updates, updates server summary
	SaveScanError(ctx context.Context, serverID int64, msg string) error
	ListPackages(ctx context.Context, serverID int64, query string) ([]model.Package, error)
	ListUpdates(ctx context.Context, serverID int64) ([]model.Update, error)

	// Credentials: ciphertext and wrappedKey come from the vault.
	ListCredentials(ctx context.Context) ([]model.Credential, error)
	GetCredential(ctx context.Context, id int64) (model.Credential, error)
	GetCredentialSecret(ctx context.Context, id int64) (ciphertext, wrappedKey []byte, err error)
	CreateCredential(ctx context.Context, c model.Credential, ciphertext, wrappedKey []byte) (model.Credential, error)
	UpdateCredential(ctx context.Context, c model.Credential) (model.Credential, error)
	UpdateCredentialSecret(ctx context.Context, id int64, ciphertext, wrappedKey []byte) error
	DeleteCredential(ctx context.Context, id int64) error // ErrConflict if referenced by a server

	// Jobs: our own table of record; River carries only the job id.
	CreateJob(ctx context.Context, j model.Job) (model.Job, error) // ErrConflict if server has an active mutating job and j.Kind != scan
	GetJob(ctx context.Context, id int64) (model.Job, error)       // includes Output
	ListJobs(ctx context.Context, f JobFilter) (jobs []model.Job, nextCursor string, err error)
	MarkJobRunning(ctx context.Context, id int64) error
	AppendJobOutput(ctx context.Context, id int64, chunk string) error
	SetJobProgress(ctx context.Context, id int64, p model.JobProgress) error
	GetJobProgress(ctx context.Context, id int64) (*model.JobProgress, error) // cheap: no output
	FinishJob(ctx context.Context, id int64, status model.JobStatus, result []byte, errMsg string) error

	// Reboot dependencies
	ListRebootDependencies(ctx context.Context, serverID *int64) ([]model.RebootDependency, error)
	AddRebootDependency(ctx context.Context, d model.RebootDependency) error // ErrConflict on cycle or self-edge
	DeleteRebootDependency(ctx context.Context, d model.RebootDependency) error

	// Users and auth
	CountUsers(ctx context.Context) (int, error)
	ListUsers(ctx context.Context) ([]model.User, error)
	GetUser(ctx context.Context, id int64) (model.User, error)
	GetUserByUsername(ctx context.Context, username string) (u model.User, passwordHash string, err error)
	GetUserBySubject(ctx context.Context, source, subject string) (model.User, error)
	CreateUser(ctx context.Context, u model.User, passwordHash string) (model.User, error)
	UpdateUser(ctx context.Context, u model.User) (model.User, error) // display_name, email, disabled, roles
	SetPassword(ctx context.Context, userID int64, passwordHash string) error
	DeleteUser(ctx context.Context, id int64) error
	TouchLogin(ctx context.Context, userID int64) error
	ListRoleMappings(ctx context.Context) ([]model.RoleMapping, error)
	ReplaceRoleMappings(ctx context.Context, m []model.RoleMapping) ([]model.RoleMapping, error)
	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, id string) (Session, error)
	DeleteSession(ctx context.Context, id string) error
	DeleteExpiredSessions(ctx context.Context) error

	// Groups (RBAC scopes now, update groups in Phase 2)
	ListGroups(ctx context.Context) ([]model.Group, error)
	RefreshDynamicGroups(ctx context.Context) error
	ListSavedSearches(ctx context.Context) ([]SavedSearch, error)
	CreateSavedSearch(ctx context.Context, s SavedSearch) (SavedSearch, error)
	DeleteSavedSearch(ctx context.Context, id int64) error
	GetGroup(ctx context.Context, id int64) (model.Group, error)
	CreateGroup(ctx context.Context, g model.Group) (model.Group, error)
	UpdateGroup(ctx context.Context, g model.Group) (model.Group, error) // name, description, server_ids (replace)
	DeleteGroup(ctx context.Context, id int64) error
	SetUserGroupRoles(ctx context.Context, userID int64, b []model.RoleBinding) error // GetUser* fill User.GroupRoles

	// Error bundles: diagnostics captured at failure; API keys of service accounts
	SaveJobDiagnostics(ctx context.Context, jobID int64, data []byte) error
	GetJobDiagnostics(ctx context.Context, jobID int64) (data []byte, collected time.Time, err error)
	DeleteJobDiagnosticsBefore(ctx context.Context, finishedBefore time.Time) (int64, error)
	CreateAPIKey(ctx context.Context, k model.APIKey, hash string) (model.APIKey, error)
	ListAPIKeys(ctx context.Context, serviceAccountID int64) ([]model.APIKey, error) // 0 = all
	DeleteAPIKey(ctx context.Context, serviceAccountID, id int64) error
	// LookupAPIKey finds an unexpired key by hash and records its use.
	LookupAPIKey(ctx context.Context, hash string) (model.APIKey, error)

	// Command-line logins: device codes and renewable tokens
	CreateDeviceCode(ctx context.Context, d model.DeviceCode) (model.DeviceCode, error)
	PollDeviceCode(ctx context.Context, deviceHash string, now time.Time) (model.DeviceCode, error) // LastPollAt is the previous poll
	LookupDeviceCode(ctx context.Context, userCode string) (model.DeviceCode, error)
	ResolveDeviceCode(ctx context.Context, userCode string, userID int64, approve bool) (model.DeviceCode, error)
	DeleteDeviceCode(ctx context.Context, id int64) error
	DeleteExpiredLogins(ctx context.Context) error
	CreateCLISession(ctx context.Context, s model.CLISession, accessHash, refreshHash string) (model.CLISession, error)
	LookupCLIAccess(ctx context.Context, accessHash string) (model.CLISession, error)
	RotateCLISession(ctx context.Context, refreshHash, newAccess, newRefresh string, accessExp, newRefreshExp time.Time) (model.CLISession, error)
	ListCLISessions(ctx context.Context, userID int64) ([]model.CLISession, error)
	DeleteCLISession(ctx context.Context, userID, id int64) error
	DeleteCLISessionByRefresh(ctx context.Context, refreshHash string) error

	// Audit
	Audit(ctx context.Context, e model.AuditEntry) error
	ListAudit(ctx context.Context, f AuditFilter) (entries []model.AuditEntry, nextCursor string, err error)
}
