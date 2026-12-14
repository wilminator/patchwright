package gateway

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/agentproto"
)

// ErrTokenInvalid is returned for an enrollment token that does not exist,
// was already used, or has expired. The three cases are deliberately not
// distinguished to the caller: telling an attacker "this token existed but
// expired" leaks information for no benefit.
var ErrTokenInvalid = errors.New("gateway: enrollment token invalid, used or expired")

// ErrAgentNotFound is returned by EnrollmentStore.GetAgent.
var ErrAgentNotFound = errors.New("gateway: agent not found")

// EnrollmentToken is the stored form of a one-time token. Only a SHA-256
// hash of the token is kept, like a password: someone who reads the database
// cannot enroll a rogue agent with what they find there. (A fast hash is
// fine here because tokens are 256 random bits, not human passwords.)
type EnrollmentToken struct {
	Hash      string // hex SHA-256 of the token string
	ServerID  *int64 // server record the new agent will be attached to, if known
	CreatedBy string // username that created it (audit trail); "" for system
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
	AgentID   string // set when consumed
}

// AgentRecord is what the server remembers about an enrolled agent.
type AgentRecord struct {
	ID           string
	ServerID     *int64
	Hostname     string
	OS           string
	Arch         string
	Version      string
	CertSerial   string // hex serial of the most recently issued cert
	CertNotAfter time.Time
	EnrolledAt   time.Time
	LastSeenAt   time.Time
	// Revoked agents are refused on connect and on renewal, even with a
	// still-valid certificate. This is our "revocation list".
	Revoked bool
	// Servers, when non-empty, overrides the fleet-wide gateway address
	// list for this one agent (Config.DefaultServers). The gateway never
	// writes it; SaveAgent implementations must keep the stored value.
	Servers []string
	// BootTime and RebootNeeded are from the agent's latest Hello.
	BootTime     time.Time
	RebootNeeded *bool
	// Features and Update are from the agent's latest Hello (see
	// agentproto.Hello).
	Features []string
	Update   *agentproto.UpdateReport
}

// EnrollmentStore is the persistence the gateway needs. The production
// implementation is agentmgmt.PG (Postgres); MemoryStore below is used in
// tests and for single-process demos.
type EnrollmentStore interface {
	CreateEnrollmentToken(ctx context.Context, t EnrollmentToken) error
	// ConsumeEnrollmentToken atomically marks the token with this hash used
	// by agentID and returns it, or returns ErrTokenInvalid. "Atomically"
	// matters: two agents racing with the same token must not both win
	// (in SQL: UPDATE ... WHERE hash=$1 AND used_at IS NULL AND expires_at > now()).
	ConsumeEnrollmentToken(ctx context.Context, hash, agentID string, now time.Time) (EnrollmentToken, error)
	// SaveAgent inserts or replaces an agent record by ID.
	SaveAgent(ctx context.Context, a AgentRecord) error
	GetAgent(ctx context.Context, id string) (AgentRecord, error)
}

// CertRevocationChecker is optionally implemented by an EnrollmentStore
// that keeps a list of revoked certificate serials. The gateway then
// refuses a certificate by serial as well as by agent ID. Revoking the
// agent ID already blocks every certificate it was ever issued; the serial
// list is a second, independent check that survives even if an agent
// record were ever re-activated by mistake.
type CertRevocationChecker interface {
	IsCertRevoked(ctx context.Context, serialHex string) (bool, error)
}

// SeenRecorder is optionally implemented by an EnrollmentStore that wants
// to know an agent is still alive while its tunnel stays up. Without it,
// last_seen_at would only move on (re)connect, and an agent that has been
// happily connected for a month would look "stale".
type SeenRecorder interface {
	TouchAgent(ctx context.Context, id string, at time.Time) error
}

// MemoryStore is an in-memory EnrollmentStore. Safe for concurrent use.
type MemoryStore struct {
	mu     sync.Mutex
	tokens map[string]EnrollmentToken
	agents map[string]AgentRecord
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{tokens: map[string]EnrollmentToken{}, agents: map[string]AgentRecord{}}
}

func (m *MemoryStore) CreateEnrollmentToken(_ context.Context, t EnrollmentToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tokens[t.Hash]; ok {
		return errors.New("gateway: duplicate token hash")
	}
	m.tokens[t.Hash] = t
	return nil
}

func (m *MemoryStore) ConsumeEnrollmentToken(_ context.Context, hash, agentID string, now time.Time) (EnrollmentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[hash]
	if !ok || t.UsedAt != nil || !now.Before(t.ExpiresAt) {
		return EnrollmentToken{}, ErrTokenInvalid
	}
	t.UsedAt = &now
	t.AgentID = agentID
	m.tokens[hash] = t
	return t, nil
}

func (m *MemoryStore) SaveAgent(_ context.Context, a AgentRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.agents[a.ID] = a
	return nil
}

func (m *MemoryStore) GetAgent(_ context.Context, id string) (AgentRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.agents[id]
	if !ok {
		return AgentRecord{}, ErrAgentNotFound
	}
	return a, nil
}
