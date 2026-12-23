package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// memStore implements the slice of store.Store the API uses. Calling any
// other method panics on the embedded nil interface.
type memStore struct {
	store.Store
	mu      sync.Mutex
	next    int64
	servers map[int64]model.Server
	groups  map[int64]model.Group
	jobs    map[int64]model.Job
	creds   map[int64]model.Credential
	secrets map[int64][2][]byte
	deps    []model.RebootDependency
	audits  []model.AuditEntry
	diag    map[int64][]byte
	keys    []model.APIKey
	users   map[int64]model.User
}

func newMemStore() *memStore {
	return &memStore{
		next: 100, servers: map[int64]model.Server{}, groups: map[int64]model.Group{},
		jobs: map[int64]model.Job{}, creds: map[int64]model.Credential{}, secrets: map[int64][2][]byte{},
	}
}

func (m *memStore) id() int64 { m.next++; return m.next }

func (m *memStore) ListServers(_ context.Context, f store.ServerFilter) ([]model.Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.Server
	for _, s := range m.servers {
		if f.GroupIDs != nil && !slices.ContainsFunc(s.GroupIDs, func(g int64) bool { return slices.Contains(f.GroupIDs, g) }) {
			continue
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b model.Server) int { return int(a.ID - b.ID) })
	return out, nil
}

func (m *memStore) GetServer(_ context.Context, id int64) (model.Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.servers[id]
	if !ok {
		return s, store.ErrNotFound
	}
	return s, nil
}

func (m *memStore) CreateServer(_ context.Context, s model.Server) (model.Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.ID = m.id()
	m.servers[s.ID] = s
	return s, nil
}

func (m *memStore) UpdateServer(_ context.Context, s model.Server) (model.Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Like PG: the host key fields are never written by UpdateServer.
	old := m.servers[s.ID]
	s.HostKeyFingerprint, s.HostKeyIP = old.HostKeyFingerprint, old.HostKeyIP
	s.HostKeyPresented, s.HostKeyPresentedIP, s.HostKeyMismatchAt = old.HostKeyPresented, old.HostKeyPresentedIP, old.HostKeyMismatchAt
	m.servers[s.ID] = s
	return s, nil
}

func (m *memStore) SetHostKeyFingerprint(_ context.Context, id int64, fp, ip string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.servers[id]
	if !ok {
		return store.ErrNotFound
	}
	s.HostKeyFingerprint, s.HostKeyIP = fp, ip
	s.HostKeyPresented, s.HostKeyPresentedIP, s.HostKeyMismatchAt = "", "", nil
	m.servers[id] = s
	return nil
}

func (m *memStore) ReplaceHostKeyFingerprint(ctx context.Context, id int64, previous, fp, ip string) error {
	m.mu.Lock()
	s, ok := m.servers[id]
	m.mu.Unlock()
	if !ok {
		return store.ErrNotFound
	}
	if s.HostKeyFingerprint != previous {
		return store.ErrConflict
	}
	return m.SetHostKeyFingerprint(ctx, id, fp, ip)
}

func (m *memStore) DeleteServer(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.servers, id)
	return nil
}

func (m *memStore) ListPackages(context.Context, int64, string) ([]model.Package, error) {
	return []model.Package{{Name: "bash"}}, nil
}

func (m *memStore) ListUpdates(context.Context, int64) ([]model.Update, error) { return nil, nil }

func (m *memStore) GetJob(_ context.Context, id int64) (model.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return j, store.ErrNotFound
	}
	return j, nil
}

func (m *memStore) ListJobs(_ context.Context, f store.JobFilter) ([]model.Job, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.Job
	for _, j := range m.jobs {
		if f.ServerID == nil || *f.ServerID == j.ServerID {
			out = append(out, j)
		}
	}
	return out, "", nil
}

func (m *memStore) ListCredentials(context.Context) ([]model.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.Credential
	for _, c := range m.creds {
		out = append(out, c)
	}
	return out, nil
}

func (m *memStore) GetCredential(_ context.Context, id int64) (model.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok {
		return c, store.ErrNotFound
	}
	return c, nil
}

func (m *memStore) CreateCredential(_ context.Context, c model.Credential, ct, wk []byte) (model.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c.ID = m.id()
	m.creds[c.ID] = c
	m.secrets[c.ID] = [2][]byte{ct, wk}
	return c, nil
}

func (m *memStore) UpdateCredential(_ context.Context, c model.Credential) (model.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.creds[c.ID] = c
	return c, nil
}

func (m *memStore) UpdateCredentialSecret(_ context.Context, id int64, ct, wk []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secrets[id] = [2][]byte{ct, wk}
	return nil
}

func (m *memStore) GetCredentialSecret(_ context.Context, id int64) (ct, wk []byte, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.secrets[id]
	if !ok {
		return nil, nil, store.ErrNotFound
	}
	return s[0], s[1], nil
}

func (m *memStore) DeleteCredential(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.servers {
		if s.CredentialID != nil && *s.CredentialID == id {
			return store.ErrConflict
		}
	}
	delete(m.creds, id)
	return nil
}

func (m *memStore) ListRebootDependencies(_ context.Context, sid *int64) ([]model.RebootDependency, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.RebootDependency
	for _, d := range m.deps {
		if sid == nil || d.BeforeServerID == *sid || d.AfterServerID == *sid {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *memStore) AddRebootDependency(_ context.Context, d model.RebootDependency) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.deps {
		if e.BeforeServerID == d.AfterServerID && e.AfterServerID == d.BeforeServerID {
			return store.ErrConflict // two-node cycle is enough for tests
		}
	}
	m.deps = append(m.deps, d)
	return nil
}

func (m *memStore) DeleteRebootDependency(_ context.Context, d model.RebootDependency) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deps = slices.DeleteFunc(m.deps, func(e model.RebootDependency) bool { return e == d })
	return nil
}

func (m *memStore) ListGroups(context.Context) ([]model.Group, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.Group
	for _, g := range m.groups {
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b model.Group) int { return int(a.ID - b.ID) })
	return out, nil
}

func (m *memStore) GetGroup(_ context.Context, id int64) (model.Group, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[id]
	if !ok {
		return g, store.ErrNotFound
	}
	return g, nil
}

func (m *memStore) CreateGroup(_ context.Context, g model.Group) (model.Group, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.groups {
		if e.Name == g.Name {
			return g, store.ErrConflict
		}
	}
	g.ID = m.id()
	m.groups[g.ID] = g
	return g, nil
}

func (m *memStore) UpdateGroup(_ context.Context, g model.Group) (model.Group, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groups[g.ID] = g
	return g, nil
}

func (m *memStore) DeleteGroup(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.groups[id]; !ok {
		return store.ErrNotFound
	}
	delete(m.groups, id)
	return nil
}

func (m *memStore) Audit(_ context.Context, e model.AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, e)
	return nil
}

func (m *memStore) ListAudit(context.Context, store.AuditFilter) ([]model.AuditEntry, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.audits), "", nil
}

func (m *memStore) lastAudit() model.AuditEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.audits) == 0 {
		return model.AuditEntry{}
	}
	return m.audits[len(m.audits)-1]
}

// fakeQueue records enqueued jobs into the store like the real Runner.
type fakeQueue struct {
	st       *memStore
	conflict bool
}

func (q *fakeQueue) Enqueue(ctx context.Context, j model.Job) (model.Job, error) {
	if q.conflict && j.Kind != model.JobScan {
		return model.Job{}, store.ErrConflict
	}
	q.st.mu.Lock()
	defer q.st.mu.Unlock()
	j.ID, j.Status = q.st.id(), model.JobQueued
	q.st.jobs[j.ID] = j
	return j, nil
}

func (q *fakeQueue) Cancel(ctx context.Context, id int64) (model.Job, error) {
	q.st.mu.Lock()
	defer q.st.mu.Unlock()
	j := q.st.jobs[id]
	if j.Status != model.JobQueued && j.Status != model.JobRunning {
		return j, store.ErrConflict
	}
	j.Status = model.JobCancelled
	q.st.jobs[id] = j
	return j, nil
}

// plainSealer "encrypts" by prefixing, enough to prove sealing happened.
type plainSealer struct{}

func (plainSealer) Seal(_ context.Context, p []byte) ([]byte, []byte, error) {
	return append([]byte("sealed:"), p...), []byte("wk"), nil
}

func (plainSealer) Open(_ context.Context, c, _ []byte) ([]byte, error) {
	// A copy: callers zero the plaintext they get back.
	return bytes.Clone(bytes.TrimPrefix(c, []byte("sealed:"))), nil
}

// fixture: groups 1 (web) and 2 (db); servers 11 (web), 12 (db), 13 (none).
type fixture struct {
	st  *memStore
	q   *fakeQueue
	mux *http.ServeMux
}

func newFixture() *fixture {
	st := newMemStore()
	st.groups[1] = model.Group{ID: 1, Name: "web", ServerIDs: []int64{11}}
	st.groups[2] = model.Group{ID: 2, Name: "db", ServerIDs: []int64{12}}
	st.servers[11] = model.Server{ID: 11, Name: "web1", Address: "10.0.0.11", Transports: []string{"ssh"}, GroupIDs: []int64{1}}
	st.servers[12] = model.Server{ID: 12, Name: "db1", Address: "10.0.0.12", Transports: []string{"ssh"}, GroupIDs: []int64{2}}
	st.servers[13] = model.Server{ID: 13, Name: "misc", Address: "10.0.0.13", Transports: []string{"ssh"}}
	st.jobs[50] = model.Job{ID: 50, Kind: model.JobScan, ServerID: 11, Status: model.JobRunning, Output: "log"}
	st.jobs[51] = model.Job{ID: 51, Kind: model.JobScan, ServerID: 12, Status: model.JobRunning}
	st.diag = map[int64][]byte{}
	q := &fakeQueue{st: st}
	mux := http.NewServeMux()
	New(Deps{Store: st, Sealer: plainSealer{}, Jobs: q, BundleRetentionDays: func(context.Context) int { return 30 }}).Routes(mux)
	return &fixture{st: st, q: q, mux: mux}
}

var (
	admin    = auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	viewer   = auth.Principal{Username: "val", Roles: []model.Role{model.RoleViewer}}
	webOp    = auth.Principal{Username: "wes", GroupRoles: map[int64]model.Role{1: model.RoleOperator}}
	webAdmin = auth.Principal{Username: "wanda", GroupRoles: map[int64]model.Role{1: model.RoleAdmin, 2: model.RoleViewer}}
	nobody   = auth.Principal{Username: "nobody"}
)

// do sends a request as p (nil p = unauthenticated) and decodes the body into out.
func (f *fixture) do(t *testing.T, p *auth.Principal, method, path string, body any, out any) int {
	t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	if p != nil {
		req = req.WithContext(auth.WithPrincipal(req.Context(), *p))
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	if out != nil && rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: decode %q: %v", method, path, rec.Body.String(), err)
		}
	}
	return rec.Code
}

func (m *memStore) GetJobDiagnostics(_ context.Context, id int64) ([]byte, time.Time, error) {
	d, ok := m.diag[id]
	if !ok {
		return nil, time.Time{}, store.ErrNotFound
	}
	return d, time.Now(), nil
}

func (m *memStore) CreateAPIKey(_ context.Context, k model.APIKey, hash string) (model.APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k.ID = m.id()
	k.CreatedAt = time.Now()
	m.keys = append(m.keys, k)
	return k, nil
}

func (m *memStore) ListAPIKeys(_ context.Context, acct int64) ([]model.APIKey, error) {
	var out []model.APIKey
	for _, k := range m.keys {
		if acct == 0 || k.ServiceAccountID == acct {
			out = append(out, k)
		}
	}
	return out, nil
}

func (m *memStore) DeleteAPIKey(_ context.Context, acct, id int64) error {
	for i, k := range m.keys {
		if k.ID == id && k.ServiceAccountID == acct {
			m.keys = append(m.keys[:i], m.keys[i+1:]...)
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) ListUsers(context.Context) ([]model.User, error) {
	var out []model.User
	for _, u := range m.users {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b model.User) int { return int(a.ID - b.ID) })
	return out, nil
}

func (m *memStore) GetUser(_ context.Context, id int64) (model.User, error) {
	u, ok := m.users[id]
	if !ok {
		return u, store.ErrNotFound
	}
	return u, nil
}

func (m *memStore) CreateUser(_ context.Context, u model.User, _ string) (model.User, error) {
	for _, x := range m.users {
		if x.Username == u.Username {
			return u, store.ErrConflict
		}
	}
	u.ID = m.id()
	u.CreatedAt = time.Now()
	if m.users == nil {
		m.users = map[int64]model.User{}
	}
	m.users[u.ID] = u
	return u, nil
}

func (m *memStore) UpdateUser(_ context.Context, u model.User) (model.User, error) {
	m.users[u.ID] = u
	return u, nil
}

func (m *memStore) SetUserGroupRoles(_ context.Context, id int64, b []model.RoleBinding) error {
	u := m.users[id]
	u.GroupRoles = b
	m.users[id] = u
	return nil
}

func (m *memStore) DeleteUser(_ context.Context, id int64) error {
	delete(m.users, id)
	return nil
}
