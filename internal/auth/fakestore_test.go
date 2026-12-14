package auth

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// fakeStore is an in-memory store.Store with just the methods auth uses.
// Embedding the interface satisfies the rest; calling one of those panics,
// which flags an unexpected dependency in a test.
type fakeStore struct {
	store.Store
	mu       sync.Mutex
	nextID   int64
	users    map[int64]model.User
	hashes   map[int64]string
	sessions map[string]store.Session
	mappings []model.RoleMapping
	groups   []model.Group
	audits   []model.AuditEntry
	keys     map[string]model.APIKey
	cliState *cliFake
}

func newFakeStore() *fakeStore {
	return &fakeStore{users: map[int64]model.User{}, hashes: map[int64]string{}, sessions: map[string]store.Session{}}
}

func (f *fakeStore) CountUsers(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.users), nil
}

func (f *fakeStore) ListUsers(context.Context) ([]model.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []model.User
	for _, u := range f.users {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b model.User) int { return int(a.ID - b.ID) })
	return out, nil
}

func (f *fakeStore) GetUser(_ context.Context, id int64) (model.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[id]
	if !ok {
		return model.User{}, store.ErrNotFound
	}
	return u, nil
}

func (f *fakeStore) GetUserByUsername(_ context.Context, name string) (model.User, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.Username == name {
			return u, f.hashes[u.ID], nil
		}
	}
	return model.User{}, "", store.ErrNotFound
}

func (f *fakeStore) GetUserBySubject(_ context.Context, source, sub string) (model.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.Source == source && u.Subject == sub {
			return u, nil
		}
	}
	return model.User{}, store.ErrNotFound
}

func (f *fakeStore) CreateUser(_ context.Context, u model.User, hash string) (model.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.users {
		if x.Username == u.Username {
			return model.User{}, store.ErrConflict
		}
	}
	f.nextID++
	u.ID = f.nextID
	u.CreatedAt = time.Now()
	f.users[u.ID] = u
	f.hashes[u.ID] = hash
	return u, nil
}

func (f *fakeStore) UpdateUser(_ context.Context, u model.User) (model.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old, ok := f.users[u.ID]
	if !ok {
		return model.User{}, store.ErrNotFound
	}
	old.DisplayName, old.Email, old.Disabled, old.Roles = u.DisplayName, u.Email, u.Disabled, u.Roles
	f.users[u.ID] = old
	return old, nil
}

func (f *fakeStore) SetPassword(_ context.Context, id int64, hash string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hashes[id] = hash
	return nil
}

func (f *fakeStore) DeleteUser(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.users[id]; !ok {
		return store.ErrNotFound
	}
	delete(f.users, id)
	return nil
}

func (f *fakeStore) TouchLogin(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.users[id]
	now := time.Now()
	u.LastLoginAt = &now
	f.users[id] = u
	return nil
}

func (f *fakeStore) ListRoleMappings(context.Context) ([]model.RoleMapping, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.mappings), nil
}

func (f *fakeStore) ReplaceRoleMappings(_ context.Context, m []model.RoleMapping) ([]model.RoleMapping, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mappings = slices.Clone(m)
	for i := range f.mappings {
		f.mappings[i].ID = int64(i + 1)
	}
	return slices.Clone(f.mappings), nil
}

func (f *fakeStore) CreateSession(_ context.Context, s store.Session) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[s.ID] = s
	return nil
}

func (f *fakeStore) GetSession(_ context.Context, id string) (store.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	if !ok {
		return store.Session{}, store.ErrNotFound
	}
	return s, nil
}

func (f *fakeStore) DeleteSession(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, id)
	return nil
}

func (f *fakeStore) ListGroups(context.Context) ([]model.Group, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.groups), nil
}

func (f *fakeStore) SetUserGroupRoles(_ context.Context, id int64, b []model.RoleBinding) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[id]
	if !ok {
		return store.ErrNotFound
	}
	u.GroupRoles = slices.Clone(b)
	f.users[id] = u
	return nil
}

func (f *fakeStore) Audit(_ context.Context, e model.AuditEntry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, e)
	return nil
}

func (f *fakeStore) auditActions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, a := range f.audits {
		out = append(out, a.Action)
	}
	return out
}
