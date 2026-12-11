package deploy

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"sync"
	"time"
)

// MemRepo is an in-memory Repo for tests (this package's and others').
// It deep-copies values in and out via JSON so callers can never mutate
// stored state by accident, mimicking a real database.
type MemRepo struct {
	mu          sync.Mutex
	next        int64
	plans       map[int64]DeploymentPlan
	scripts     map[int64][]ValidationScript // versions, oldest first
	deletedScr  map[int64]bool
	deployments map[int64]Deployment
	schedules   map[int64]Schedule
	Now         func() time.Time
}

// NewMemRepo returns an empty MemRepo.
func NewMemRepo() *MemRepo {
	return &MemRepo{
		plans:       map[int64]DeploymentPlan{},
		scripts:     map[int64][]ValidationScript{},
		deletedScr:  map[int64]bool{},
		deployments: map[int64]Deployment{},
		schedules:   map[int64]Schedule{},
		Now:         time.Now,
	}
}

func clone[T any](v T) T {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func (m *MemRepo) id() int64 { m.next++; return m.next }

func (m *MemRepo) ListPlans(context.Context) ([]DeploymentPlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []DeploymentPlan{}
	for _, p := range m.plans {
		out = append(out, clone(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemRepo) GetPlan(_ context.Context, id int64) (DeploymentPlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.plans[id]
	if !ok {
		return DeploymentPlan{}, ErrNotFound
	}
	return clone(p), nil
}

func (m *MemRepo) CreatePlan(_ context.Context, p DeploymentPlan) (DeploymentPlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, o := range m.plans {
		if o.Name == p.Name {
			return DeploymentPlan{}, ErrConflict
		}
	}
	p.ID = m.id()
	p.CreatedAt, p.UpdatedAt = m.Now(), m.Now()
	m.plans[p.ID] = clone(p)
	return p, nil
}

func (m *MemRepo) UpdatePlan(_ context.Context, p DeploymentPlan) (DeploymentPlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.plans[p.ID]
	if !ok {
		return DeploymentPlan{}, ErrNotFound
	}
	p.CreatedAt, p.UpdatedAt = old.CreatedAt, m.Now()
	m.plans[p.ID] = clone(p)
	return p, nil
}

func (m *MemRepo) DeletePlan(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.plans[id]; !ok {
		return ErrNotFound
	}
	delete(m.plans, id)
	for sid, s := range m.schedules {
		if s.PlanID == id {
			delete(m.schedules, sid)
		}
	}
	for did, d := range m.deployments {
		if d.PlanID != nil && *d.PlanID == id {
			d.PlanID = nil
			m.deployments[did] = d
		}
	}
	return nil
}

func (m *MemRepo) ListScripts(context.Context) ([]ValidationScript, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []ValidationScript{}
	for id, vs := range m.scripts {
		if !m.deletedScr[id] {
			out = append(out, clone(vs[len(vs)-1]))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemRepo) GetScript(_ context.Context, id int64, version int) (ValidationScript, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vs, ok := m.scripts[id]
	if !ok {
		return ValidationScript{}, ErrNotFound
	}
	if version <= 0 {
		if m.deletedScr[id] {
			return ValidationScript{}, ErrNotFound
		}
		return clone(vs[len(vs)-1]), nil
	}
	for _, v := range vs {
		if v.Version == version {
			return clone(v), nil
		}
	}
	return ValidationScript{}, ErrNotFound
}

func (m *MemRepo) ListScriptVersions(_ context.Context, id int64) ([]ValidationScript, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vs, ok := m.scripts[id]
	if !ok || m.deletedScr[id] {
		return nil, ErrNotFound
	}
	out := clone(vs)
	slices.Reverse(out)
	return out, nil
}

func (m *MemRepo) CreateScript(_ context.Context, s ValidationScript) (ValidationScript, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, vs := range m.scripts {
		if !m.deletedScr[id] && vs[0].Name == s.Name {
			return ValidationScript{}, ErrConflict
		}
	}
	s.ID, s.Version, s.CreatedAt, s.Versions = m.id(), 1, m.Now(), nil
	s.Builtin = s.BuiltinKey != ""
	m.scripts[s.ID] = []ValidationScript{clone(s)}
	return s, nil
}

func (m *MemRepo) AddScriptVersion(_ context.Context, s ValidationScript) (ValidationScript, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vs, ok := m.scripts[s.ID]
	if !ok || m.deletedScr[s.ID] {
		return ValidationScript{}, ErrNotFound
	}
	s.Version, s.CreatedAt, s.Versions = vs[len(vs)-1].Version+1, m.Now(), nil
	m.scripts[s.ID] = append(vs, clone(s))
	return s, nil
}

func (m *MemRepo) UpsertBuiltinScript(ctx context.Context, s ValidationScript) error {
	m.mu.Lock()
	for id, vs := range m.scripts {
		last := vs[len(vs)-1]
		if last.BuiltinKey != s.BuiltinKey {
			continue
		}
		defer m.mu.Unlock()
		for i := range vs {
			vs[i].Name, vs[i].Role, vs[i].Description = s.Name, s.Role, s.Description
		}
		if last.Script != s.Script || last.TimeoutSec != s.TimeoutSec || last.Shell != s.Shell || last.OSFamily != s.OSFamily {
			s.ID, s.Version, s.CreatedAt, s.Versions, s.Builtin = id, last.Version+1, m.Now(), nil, true
			m.scripts[id] = append(vs, clone(s))
		}
		return nil
	}
	m.mu.Unlock()
	_, err := m.CreateScript(ctx, s)
	return err
}

func (m *MemRepo) DeleteScript(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.scripts[id]; !ok || m.deletedScr[id] {
		return ErrNotFound
	}
	m.deletedScr[id] = true
	return nil
}

func (m *MemRepo) CreateDeployment(_ context.Context, d Deployment) (Deployment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d.ID, d.CreatedAt = m.id(), m.Now()
	for i := range d.Servers {
		d.Servers[i].UpdatedAt = d.CreatedAt
	}
	m.deployments[d.ID] = clone(d)
	return d, nil
}

func (m *MemRepo) GetDeployment(_ context.Context, id int64) (Deployment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deployments[id]
	if !ok {
		return Deployment{}, ErrNotFound
	}
	return clone(d), nil
}

func (m *MemRepo) ListDeployments(_ context.Context, limit int) ([]Deployment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Deployment{}
	for _, d := range m.deployments {
		d := clone(d)
		d.Servers = nil
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemRepo) ListActiveDeployments(context.Context) ([]Deployment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Deployment{}
	for _, d := range m.deployments {
		if !d.Status.Terminal() {
			out = append(out, clone(d))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemRepo) SetDeploymentStatus(_ context.Context, id int64, status DeploymentStatus, errMsg string, from ...DeploymentStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deployments[id]
	if !ok {
		return ErrNotFound
	}
	if len(from) > 0 && !slices.Contains(from, d.Status) {
		return ErrConflict
	}
	now := m.Now()
	if status == DeployRunning && d.StartedAt == nil {
		d.StartedAt = &now
	}
	if status.Terminal() {
		d.FinishedAt = &now
	}
	d.Status, d.Error = status, errMsg
	m.deployments[id] = d
	return nil
}

func (m *MemRepo) SaveServerRun(_ context.Context, deploymentID int64, r ServerRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deployments[deploymentID]
	if !ok {
		return ErrNotFound
	}
	r.UpdatedAt = m.Now()
	for i := range d.Servers {
		if d.Servers[i].ServerID == r.ServerID {
			d.Servers[i] = clone(r)
			m.deployments[deploymentID] = d
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemRepo) ListSchedules(context.Context) ([]Schedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Schedule{}
	for _, s := range m.schedules {
		out = append(out, clone(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemRepo) GetSchedule(_ context.Context, id int64) (Schedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.schedules[id]
	if !ok {
		return Schedule{}, ErrNotFound
	}
	return clone(s), nil
}

func (m *MemRepo) CreateSchedule(_ context.Context, s Schedule) (Schedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.plans[s.PlanID]; !ok {
		return Schedule{}, ErrNotFound
	}
	s.ID, s.CreatedAt, s.UpdatedAt = m.id(), m.Now(), m.Now()
	m.schedules[s.ID] = clone(s)
	return s, nil
}

func (m *MemRepo) UpdateSchedule(_ context.Context, s Schedule) (Schedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.schedules[s.ID]
	if !ok {
		return Schedule{}, ErrNotFound
	}
	s.CreatedAt, s.UpdatedAt = old.CreatedAt, m.Now()
	s.LastRunAt, s.LastDeploymentID = old.LastRunAt, old.LastDeploymentID
	m.schedules[s.ID] = clone(s)
	return s, nil
}

func (m *MemRepo) DeleteSchedule(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.schedules[id]; !ok {
		return ErrNotFound
	}
	delete(m.schedules, id)
	return nil
}

func (m *MemRepo) MarkScheduleRun(_ context.Context, id int64, ranAt time.Time, deploymentID *int64, next *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.schedules[id]
	if !ok {
		return ErrNotFound
	}
	s.LastRunAt, s.LastDeploymentID, s.NextRunAt = &ranAt, deploymentID, next
	m.schedules[id] = s
	return nil
}

// MemLocker is an in-process Locker for tests and single-binary labs.
type MemLocker struct {
	mu   sync.Mutex
	held map[int64]bool
}

// NewMemLocker returns an empty MemLocker.
func NewMemLocker() *MemLocker { return &MemLocker{held: map[int64]bool{}} }

// TryLock implements Locker.
func (l *MemLocker) TryLock(_ context.Context, key int64) (func(), bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held[key] {
		return nil, false, nil
	}
	l.held[key] = true
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.held, key)
			l.mu.Unlock()
		})
	}, true, nil
}
