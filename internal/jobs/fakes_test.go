package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
)

// memStore is an in-memory store.Store with just what jobs uses. The
// embedded nil interface makes any other method panic, which flags an
// unexpected dependency loudly.
type memStore struct {
	store.Store
	mu       sync.Mutex
	nextID   int64
	jobs     map[int64]*model.Job
	servers  map[int64]model.Server
	creds    map[int64]model.Credential
	secrets  map[int64][2][]byte
	scans    map[int64]store.ScanResult
	scanErrs map[int64]string
	audits   []model.AuditEntry
	diag     map[int64][]byte
	pinned   map[int64]string
	pinnedIP map[int64]string
	mismatch map[int64][2]string // presented fingerprint, IP
}

func newMemStore() *memStore {
	return &memStore{
		jobs: map[int64]*model.Job{}, servers: map[int64]model.Server{},
		creds: map[int64]model.Credential{}, secrets: map[int64][2][]byte{},
		scans: map[int64]store.ScanResult{}, scanErrs: map[int64]string{},
		pinned: map[int64]string{}, pinnedIP: map[int64]string{}, mismatch: map[int64][2]string{},
	}
}

func (m *memStore) CreateJob(_ context.Context, j model.Job) (model.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	j.ID = m.nextID
	j.CreatedAt = time.Now()
	m.jobs[j.ID] = &j
	return j, nil
}

func (m *memStore) GetJob(_ context.Context, id int64) (model.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return model.Job{}, store.ErrNotFound
	}
	return *j, nil
}

func (m *memStore) MarkJobRunning(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.jobs[id].Status, m.jobs[id].StartedAt = model.JobRunning, &now
	return nil
}

func (m *memStore) AppendJobOutput(_ context.Context, id int64, chunk string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jobs[id].Output += chunk
	return nil
}

func (m *memStore) SetJobProgress(_ context.Context, id int64, p model.JobProgress) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jobs[id].Progress = &p
	return nil
}

func (m *memStore) GetJobProgress(_ context.Context, id int64) (*model.JobProgress, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.jobs[id].Progress, nil
}

func (m *memStore) FinishJob(_ context.Context, id int64, st model.JobStatus, result []byte, msg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	j := m.jobs[id]
	j.Status, j.Result, j.Error, j.FinishedAt = st, result, msg, &now
	return nil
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

func (m *memStore) SaveScanResult(_ context.Context, id int64, r store.ScanResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scans[id] = r
	return nil
}

func (m *memStore) SaveScanError(_ context.Context, id int64, msg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scanErrs[id] = msg
	return nil
}

func (m *memStore) SetHostKeyFingerprint(_ context.Context, id int64, fp, ip string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pinned[id], m.pinnedIP[id] = fp, ip
	delete(m.mismatch, id)
	return nil
}

func (m *memStore) RecordHostKeyMismatch(_ context.Context, id int64, fp, ip string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := [2]string{fp, ip}
	if m.mismatch[id] == v {
		return false, nil
	}
	m.mismatch[id] = v
	return true, nil
}

func (m *memStore) GetCredential(_ context.Context, id int64) (model.Credential, error) {
	c, ok := m.creds[id]
	if !ok {
		return c, store.ErrNotFound
	}
	return c, nil
}

func (m *memStore) GetCredentialSecret(_ context.Context, id int64) ([]byte, []byte, error) {
	s := m.secrets[id]
	return s[0], s[1], nil
}

func (m *memStore) Audit(_ context.Context, e model.AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, e)
	return nil
}

func (m *memStore) job(id int64) model.Job {
	j, _ := m.GetJob(context.Background(), id)
	return j
}

// xorSealer is a toy Sealer: it only proves Open is called with what Seal made.
type xorSealer struct{}

func (xorSealer) Seal(_ context.Context, p []byte) ([]byte, []byte, error) {
	out := make([]byte, len(p))
	for i, b := range p {
		out[i] = b ^ 0x5a
	}
	return out, []byte("wk"), nil
}

func (xorSealer) Open(_ context.Context, c, wk []byte) ([]byte, error) {
	if string(wk) != "wk" {
		return nil, fmt.Errorf("bad wrapped key")
	}
	out := make([]byte, len(c))
	for i, b := range c {
		out[i] = b ^ 0x5a
	}
	return out, nil
}

// fakeDriver is registered as "apt" for these tests (the real apt driver
// lives in another package that jobs tests do not import).
type fakeDriver struct {
	stageFiles  []osdriver.StagedFile
	stageFail   []osdriver.StageFail
	filesPassed []string
	lockFail    []osdriver.LockFail
	lockSet     []osdriver.LockItem
	lockCleared []osdriver.LockItem
	mu          sync.Mutex
	installed   []model.InstallParams
	installErr  error
	installRes  *osdriver.InstallResult // instead of the default result
	rebootCalls int
}

var testDriver = &fakeDriver{}

func init() { osdriver.Register(testDriver) }

func (d *fakeDriver) Name() string { return "apt" }

func (d *fakeDriver) Inventory(ctx context.Context, t transport.Transport) ([]model.Package, error) {
	if _, err := t.Run(ctx, transport.Command{Script: "dpkg-query"}); err != nil {
		return nil, err
	}
	return []model.Package{{Name: "bash", Version: "5.2"}, {Name: "curl", Version: "8.5"}}, nil
}

func (d *fakeDriver) AvailableUpdates(context.Context, transport.Transport) ([]model.Update, error) {
	return []model.Update{{Name: "curl", NewVersion: "8.6", Security: true}}, nil
}

func (d *fakeDriver) Install(ctx context.Context, t transport.Transport, p model.InstallParams) (osdriver.InstallResult, error) {
	d.mu.Lock()
	d.installed = append(d.installed, p)
	d.mu.Unlock()
	if _, err := t.Run(ctx, transport.Command{Script: "apt-get install -y curl", Sudo: true}); err != nil {
		return osdriver.InstallResult{}, err
	}
	if d.installRes != nil {
		return *d.installRes, d.installErr
	}
	return osdriver.InstallResult{Installed: []model.Update{{Name: "curl"}}, RebootRequired: true}, d.installErr
}

func (d *fakeDriver) RebootRequired(context.Context, transport.Transport) (bool, []string, error) {
	return true, []string{"linux-image"}, nil
}

func (d *fakeDriver) Reboot(ctx context.Context, t transport.Transport) error {
	d.mu.Lock()
	d.rebootCalls++
	d.mu.Unlock()
	_, err := t.Run(ctx, transport.Command{Script: "shutdown -r now", Sudo: true})
	return err
}

func ubuntuDetect(context.Context, transport.Transport) (osdriver.OSInfo, error) {
	return osdriver.OSInfo{Family: "linux", ID: "ubuntu", Version: "24.04", Name: "Ubuntu 24.04"}, nil
}

func sealSecret(s model.Secret) ([]byte, []byte) {
	b, _ := json.Marshal(s)
	c, wk, _ := xorSealer{}.Seal(context.Background(), b)
	return c, wk
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func (d *fakeDriver) Stage(_ context.Context, _ transport.Transport, items []osdriver.StageItem) (osdriver.StageResult, error) {
	return osdriver.StageResult{Files: d.stageFiles, Failed: d.stageFail}, nil
}

func (d *fakeDriver) InstallFiles(_ context.Context, _ transport.Transport, files []string) error {
	d.mu.Lock()
	d.filesPassed = append(d.filesPassed, files...)
	d.mu.Unlock()
	return nil
}

func (d *fakeDriver) ApplyLocks(_ context.Context, _ transport.Transport, items []osdriver.LockItem) (osdriver.LockResult, error) {
	d.mu.Lock()
	d.lockSet = append(d.lockSet, items...)
	d.mu.Unlock()
	return osdriver.LockResult{Failed: d.lockFail}, nil
}

func (d *fakeDriver) RemoveLocks(_ context.Context, _ transport.Transport, items []osdriver.LockItem) (osdriver.LockResult, error) {
	d.mu.Lock()
	d.lockCleared = append(d.lockCleared, items...)
	d.mu.Unlock()
	return osdriver.LockResult{}, nil
}

func (m *memStore) SaveJobDiagnostics(_ context.Context, id int64, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.diag == nil {
		m.diag = map[int64][]byte{}
	}
	m.diag[id] = data
	return nil
}
