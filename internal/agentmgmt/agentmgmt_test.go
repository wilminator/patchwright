package agentmgmt

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/vault"
)

// setup migrates core + agentmgmt tables into the test database and wipes
// them. Tests share the database, so they do not run in parallel.
func setup(t *testing.T) (*PG, *store.PG) {
	t.Helper()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	core, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(core.Close)
	if err := core.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.RunGooseMigrations(ctx, core.Pool(), Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	if _, err := core.Pool().Exec(ctx, `TRUNCATE agent_enrollment_tokens, agents, agent_revoked_certs, gateway_ca, gateway_settings,
		servers, jobs, audit_log RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	return NewPG(core.Pool()), core
}

func sealer(t *testing.T) vault.Sealer {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	kw, err := vault.NewLocalKeyWrapper(key)
	if err != nil {
		t.Fatal(err)
	}
	return vault.New(kw)
}

func mkServer(t *testing.T, core *store.PG, name string, transports ...string) model.Server {
	t.Helper()
	s, err := core.CreateServer(context.Background(), model.Server{Name: name, Address: name + ".test", Transports: transports, OSFamily: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// enroll simulates what the gateway does on enrollment + first connect.
func enroll(t *testing.T, pg *PG, token string, seen time.Time) gateway.AgentRecord {
	t.Helper()
	ctx := context.Background()
	id := "agt_" + strings.ReplaceAll(time.Now().Format("150405.000000000"), ".", "")
	tok, err := pg.ConsumeEnrollmentToken(ctx, gateway.HashToken(token), id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := gateway.AgentRecord{ID: id, ServerID: tok.ServerID, Hostname: "h", OS: "linux", Arch: "amd64", Version: "1",
		CertSerial: "ab" + id[4:], CertNotAfter: time.Now().Add(90 * 24 * time.Hour), EnrolledAt: time.Now(), LastSeenAt: seen}
	if err := pg.SaveAgent(ctx, rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestTokenConsumptionIsAtomic(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	srv := mkServer(t, core, "web1", "ssh")
	tok, err := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, &srv.ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := pg.ConsumeEnrollmentToken(ctx, gateway.HashToken(tok), "agt_"+string(rune('a'+i)), time.Now())
			if err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
				if got.ServerID == nil || *got.ServerID != srv.ID || got.CreatedBy != "alice" {
					t.Errorf("token %+v", got)
				}
			} else if !errors.Is(err, gateway.ErrTokenInvalid) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d winners, want exactly 1", wins)
	}
	// Expired token.
	old, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Millisecond, nil, "")
	time.Sleep(5 * time.Millisecond)
	if _, err := pg.ConsumeEnrollmentToken(ctx, gateway.HashToken(old), "agt_x", time.Now()); !errors.Is(err, gateway.ErrTokenInvalid) {
		t.Fatalf("expired: %v", err)
	}
}

func TestSaveAgentKeepsRevocationAndLink(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	srv := mkServer(t, core, "web1", "ssh")
	tok, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, &srv.ID, "")
	rec := enroll(t, pg, tok, time.Now())
	stale := rec // the gateway's in-memory copy, before revocation
	if _, err := pg.Revoke(ctx, rec.ID, StatusRevoked, "test"); err != nil {
		t.Fatal(err)
	}
	stale.ServerID = nil
	if err := pg.SaveAgent(ctx, stale); err != nil {
		t.Fatal(err)
	}
	got, err := pg.GetAgent(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Revoked || got.ServerID == nil || *got.ServerID != srv.ID {
		t.Fatalf("revocation or link lost: %+v", got)
	}
	if ok, _ := pg.IsCertRevoked(ctx, rec.CertSerial); !ok {
		t.Fatal("serial not in revocation list")
	}
	if _, err := pg.GetAgent(ctx, "agt_missing"); !errors.Is(err, gateway.ErrAgentNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func TestLoadOrCreateCA(t *testing.T) {
	pg, _ := setup(t)
	ctx := context.Background()
	s := sealer(t)
	ca1, err := pg.LoadOrCreateCA(ctx, s, "Patchwright test CA")
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := pg.LoadOrCreateCA(ctx, s, "ignored")
	if err != nil {
		t.Fatal(err)
	}
	if ca1.Fingerprint() != ca2.Fingerprint() {
		t.Fatal("second start created a new CA")
	}
	fp, err := pg.CAFingerprint(ctx)
	if err != nil || fp != ca1.Fingerprint() {
		t.Fatalf("fingerprint %q %v", fp, err)
	}
	var ct []byte
	_ = pg.DB.QueryRow(ctx, `SELECT key_ciphertext FROM gateway_ca`).Scan(&ct)
	if bytes.Contains(ct, []byte("PRIVATE KEY")) {
		t.Fatal("CA key stored in clear")
	}
}

// ---- job tests ----

// scriptedTransport is a fake transport whose Run calls fn.
type scriptedTransport struct {
	kind transport.Kind
	mu   sync.Mutex
	cmds []transport.Command
	fn   func(transport.Command) (transport.Result, error)
	// files is what Put uploaded, by path.
	files map[string]string
}

func (s *scriptedTransport) Kind() transport.Kind { return s.kind }
func (s *scriptedTransport) Close() error         { return nil }
func (s *scriptedTransport) Put(_ context.Context, path string, r io.Reader, _ fs.FileMode) error {
	b, err := io.ReadAll(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files == nil {
		s.files = map[string]string{}
	}
	s.files[path] = string(b)
	return err
}
func (s *scriptedTransport) Run(_ context.Context, c transport.Command) (transport.Result, error) {
	s.mu.Lock()
	s.cmds = append(s.cmds, c)
	s.mu.Unlock()
	return s.fn(c)
}

type fakeGW struct {
	mu           sync.Mutex
	uninstallErr error
	uninstalls   []string
	disconnected []string
	connected    []string
	setServers   map[string][]string
	setErr       map[string]error
	invalidated  int
	// info overrides what Agents reports for a connected agent.
	info       map[string]gateway.AgentInfo
	updates    []gateway.UpdateOptions
	updatedIDs []string
	updateErr  error
}

func (f *fakeGW) UpdateAgent(_ context.Context, id string, o gateway.UpdateOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateErr != nil {
		return f.updateErr
	}
	b, _ := io.ReadAll(o.Binary)
	if int64(len(b)) != o.Size {
		return errors.New("short body")
	}
	f.updates = append(f.updates, o)
	f.updatedIDs = append(f.updatedIDs, id)
	return nil
}

func (f *fakeGW) SetServers(_ context.Context, id string, servers []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.setErr[id]; err != nil {
		return err
	}
	if f.setServers == nil {
		f.setServers = map[string][]string{}
	}
	f.setServers[id] = servers
	return nil
}
func (f *fakeGW) InvalidateServers() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.invalidated++
}

func (f *fakeGW) Agents() []gateway.AgentInfo {
	var out []gateway.AgentInfo
	for _, id := range f.connected {
		if i, ok := f.info[id]; ok {
			i.ID, i.RemoteAddr = id, "10.0.0.1:1"
			out = append(out, i)
			continue
		}
		out = append(out, gateway.AgentInfo{ID: id, RemoteAddr: "10.0.0.1:1"})
	}
	return out
}
func (f *fakeGW) Disconnect(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disconnected = append(f.disconnected, id)
}
func (f *fakeGW) Uninstall(_ context.Context, id string, _ gateway.UninstallOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uninstalls = append(f.uninstalls, id)
	return f.uninstallErr
}

var tokenRE = regexp.MustCompile(`pwe_[A-Za-z0-9_-]+`)

func TestDeployJob(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	if _, err := pg.LoadOrCreateCA(ctx, sealer(t), "ca"); err != nil {
		t.Fatal(err)
	}
	srv := mkServer(t, core, "web1", "ssh", "agent")
	// An older agent of the same server, which the redeploy supersedes.
	oldTok, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, &srv.ID, "")
	old := enroll(t, pg, oldTok, time.Now())

	tr := &scriptedTransport{kind: transport.SSH}
	tr.fn = func(c transport.Command) (transport.Result, error) {
		if c.Script == "uname -s" {
			return transport.Result{Stdout: []byte("Linux\n")}, nil
		}
		tok := tokenRE.FindString(c.Script)
		if tok == "" || !c.Sudo || !c.Private || c.Shell != transport.POSIX {
			t.Errorf("install command: sudo=%v private=%v shell=%v token found=%v", c.Sudo, c.Private, c.Shell, tok != "")
		}
		// The "host" echoes the token back, split across two writes.
		_, _ = io.WriteString(c.Stdout, "enrolling with "+tok[:10])
		_, _ = io.WriteString(c.Stdout, tok[10:]+"\nenrolled\n")
		// Simulate enrollment + first connect a moment later.
		go func() {
			time.Sleep(50 * time.Millisecond)
			enroll(t, pg, tok, time.Now())
		}()
		return transport.Result{}, nil
	}
	var connectedTo model.Server
	jc := jobCtx{out: &bytes.Buffer{}, connect: func(_ context.Context, s model.Server) (transport.Transport, error) {
		connectedTo = s
		return tr, nil
	}}
	gw := &fakeGW{}
	m := New(Config{Store: pg, Core: core, Gateway: gw, GatewayAddrs: []string{"pw.test:8443"}, DownloadBaseURL: "https://pw.test",
		PollEvery: 20 * time.Millisecond, DeployWait: 5 * time.Second})
	job := model.Job{ID: 7, Kind: model.JobDeployAgent, ServerID: srv.ID, RequestedBy: "op", Params: json.RawMessage(`{"sudo_mode":"restricted"}`)}
	out, err := m.deployJob(ctx, job, jc)
	if err != nil {
		t.Fatalf("%v\n%s", err, jc.out)
	}
	logText := jc.out.(*bytes.Buffer).String()
	if tokenRE.MatchString(logText) || !strings.Contains(logText, "[REDACTED]") {
		t.Fatalf("token not redacted from job log:\n%s", logText)
	}
	if strings.Contains(strings.Join(connectedTo.Transports, ","), "agent") {
		t.Fatalf("deploy must connect directly, got transports %v", connectedTo.Transports)
	}
	if !strings.Contains(tr.cmds[len(tr.cmds)-1].Script, "--sudo-mode 'restricted'") {
		t.Fatal("sudo_mode not passed to install")
	}
	res := out.(DeployResult)
	got, _ := core.GetServer(ctx, srv.ID)
	if strings.Join(got.Transports, ",") != "agent,ssh" {
		t.Fatalf("transports %v", got.Transports)
	}
	a, _ := pg.Get(ctx, res.AgentID)
	if a.ServerID == nil || *a.ServerID != srv.ID || a.Status != StatusActive {
		t.Fatalf("new agent %+v", a)
	}
	if len(res.Superseded) != 1 || res.Superseded[0] != old.ID {
		t.Fatalf("superseded %v", res.Superseded)
	}
	if o, _ := pg.Get(ctx, old.ID); o.Status != StatusRemoved || o.RevokedAt == nil {
		t.Fatalf("old agent %+v", o)
	}
}

// On Windows the token is uploaded as a file: script block logging records
// script text. A failed deploy removes the file.
func TestDeployJobWindowsTokenFile(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	srv := mkServer(t, core, "win1", "winrm")
	tr := &scriptedTransport{kind: transport.WinRM}
	tr.fn = func(transport.Command) (transport.Result, error) { return transport.Result{ExitCode: 1}, nil }
	m := New(Config{Store: pg, Core: core, GatewayAddrs: []string{"g:1"}, DownloadBaseURL: "https://d"})
	_, err := m.deployJob(ctx, model.Job{ServerID: srv.ID, Params: json.RawMessage(`{"ca_fingerprint":"SHA256:x"}`)},
		jobCtx{out: io.Discard, connect: func(context.Context, model.Server) (transport.Transport, error) { return tr, nil }})
	if err == nil || !strings.Contains(err.Error(), "install script") {
		t.Fatalf("got %v", err)
	}
	if len(tr.files) != 1 || len(tr.cmds) != 2 {
		t.Fatalf("files %d, commands %d", len(tr.files), len(tr.cmds))
	}
	for path, content := range tr.files {
		if !tokenRE.MatchString(content) || !strings.HasPrefix(path, "C:/Windows/Temp/patchwright-enroll-") {
			t.Fatalf("token file %q", path)
		}
		for i, c := range tr.cmds {
			if tokenRE.MatchString(c.Script) || !strings.Contains(c.Script, path) {
				t.Errorf("command %d must name the token file and not hold the token:\n%s", i, c.Script)
			}
		}
		if !strings.Contains(tr.cmds[1].Script, "Remove-Item") {
			t.Errorf("the token file is not removed after the failure: %s", tr.cmds[1].Script)
		}
	}
}

func TestDeployJobTimesOutWhenAgentNeverConnects(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	srv := mkServer(t, core, "web1", "ssh")
	tr := &scriptedTransport{kind: transport.SSH, fn: func(transport.Command) (transport.Result, error) { return transport.Result{}, nil }}
	m := New(Config{Store: pg, Core: core, GatewayAddrs: []string{"g:1"}, DownloadBaseURL: "https://d", PollEvery: 10 * time.Millisecond, DeployWait: 100 * time.Millisecond})
	_, err := m.deployJob(ctx, model.Job{ServerID: srv.ID, Params: json.RawMessage(`{"ca_fingerprint":"SHA256:x"}`)},
		jobCtx{out: io.Discard, connect: func(context.Context, model.Server) (transport.Transport, error) { return tr, nil }})
	if err == nil || !strings.Contains(err.Error(), "no agent enrolled") {
		t.Fatalf("got %v", err)
	}
}

func TestRemoveJob(t *testing.T) {
	cases := []struct {
		name         string
		mode         string
		uninstallErr error
		wantHost     string
		wantScript   bool
	}{
		{"graceful via tunnel", ModeGraceful, nil, "tunnel", false},
		{"graceful falls back to ssh", ModeGraceful, gateway.ErrNotConnected, "ssh", true},
		{"force", ModeForce, nil, "skipped", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pg, core := setup(t)
			ctx := context.Background()
			srv := mkServer(t, core, "web1", "agent", "ssh")
			tok, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, &srv.ID, "")
			rec := enroll(t, pg, tok, time.Now())
			gw := &fakeGW{uninstallErr: tc.uninstallErr}
			tr := &scriptedTransport{kind: transport.SSH, fn: func(transport.Command) (transport.Result, error) {
				return transport.Result{}, nil
			}}
			m := New(Config{Store: pg, Core: core, Gateway: gw})
			jc := jobCtx{out: &bytes.Buffer{}, connect: func(context.Context, model.Server) (transport.Transport, error) { return tr, nil }}
			params, _ := json.Marshal(RemoveParams{Mode: tc.mode, Purge: true})
			out, err := m.removeJob(ctx, model.Job{ServerID: srv.ID, RequestedBy: "op", Params: params}, jc)
			if err != nil {
				t.Fatalf("%v\n%s", err, jc.out)
			}
			res := out.(RemoveResult)
			if res.HostCleanup != tc.wantHost || res.AgentID != rec.ID {
				t.Fatalf("result %+v", res)
			}
			if tc.wantScript != (len(tr.cmds) > 0) {
				t.Fatalf("ssh commands: %d", len(tr.cmds))
			}
			if tc.wantScript {
				last := tr.cmds[len(tr.cmds)-1]
				if !strings.HasPrefix(last.Script, "set -- --purge\n") || !last.Sudo {
					t.Fatalf("cleanup script: %q", last.Script[:40])
				}
			}
			a, _ := pg.Get(ctx, rec.ID)
			if a.Status != StatusRemoved || a.RevokedAt == nil || a.RemovedAt == nil {
				t.Fatalf("agent %+v", a)
			}
			if ok, _ := pg.IsCertRevoked(ctx, rec.CertSerial); !ok {
				t.Fatal("serial not revoked")
			}
			if g, _ := pg.GetAgent(ctx, rec.ID); !g.Revoked {
				t.Fatal("gateway would still accept the agent")
			}
			got, _ := core.GetServer(ctx, srv.ID)
			if strings.Join(got.Transports, ",") != "ssh" {
				t.Fatalf("transports %v", got.Transports)
			}
			if len(gw.disconnected) != 1 {
				t.Fatal("tunnel not closed")
			}
			entries, _, _ := core.ListAudit(ctx, store.AuditFilter{Target: "agent:" + rec.ID})
			if len(entries) != 1 || entries[0].Action != "agent.remove" {
				t.Fatalf("audit %+v", entries)
			}
		})
	}
}

func TestRemoveJobHostFailureStillRevokes(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	srv := mkServer(t, core, "web1", "agent")
	tok, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, &srv.ID, "")
	rec := enroll(t, pg, tok, time.Now())
	m := New(Config{Store: pg, Core: core})
	jc := jobCtx{out: io.Discard, connect: func(context.Context, model.Server) (transport.Transport, error) {
		return nil, errors.New("no direct transport configured")
	}}
	_, err := m.removeJob(ctx, model.Job{ServerID: srv.ID}, jc)
	if err == nil || !strings.Contains(err.Error(), "agent-cleanup") {
		t.Fatalf("got %v", err)
	}
	if a, _ := pg.Get(ctx, rec.ID); a.Status != StatusRemoved {
		t.Fatalf("agent %+v", a)
	}
}

func TestCleanupStale(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	srv := mkServer(t, core, "web1", "agent", "ssh")
	t1, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, &srv.ID, "")
	t2, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, nil, "")
	t3, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, nil, "")
	stale := enroll(t, pg, t1, time.Now().Add(-40*24*time.Hour))
	live := enroll(t, pg, t2, time.Now().Add(-40*24*time.Hour)) // DB says old, but tunnel is up
	fresh := enroll(t, pg, t3, time.Now())
	m := New(Config{Store: pg, Core: core, Gateway: &fakeGW{connected: []string{live.ID}}})

	dry, err := m.CleanupStale(ctx, 30*24*time.Hour, true, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(dry.Agents) != 1 || dry.Agents[0].ID != stale.ID {
		t.Fatalf("dry run %+v", dry.Agents)
	}
	if a, _ := pg.Get(ctx, stale.ID); a.Status != StatusActive {
		t.Fatal("dry run changed something")
	}
	res, err := m.CleanupStale(ctx, 30*24*time.Hour, false, "admin")
	if err != nil || len(res.Agents) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if a, _ := pg.Get(ctx, stale.ID); a.Status != StatusStale || a.RevokedAt == nil {
		t.Fatalf("stale agent %+v", a)
	}
	for _, id := range []string{live.ID, fresh.ID} {
		if a, _ := pg.Get(ctx, id); a.Status != StatusActive {
			t.Fatalf("%s wrongly revoked", id)
		}
	}
	got, _ := core.GetServer(ctx, srv.ID)
	if strings.Join(got.Transports, ",") != "ssh" {
		t.Fatalf("transports %v", got.Transports)
	}
}

func TestRedactWriterSplitSecret(t *testing.T) {
	var b bytes.Buffer
	w := newRedactWriter(&b, "pwe_SECRET")
	for _, s := range []string{"a pwe_SE", "CRET b\nc pwe_", "SECRET"} {
		_, _ = w.Write([]byte(s))
	}
	_ = w.Close()
	if b.String() != "a [REDACTED] b\nc [REDACTED]" {
		t.Fatalf("%q", b.String())
	}
	// Long line without newline is flushed but never leaks a full secret.
	b.Reset()
	w = newRedactWriter(&b, "pwe_SECRET")
	big := strings.Repeat("x", 70<<10)
	_, _ = w.Write([]byte(big + "pwe_SEC"))
	_, _ = w.Write([]byte("RET"))
	_ = w.Close()
	if strings.Contains(b.String(), "pwe_SECRET") || !strings.HasSuffix(b.String(), "[REDACTED]") {
		t.Fatalf("tail %q", b.String()[b.Len()-20:])
	}
}

func TestInstallCommand(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	ca, _ := pg.LoadOrCreateCA(ctx, sealer(t), "ca")
	m := New(Config{Store: pg, Core: core, GatewayAddrs: []string{"pw.test:8443"}, DownloadBaseURL: "https://pw.test/"})
	lin, err := m.InstallCommand(ctx, "linux", "", InstallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"https://pw.test/agent/v1/download/linux/$A", TokenPlaceholder, ca.Fingerprint(), "'pw.test:8443'"} {
		if !strings.Contains(lin, want) {
			t.Errorf("linux command lacks %q: %s", want, lin)
		}
	}
	// sudo logs its command line, so the token is piped in.
	if !strings.Contains(lin, "| sudo /tmp/patchwright-agent install --token-file - ") || strings.Contains(lin, "sudo env") {
		t.Errorf("linux command puts the token on the sudo command line: %s", lin)
	}
	win, _ := m.InstallCommand(ctx, "windows", "pwe_abc", InstallOptions{})
	if !strings.Contains(win, "'pwe_abc'") || !strings.Contains(win, "windows/amd64") {
		t.Errorf("windows command: %s", win)
	}
}

// PowerShell's XML errors reach the job log and the job's error as text.
func TestRunScriptPowerShellError(t *testing.T) {
	tr := &scriptedTransport{kind: transport.WinRM}
	tr.fn = func(c transport.Command) (transport.Result, error) {
		if c.Stderr != nil {
			t.Error("raw PowerShell errors go to the job log")
		}
		_, _ = io.WriteString(c.Stdout, "starting\n")
		return transport.Result{ExitCode: 1, Stderr: []byte("#< CLIXML\r\n" +
			`<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><S S="Error">too old, use pwe_SECRET _x000D__x000A_</S>` +
			`<S S="Error">or WinRM._x000D__x000A_</S><S S="Error">At line:7 char:114_x000D__x000A_</S></Objs>`)}, nil
	}
	var log strings.Builder
	m := New(Config{})
	err := m.runScript(context.Background(), tr, "windows", "x", &log, []string{"pwe_SECRET"})
	if want := "exited with code 1: too old, use [REDACTED] or WinRM."; err == nil || err.Error() != want {
		t.Errorf("error %v, want %q", err, want)
	}
	if l := log.String(); !strings.Contains(l, "starting\n") || !strings.Contains(l, "too old") || !strings.Contains(l, "At line:7") ||
		strings.Contains(l, "<S S=") || strings.Contains(l, "pwe_SECRET") {
		t.Errorf("job log:\n%s", l)
	}
}

// The boot time and reboot-needed flag from an agent's Hello are stored, and
// an older agent that sends none does not erase them.
func TestBootReport(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	srv := mkServer(t, core, "web1", "ssh")
	tok, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, &srv.ID, "")
	rec := enroll(t, pg, tok, time.Now())
	if _, _, ok := pg.BootReport(ctx, srv.ID); ok {
		t.Fatal("nothing reported yet")
	}
	yes := true
	boot := time.Now().Add(-time.Minute).Truncate(time.Second)
	rec.BootTime, rec.RebootNeeded = boot, &yes
	if err := pg.SaveAgent(ctx, rec); err != nil {
		t.Fatal(err)
	}
	got, needed, ok := pg.BootReport(ctx, srv.ID)
	if !ok || !got.Equal(boot) || needed == nil || !*needed {
		t.Fatalf("got %v %v %v", got, needed, ok)
	}
	rec.BootTime, rec.RebootNeeded = time.Time{}, nil
	if err := pg.SaveAgent(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if got, _, ok := pg.BootReport(ctx, srv.ID); !ok || !got.Equal(boot) {
		t.Fatal("heartbeat without boot data erased it")
	}
}
