package agentmgmt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/model"
)

// binDir makes a download directory with a linux/amd64 agent at version ver.
func binDir(t *testing.T, ver string, body string) (dir string, sum string) {
	t.Helper()
	dir = t.TempDir()
	h := sha256.Sum256([]byte(body))
	sum = hex.EncodeToString(h[:])
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "patchwright-agent-linux-amd64"), []byte(body), 0o644))
	must(os.WriteFile(filepath.Join(dir, "patchwright-agent-linux-amd64.sha256"), []byte(sum+"\n"), 0o644))
	if ver != "" {
		must(os.WriteFile(filepath.Join(dir, "patchwright-agent-linux-amd64.version"), []byte(ver+"\n"), 0o644))
	}
	return dir, sum
}

// enrollVersion registers an active linux/amd64 agent on version v.
func enrollVersion(t *testing.T, pg *PG, srvID *int64, v string, features []string) gateway.AgentRecord {
	t.Helper()
	ctx := context.Background()
	tok, err := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, srvID, "")
	if err != nil {
		t.Fatal(err)
	}
	rec := enroll(t, pg, tok, time.Now())
	rec.Version, rec.Features = v, features
	if err := pg.SaveAgent(ctx, rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func updatable() []string { return []string{agentproto.FeatureUpdate} }

func TestOutdatedFlagAndLatestVersion(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	dir, _ := binDir(t, "v1.2.0", "BINARY")
	old := enrollVersion(t, pg, nil, "v1.1.0", updatable())
	cur := enrollVersion(t, pg, nil, "v1.2.0", updatable())
	newer := enrollVersion(t, pg, nil, "v1.3.0", updatable())
	ancient := enrollVersion(t, pg, nil, "v1.0.0", nil) // predates self-update
	m := New(Config{Store: pg, Core: core, AgentDownloadDir: dir, AllowUnsignedAgents: true, ServerVersion: "v9"})

	list, err := pg.List(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	m.decorate(list)
	by := map[string]Agent{}
	for _, a := range list {
		by[a.ID] = a
	}
	if a := by[old.ID]; !a.Outdated || a.LatestVersion != "v1.2.0" {
		t.Fatalf("old: %+v", a)
	}
	if by[cur.ID].Outdated || by[newer.ID].Outdated {
		t.Fatal("a current or newer agent is flagged outdated")
	}
	if a := by[ancient.ID]; !a.Outdated || a.UpdateSupported == nil || *a.UpdateSupported || !strings.Contains(a.UpdateUnavailable, "Redeploy") {
		t.Fatalf("ancient: %+v", a)
	}
	if a := by[old.ID]; !strings.Contains(a.UpdateUnavailable, "offline") {
		t.Fatalf("old agent is offline but UpdateUnavailable = %q", a.UpdateUnavailable)
	}
}

func TestVersionFallsBackToTheServerVersion(t *testing.T) {
	pg, core := setup(t)
	dir, _ := binDir(t, "", "BINARY") // no .version file
	m := New(Config{Store: pg, Core: core, AgentDownloadDir: dir, AllowUnsignedAgents: true, ServerVersion: "v7.0.0"})
	if got := m.latestVersion("linux", "amd64"); got != "v7.0.0" {
		t.Fatalf("latest = %q", got)
	}
	if got := m.latestVersion("windows", "amd64"); got != "" {
		t.Fatalf("no windows binary, latest = %q", got)
	}
}

func TestBinaryRefusesAHashMismatch(t *testing.T) {
	pg, core := setup(t)
	dir, _ := binDir(t, "v2", "BINARY")
	m := New(Config{Store: pg, Core: core, AgentDownloadDir: dir, AllowUnsignedAgents: true})
	if _, err := m.Binary("linux", "amd64"); err != nil {
		t.Fatal(err)
	}
	// The binary changes behind the published hash.
	if err := os.WriteFile(filepath.Join(dir, "patchwright-agent-linux-amd64"), []byte("TAMPERED!"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Binary("linux", "amd64"); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("err = %v", err)
	}
}

func TestUpdateAgentPushesAndTracksStatus(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	dir, sum := binDir(t, "v2.0.0", "BINARY-V2")
	ag := enrollVersion(t, pg, nil, "v1.0.0", updatable())
	gw := &fakeGW{connected: []string{ag.ID}, info: map[string]gateway.AgentInfo{
		ag.ID: {Version: "v1.0.0", OS: "linux", Arch: "amd64", Features: updatable()},
	}}
	m := New(Config{Store: pg, Core: core, Gateway: gw, AgentDownloadDir: dir, AllowUnsignedAgents: true, Logger: nil})
	got, _ := pg.Get(ctx, ag.ID)

	res := m.UpdateAgent(ctx, got, "alice")
	if res.Status != ResultStarted || res.To != "v2.0.0" || res.From != "v1.0.0" {
		t.Fatalf("result = %+v", res)
	}
	if len(gw.updates) != 1 || gw.updates[0].SHA256 != sum || gw.updates[0].Version != "v2.0.0" || gw.updates[0].Size != int64(len("BINARY-V2")) {
		t.Fatalf("pushed %+v", gw.updates)
	}

	status := func(report *agentproto.UpdateReport, version string) *UpdateInfo {
		a, _ := pg.Get(ctx, ag.ID)
		a.Version = version
		live := map[string]gateway.AgentInfo{}
		if report != nil {
			live[ag.ID] = gateway.AgentInfo{LastUpdate: report, Features: updatable()}
		}
		m.decorateUpdate(&a, live, time.Now())
		return a.Update
	}
	if u := status(nil, "v1.0.0"); u == nil || u.Status != UpdateUpdating || u.Target != "v2.0.0" || u.RequestedBy != "alice" {
		t.Fatalf("right after the push: %+v", u)
	}
	if u := status(nil, "v2.0.0"); u == nil || u.Status != UpdateUpdated {
		t.Fatalf("after it reconnected on the new version: %+v", u)
	}
	rb := &agentproto.UpdateReport{Target: "v2.0.0", Status: agentproto.UpdateRolledBack, Message: "did not reconnect", At: time.Now()}
	if u := status(rb, "v1.0.0"); u == nil || u.Status != UpdateRolledBack || !strings.Contains(u.Message, "did not reconnect") {
		t.Fatalf("after a rollback: %+v", u)
	}
	// A rollback report for some OTHER target is not ours.
	other := &agentproto.UpdateReport{Target: "v1.5.0", Status: agentproto.UpdateRolledBack, At: time.Now()}
	if u := status(other, "v1.0.0"); u == nil || u.Status != UpdateUpdating {
		t.Fatalf("report for another target: %+v", u)
	}
	// An agent that never comes back is eventually a failure.
	a, _ := pg.Get(ctx, ag.ID)
	a.Version = "v1.0.0"
	m.decorateUpdate(&a, nil, time.Now().Add(updateGrace+time.Minute))
	if a.Update == nil || a.Update.Status != UpdateFailed {
		t.Fatalf("after the grace period: %+v", a.Update)
	}
}

func TestUpdateAgentSkipsAndFails(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	dir, _ := binDir(t, "v2.0.0", "BINARY-V2")

	mk := func(version string, features []string, connected bool, gwErr error) UpdateResult {
		ag := enrollVersion(t, pg, nil, version, features)
		gw := &fakeGW{updateErr: gwErr, info: map[string]gateway.AgentInfo{
			ag.ID: {Version: version, OS: "linux", Arch: "amd64", Features: features},
		}}
		if connected {
			gw.connected = []string{ag.ID}
		}
		m := New(Config{Store: pg, Core: core, Gateway: gw, AgentDownloadDir: dir, AllowUnsignedAgents: true})
		got, _ := pg.Get(ctx, ag.ID)
		return m.UpdateAgent(ctx, got, "bob")
	}
	if r := mk("v1.0.0", updatable(), false, nil); r.Status != ResultSkipped || !strings.Contains(r.Message, "offline") {
		t.Fatalf("offline: %+v", r)
	}
	if r := mk("v1.0.0", nil, true, nil); r.Status != ResultSkipped || !strings.Contains(r.Message, "redeploy") {
		t.Fatalf("too old: %+v", r)
	}
	if r := mk("v2.0.0", updatable(), true, nil); r.Status != ResultSkipped || !strings.Contains(r.Message, "already") {
		t.Fatalf("current: %+v", r)
	}
	if r := mk("v1.0.0", updatable(), true, errors.New("sha mismatch")); r.Status != ResultFailed || !strings.Contains(r.Message, "sha mismatch") {
		t.Fatalf("agent refused: %+v", r)
	}
	if r := mk("v1.0.0", updatable(), true, gateway.ErrUpdateUnsupported); r.Status != ResultSkipped {
		t.Fatalf("unknown op: %+v", r)
	}
	// No gateway in this process.
	ag := enrollVersion(t, pg, nil, "v1.0.0", updatable())
	m := New(Config{Store: pg, Core: core, AgentDownloadDir: dir, AllowUnsignedAgents: true})
	got, _ := pg.Get(ctx, ag.ID)
	if r := m.UpdateAgent(ctx, got, "bob"); r.Status != ResultFailed {
		t.Fatalf("no gateway: %+v", r)
	}
}

func TestUpdateHTTP(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	dir, _ := binDir(t, "v2.0.0", "BINARY-V2")
	inGroup := mkServer(t, core, "web1", "agent")
	outside := mkServer(t, core, "db1", "agent")
	g, err := core.CreateGroup(ctx, model.Group{Name: "web", ServerIDs: []int64{inGroup.ID}})
	if err != nil {
		t.Fatal(err)
	}
	a1 := enrollVersion(t, pg, &inGroup.ID, "v1.0.0", updatable())
	a2 := enrollVersion(t, pg, &outside.ID, "v1.0.0", updatable())
	a3 := enrollVersion(t, pg, nil, "v2.0.0", updatable()) // current
	gw := &fakeGW{connected: []string{a1.ID, a2.ID, a3.ID}, info: map[string]gateway.AgentInfo{}}
	for id, v := range map[string]string{a1.ID: "v1.0.0", a2.ID: "v1.0.0", a3.ID: "v2.0.0"} {
		gw.info[id] = gateway.AgentInfo{Version: v, OS: "linux", Arch: "amd64", Features: updatable()}
	}
	api := &API{M: New(Config{Store: pg, Core: core, Gateway: gw, AgentDownloadDir: dir, AllowUnsignedAgents: true})}
	mux := http.NewServeMux()
	api.Routes(mux)
	do := func(p auth.Principal, path, body string) (*httptest.ResponseRecorder, updateManyResponse) {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r = r.WithContext(auth.WithPrincipal(r.Context(), p))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var resp updateManyResponse
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		return w, resp
	}
	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	viewer := auth.Principal{Username: "v", Roles: []model.Role{model.RoleViewer}}

	if w, _ := do(viewer, "/api/v1/agents/"+a1.ID+"/update", ""); w.Code != http.StatusForbidden {
		t.Fatalf("viewer updated an agent: %d", w.Code)
	}
	// By group: only the agent whose server is in the group.
	w, resp := do(admin, "/api/v1/agents/update", `{"group_id":`+itoa(g.ID)+`}`)
	if w.Code != 200 || resp.Started != 1 || len(resp.Results) != 1 || resp.Results[0].AgentID != a1.ID {
		t.Fatalf("group update: %d %s", w.Code, w.Body)
	}
	// Everything: the other outdated agent; the current one is not listed.
	w, resp = do(admin, "/api/v1/agents/update", ``)
	if w.Code != 200 || len(resp.Results) != 2 {
		t.Fatalf("update all: %d %s", w.Code, w.Body)
	}
	// An explicit pick that is already current is reported as skipped.
	w, resp = do(admin, "/api/v1/agents/update", `{"agent_ids":["`+a3.ID+`"]}`)
	if w.Code != 200 || resp.Skipped != 1 || resp.Started != 0 {
		t.Fatalf("explicit current: %d %s", w.Code, w.Body)
	}
	if w, _ := do(admin, "/api/v1/agents/update", `{"agent_ids":["agt_nobody"]}`); w.Code != http.StatusNotFound {
		t.Fatalf("unknown agent: %d", w.Code)
	}
	// Single agent.
	w, _ = do(admin, "/api/v1/agents/"+a2.ID+"/update", "")
	var one UpdateResult
	_ = json.Unmarshal(w.Body.Bytes(), &one)
	if w.Code != 200 || one.AgentID != a2.ID {
		t.Fatalf("single: %d %s", w.Code, w.Body)
	}
}

func TestBinaryRequiresASignatureUnlessAllowed(t *testing.T) {
	pg, core := setup(t)
	dir, _ := binDir(t, "v2", "BINARY")
	m := New(Config{Store: pg, Core: core, AgentDownloadDir: dir})
	if _, err := m.Binary("linux", "amd64"); err == nil || !strings.Contains(err.Error(), "no signature file") {
		t.Fatalf("unsigned binary: %v", err)
	}
	m = New(Config{Store: pg, Core: core, AgentDownloadDir: dir, AllowUnsignedAgents: true})
	if b, err := m.Binary("linux", "amd64"); err != nil || b.Signature != "" {
		t.Fatalf("allowed unsigned: %+v %v", b, err)
	}
}

func TestBinaryChecksAndCarriesTheSignature(t *testing.T) {
	pg, core := setup(t)
	dir, _ := binDir(t, "v2", "BINARY")
	if err := os.WriteFile(filepath.Join(dir, "patchwright-agent-linux-amd64.sigstore.json"), []byte(`{"bundle":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var sawBinary string
	m := New(Config{Store: pg, Core: core, AgentDownloadDir: dir, VerifyBundle: func(b []byte, r io.Reader) error {
		got, _ := io.ReadAll(r)
		sawBinary = string(got)
		return nil
	}})
	b, err := m.Binary("linux", "amd64")
	if err != nil || b.Signature != `{"bundle":1}` || sawBinary != "BINARY" {
		t.Fatalf("binary %+v err %v saw %q", b, err, sawBinary)
	}
	// A bundle that does not verify is never pushed, even if unsigned is allowed.
	m = New(Config{Store: pg, Core: core, AgentDownloadDir: dir, AllowUnsignedAgents: true,
		VerifyBundle: func([]byte, io.Reader) error { return errors.New("wrong signer") }})
	if _, err := m.Binary("linux", "amd64"); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("bad bundle: %v", err)
	}
}
