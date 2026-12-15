package agentmgmt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/gmsa"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// fakeGMSA records calls instead of talking to AD.
type fakeGMSA struct {
	mu       sync.Mutex
	already  bool // the host was already a member
	addErr   error
	calls    []string
	released int
}

func (f *fakeGMSA) AddServer(_ context.Context, id, serverID int64, _ string) (gmsa.Enrollment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "add")
	if f.addErr != nil {
		return gmsa.Enrollment{}, f.addErr
	}
	return gmsa.Enrollment{Principal: `CORP\pwagent$`, ComputerDN: "CN=WEB1,OU=Servers,DC=corp", Added: !f.already}, nil
}

func (f *fakeGMSA) RemoveServer(_ context.Context, id, serverID int64, _ string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "remove")
	return 1, nil
}

func (f *fakeGMSA) ReleaseServer(_ context.Context, serverID int64, _ string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "release")
	return f.released, nil
}

func windowsDeploy(t *testing.T, g *fakeGMSA, params string, succeed bool) (*scriptedTransport, error, string) {
	pg, core := setup(t)
	ctx := context.Background()
	if _, err := pg.LoadOrCreateCA(ctx, sealer(t), "ca"); err != nil {
		t.Fatal(err)
	}
	srv, err := core.CreateServer(ctx, model.Server{Name: "web1", Address: "web1.corp", Transports: []string{"winrm"}})
	if err != nil {
		t.Fatal(err)
	}
	tr := &scriptedTransport{kind: transport.WinRM}
	tr.fn = func(c transport.Command) (transport.Result, error) {
		if !succeed {
			return transport.Result{ExitCode: 1}, nil
		}
		// The token reaches a Windows host as an uploaded file.
		var tok string
		for _, content := range tr.files {
			tok = content
		}
		go func() {
			time.Sleep(30 * time.Millisecond)
			enroll(t, pg, tok, time.Now())
		}()
		return transport.Result{}, nil
	}
	out := &bytes.Buffer{}
	jc := jobCtx{out: out, connect: func(context.Context, model.Server) (transport.Transport, error) { return tr, nil }}
	var hosts GMSAHosts // a nil *fakeGMSA must become a nil interface
	if g != nil {
		hosts = g
	}
	m := New(Config{Store: pg, Core: core, GatewayAddrs: []string{"pw:8443"}, DownloadBaseURL: "https://pw", GMSA: hosts,
		PollEvery: 10 * time.Millisecond, DeployWait: 3 * time.Second})
	_, err = m.deployJob(ctx, model.Job{ServerID: srv.ID, RequestedBy: "op", Params: json.RawMessage(params)}, jc)
	return tr, err, out.String()
}

func TestDeployJobWithGMSA(t *testing.T) {
	g := &fakeGMSA{}
	tr, err, log := windowsDeploy(t, g, `{"gmsa_id": 3}`, true)
	if err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	script := tr.cmds[len(tr.cmds)-1].Script
	if !strings.Contains(script, `--gmsa 'CORP\pwagent$'`) || !strings.Contains(script, "klist.exe') -li 0x3e7 purge") {
		t.Fatalf("script:\n%s", script)
	}
	if strings.Join(g.calls, ",") != "add" {
		t.Fatalf("calls %v", g.calls)
	}
	if !strings.Contains(log, "added CN=WEB1") {
		t.Fatalf("log:\n%s", log)
	}
}

func TestDeployJobWithGMSARollsBackOnFailure(t *testing.T) {
	g := &fakeGMSA{}
	if _, err, _ := windowsDeploy(t, g, `{"gmsa_id": 3}`, false); err == nil {
		t.Fatal("expected failure")
	}
	if strings.Join(g.calls, ",") != "add,remove" {
		t.Fatalf("calls %v", g.calls)
	}
	// Already a member before: a failed deploy leaves it alone.
	g = &fakeGMSA{already: true}
	if _, err, _ := windowsDeploy(t, g, `{"gmsa_id": 3}`, false); err == nil {
		t.Fatal("expected failure")
	}
	if strings.Join(g.calls, ",") != "add" {
		t.Fatalf("calls %v", g.calls)
	}
}

func TestDeployJobGMSAErrors(t *testing.T) {
	g := &fakeGMSA{addErr: errors.New("no computer account")}
	if _, err, _ := windowsDeploy(t, g, `{"gmsa_id": 3}`, true); err == nil || !strings.Contains(err.Error(), "no computer account") {
		t.Fatalf("got %v", err)
	}
	g = &fakeGMSA{}
	if _, err, _ := windowsDeploy(t, g, `{"gmsa_id": 3, "gmsa": "OTHER\\x$"}`, true); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("got %v", err)
	}
	if strings.Join(g.calls, ",") != "add,remove" {
		t.Fatalf("mismatch must undo the add: %v", g.calls)
	}
	if _, err, _ := windowsDeploy(t, nil, `{"gmsa_id": 3}`, true); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("got %v", err)
	}
}

func TestDeployJobWithoutGMSAReleases(t *testing.T) {
	g := &fakeGMSA{released: 1}
	_, err, log := windowsDeploy(t, g, `{}`, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(g.calls, ",") != "release" || !strings.Contains(log, "took the host out of 1 gMSA") {
		t.Fatalf("calls %v\n%s", g.calls, log)
	}
}

func TestRemoveJobReleasesGMSA(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	srv := mkServer(t, core, "web1", "agent")
	tok, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, &srv.ID, "")
	enroll(t, pg, tok, time.Now())
	g := &fakeGMSA{released: 1}
	m := New(Config{Store: pg, Core: core, GMSA: g})
	out, err := m.removeJob(ctx, model.Job{ServerID: srv.ID, Params: json.RawMessage(`{"mode":"force"}`)}, jobCtx{out: &bytes.Buffer{}})
	if err != nil {
		t.Fatal(err)
	}
	if res := out.(RemoveResult); res.GMSAGroupsLeft != 1 || strings.Join(g.calls, ",") != "release" {
		t.Fatalf("%+v %v", res, g.calls)
	}
}
