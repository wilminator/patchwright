package agentmgmt

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

func TestCheckReachable(t *testing.T) {
	if err := CheckReachable(nil, false); err == nil || !strings.Contains(err.Error(), "PATCHWRIGHT_GATEWAY_PUBLIC_ADDR") {
		t.Errorf("empty list: %v", err)
	}
	if err := CheckReachable([]string{"pw.example:8443", "127.0.0.1:8443"}, false); err == nil ||
		!strings.Contains(err.Error(), "127.0.0.1:8443") || !strings.Contains(err.Error(), "allow_localhost") {
		t.Errorf("loopback: %v", err)
	}
	if err := CheckReachable([]string{"localhost:8443"}, true); err != nil {
		t.Errorf("allow_localhost: %v", err)
	}
	if err := CheckReachable([]string{"pw.example:8443"}, false); err != nil {
		t.Errorf("good: %v", err)
	}
	// A DNS discovery entry is not a literal loopback address.
	if err := CheckReachable([]string{"srv:corp.example.com", "pw.example:8443"}, false); err != nil {
		t.Errorf("srv entry: %v", err)
	}
	if err := CheckReachable([]string{"srv:corp.example.com:8443"}, false); err == nil || !strings.Contains(err.Error(), "without a port") {
		t.Errorf("srv entry with a port: %v", err)
	}
}

func TestSRVEntryInListAndInstallCommand(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	if _, err := pg.LoadOrCreateCA(ctx, sealer(t), "ca"); err != nil {
		t.Fatal(err)
	}
	tok, err := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, nil, "t")
	if err != nil {
		t.Fatal(err)
	}
	online := enroll(t, pg, tok, time.Now())
	gw := &fakeGW{connected: []string{online.ID}}
	a := &API{M: New(Config{Store: pg, Core: core, Gateway: gw, GatewayAddrs: []string{"srv:corp.example.com", "pw.example:8443"}, DownloadBaseURL: "https://pw"})}
	mux := http.NewServeMux()
	a.Routes(mux)
	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r = r.WithContext(auth.WithPrincipal(r.Context(), admin))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	// From the configuration (PATCHWRIGHT_GATEWAY_PUBLIC_ADDR) into the
	// install command, unexpanded: the agent resolves it.
	w := do("GET", "/api/v1/agents/install-command?os=linux", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `--server 'srv:corp.example.com' --server 'pw.example:8443'`) {
		t.Fatalf("install-command: %d %s", w.Code, w.Body)
	}
	w = do("PUT", "/api/v1/agents/gateway-addresses", `{"servers":["srv:gw.example.net"," backup:8443 "]}`)
	if w.Code != 200 || !slices.Equal(gw.setServers[online.ID], []string{"srv:gw.example.net", "backup:8443"}) {
		t.Fatalf("put: %d %s %v", w.Code, w.Body, gw.setServers)
	}
	if w := do("GET", "/api/v1/agents/gateway-addresses", ""); !strings.Contains(w.Body.String(), `"servers":["srv:gw.example.net","backup:8443"]`) ||
		!strings.Contains(w.Body.String(), `"loopback":[]`) {
		t.Fatalf("get: %s", w.Body)
	}
	if w := do("POST", "/api/v1/agents/"+online.ID+"/set-servers", `{"servers":["srv:site-b.example.net"]}`); w.Code != 200 ||
		!slices.Equal(gw.setServers[online.ID], []string{"srv:site-b.example.net"}) {
		t.Fatalf("set-servers: %d %s", w.Code, w.Body)
	}
	if w := do("PUT", "/api/v1/agents/gateway-addresses", `{"servers":["srv:bad domain"]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad srv entry accepted: %d", w.Code)
	}
	c, err := a.M.InstallCommand(ctx, "windows", "", InstallOptions{})
	if err != nil || !strings.Contains(c, "--server 'srv:gw.example.net'") {
		t.Fatalf("windows command: %v %s", err, c)
	}
}

func TestInstallCommandLoopbackAndFallbacks(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	if _, err := pg.LoadOrCreateCA(ctx, sealer(t), "ca"); err != nil {
		t.Fatal(err)
	}
	m := New(Config{Store: pg, Core: core, GatewayAddrs: []string{"localhost:8443"}, DownloadBaseURL: "https://pw"})
	if _, err := m.InstallCommand(ctx, "linux", "", InstallOptions{}); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("want loopback refusal, got %v", err)
	}
	if c, err := m.InstallCommand(ctx, "linux", "", InstallOptions{AllowLocalhost: true}); err != nil || !strings.Contains(c, "--server 'localhost:8443'") {
		t.Fatalf("allow_localhost: %v %s", err, c)
	}
	// A stored list wins over the configuration; every address becomes a
	// --server flag, primary first; the proxy is passed through.
	if err := pg.SetGatewayServers(ctx, []string{"pw.example:8443", "10.0.0.5:8443"}, "t"); err != nil {
		t.Fatal(err)
	}
	c, err := m.InstallCommand(ctx, "windows", "", InstallOptions{Proxy: "http://proxy:3128"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c, "--server 'pw.example:8443' --server '10.0.0.5:8443' --proxy 'http://proxy:3128'") {
		t.Fatalf("command: %s", c)
	}
}

func TestGatewayAddressesAPI(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	if _, err := pg.LoadOrCreateCA(ctx, sealer(t), "ca"); err != nil {
		t.Fatal(err)
	}
	tok := func() string {
		s, err := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, nil, "t")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	online := enroll(t, pg, tok(), time.Now())
	broken := enroll(t, pg, tok(), time.Now())
	_ = enroll(t, pg, tok(), time.Now()) // active but not connected
	custom := enroll(t, pg, tok(), time.Now())
	if _, err := pg.SetAgentServers(ctx, custom.ID, []string{"branch:8443"}); err != nil {
		t.Fatal(err)
	}
	gw := &fakeGW{connected: []string{online.ID, broken.ID, custom.ID},
		setErr: map[string]error{broken.ID: errors.New("unknown op \"set_servers\"")}}
	a := &API{M: New(Config{Store: pg, Core: core, Gateway: gw, GatewayAddrs: []string{"old:8443"}, DownloadBaseURL: "https://pw"})}
	mux := http.NewServeMux()
	a.Routes(mux)
	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	op := auth.Principal{Username: "op", Roles: []model.Role{model.RoleOperator}}
	do := func(p auth.Principal, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r = r.WithContext(auth.WithPrincipal(r.Context(), p))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	w := do(op, "GET", "/api/v1/agents/gateway-addresses", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"source":"config"`) {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	if w := do(op, "PUT", "/api/v1/agents/gateway-addresses", `{"servers":["new:8443"]}`); w.Code != http.StatusForbidden {
		t.Fatalf("operator changed addresses: %d", w.Code)
	}
	if w := do(admin, "PUT", "/api/v1/agents/gateway-addresses", `{"servers":["127.0.0.1:8443"]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("loopback accepted: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "PUT", "/api/v1/agents/gateway-addresses", `{"servers":["no-port"]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad address accepted: %d", w.Code)
	}
	w = do(admin, "PUT", "/api/v1/agents/gateway-addresses", `{"servers":["new:8443","backup:8443"],"push":true}`)
	if w.Code != 200 {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	var res PushResult
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res.Pushed != 1 || res.Failed != 1 || res.Offline != 1 || res.Skipped != 1 || len(res.Failures) != 1 || res.Failures[0].AgentID != broken.ID {
		t.Fatalf("push result %+v", res)
	}
	if !slices.Equal(gw.setServers[online.ID], []string{"new:8443", "backup:8443"}) || gw.setServers[custom.ID] != nil {
		t.Fatalf("pushed %v", gw.setServers)
	}
	if gw.invalidated != 1 {
		t.Fatal("gateway cache not invalidated")
	}
	if list, src, _ := a.M.EffectiveServers(ctx); src != SourceStored || !slices.Equal(list, []string{"new:8443", "backup:8443"}) {
		t.Fatalf("effective %v %s", list, src)
	}
	audits, _, err := core.ListAudit(ctx, store.AuditFilter{Target: "gateway"})
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 || audits[0].Action != "agent.gateway_addresses.update" || audits[0].Actor != "root" {
		t.Fatalf("audit %+v", audits)
	}

	// Per agent: an override, then back to the fleet list.
	w = do(admin, "POST", "/api/v1/agents/"+online.ID+"/set-servers", `{"servers":["site-b:8443"]}`)
	var ar AgentPushResult
	_ = json.Unmarshal(w.Body.Bytes(), &ar)
	if w.Code != 200 || !ar.Pushed || !ar.Override || !slices.Equal(gw.setServers[online.ID], []string{"site-b:8443"}) {
		t.Fatalf("set-servers: %d %s", w.Code, w.Body)
	}
	if rec, _ := pg.GetAgent(ctx, online.ID); !slices.Equal(rec.Servers, []string{"site-b:8443"}) {
		t.Fatalf("override not stored: %v", rec.Servers)
	}
	w = do(admin, "POST", "/api/v1/agents/"+online.ID+"/set-servers", `{"servers":[]}`)
	if w.Code != 200 || !slices.Equal(gw.setServers[online.ID], []string{"new:8443", "backup:8443"}) {
		t.Fatalf("clear override: %d %s %v", w.Code, w.Body, gw.setServers[online.ID])
	}
	if rec, _ := pg.GetAgent(ctx, online.ID); rec.Servers != nil {
		t.Fatalf("override not cleared: %v", rec.Servers)
	}
	if w := do(op, "POST", "/api/v1/agents/"+online.ID+"/set-servers", `{"servers":["x:1"]}`); w.Code != http.StatusForbidden {
		t.Fatalf("operator set servers: %d", w.Code)
	}

	// Token creation and deploy refuse loopback unless allowed.
	if err := pg.SetGatewayServers(ctx, []string{"localhost:8443"}, "t"); err != nil {
		t.Fatal(err)
	}
	if w := do(admin, "POST", "/api/v1/agents/enrollment-tokens", `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("token with loopback gateway: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "POST", "/api/v1/agents/enrollment-tokens", `{"allow_localhost":true}`); w.Code != http.StatusCreated {
		t.Fatalf("token with allow_localhost: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "GET", "/api/v1/agents/install-command?os=linux", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("install-command with loopback: %d", w.Code)
	}
	if w := do(admin, "GET", "/api/v1/agents/install-command?os=linux&allow_localhost=true", ""); w.Code != 200 {
		t.Fatalf("install-command allow_localhost: %d %s", w.Code, w.Body)
	}
	srv := mkServer(t, core, "web9", "ssh")
	if w := do(admin, "POST", "/api/v1/servers/"+itoa(srv.ID)+"/deploy-agent", `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("deploy with loopback: %d %s", w.Code, w.Body)
	}
}
