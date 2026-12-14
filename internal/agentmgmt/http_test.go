package agentmgmt

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/model"
)

func TestHTTP(t *testing.T) {
	pg, core := setup(t)
	ctx := context.Background()
	if _, err := pg.LoadOrCreateCA(ctx, sealer(t), "ca"); err != nil {
		t.Fatal(err)
	}
	srv := mkServer(t, core, "web1", "ssh")
	var queued []model.Job
	a := &API{M: New(Config{Store: pg, Core: core, GatewayAddrs: []string{"pw:8443"}, DownloadBaseURL: "https://pw"}),
		Enqueue: func(_ context.Context, j model.Job) (model.Job, error) { queued = append(queued, j); return j, nil }}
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

	if w := do(op, "POST", "/api/v1/agents/enrollment-tokens", `{}`); w.Code != http.StatusForbidden {
		t.Fatalf("operator created a token: %d", w.Code)
	}
	w := do(admin, "POST", "/api/v1/agents/enrollment-tokens", `{"ttl":"1h","server_id":`+itoa(srv.ID)+`}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var tr tokenResponse
	_ = json.Unmarshal(w.Body.Bytes(), &tr)
	if !strings.HasPrefix(tr.Token, "pwe_") || !strings.Contains(tr.Commands["linux"], tr.Token) {
		t.Fatalf("token response %+v", tr)
	}
	if w := do(admin, "POST", "/api/v1/agents/enrollment-tokens", `{"ttl":"999h"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("ttl cap: %d", w.Code)
	}

	if w := do(op, "POST", "/api/v1/servers/"+itoa(srv.ID)+"/deploy-agent", `{"sudo_mode":"restricted"}`); w.Code != http.StatusAccepted {
		t.Fatalf("deploy: %d %s", w.Code, w.Body)
	}
	if len(queued) != 1 || queued[0].Kind != model.JobDeployAgent || !strings.Contains(string(queued[0].Params), "restricted") {
		t.Fatalf("queued %+v", queued)
	}
	// An operator may not choose where the agent comes from or reports to.
	for _, body := range []string{
		`{"download_url":"https://evil.example"}`,
		`{"gateway_url":"evil.example:8443"}`,
		`{"gateway_servers":["evil.example:8443"]}`,
		`{"ca_fingerprint":"SHA256:00"}`,
		`{"sha256":{"linux/amd64":"00"}}`,
		`{"proxy":"http://evil.example:3128"}`,
	} {
		if w := do(op, "POST", "/api/v1/servers/"+itoa(srv.ID)+"/deploy-agent", body); w.Code != http.StatusForbidden {
			t.Fatalf("operator redirected the deploy with %s: %d %s", body, w.Code, w.Body)
		}
	}
	if len(queued) != 1 {
		t.Fatalf("a refused deploy was queued: %+v", queued)
	}

	rec := enroll(t, pg, tr.Token, time.Now())
	if w := do(op, "GET", "/api/v1/agents", ""); w.Code != 200 || !strings.Contains(w.Body.String(), rec.ID) {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	if w := do(op, "POST", "/api/v1/agents/"+rec.ID+"/remove", `{"mode":"bogus"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad mode: %d", w.Code)
	}
	if w := do(op, "POST", "/api/v1/agents/"+rec.ID+"/remove", `{"mode":"force"}`); w.Code != http.StatusAccepted {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	if queued[1].Kind != JobRemoveAgent || queued[1].ServerID != srv.ID {
		t.Fatalf("queued %+v", queued[1])
	}
	if w := do(op, "POST", "/api/v1/agents/"+rec.ID+"/revoke", ""); w.Code != http.StatusForbidden {
		t.Fatalf("operator revoked: %d", w.Code)
	}
	if w := do(admin, "POST", "/api/v1/agents/"+rec.ID+"/revoke", ""); w.Code != 200 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	if g, _ := pg.GetAgent(ctx, rec.ID); !g.Revoked {
		t.Fatal("not revoked")
	}

	// Unlinked agent: removed inline (no server to run a job on).
	tok2, _ := gateway.IssueEnrollmentToken(ctx, pg, time.Hour, nil, "")
	un := enroll(t, pg, tok2, time.Now())
	if w := do(admin, "POST", "/api/v1/agents/"+un.ID+"/remove", `{"mode":"force"}`); w.Code != 200 {
		t.Fatalf("remove unlinked: %d %s", w.Code, w.Body)
	}
	if a, _ := pg.Get(ctx, un.ID); a.Status != StatusRemoved {
		t.Fatalf("unlinked %+v", a)
	}
	// A group-scoped operator cannot see unlinked agents at all.
	scoped := auth.Principal{Username: "g", GroupRoles: map[int64]model.Role{99: model.RoleOperator}}
	if w := do(scoped, "GET", "/api/v1/agents/"+un.ID, ""); w.Code != http.StatusNotFound {
		t.Fatalf("scoped get: %d", w.Code)
	}
	if w := do(op, "GET", "/api/v1/agents/install-command?os=windows", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "ENROLLMENT_TOKEN") {
		t.Fatalf("install-command: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "POST", "/api/v1/agents/cleanup-stale", `{"older_than_days":30,"dry_run":true}`); w.Code != 200 {
		t.Fatalf("cleanup-stale: %d %s", w.Code, w.Body)
	}
}

func itoa(i int64) string { b, _ := json.Marshal(i); return string(b) }
