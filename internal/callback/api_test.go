package callback

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// A role on one group must not reach the reboot-callback setting of a
// server in another group. S is nil on purpose: every refused request must
// stop before it touches the service.
func TestAPIChecksServerScope(t *testing.T) {
	servers := map[int64]model.Server{1: {ID: 1, GroupIDs: []int64{10}}, 2: {ID: 2, GroupIDs: []int64{20}}}
	a := &API{ServerLookup: func(_ context.Context, id int64) (model.Server, error) {
		if s, ok := servers[id]; ok {
			return s, nil
		}
		return model.Server{}, store.ErrNotFound
	}}
	mux := http.NewServeMux()
	a.Routes(mux)
	groupAdmin := auth.Principal{Username: "ga", GroupRoles: map[int64]model.Role{10: model.RoleAdmin}}
	groupViewer := auth.Principal{Username: "gv", GroupRoles: map[int64]model.Role{10: model.RoleViewer}}

	do := func(p auth.Principal, method, path string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(`{"mode":"on"}`))
		req = req.WithContext(auth.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, tc := range []struct {
		name   string
		p      auth.Principal
		method string
		path   string
		want   int
	}{
		{"admin of another group, read", groupAdmin, "GET", "/api/v1/servers/2/reboot-callback", 404},
		{"admin of another group, write", groupAdmin, "PUT", "/api/v1/servers/2/reboot-callback", 404},
		{"unknown server", groupAdmin, "PUT", "/api/v1/servers/99/reboot-callback", 404},
	} {
		if got := do(tc.p, tc.method, tc.path); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
	// A viewer passes RequireAny(admin)? No: refused before the handler.
	if got := do(groupViewer, "PUT", "/api/v1/servers/1/reboot-callback"); got != 403 {
		t.Errorf("viewer write: got %d, want 403", got)
	}
}
