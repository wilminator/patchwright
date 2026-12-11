package winupdate_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/winupdate"
	"github.com/wilminator/patchwright/internal/winupdate/mucatalog"
)

// Searching with server_id marks rows that do not cover that server's
// Windows, and honours per-server RBAC. No database needed.
func TestSearchMarksRowsForServer(t *testing.T) {
	page, err := os.ReadFile("mucatalog/testdata/search-kb890830.html")
	if err != nil {
		t.Fatal(err)
	}
	cat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(page) }))
	t.Cleanup(cat.Close)
	servers := map[int64]model.Server{
		1: {ID: 1, OSFamily: "windows", OSName: "Windows Server 2016 Standard (Server)", OSVersion: "10.0.14393", GroupIDs: []int64{5}},
		2: {ID: 2, OSFamily: "windows", OSName: "Windows 11 Pro 24H2", OSVersion: "10.0.26100", GroupIDs: []int64{9}},
		3: {ID: 3, OSFamily: "linux"},
	}
	api := &winupdate.API{
		Importer: &winupdate.Importer{Catalog: &mucatalog.Client{BaseURL: cat.URL}},
		ServerLookup: func(_ context.Context, id int64) (model.Server, error) {
			if s, ok := servers[id]; ok {
				return s, nil
			}
			return model.Server{}, store.ErrNotFound
		},
	}
	mux := http.NewServeMux()
	api.Routes(mux)
	get := func(p auth.Principal, q string) (int, []mucatalog.Update) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/api/v1/microsoft-catalog/search?q=KB890830"+q, nil)
		mux.ServeHTTP(rec, req.WithContext(auth.WithPrincipal(context.Background(), p)))
		var out struct{ Items []mucatalog.Update }
		body, _ := io.ReadAll(rec.Body)
		_ = json.Unmarshal(body, &out)
		return rec.Code, out.Items
	}
	op := auth.Principal{Username: "op", Roles: []model.Role{model.RoleOperator}}

	code, rows := get(op, "")
	if code != 200 || len(rows) != 4 || rows[0].Applies != nil {
		t.Fatalf("no server_id: %d %+v", code, rows)
	}
	// Server 2016: the rows that list Windows Server 2016 apply, the
	// Windows 10-only and Server-2025-only rows do not.
	_, rows = get(op, "&server_id=1")
	got := make([]string, len(rows))
	for i, r := range rows {
		if r.Applies == nil {
			t.Fatalf("row %d unmarked", i)
		}
		got[i] = map[bool]string{true: "yes", false: "no"}[*r.Applies]
	}
	if strings.Join(got, ",") != "no,yes,no,no" {
		t.Errorf("server 2016 marks = %v", got)
	}
	// Linux servers get no marks; unknown servers 404; out-of-scope 404.
	if _, rows = get(op, "&server_id=3"); rows[0].Applies != nil {
		t.Error("linux server should leave rows unmarked")
	}
	if code, _ = get(op, "&server_id=99"); code != 404 {
		t.Errorf("unknown server: %d", code)
	}
	scoped := auth.Principal{Username: "g", GroupRoles: map[int64]model.Role{5: model.RoleOperator}}
	if code, _ = get(scoped, "&server_id=2"); code != 404 {
		t.Errorf("other group's server: %d", code)
	}
	if code, _ = get(scoped, "&server_id=1"); code != 200 {
		t.Errorf("own group's server: %d", code)
	}
}
