package api

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// bundleFixture adds failed jobs to the standard fixture.
func bundleFixture() *fixture {
	f := newFixture()
	st := f.st
	now := time.Now()
	st.jobs[60] = model.Job{ID: 60, Kind: model.JobInstall, ServerID: 11, Status: model.JobFailed, Error: "boom password=abc12345", Output: "log", FinishedAt: &now}
	st.jobs[61] = model.Job{ID: 61, Kind: model.JobInstall, ServerID: 12, Status: model.JobIncomplete, FinishedAt: &now}
	old := now.Add(-100 * 24 * time.Hour)
	st.jobs[62] = model.Job{ID: 62, Kind: model.JobInstall, ServerID: 11, Status: model.JobFailed, FinishedAt: &old}
	return f
}

func TestBundleListRBACAndFilters(t *testing.T) {
	f := bundleFixture()
	type item struct {
		JobID int64 `json:"job_id"`
	}
	var all itemsResp[item]
	// The fake store ignores the time filter, so job 62 (past retention) is
	// listed here; the status filter drops the running jobs 50 and 51.
	if code := f.do(t, &admin, "GET", "/api/v1/error-bundles", nil, &all); code != 200 || len(all.Items) != 3 {
		t.Fatalf("admin: %d %+v", code, all.Items)
	}
	var mine itemsResp[item]
	f.do(t, &webOp, "GET", "/api/v1/error-bundles", nil, &mine)
	for _, it := range mine.Items {
		if it.JobID == 61 {
			t.Fatal("group operator sees another group's bundle")
		}
	}
	if code := f.do(t, &viewer, "GET", "/api/v1/error-bundles", nil, nil); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
	if code := f.do(t, &webOp, "GET", "/api/v1/error-bundles/61", nil, nil); code != 404 {
		t.Fatalf("other group's bundle: %d", code)
	}
}

func TestBundleDownload(t *testing.T) {
	f := bundleFixture()
	req := httptest.NewRequest("GET", "/api/v1/error-bundles/60", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), admin))
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	text := ""
	for _, zf := range zr.File {
		r, _ := zf.Open()
		b, _ := io.ReadAll(r)
		text += string(b)
	}
	if strings.Contains(text, "abc12345") || !strings.Contains(text, "web1") {
		t.Fatalf("bundle content:\n%s", text)
	}
	if code := f.do(t, &admin, "GET", "/api/v1/error-bundles/50", nil, nil); code != 409 {
		t.Fatalf("running job: %d", code)
	}
	if code := f.do(t, &admin, "GET", "/api/v1/error-bundles/62", nil, nil); code != 410 {
		t.Fatalf("expired: %d", code)
	}
	if len(f.st.audits) == 0 || f.st.audits[len(f.st.audits)-1].Action != "job.bundle_download" {
		t.Fatalf("audits %+v", f.st.audits)
	}
}

func TestAPITokenLifecycle(t *testing.T) {
	f := newFixture()
	owner := webOp
	owner.UserID = 5
	var created model.APIToken
	if code := f.do(t, &owner, "POST", "/api/v1/api-tokens", map[string]any{"name": "lab"}, &created); code != 201 {
		t.Fatalf("create %d", code)
	}
	if !strings.HasPrefix(created.Token, "pwt_") || len(created.Scopes) != 1 || created.LastChars == "" {
		t.Fatalf("token %+v", created)
	}
	if code := f.do(t, &owner, "POST", "/api/v1/api-tokens", map[string]any{"name": "x", "scopes": []string{"admin"}}, nil); code != http.StatusBadRequest {
		t.Fatalf("bad scope %d", code)
	}
	var list itemsResp[model.APIToken]
	f.do(t, &owner, "GET", "/api/v1/api-tokens", nil, &list)
	if len(list.Items) != 1 || list.Items[0].Token != "" {
		t.Fatalf("list %+v", list.Items)
	}
	other := webOp
	other.UserID = 6
	if code := f.do(t, &other, "DELETE", "/api/v1/api-tokens/"+strconv.Itoa(int(created.ID)), nil, nil); code != 404 {
		t.Fatalf("delete other's: %d", code)
	}
	if code := f.do(t, &owner, "DELETE", "/api/v1/api-tokens/"+strconv.Itoa(int(created.ID)), nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
}
