package forensics

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/bundle"
	"github.com/wilminator/patchwright/internal/model"
)

func sample(t *testing.T) []byte {
	t.Helper()
	zb, err := bundle.Build(bundle.Input{
		Job:         model.Job{ID: 9, Kind: model.JobInstall, ServerID: 2, Status: model.JobFailed, Error: "install: 0x80240022", Output: "$ install\nline\nWU_E_ALL_UPDATES_FAILED\n"},
		Server:      model.Server{ID: 2, Name: "ws19", Address: "10.0.0.5", Transports: []string{"winrm"}},
		Diagnostics: &bundle.Diagnostics{Transport: "winrm", OSName: "Windows Server 2019", Events: "### event log System\n2026-12-13 [Error] Service Control Manager (id 7031): The Windows Update service terminated unexpectedly\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return zb
}

func TestReport(t *testing.T) {
	b, err := Open(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	r := b.Report()
	for _, want := range []string{"Job 9 (install) on ws19: failed", "Windows Update error code", "terminated unexpectedly", "Transport at failure: winrm"} {
		if !strings.Contains(r, want) {
			t.Errorf("report lacks %q:\n%s", want, r)
		}
	}
	if _, err := Open([]byte("nope")); err == nil {
		t.Error("garbage accepted")
	}
}

func TestClient(t *testing.T) {
	zb := sample(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pwt_x" {
			http.Error(w, "no", 401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/error-bundles":
			if r.URL.Query().Get("cursor") == "" {
				w.Write([]byte(`{"items":[{"job_id":9,"kind":"install","status":"failed","server_name":"ws19"}],"next_cursor":"c2"}`))
			} else {
				w.Write([]byte(`{"items":[{"job_id":8}],"next_cursor":""}`))
			}
		case "/api/v1/error-bundles/9":
			w.Write(zb)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "pwt_x", "", true)
	if err != nil {
		t.Fatal(err)
	}
	items, err := c.List(context.Background(), time.Time{}, 0)
	if err != nil || len(items) != 2 || items[0].JobID != 9 {
		t.Fatalf("%+v %v", items, err)
	}
	var buf bytes.Buffer
	if err := c.Download(context.Background(), 9, false, &buf); err != nil || !bytes.Equal(buf.Bytes(), zb) {
		t.Fatalf("download: %v", err)
	}
	if err := c.Download(context.Background(), 1, false, &buf); err == nil {
		t.Fatal("404 not reported")
	}
	bad, _ := NewClient(srv.URL, "wrong", "", true)
	if _, err := bad.List(context.Background(), time.Time{}, 0); err == nil {
		t.Fatal("401 not reported")
	}
}
