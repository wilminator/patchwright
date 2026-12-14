package jobs

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/bundle"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func TestDiagnoseCapturesEvents(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.DisableDiagnostics = false })
	h.fakeT.On("journalctl", fake.Response{Stdout: "Dec 14 sshd: error: something\n"})
	j, _ := h.st.CreateJob(context.Background(), model.Job{Kind: model.JobInstall, ServerID: 1, Status: model.JobFailed})
	if err := h.r.Diagnose(context.Background(), j.ID); err != nil {
		t.Fatal(err)
	}
	var d bundle.Diagnostics
	if err := json.Unmarshal(h.st.diag[j.ID], &d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Events, "sshd: error") || d.Transport != "ssh" || d.OSID == "" {
		t.Fatalf("diagnostics %+v", d)
	}
}

func TestDiagnoseRecordsUnreachableServer(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.DisableDiagnostics = false })
	h.st.servers[2] = model.Server{ID: 2, Name: "gone"}
	h.r.cfg.Dial = nil
	j, _ := h.st.CreateJob(context.Background(), model.Job{Kind: model.JobInstall, ServerID: 2, Status: model.JobFailed})
	if err := h.r.Diagnose(context.Background(), j.ID); err != nil {
		t.Fatal(err)
	}
	var d bundle.Diagnostics
	_ = json.Unmarshal(h.st.diag[j.ID], &d)
	if d.Error == "" || d.Events != "" {
		t.Fatalf("diagnostics %+v", d)
	}
}
