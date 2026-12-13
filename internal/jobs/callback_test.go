package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/callback"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

type fakeCallbacks struct {
	enabled   bool
	installed bool
	report    *callback.Report
	forgot    int
}

func (f *fakeCallbacks) IsEnabled(context.Context, int64) bool { return f.enabled }
func (f *fakeCallbacks) Prepare(context.Context, int64, int64, string) (*callback.Handle, error) {
	return &callback.Handle{Install: "CB-INSTALL", Check: "CB-CHECK", Remove: "CB-REMOVE"}, nil
}
func (f *fakeCallbacks) Poll(context.Context, *callback.Handle) (callback.Report, bool, error) {
	if f.report == nil {
		return callback.Report{}, false, nil
	}
	return *f.report, true, nil
}
func (f *fakeCallbacks) Forget(context.Context, *callback.Handle) { f.forgot++ }

// With the callback on, the script is installed before the reboot, the
// report ends the wait at once (the initial wait here is a minute), and
// leftovers are removed and checked afterwards.
func TestRebootWithCallback(t *testing.T) {
	needed := false
	cb := &fakeCallbacks{enabled: true, report: &callback.Report{BootTime: time.Now().Add(time.Hour), RebootNeeded: &needed}}
	h := newHarness(t, nil)
	h.r.cfg.Callbacks = cb
	h.r.cfg.RebootInitialWait = time.Minute
	var all []*fake.Transport
	calls := 0
	h.r.cfg.Dial = func(context.Context, model.Server, *model.Credential, model.Secret, func(string, string) error) (transport.Transport, error) {
		calls++
		up := "3.01 4.00\n"
		if calls == 1 {
			up = "1000.5 2000.1\n"
		}
		ft := fake.New(transport.SSH).On("dpkg-query", fake.Response{}).On("shutdown", fake.Response{}).
			On("/proc/uptime", fake.Response{Stdout: up}).On("CB-INSTALL", fake.Response{}).
			On("CB-CHECK", fake.Response{Stdout: "present\n"}).On("CB-REMOVE", fake.Response{})
		all = append(all, ft)
		return ft, nil
	}
	done := make(chan model.Job, 1)
	go func() { done <- h.run(t, context.Background(), model.JobReboot, nil) }()
	var j model.Job
	select {
	case j = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("reboot did not return early on the callback report")
	}
	if j.Status != model.JobSucceeded {
		t.Fatalf("status %s err %q output %q", j.Status, j.Error, j.Output)
	}
	for _, want := range []string{"callback installed", "callback reports the server is back", "had not removed itself; removed by Patchwright"} {
		if !contains(j.Output, want) {
			t.Fatalf("missing %q in %q", want, j.Output)
		}
	}
	var sudo bool
	for _, c := range all[0].Commands {
		if c.Script == "CB-INSTALL" {
			sudo = c.Sudo
		}
	}
	if !sudo {
		t.Fatal("the install script must run with sudo on Linux")
	}
	if cb.forgot != 1 {
		t.Fatalf("token forgotten %d times", cb.forgot)
	}
}

// A server that cannot take the script (no systemd) still reboots by polling.
func TestRebootCallbackUnsupported(t *testing.T) {
	cb := &fakeCallbacks{enabled: true}
	h := newHarness(t, nil)
	h.r.cfg.Callbacks = cb
	h.r.cfg.RebootInitialWait = time.Millisecond
	h.r.cfg.RebootPollMin = time.Millisecond
	calls := 0
	h.r.cfg.Dial = func(context.Context, model.Server, *model.Credential, model.Secret, func(string, string) error) (transport.Transport, error) {
		calls++
		up := "3.01 4.00\n"
		if calls == 1 {
			up = "1000.5 2000.1\n"
		}
		return fake.New(transport.SSH).On("dpkg-query", fake.Response{}).On("shutdown", fake.Response{}).
			On("/proc/uptime", fake.Response{Stdout: up}).On("CB-INSTALL", fake.Response{ExitCode: 3}), nil
	}
	j := h.run(t, context.Background(), model.JobReboot, nil)
	if j.Status != model.JobSucceeded || !contains(j.Output, "no systemd") {
		t.Fatalf("status %s err %q output %q", j.Status, j.Error, j.Output)
	}
}

// Off by default: nothing is installed.
func TestRebootCallbackOff(t *testing.T) {
	cb := &fakeCallbacks{}
	h := newHarness(t, nil)
	h.r.cfg.Callbacks = cb
	h.r.cfg.RebootInitialWait = time.Millisecond
	h.r.cfg.RebootPollMin = time.Millisecond
	calls := 0
	h.r.cfg.Dial = func(context.Context, model.Server, *model.Credential, model.Secret, func(string, string) error) (transport.Transport, error) {
		calls++
		up := "3.01 4.00\n"
		if calls == 1 {
			up = "1000.5 2000.1\n"
		}
		return fake.New(transport.SSH).On("dpkg-query", fake.Response{}).On("shutdown", fake.Response{}).On("/proc/uptime", fake.Response{Stdout: up}), nil
	}
	j := h.run(t, context.Background(), model.JobReboot, nil)
	if j.Status != model.JobSucceeded || contains(j.Output, "callback") {
		t.Fatalf("status %s output %q", j.Status, j.Output)
	}
}
