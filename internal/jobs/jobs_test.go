package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
	"github.com/wilminator/patchwright/internal/transport/ssh"
)

type harness struct {
	st     *memStore
	r      *Runner
	fakeT  *fake.Transport
	dialed []model.Secret
	mu     sync.Mutex
}

func newHarness(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	h := &harness{st: newMemStore(), fakeT: fake.New(transport.SSH)}
	h.fakeT.On("dpkg-query", fake.Response{Stdout: "bash 5.2\n"}).
		On("apt-get install", fake.Response{Stdout: "Setting up curl\n"})
	cred := int64(7)
	h.st.servers[1] = model.Server{ID: 1, Name: "web1", CredentialID: &cred}
	h.st.creds[7] = model.Credential{ID: 7, Name: "root", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthPassword, Username: "root"}
	c, wk := sealSecret(model.Secret{Password: "hunter2"})
	h.st.secrets[7] = [2][]byte{c, wk}

	cfg := Config{
		Store: h.st, Sealer: xorSealer{}, Detect: ubuntuDetect,
		OutputFlush: 10 * time.Millisecond, DisableDiagnostics: true,
		Dial: func(_ context.Context, _ model.Server, _ *model.Credential, s model.Secret, onKey func(string, string) error) (transport.Transport, error) {
			h.mu.Lock()
			h.dialed = append(h.dialed, s)
			h.mu.Unlock()
			if err := onKey("SHA256:abc", "192.0.2.10"); err != nil {
				return nil, err
			}
			return h.fakeT, nil
		},
	}
	if mod != nil {
		mod(&cfg)
	}
	h.r = newRunner(cfg)
	return h
}

func (h *harness) run(t *testing.T, ctx context.Context, kind model.JobKind, params any) model.Job {
	t.Helper()
	p, _ := json.Marshal(params)
	j, _ := h.st.CreateJob(ctx, model.Job{Kind: kind, ServerID: 1, Status: model.JobQueued, Params: p, RequestedBy: "alice"})
	if err := h.r.execute(ctx, j.ID); err != nil {
		t.Fatalf("execute: %v", err)
	}
	return h.st.job(j.ID)
}

func TestScanSuccess(t *testing.T) {
	h := newHarness(t, nil)
	j := h.run(t, context.Background(), model.JobScan, nil)
	if j.Status != model.JobSucceeded {
		t.Fatalf("status %s err %q", j.Status, j.Error)
	}
	sc := h.st.scans[1]
	if sc.Driver != "apt" || len(sc.Packages) != 2 || len(sc.Updates) != 1 || !sc.RebootRequired {
		t.Fatalf("scan result %+v", sc)
	}
	var sum ScanSummary
	if err := json.Unmarshal(j.Result, &sum); err != nil || sum.SecurityUpdates != 1 {
		t.Fatalf("result %s %v", j.Result, err)
	}
	if !contains(j.Output, "driver apt") {
		t.Fatalf("output %q", j.Output)
	}
	// Credential was decrypted inside the job and its use audited.
	if len(h.dialed) != 1 || h.dialed[0].Password != "hunter2" {
		t.Fatalf("dial secret %+v", h.dialed)
	}
	// ...and the TOFU pin is audited as a system action, with the IP.
	if len(h.st.audits) != 2 || h.st.audits[0].Action != "credential.use" || h.st.audits[0].Actor != "alice" ||
		h.st.audits[1].Action != "server.host_key_pin" || h.st.audits[1].Actor != "system" ||
		!contains(string(h.st.audits[1].Details), "192.0.2.10") {
		t.Fatalf("audits %+v", h.st.audits)
	}
	// TOFU pin stored with the IP that presented it.
	if h.st.pinned[1] != "SHA256:abc" || h.st.pinnedIP[1] != "192.0.2.10" {
		t.Fatalf("pinned %q from %q", h.st.pinned[1], h.st.pinnedIP[1])
	}
}

// A changed host key fails the job, is recorded on the server (so an
// admin can accept exactly that key) and is audited once, with both IPs.
func TestHostKeyMismatchRecordedAndAuditedOnce(t *testing.T) {
	h := newHarness(t, func(c *Config) {
		c.Dial = func(context.Context, model.Server, *model.Credential, model.Secret, func(string, string) error) (transport.Transport, error) {
			return nil, fmt.Errorf("connect web1: %w", errors.Join(fmt.Errorf("ssh: %w",
				&ssh.HostKeyMismatchError{Pinned: "SHA256:old", Presented: "SHA256:new", RemoteIP: "192.0.2.99"})))
		}
	})
	srv := h.st.servers[1]
	srv.HostKeyFingerprint, srv.HostKeyIP = "SHA256:old", "192.0.2.10"
	h.st.servers[1] = srv

	for i := 0; i < 2; i++ {
		j := h.run(t, context.Background(), model.JobScan, nil)
		if j.Status != model.JobFailed || !contains(j.Error, "host key fingerprint mismatch") {
			t.Fatalf("job %+v", j)
		}
		if !contains(j.Output, "192.0.2.10") || !contains(j.Output, "192.0.2.99") {
			t.Fatalf("job log should name both IPs: %q", j.Output)
		}
	}
	if h.st.pinned[1] != "" {
		t.Fatalf("a mismatch must never re-pin, got %q", h.st.pinned[1])
	}
	if h.st.mismatch[1] != [2]string{"SHA256:new", "192.0.2.99"} {
		t.Fatalf("recorded mismatch %v", h.st.mismatch[1])
	}
	var mm []model.AuditEntry
	for _, a := range h.st.audits {
		if a.Action == "server.host_key_mismatch" {
			mm = append(mm, a)
		}
	}
	if len(mm) != 1 || mm[0].Actor != "system" || mm[0].Target != "server:1" {
		t.Fatalf("mismatch audits %+v", mm)
	}
	var d map[string]any
	_ = json.Unmarshal(mm[0].Details, &d)
	if d["pinned_ip"] != "192.0.2.10" || d["presented_ip"] != "192.0.2.99" || d["ip_changed"] != true ||
		d["pinned"] != "SHA256:old" || d["presented"] != "SHA256:new" {
		t.Fatalf("mismatch audit details %v", d)
	}
}

func TestScanConnectErrorSavesScanError(t *testing.T) {
	h := newHarness(t, func(c *Config) {
		c.Dial = func(context.Context, model.Server, *model.Credential, model.Secret, func(string, string) error) (transport.Transport, error) {
			return nil, errors.New("connection refused")
		}
	})
	j := h.run(t, context.Background(), model.JobScan, nil)
	if j.Status != model.JobFailed || !contains(j.Error, "connection refused") {
		t.Fatalf("job %+v", j)
	}
	if !contains(h.st.scanErrs[1], "connection refused") {
		t.Fatalf("scan error %q", h.st.scanErrs[1])
	}
}

var errAgent = errors.New("use agent")

func TestAgentFallback(t *testing.T) {
	agentT := fake.New(transport.Agent).On("dpkg-query", fake.Response{})
	h := newHarness(t, func(c *Config) {
		c.Dial = func(context.Context, model.Server, *model.Credential, model.Secret, func(string, string) error) (transport.Transport, error) {
			return nil, errors.Join(errors.New("ssh: no route"), errAgent)
		}
		c.IsAgentErr = func(err error) bool { return errors.Is(err, errAgent) }
		c.AgentTransport = func(int64) (transport.Transport, error) { return agentT, nil }
	})
	j := h.run(t, context.Background(), model.JobScan, nil)
	if j.Status != model.JobSucceeded || len(agentT.Commands) == 0 {
		t.Fatalf("job %+v, agent cmds %d", j, len(agentT.Commands))
	}
}

func TestInstallStreamsAndRescans(t *testing.T) {
	h := newHarness(t, nil)
	j := h.run(t, context.Background(), model.JobInstall, model.InstallParams{SecurityOnly: true})
	if j.Status != model.JobSucceeded {
		t.Fatalf("status %s err %q", j.Status, j.Error)
	}
	if got := testDriver.installed[len(testDriver.installed)-1]; !got.SecurityOnly {
		t.Fatalf("params not passed: %+v", got)
	}
	if !contains(j.Output, "$ apt-get install -y curl") || !contains(j.Output, "Setting up curl") {
		t.Fatalf("output not streamed: %q", j.Output)
	}
	var res InstallJobResult
	if err := json.Unmarshal(j.Result, &res); err != nil || res.After == nil || len(res.Install.Installed) != 1 {
		t.Fatalf("result %s", j.Result)
	}
	if _, ok := h.st.scans[1]; !ok {
		t.Fatal("no re-scan saved")
	}
}

func TestInstallFailureStillRescans(t *testing.T) {
	h := newHarness(t, nil)
	testDriver.installErr, testDriver.installRes = errors.New("dpkg lock"), &osdriver.InstallResult{}
	defer func() { testDriver.installErr, testDriver.installRes = nil, nil }()
	j := h.run(t, context.Background(), model.JobInstall, model.InstallParams{})
	if j.Status != model.JobFailed || !contains(j.Error, "dpkg lock") {
		t.Fatalf("job %+v", j)
	}
	if _, ok := h.st.scans[1]; !ok {
		t.Fatal("no re-scan after failed install")
	}
}

func TestInstallIncomplete(t *testing.T) {
	a, b := model.Update{Name: "a", Title: "Update A"}, model.Update{Name: "b", Title: "Update B"}
	missing := model.Update{Name: "KB9", Title: osdriver.NotOffered}
	boom := errors.New("dpkg broke")
	up := func(u ...model.Update) []model.Update { return u }
	for _, c := range []struct {
		name   string
		res    osdriver.InstallResult
		err    error
		status model.JobStatus
		msg    string
	}{
		{"all in", osdriver.InstallResult{Installed: up(a, b)}, nil, model.JobSucceeded, ""},
		{"some in", osdriver.InstallResult{Installed: up(a), Failed: up(b)}, nil, model.JobIncomplete, "1 updates installed, 1 did not install: Update B"},
		{"none in", osdriver.InstallResult{Failed: up(a, b)}, nil, model.JobFailed, "0 updates installed, 2 did not install"},
		{"not needed here", osdriver.InstallResult{Installed: up(a), Failed: up(missing)}, nil, model.JobSucceeded, ""},
		{"nothing to do", osdriver.InstallResult{}, nil, model.JobSucceeded, ""},
		{"broke off half way", osdriver.InstallResult{Installed: up(a), Failed: up(b)}, boom, model.JobIncomplete, "the installer stopped: dpkg broke"},
		{"broke off at once", osdriver.InstallResult{Failed: up(a, b)}, boom, model.JobFailed, "dpkg broke"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, nil)
			testDriver.installErr, testDriver.installRes = c.err, &c.res
			defer func() { testDriver.installErr, testDriver.installRes = nil, nil }()
			j := h.run(t, context.Background(), model.JobInstall, model.InstallParams{})
			if j.Status != c.status || !contains(j.Error, c.msg) || (c.msg == "" && j.Error != "") {
				t.Fatalf("status %s error %q, want %s %q", j.Status, j.Error, c.status, c.msg)
			}
			var res InstallJobResult
			if err := json.Unmarshal(j.Result, &res); err != nil || len(res.Install.Installed) != len(c.res.Installed) || (res.Error != "") != (c.err != nil) {
				t.Fatalf("result %s", j.Result)
			}
		})
	}
}

// The fake driver always needs a reboot and always lists one update, so a
// catch-up install reboots every round and gives up after the last one.
func TestInstallUntilCaughtUp(t *testing.T) {
	dials := 0
	h := newHarness(t, nil)
	h.r.cfg.RebootInitialWait = time.Millisecond
	h.r.cfg.RebootPollMin = time.Millisecond
	h.r.cfg.RebootPollMax = 2 * time.Millisecond
	h.r.cfg.Dial = func(context.Context, model.Server, *model.Credential, model.Secret, func(string, string) error) (transport.Transport, error) {
		dials++
		// Each connection reports a shorter uptime, so every reboot shows a newer boot.
		return fake.New(transport.SSH).On("dpkg-query", fake.Response{}).On("apt-get install", fake.Response{}).On("shutdown", fake.Response{}).
			On("/proc/uptime", fake.Response{Stdout: fmt.Sprintf("%d 1\n", 1000000-dials*10000)}), nil
	}
	before := testDriver.rebootCalls
	j := h.run(t, context.Background(), model.JobInstall, model.InstallParams{UntilCaughtUp: true})
	if j.Status != model.JobIncomplete || !contains(j.Error, "still pending after 5 round(s)") {
		t.Fatalf("status %s error %q output %q", j.Status, j.Error, j.Output)
	}
	if got := testDriver.rebootCalls - before; got != model.MaxCatchUpRounds {
		t.Fatalf("reboots %d", got)
	}

	// Without rebooting it stops as soon as a reboot is needed.
	before = testDriver.rebootCalls
	j = h.run(t, context.Background(), model.JobInstall, model.InstallParams{UntilCaughtUp: true, NoReboot: true})
	var res InstallJobResult
	if err := json.Unmarshal(j.Result, &res); err != nil || j.Status != model.JobIncomplete || res.Rounds != 1 || res.Remaining != 1 {
		t.Fatalf("status %s result %s", j.Status, j.Result)
	}
	if testDriver.rebootCalls != before {
		t.Fatal("rebooted with no_reboot")
	}
}

func TestReboot(t *testing.T) {
	// Before: up 1000s. First reconnect: unreachable. Second: still the old
	// boot (shutdown not yet happened). Third: fresh boot, up 3s.
	calls := 0
	h := newHarness(t, nil)
	h.r.cfg.RebootInitialWait = time.Millisecond
	h.r.cfg.RebootPollMin = time.Millisecond
	h.r.cfg.RebootPollMax = 2 * time.Millisecond
	h.r.cfg.Dial = func(context.Context, model.Server, *model.Credential, model.Secret, func(string, string) error) (transport.Transport, error) {
		calls++
		ft := fake.New(transport.SSH).On("dpkg-query", fake.Response{}).On("shutdown", fake.Response{})
		switch calls {
		case 1, 3:
			ft.On("/proc/uptime", fake.Response{Stdout: "1000.5 2000.1\n"})
		case 2:
			return nil, errors.New("connection refused")
		default:
			ft.On("/proc/uptime", fake.Response{Stdout: "3.01 4.00\n"})
		}
		return ft, nil
	}
	j := h.run(t, context.Background(), model.JobReboot, nil)
	if j.Status != model.JobSucceeded {
		t.Fatalf("status %s err %q output %q", j.Status, j.Error, j.Output)
	}
	if calls != 4 {
		t.Fatalf("dial calls %d", calls)
	}
	var res RebootJobResult
	if err := json.Unmarshal(j.Result, &res); err != nil || !res.BootAfter.After(res.BootBefore) || res.After == nil {
		t.Fatalf("result %s", j.Result)
	}
	if !contains(j.Output, "not reachable yet") || !contains(j.Output, "still up from previous boot") {
		t.Fatalf("output %q", j.Output)
	}
}

// A server that drops the connection during the re-scan (Windows still
// finishing its updates) is scanned again on a new connection. A scan that
// keeps failing ends the job with the scan's error.
func TestRebootRetriesScan(t *testing.T) {
	for _, c := range []struct {
		name      string
		failScans int
		status    model.JobStatus
	}{
		{"drops twice", 2, model.JobSucceeded},
		{"keeps failing", 100, model.JobFailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.r.cfg.RebootInitialWait = time.Millisecond
			h.r.cfg.RebootPollMin = time.Millisecond
			h.r.cfg.RebootPollMax = 2 * time.Millisecond
			calls, detects := 0, 0
			h.r.cfg.Dial = func(context.Context, model.Server, *model.Credential, model.Secret, func(string, string) error) (transport.Transport, error) {
				calls++
				up := "3.01 4.00\n"
				if calls == 1 {
					up = "1000.5 2000.1\n"
				}
				return fake.New(transport.SSH).On("dpkg-query", fake.Response{}).On("shutdown", fake.Response{}).On("/proc/uptime", fake.Response{Stdout: up}), nil
			}
			detect := h.r.cfg.Detect
			h.r.cfg.Detect = func(ctx context.Context, tr transport.Transport) (osdriver.OSInfo, error) {
				detects++ // the first one is before the reboot
				if detects > 1 && detects <= 1+c.failScans {
					return osdriver.OSInfo{}, errors.New("EOF")
				}
				return detect(ctx, tr)
			}
			j := h.run(t, context.Background(), model.JobReboot, nil)
			if j.Status != c.status || !contains(j.Output, "re-scan 1 of 5 failed, trying again") {
				t.Fatalf("status %s err %q output %q", j.Status, j.Error, j.Output)
			}
			if c.status == model.JobFailed && (!contains(j.Error, "re-scan after reboot") || detects != 1+rebootScanTries) {
				t.Fatalf("error %q after %d detects", j.Error, detects)
			}
		})
	}
}

func TestRebootTimeout(t *testing.T) {
	h := newHarness(t, nil)
	h.r.cfg.RebootTimeout = 20 * time.Millisecond
	h.r.cfg.RebootTimeoutWindows = 20 * time.Millisecond
	h.r.cfg.RebootInitialWait = time.Millisecond
	h.r.cfg.RebootPollMin = time.Millisecond
	h.fakeT.On("/proc/uptime", fake.Response{Stdout: "1000 1\n"}).On("shutdown", fake.Response{})
	j := h.run(t, context.Background(), model.JobReboot, nil)
	if j.Status != model.JobFailed || !contains(j.Error, "did not come back") {
		t.Fatalf("job %+v", j)
	}
}

func TestParseBootTimes(t *testing.T) {
	if d, err := parseUptime("350735.47 234388.90\n"); err != nil || d.Seconds() < 350735 {
		t.Fatalf("%v %v", d, err)
	}
	if _, err := parseUptime(""); err == nil {
		t.Fatal("want error")
	}
	tm, err := parseWindowsBoot("2026-12-10T08:15:30.5000000Z\r\n")
	if err != nil || tm.Hour() != 8 {
		t.Fatalf("%v %v", tm, err)
	}
}

func TestCancelRecordsCancelled(t *testing.T) {
	h := newHarness(t, nil)
	started := make(chan struct{})
	h.r.Register("slow", func(ctx context.Context, _ model.Job, env *Env) (any, error) {
		env.Logf("working")
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-started; cancel() }()
	j := h.run(t, ctx, "slow", nil)
	if j.Status != model.JobCancelled || !contains(j.Output, "working") {
		t.Fatalf("job %+v", j)
	}
}

func TestUnknownKindAndPanic(t *testing.T) {
	h := newHarness(t, nil)
	if j := h.run(t, context.Background(), "nope", nil); j.Status != model.JobFailed {
		t.Fatalf("unknown kind: %+v", j)
	}
	h.r.Register("boom", func(context.Context, model.Job, *Env) (any, error) { panic("kaboom") })
	if j := h.run(t, context.Background(), "boom", nil); j.Status != model.JobFailed || !contains(j.Error, "kaboom") {
		t.Fatalf("panic: %+v", j)
	}
}

func TestSkipsNonQueued(t *testing.T) {
	h := newHarness(t, nil)
	j, _ := h.st.CreateJob(context.Background(), model.Job{Kind: model.JobScan, ServerID: 1, Status: model.JobCancelled})
	if err := h.r.execute(context.Background(), j.ID); err != nil {
		t.Fatal(err)
	}
	if len(h.dialed) != 0 {
		t.Fatal("cancelled job ran")
	}
}

func TestInstallRecordsPhases(t *testing.T) {
	h := newHarness(t, nil)
	j := h.run(t, context.Background(), model.JobInstall, model.InstallParams{})
	if j.Status != model.JobSucceeded {
		t.Fatalf("status %s err %q", j.Status, j.Error)
	}
	got, err := h.st.GetJobProgress(context.Background(), j.ID)
	if err != nil || got == nil || got.Phase != model.PhaseVerifying || got.PhaseSince.IsZero() {
		t.Fatalf("progress = %+v, %v", got, err)
	}
}

func TestProgressSinkThrottlesPercentButNotSteps(t *testing.T) {
	st := newMemStore()
	st.jobs[1] = &model.Job{ID: 1}
	clock := time.Unix(1000, 0)
	p := &progressSink{st: st, id: 1, log: slog.Default(), now: func() time.Time { return clock }}
	ctx := context.Background()

	p.report(model.PhaseDownloading, 1, 3, "a", 10)
	since := st.jobs[1].Progress.PhaseSince
	clock = clock.Add(200 * time.Millisecond)
	p.report(model.PhaseDownloading, 1, 3, "a", 20) // same step, too soon: held back
	if got := *st.jobs[1].Progress.Percent; got != 10 {
		t.Fatalf("percent written too early: %d", got)
	}
	p.report(model.PhaseDownloading, 2, 3, "b", 5) // new update: written at once
	if pr := st.jobs[1].Progress; pr.Current != 2 || *pr.Percent != 5 || !pr.PhaseSince.Equal(since) {
		t.Fatalf("step change: %+v", pr)
	}
	clock = clock.Add(time.Minute)
	p.report(model.PhaseInstalling, 0, 0, "", -1) // phase change: PhaseSince moves
	if pr, _ := st.GetJobProgress(ctx, 1); pr.Phase != model.PhaseInstalling || !pr.PhaseSince.After(since) {
		t.Fatalf("phase change: %+v", pr)
	}
	p.report(model.PhaseInstalling, 1, 3, "b", 50)
	clock = clock.Add(10 * time.Millisecond)
	p.report(model.PhaseInstalling, 1, 3, "b", 60)
	p.flush()
	if pr, _ := st.GetJobProgress(ctx, 1); *pr.Percent != 60 {
		t.Fatalf("flush did not write the last percent: %+v", pr)
	}
}
