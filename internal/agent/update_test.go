package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/version"
)

// fakeBinary is a shell script that answers `version` like a real agent.
func fakeBinary(ver, goos, goarch string) []byte {
	return []byte(fmt.Sprintf("#!/bin/sh\necho 'patchwright-agent %s %s/%s'\n", ver, goos, goarch))
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func skipUnlessUnix(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the fake agent binary")
	}
}

func allowUnsigned(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, AllowUnsignedFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestStageUpdateRefusesUnsignedAndBadSignatures(t *testing.T) {
	skipUnlessUnix(t)
	bin := fakeBinary("v9.9.9", runtime.GOOS, runtime.GOARCH)
	req := UpdateRequest{Version: "v9.9.9", SHA256: sum(bin), Size: int64(len(bin))}
	cases := []struct {
		name, sig, want string
		allow           bool
	}{
		{"unsigned, not allowed", "", "not signed", false},
		{"garbage signature, not allowed", "{}", "not a valid Sigstore bundle", false},
		// A signature that is present must verify, even on a lab agent.
		{"garbage signature, unsigned allowed", "{}", "not a valid Sigstore bundle", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if c.allow {
				allowUnsigned(t, dir)
			}
			r := req
			r.Signature = c.sig
			_, err := StageUpdate(dir, r, bytes.NewReader(bin))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if _, err := os.Stat(filepath.Join(dir, "update")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused update left files behind (%v)", err)
			}
		})
	}
}

func TestStageUpdateAccepts(t *testing.T) {
	skipUnlessUnix(t)
	dir := t.TempDir()
	allowUnsigned(t, dir)
	bin := fakeBinary("v9.9.9", runtime.GOOS, runtime.GOARCH)
	staged, err := StageUpdate(dir, UpdateRequest{Version: "v9.9.9", SHA256: sum(bin), Size: int64(len(bin))}, bytes.NewReader(bin))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(staged) != filepath.Join(dir, "update") {
		t.Fatalf("staged in %s", staged)
	}
	if _, err := os.Stat(filepath.Join(dir, "update", pendingFile)); err != nil {
		t.Fatalf("no pending.json: %v", err)
	}
}

func TestStageUpdateRefuses(t *testing.T) {
	skipUnlessUnix(t)
	good := fakeBinary("v9.9.9", runtime.GOOS, runtime.GOARCH)
	cases := []struct {
		name    string
		req     UpdateRequest
		body    []byte
		wantErr string
	}{
		{"hash mismatch", UpdateRequest{Version: "v9.9.9", SHA256: sum([]byte("other")), Size: int64(len(good))}, good, "SHA-256 mismatch"},
		{"short body", UpdateRequest{Version: "v9.9.9", SHA256: sum(good), Size: int64(len(good)) + 10}, good, "cut short"},
		{"wrong version", UpdateRequest{Version: "v1.0.0", SHA256: sum(good), Size: int64(len(good))}, good, "not the v1.0.0"},
		{"wrong arch", UpdateRequest{Version: "v9.9.9", SHA256: sum(fakeBinary("v9.9.9", runtime.GOOS, "weird")), Size: int64(len(fakeBinary("v9.9.9", runtime.GOOS, "weird")))}, fakeBinary("v9.9.9", runtime.GOOS, "weird"), "built for"},
		{"not executable", UpdateRequest{Version: "v9.9.9", SHA256: sum([]byte("garbage")), Size: 7}, []byte("garbage"), "does not run"},
		{"no hash", UpdateRequest{Version: "v9.9.9", Size: int64(len(good))}, good, "SHA-256"},
		{"too big", UpdateRequest{Version: "v9.9.9", SHA256: sum(good), Size: agentproto.MaxUpdateSize + 1}, good, "out of range"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			allowUnsigned(t, dir)
			_, err := StageUpdate(dir, c.req, bytes.NewReader(c.body))
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, c.wantErr)
			}
			if _, err := os.Stat(filepath.Join(dir, "update")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused update left files behind (%v)", err)
			}
		})
	}
}

func TestCheckVersionLine(t *testing.T) {
	if err := checkVersionLine("patchwright-agent v1 linux/amd64\n", "v1", "linux", "amd64"); err != nil {
		t.Fatal(err)
	}
	if err := checkVersionLine("hello", "v1", "linux", "amd64"); err == nil {
		t.Fatal("garbage accepted")
	}
}

// fakeHost records the calls ApplyUpdate makes, and can fail them.
type fakeHost struct {
	calls     []string
	failStop  bool
	failSwap  bool
	failStart []bool // per StartService call, true = fail
	startN    int
	onStart   func(n int) // runs inside StartService (simulates the new agent)
}

func (f *fakeHost) StopService() error {
	f.calls = append(f.calls, "stop")
	if f.failStop {
		return errors.New("stop denied")
	}
	return nil
}

func (f *fakeHost) StartService() error {
	f.calls = append(f.calls, "start")
	n := f.startN
	f.startN++
	if f.onStart != nil {
		f.onStart(n)
	}
	if n < len(f.failStart) && f.failStart[n] {
		return errors.New("start failed")
	}
	return nil
}

func (f *fakeHost) Swap(staged, installed, backup string) error {
	f.calls = append(f.calls, "swap")
	if f.failSwap {
		return errors.New("disk full")
	}
	return swapFiles(staged, installed, backup)
}

func (f *fakeHost) Restore(backup, installed string) error {
	f.calls = append(f.calls, "restore")
	return restoreFiles(backup, installed)
}

// applyFixture lays out a config dir with a staged update and an installed
// "old" binary, and returns options for ApplyUpdate with a fake clock.
func applyFixture(t *testing.T) (ApplyOptions, string) {
	t.Helper()
	cfg := t.TempDir()
	bindir := t.TempDir()
	installed := filepath.Join(bindir, "agent")
	if err := os.WriteFile(installed, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(updateDir(cfg), 0o755); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(updateDir(cfg), stagedName())
	if err := os.WriteFile(staged, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	pend := `{"target":"v2","previous":"v1"}`
	if err := os.WriteFile(filepath.Join(updateDir(cfg), pendingFile), []byte(pend), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_000_000, 0)
	return ApplyOptions{
		ConfigDir: cfg, Staged: staged, Installed: installed,
		ConfirmTimeout: 10 * time.Second, Poll: time.Second,
		Now:   func() time.Time { return now },
		Sleep: func(d time.Duration) { now = now.Add(d) },
	}, installed
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApplyUpdateSucceedsWhenTheNewAgentConfirms(t *testing.T) {
	o, installed := applyFixture(t)
	h := &fakeHost{onStart: func(int) {
		// The new agent connects and writes its confirmation.
		_ = os.WriteFile(filepath.Join(updateDir(o.ConfigDir), confirmedFile), []byte("x"), 0o644)
	}}
	r, err := ApplyUpdate(h, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != agentproto.UpdateApplied || r.Target != "v2" {
		t.Fatalf("report = %+v", r)
	}
	if read(t, installed) != "NEW" || read(t, installed+".old") != "OLD" {
		t.Fatal("binary not swapped (or the old one not kept)")
	}
	if got := strings.Join(h.calls, ","); got != "stop,swap,start" {
		t.Fatalf("calls = %s", got)
	}
	if rep := ReadUpdateReport(o.ConfigDir); rep == nil || rep.Status != agentproto.UpdateApplied {
		t.Fatalf("stored report = %+v", rep)
	}
}

func TestApplyUpdateRollsBackWhenTheNewAgentNeverReconnects(t *testing.T) {
	o, installed := applyFixture(t)
	h := &fakeHost{}
	r, err := ApplyUpdate(h, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != agentproto.UpdateRolledBack || !strings.Contains(r.Message, "did not reconnect") {
		t.Fatalf("report = %+v", r)
	}
	if read(t, installed) != "OLD" {
		t.Fatal("old binary not restored")
	}
	if got := strings.Join(h.calls, ","); got != "stop,swap,start,stop,restore,start" {
		t.Fatalf("calls = %s", got)
	}
	if rep := ReadUpdateReport(o.ConfigDir); rep == nil || rep.Status != agentproto.UpdateRolledBack {
		t.Fatalf("stored report = %+v", rep)
	}
}

// The restored agent reads result.json when it connects, which can be at
// once: the outcome has to be there before the service starts.
func TestApplyUpdateRecordsTheOutcomeBeforeStartingTheOldAgent(t *testing.T) {
	for name, c := range map[string]struct {
		host      fakeHost
		lastStart int // which StartService call brings the old agent back
		status    string
	}{
		"rolled back":   {fakeHost{}, 1, agentproto.UpdateRolledBack},
		"swap failed":   {fakeHost{failSwap: true}, 0, agentproto.UpdateFailed},
		"would not run": {fakeHost{failStart: []bool{true}}, 1, agentproto.UpdateRolledBack},
	} {
		t.Run(name, func(t *testing.T) {
			o, _ := applyFixture(t)
			h := c.host
			var seen *agentproto.UpdateReport
			h.onStart = func(n int) {
				if n == c.lastStart {
					seen = ReadUpdateReport(o.ConfigDir)
				}
			}
			if _, err := ApplyUpdate(&h, o); err != nil {
				t.Fatal(err)
			}
			if seen == nil || seen.Status != c.status || seen.Target != "v2" {
				t.Fatalf("report when the old agent started = %+v, want %s", seen, c.status)
			}
		})
	}
}

func TestApplyUpdateRollsBackWhenTheServiceWillNotStart(t *testing.T) {
	o, installed := applyFixture(t)
	h := &fakeHost{failStart: []bool{true, false}}
	r, err := ApplyUpdate(h, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != agentproto.UpdateRolledBack || !strings.Contains(r.Message, "did not start") {
		t.Fatalf("report = %+v", r)
	}
	if read(t, installed) != "OLD" {
		t.Fatal("old binary not restored")
	}
}

func TestApplyUpdateStopFailureChangesNothing(t *testing.T) {
	o, installed := applyFixture(t)
	h := &fakeHost{failStop: true}
	r, err := ApplyUpdate(h, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != agentproto.UpdateFailed || read(t, installed) != "OLD" {
		t.Fatalf("report = %+v", r)
	}
}

func TestApplyUpdateSwapFailureRestartsTheOldAgent(t *testing.T) {
	o, installed := applyFixture(t)
	h := &fakeHost{failSwap: true}
	r, err := ApplyUpdate(h, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != agentproto.UpdateFailed || read(t, installed) != "OLD" {
		t.Fatalf("report = %+v", r)
	}
	if got := strings.Join(h.calls, ","); got != "stop,swap,start" {
		t.Fatalf("calls = %s", got)
	}
}

func TestApplyUpdateReportsAFailedRollback(t *testing.T) {
	o, _ := applyFixture(t)
	// Remove the backup behind the updater's back so Restore fails.
	h := &fakeHost{onStart: func(n int) {
		if n == 0 {
			_ = os.Remove(o.Installed + ".old")
		}
	}}
	_, err := ApplyUpdate(h, o)
	if err == nil || !strings.Contains(err.Error(), "restore it by hand") {
		t.Fatalf("err = %v", err)
	}
}

func TestSwapFilesRestoresOnCopyFailure(t *testing.T) {
	dir := t.TempDir()
	installed := filepath.Join(dir, "agent")
	_ = os.WriteFile(installed, []byte("OLD"), 0o755)
	err := swapFiles(filepath.Join(dir, "missing"), installed, installed+".old")
	if err == nil {
		t.Fatal("expected an error")
	}
	if read(t, installed) != "OLD" {
		t.Fatal("old binary not put back")
	}
}

func TestConfirmUpdateOnlyForTheTargetVersion(t *testing.T) {
	cfg := t.TempDir()
	_ = os.MkdirAll(updateDir(cfg), 0o755)
	conf := filepath.Join(updateDir(cfg), confirmedFile)

	// No pending update: nothing written.
	if err := confirmUpdate(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(conf); err == nil {
		t.Fatal("confirmed without a pending update")
	}
	// Pending for another version (this is the OLD agent after a rollback).
	_ = os.WriteFile(filepath.Join(updateDir(cfg), pendingFile), []byte(`{"target":"v-other"}`), 0o644)
	_ = confirmUpdate(cfg)
	if _, err := os.Stat(conf); err == nil {
		t.Fatal("confirmed for a different version")
	}
	// Pending for this version.
	_ = os.WriteFile(filepath.Join(updateDir(cfg), pendingFile), []byte(`{"target":"`+version.Version+`"}`), 0o644)
	if err := confirmUpdate(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(conf); err != nil {
		t.Fatal("not confirmed for the target version")
	}
}
