package osdriver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// winTestTransport wraps the fake transport so install-poll can return a
// different answer each call (the fake always returns the same one).
type winTestTransport struct {
	*fake.Transport
	mu      sync.Mutex
	polls   []string // stdout for successive polls; the last one repeats
	updates []string // stdout for successive updates.ps1 runs, if set
}

func (w *winTestTransport) Run(ctx context.Context, cmd transport.Command) (transport.Result, error) {
	if len(w.updates) > 0 && strings.Contains(cmd.Script, "# pw-script: updates\n") {
		w.Transport.Commands = append(w.Transport.Commands, cmd)
		w.mu.Lock()
		out := w.updates[0]
		if len(w.updates) > 1 {
			w.updates = w.updates[1:]
		}
		w.mu.Unlock()
		return transport.Result{Stdout: []byte(out)}, nil
	}
	if strings.Contains(cmd.Script, "# pw-script: install-poll\n") {
		w.Transport.Commands = append(w.Transport.Commands, cmd)
		w.mu.Lock()
		out := w.polls[0]
		if len(w.polls) > 1 {
			w.polls = w.polls[1:]
		}
		w.mu.Unlock()
		return transport.Result{Stdout: []byte(out)}, nil
	}
	return w.Transport.Run(ctx, cmd)
}

func winMarked(js string) string { return "===PW-BEGIN===\r\n" + js + "\r\n===PW-END===\r\n" }

func winPollOut(t *testing.T, chunk string, offset int64, started, alive, done bool, result string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"chunk": base64.StdEncoding.EncodeToString([]byte(chunk)), "offset": offset,
		"started": started, "alive": alive, "done": done, "result": result,
	})
	if err != nil {
		t.Fatal(err)
	}
	return winMarked(string(b))
}

var winParamRe = regexp.MustCompile(`FromBase64String\('([^']*)'\)`)

// winScriptParams decodes the $PW parameters a built script carries.
func winScriptParams(t *testing.T, script string) map[string]any {
	t.Helper()
	m := winParamRe.FindStringSubmatch(script)
	if m == nil {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func winScriptsNamed(t *testing.T, cmds []transport.Command, name string) []transport.Command {
	t.Helper()
	var out []transport.Command
	for _, c := range cmds {
		if c.Shell != transport.PowerShell {
			t.Errorf("command not PowerShell: %q", c.Shell)
		}
		if strings.HasPrefix(c.Script, "# pw-script: "+name+"\n") {
			out = append(out, c)
		}
	}
	return out
}

func winTestDriver() *windowsDriver {
	d := newWindowsDriver()
	d.pollInterval = time.Millisecond
	d.newRunID = func() string { return "abc123" }
	return d
}

func TestWindowsRegistered(t *testing.T) {
	if d, ok := Get("windows"); !ok || d.Name() != "windows" {
		t.Fatal("windows driver not registered")
	}
}

func TestWindowsScanEndToEnd(t *testing.T) {
	ctx := context.Background()
	ft := fake.New(transport.WinRM).
		On("# pw-script: detect\n", fake.Response{Stdout: string(winFixture(t, "windows-2022-detect.out"))}).
		On("# pw-script: inventory\n", fake.Response{Stdout: string(winFixture(t, "windows-2022-inventory.out"))}).
		On("# pw-script: updates\n", fake.Response{Stdout: string(winFixture(t, "windows-2022-updates.out"))}).
		On("# pw-script: pendingreboot\n", fake.Response{Stdout: string(winFixture(t, "windows-pendingreboot.out"))})
	d := winTestDriver()

	info, err := DetectWindows(ctx, ft)
	if err != nil || info.Version != "10.0.20348" {
		t.Fatalf("detect: %v %+v", err, info)
	}
	pkgs, err := d.Inventory(ctx, ft)
	if err != nil || len(pkgs) != 7 {
		t.Fatalf("inventory: %v %d", err, len(pkgs))
	}
	ups, err := d.AvailableUpdates(ctx, ft)
	if err != nil || len(ups) != 4 {
		t.Fatalf("updates: %v %d", err, len(ups))
	}
	need, reasons, err := d.RebootRequired(ctx, ft)
	if err != nil || !need || len(reasons) != 3 {
		t.Fatalf("reboot: %v %v %q", err, need, reasons)
	}
	for _, c := range ft.Commands {
		if c.Shell != transport.PowerShell {
			t.Errorf("shell = %q", c.Shell)
		}
		if !strings.Contains(c.Script, "function Write-PWResult") {
			t.Error("common.ps1 not included")
		}
	}
}

func TestWindowsScriptErrorIncludesStderr(t *testing.T) {
	ft := fake.New(transport.WinRM).On("# pw-script: updates\n", fake.Response{
		ExitCode: 1, Stderr: "Exception from HRESULT: 0x8024402C"})
	_, err := winTestDriver().AvailableUpdates(context.Background(), ft)
	if err == nil || !strings.Contains(err.Error(), "0x8024402C") {
		t.Fatalf("err = %v", err)
	}
}

func TestWindowsReboot(t *testing.T) {
	for code, wantErr := range map[int]bool{0: false, 1190: false, 5: true} {
		ft := fake.New(transport.WinRM).On("# pw-script: restart\n", fake.Response{
			Stdout: winMarked(fmt.Sprintf(`{"exitCode":%d,"output":"Access is denied."}`, code))})
		err := winTestDriver().Reboot(context.Background(), ft)
		if (err != nil) != wantErr {
			t.Errorf("exit %d: err = %v", code, err)
		}
		if !strings.Contains(ft.Commands[0].Script, "'/r', '/t', '10', '/c', 'Patchwright'") {
			t.Error("unexpected shutdown arguments")
		}
	}
}

func winInstallFake() *fake.Transport {
	return fake.New(transport.WinRM).
		On("# pw-script: install-prepare\n", fake.Response{Stdout: winMarked(`{"dir":"x"}`)}).
		On("# pw-script: install-start\n", fake.Response{Stdout: winMarked(`{"task":"x","started":true}`)}).
		On("# pw-script: install-cleanup\n", fake.Response{Stdout: winMarked(`{"taskDeleted":true,"output":"","removed":true}`)})
}

func TestWindowsInstallEndToEnd(t *testing.T) {
	result := string(winFixture(t, "windows-install-result.json"))
	wt := &winTestTransport{Transport: winInstallFake(), polls: []string{
		winPollOut(t, "", 0, false, false, false, ""),
		winPollOut(t, "2024-03-12 10:00:00 worker started\r\n[1/2] KB50", 44, true, true, false, ""),
		winPollOut(t, "35857: installing\r\n", 63, true, true, false, ""),
		winPollOut(t, "Finished\r\n", 73, true, false, true, result),
		winPollOut(t, "", 73, true, false, true, result),
	}}
	var log bytes.Buffer
	ctx := WithWindowsProgress(context.Background(), &log)
	res, err := winTestDriver().Install(ctx, wt, modelInstallParams([]string{"KB5035857", "KB9999999"}, true))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Installed) != 1 || len(res.Failed) != 2 || !res.RebootRequired {
		t.Errorf("result: %+v", res)
	}

	wantLog := "Started scheduled task Patchwright-Install-abc123\n2024-03-12 10:00:00 worker started\n[1/2] KB5035857: installing\nFinished\n"
	if log.String() != wantLog {
		t.Errorf("log:\n%q\nwant\n%q", log.String(), wantLog)
	}

	dir := `C:\ProgramData\Patchwright\install-abc123`
	worker := wt.Files[dir+`\worker.ps1`]
	if !bytes.Contains(worker, []byte("Find-PWWanted")) || !bytes.Contains(worker, []byte("function Write-PWResult")) {
		t.Error("worker script not uploaded with common.ps1")
	}
	var params map[string]any
	if err := json.Unmarshal(wt.Files[dir+`\params.json`], &params); err != nil {
		t.Fatal(err)
	}
	if params["securityOnly"] != true || len(params["packages"].([]any)) != 2 {
		t.Errorf("params.json = %v", params)
	}

	start := winScriptsNamed(t, wt.Commands, "install-start")
	if len(start) != 1 || winScriptParams(t, start[0].Script)["task"] != "Patchwright-Install-abc123" {
		t.Errorf("install-start: %d", len(start))
	}
	// Each poll asks for the log from where the previous one stopped.
	polls := winScriptsNamed(t, wt.Commands, "install-poll")
	var offsets []float64
	for _, p := range polls {
		offsets = append(offsets, winScriptParams(t, p.Script)["offset"].(float64))
	}
	if want := []float64{0, 0, 44, 63, 73}; !equalFloats(offsets, want) {
		t.Errorf("poll offsets %v, want %v", offsets, want)
	}
	cleanup := winScriptsNamed(t, wt.Commands, "install-cleanup")
	if len(cleanup) != 1 || winScriptParams(t, cleanup[0].Script)["removeDir"] != true {
		t.Errorf("cleanup should run once and remove the directory")
	}
}

func TestWindowsInstallWorkerCrash(t *testing.T) {
	wt := &winTestTransport{Transport: winInstallFake(), polls: []string{
		winPollOut(t, "started\r\n", 9, true, false, false, ""),
	}}
	_, err := winTestDriver().Install(context.Background(), wt, modelInstallParams(nil, false))
	if err == nil || !strings.Contains(err.Error(), "without a result") {
		t.Fatalf("err = %v", err)
	}
	cleanup := winScriptsNamed(t, wt.Commands, "install-cleanup")
	if len(cleanup) != 1 || winScriptParams(t, cleanup[0].Script)["removeDir"] != false {
		t.Error("cleanup must keep the directory (and its log) after a failure")
	}
}

func TestWindowsInstallCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	wt := &winTestTransport{Transport: winInstallFake(), polls: []string{
		winPollOut(t, "", 0, true, true, false, ""),
	}}
	d := winTestDriver()
	d.pollInterval = 20 * time.Millisecond
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	_, err := d.Install(ctx, wt, modelInstallParams(nil, false))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if len(winScriptsNamed(t, wt.Commands, "install-cleanup")) != 1 {
		t.Error("task must be deleted even when cancelled")
	}
}

func TestWindowsInstallTaskNeverStarts(t *testing.T) {
	wt := &winTestTransport{Transport: winInstallFake(), polls: []string{
		winPollOut(t, "", 0, false, false, false, ""),
	}}
	d := winTestDriver()
	d.startTimeout = 10 * time.Millisecond
	_, err := d.Install(context.Background(), wt, modelInstallParams(nil, false))
	if err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("err = %v", err)
	}
}

func equalFloats(a, b []float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func modelInstallParams(pkgs []string, sec bool) model.InstallParams {
	return model.InstallParams{Packages: pkgs, SecurityOnly: sec}
}

func TestWindowsUpdatesSourceParam(t *testing.T) {
	for src, want := range map[model.UpdateSource]string{
		"":                                "",
		model.UpdateSourceInherit:         "",
		model.UpdateSourceDevice:          "",
		model.UpdateSourceMicrosoftUpdate: "microsoft_update",
		model.UpdateSourceWindowsUpdate:   "windows_update",
	} {
		ft := fake.New(transport.WinRM).
			On("# pw-script: updates\n", fake.Response{Stdout: string(winFixture(t, "windows-2022-updates.out"))})
		ctx := WithWindowsUpdateSource(context.Background(), src)
		if _, err := winTestDriver().AvailableUpdates(ctx, ft); err != nil {
			t.Fatal(err)
		}
		if got := winScriptParams(t, ft.Commands[0].Script)["source"]; got != want {
			t.Errorf("%q: source param = %v, want %q", src, got, want)
		}
	}
}

func TestWindowsUpdatesRegistersMicrosoftUpdate(t *testing.T) {
	wt := &winTestTransport{Transport: winInstallFake(),
		updates: []string{winMarked(`{"needsMicrosoftUpdate":true}`), string(winFixture(t, "windows-2022-updates.out"))},
		polls: []string{
			winPollOut(t, "registered\r\n", 12, true, false, true, `{"registered":true,"error":""}`),
			winPollOut(t, "", 12, true, false, true, `{"registered":true,"error":""}`),
		},
	}
	var log bytes.Buffer
	ctx := WithWindowsProgress(WithWindowsUpdateSource(context.Background(), model.UpdateSourceMicrosoftUpdate), &log)
	ups, err := winTestDriver().AvailableUpdates(ctx, wt)
	if err != nil || len(ups) != 4 {
		t.Fatalf("updates: %v %d", err, len(ups))
	}
	if n := len(winScriptsNamed(t, wt.Commands, "updates")); n != 2 {
		t.Errorf("updates ran %d times, want 2 (before and after registering)", n)
	}
	worker := wt.Files[`C:\ProgramData\Patchwright\muregister-abc123\worker.ps1`]
	if !bytes.Contains(worker, []byte("AddService2")) || !bytes.Contains(worker, []byte("function Save-PWResult")) {
		t.Error("registration worker not uploaded with its helpers")
	}
	if !strings.Contains(log.String(), "Patchwright-MURegister-abc123") {
		t.Errorf("log = %q", log.String())
	}
}

func TestWindowsUpdatesRegistrationFails(t *testing.T) {
	wt := &winTestTransport{Transport: winInstallFake(),
		updates: []string{winMarked(`{"needsMicrosoftUpdate":true}`)},
		polls:   []string{winPollOut(t, "", 0, true, false, true, `{"registered":false,"error":"0x8024500C"}`)},
	}
	ctx := WithWindowsUpdateSource(context.Background(), model.UpdateSourceMicrosoftUpdate)
	_, err := winTestDriver().AvailableUpdates(ctx, wt)
	if err == nil || !strings.Contains(err.Error(), "0x8024500C") || !strings.Contains(err.Error(), "windows_update") {
		t.Fatalf("err = %v", err)
	}
}

func TestWindowsInstallPassesSource(t *testing.T) {
	result := string(winFixture(t, "windows-install-result.json"))
	wt := &winTestTransport{Transport: winInstallFake(), polls: []string{winPollOut(t, "", 0, true, false, true, result)}}
	ctx := WithWindowsUpdateSource(context.Background(), model.UpdateSourceWindowsUpdate)
	if _, err := winTestDriver().Install(ctx, wt, modelInstallParams(nil, false)); err != nil {
		t.Fatal(err)
	}
	var params map[string]any
	if err := json.Unmarshal(wt.Files[`C:\ProgramData\Patchwright\install-abc123\params.json`], &params); err != nil {
		t.Fatal(err)
	}
	if params["source"] != "windows_update" {
		t.Errorf("params.json = %v", params)
	}
	worker := string(wt.Files[`C:\ProgramData\Patchwright\install-abc123\worker.ps1`])
	// Only the searcher: IUpdateDownloader has no ServerSelection, and
	// setting it failed every install with a chosen source.
	if strings.Count(worker, "Set-PWServerSelection $") != 1 || !strings.Contains(worker, "Set-PWServerSelection $searcher $source") {
		t.Error("worker must apply the source to the searcher and to nothing else")
	}
}
