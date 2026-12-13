package osdriver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// The Windows driver talks to Windows Server 2012 R2 through 2025 and to
// Windows 10 / 11 clients (including LTSC and IoT editions) with
// PowerShell scripts (winscripts/*.ps1). Clients use the same Windows
// Update Agent API as servers, so nothing below branches on edition; see
// docs/supported-platforms.md for the client caveats (remoting is off by
// default, Windows Update for Business deferrals hide updates). Every script prints one JSON
// document between marker lines; the parsers in windows_parse.go read it.

func init() { Register(newWindowsDriver()) }

const (
	// winWorkRoot holds one sub-directory per install run. ProgramData is
	// machine-wide and exists on every supported version.
	winWorkRoot = `C:\ProgramData\Patchwright`
	// winRestartAlreadyScheduled is ERROR_SHUTDOWN_IS_SCHEDULED: a restart
	// is already pending, which is what we asked for anyway.
	winRestartAlreadyScheduled = 1190
)

// windowsDriver implements Driver. The fields exist so tests can poll fast
// and use a predictable run id; production values come from
// newWindowsDriver.
type windowsDriver struct {
	pollInterval time.Duration // how often Install checks progress
	startTimeout time.Duration // how long the task may take to start the worker
	maxPollErrs  int           // consecutive failed polls tolerated (network blips)
	newRunID     func() string
}

func newWindowsDriver() *windowsDriver {
	return &windowsDriver{
		pollInterval: 5 * time.Second,
		startTimeout: 3 * time.Minute,
		maxPollErrs:  10,
		newRunID:     winRandomID,
	}
}

func (d *windowsDriver) Name() string { return "windows" }

// winRandomID makes the per-run suffix for the task name and directory, so
// two runs (or a leftover from a crashed run) never collide.
func winRandomID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// winRun builds and runs one script and returns its JSON payload's raw
// stdout. A missing payload is an error that includes stderr, because that
// is where PowerShell puts the exception text.
func winRun(ctx context.Context, t transport.Transport, name string, params any) ([]byte, error) {
	script, err := winBuildScript(name, params)
	if err != nil {
		return nil, err
	}
	res, err := t.Run(ctx, transport.Command{Shell: transport.PowerShell, Script: script})
	if err != nil {
		return nil, fmt.Errorf("windows %s: %w", name, err)
	}
	if _, ok := winExtractJSON(res.Stdout); !ok {
		return nil, fmt.Errorf("windows %s: exit code %d, no result: %s", name, res.ExitCode, winSnippet([]byte(transport.ErrorText(res.Stderr)), res.Stdout))
	}
	return res.Stdout, nil
}

// winSnippet returns the first useful bit of error output, trimmed for logs.
// The position PowerShell adds ("At line:79 char:1 ...") is in a script the
// reader never sees, so it is left out.
func winSnippet(parts ...[]byte) string {
	for _, p := range parts {
		s, _, _ := strings.Cut(string(p), "\nAt line:")
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if len(s) > 500 {
			s = s[:500] + "..."
		}
		return s
	}
	return "(no output)"
}

// DetectWindows identifies a Windows machine, server or client, from
// Win32_OperatingSystem and the CurrentVersion registry key. It is the
// Windows counterpart of reading /etc/os-release; see ParseWindowsOS for
// how the edition ends up in OSInfo.Name.
func DetectWindows(ctx context.Context, t transport.Transport) (OSInfo, error) {
	out, err := winRun(ctx, t, "detect", nil)
	if err != nil {
		return OSInfo{}, err
	}
	return ParseWindowsOS(out)
}

// InventoryWindows runs the inventory script and returns the packages plus
// the configured update source (WSUS or Windows Update). Driver.Inventory
// only has room for packages; callers that also want the WSUS server (the
// scan job) call this directly.
func InventoryWindows(ctx context.Context, t transport.Transport) (WindowsInventory, error) {
	out, err := winRun(ctx, t, "inventory", nil)
	if err != nil {
		return WindowsInventory{}, err
	}
	return ParseWindowsInventory(out)
}

func (d *windowsDriver) Inventory(ctx context.Context, t transport.Transport) ([]model.Package, error) {
	inv, err := InventoryWindows(ctx, t)
	if err != nil {
		return nil, err
	}
	return inv.Packages, nil
}

// How often, and how far apart, a search is retried while the Windows Update
// service is not ready.
const winServiceTries = 4

var winServiceRetryWait = 30 * time.Second

// AvailableUpdates lists the updates. A service that is not ready yet (it
// often is not just after a boot) is tried again a few times; a search that
// could not get updates is an error at once.
func (d *windowsDriver) AvailableUpdates(ctx context.Context, t transport.Transport) ([]model.Update, error) {
	for try := 1; ; try++ {
		ups, err := d.searchUpdates(ctx, t)
		var we *WindowsUpdateError
		if try >= winServiceTries || !errors.As(err, &we) || !we.NotReady() {
			return ups, err
		}
		fmt.Fprintf(winProgress(ctx), "%v; trying again in %s (%d of %d)\n", err, winServiceRetryWait, try, winServiceTries-1)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(winServiceRetryWait):
		}
	}
}

func (d *windowsDriver) searchUpdates(ctx context.Context, t transport.Transport) ([]model.Update, error) {
	params := map[string]string{"source": winSourceParam(WindowsUpdateSourceFrom(ctx))}
	out, err := winRun(ctx, t, "updates", params)
	if err != nil {
		return nil, winSearchError(ctx, t, err)
	}
	ups, err := ParseWindowsUpdates(out)
	if !errors.Is(err, ErrMicrosoftUpdateNotRegistered) {
		return ups, err
	}
	// First use of microsoft_update on this server: register the service
	// as SYSTEM (refused from a remote session), then search again.
	if err := d.registerMicrosoftUpdate(ctx, t); err != nil {
		return nil, err
	}
	if out, err = winRun(ctx, t, "updates", params); err != nil {
		return nil, winSearchError(ctx, t, err)
	}
	return ParseWindowsUpdates(out)
}

var winHResultRe = regexp.MustCompile(`0x[0-9A-Fa-f]{8}`)

// winSearchError says why an update search that ran on the server failed:
// the Windows Update service is not working, or it could not retrieve the
// updates. An error from the connection itself is returned unchanged.
func winSearchError(ctx context.Context, t transport.Transport, err error) error {
	msg := err.Error()
	if !strings.Contains(msg, "no result:") {
		return err // the script never ran
	}
	res, serr := t.Run(ctx, transport.Command{Shell: transport.PowerShell, Script: "[Console]::Out.Write((Get-Service wuauserv).StartType)"})
	if serr != nil {
		return err
	}
	_, detail, _ := strings.Cut(msg, "no result: ")
	return winUpdateFailure(winHResultRe.FindString(msg), strings.TrimSpace(string(res.Stdout)), detail)
}

// registerMicrosoftUpdate runs mu-register-worker.ps1 as SYSTEM.
func (d *windowsDriver) registerMicrosoftUpdate(ctx context.Context, t transport.Transport) error {
	progress := winProgress(ctx)
	fmt.Fprintf(progress, "Registering the Microsoft Update service on the server (one time)\n")
	raw, err := d.runSystemTask(ctx, t, "mu-register-worker", "MURegister", struct{}{}, progress)
	if err != nil {
		return fmt.Errorf("register Microsoft Update: %w", err)
	}
	var v struct {
		Registered bool   `json:"registered"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimPrefix(bytes.TrimSpace(raw), []byte("\ufeff")), &v); err != nil {
		return fmt.Errorf("register Microsoft Update: %w", err)
	}
	if !v.Registered {
		return fmt.Errorf("register Microsoft Update: %s (choose the windows_update source if this server may not use Microsoft Update)", v.Error)
	}
	return nil
}

func (d *windowsDriver) RebootRequired(ctx context.Context, t transport.Transport) (bool, []string, error) {
	out, err := winRun(ctx, t, "pendingreboot", nil)
	if err != nil {
		return false, nil, err
	}
	return ParseWindowsRebootState(out)
}

func (d *windowsDriver) Reboot(ctx context.Context, t transport.Transport) error {
	out, err := winRun(ctx, t, "restart", nil)
	if err != nil {
		return err
	}
	payload, _ := winExtractJSON(out)
	var v struct {
		ExitCode int    `json:"exitCode"`
		Output   string `json:"output"`
	}
	if err := json.Unmarshal(payload, &v); err != nil {
		return fmt.Errorf("windows restart: %w", err)
	}
	if v.ExitCode != 0 && v.ExitCode != winRestartAlreadyScheduled {
		return fmt.Errorf("windows restart: shutdown.exe exit code %d: %s", v.ExitCode, strings.TrimSpace(v.Output))
	}
	return nil
}

// --- Install ---

type winProgressKey struct{}

// WithWindowsProgress returns a context that makes the Windows driver's
// Install copy the worker's progress lines to w as they appear (for the
// job log). Driver.Install has no output parameter, so the writer rides on
// the context. Without it, progress is simply not streamed.
func WithWindowsProgress(ctx context.Context, w io.Writer) context.Context {
	return context.WithValue(ctx, winProgressKey{}, w)
}

func winProgress(ctx context.Context) io.Writer {
	if w, ok := ctx.Value(winProgressKey{}).(io.Writer); ok && w != nil {
		return w
	}
	return io.Discard
}

type winSourceKey struct{}

// WithWindowsUpdateSource returns a context that makes the Windows driver
// search and install from src (see model.UpdateSource). Like the progress
// writer, it rides on the context because Driver has no parameter for it.
// Without it, or with inherit/device, the device's own configuration is
// used, exactly as before the setting existed.
func WithWindowsUpdateSource(ctx context.Context, src model.UpdateSource) context.Context {
	return context.WithValue(ctx, winSourceKey{}, src)
}

// WindowsUpdateSourceFrom returns the source set by WithWindowsUpdateSource,
// or model.UpdateSourceDevice.
func WindowsUpdateSourceFrom(ctx context.Context) model.UpdateSource {
	if s, ok := ctx.Value(winSourceKey{}).(model.UpdateSource); ok && s != "" && s != model.UpdateSourceInherit {
		return s
	}
	return model.UpdateSourceDevice
}

// winSourceParam maps a source to the value the scripts understand: ""
// leaves the Windows Update Agent on its default (the device's config).
func winSourceParam(s model.UpdateSource) string {
	if s.BypassesWSUS() {
		return string(s)
	}
	return ""
}

// winInstallParams is params.json for the worker.
type winInstallParams struct {
	Packages     []string `json:"packages"`
	SecurityOnly bool     `json:"securityOnly"`
	Source       string   `json:"source"`
	// DownloadOnly stops after the download: staging, not installing.
	DownloadOnly bool `json:"downloadOnly"`
}

// Install installs updates through a one-shot scheduled task.
//
// Why not just call the Windows Update API like AvailableUpdates does? WUA
// returns E_ACCESSDENIED for download/install from a remote logon session
// (WinRM and SSH both count). A scheduled task running as SYSTEM is a local
// session, so it is allowed (docs/architecture.md §4.1). The steps:
//
//  1. install-prepare: create C:\ProgramData\Patchwright\install-<id>,
//     locking the parent folder down to SYSTEM + Administrators.
//  2. Put the worker script and params.json into that directory.
//  3. install-start: register the task with schtasks.exe and run it.
//  4. install-poll every pollInterval: stream new log lines, stop when
//     result.json exists (or the worker died, or ctx was cancelled).
//  5. install-cleanup: delete the task (and the directory on success).
//
// On cancellation the task registration is deleted but the running worker
// is left alone: interrupting Windows servicing mid-install is riskier than
// letting it finish. Its log and result stay in the directory.
func (d *windowsDriver) Install(ctx context.Context, t transport.Transport, p model.InstallParams) (InstallResult, error) {
	start := time.Now()
	params := winInstallParams{Packages: p.Packages, SecurityOnly: p.SecurityOnly,
		Source: winSourceParam(WindowsUpdateSourceFrom(ctx))}
	raw, err := d.runSystemTask(ctx, t, "install-worker", "Install", params, winProgress(ctx))
	if err != nil {
		return InstallResult{Duration: time.Since(start)}, err
	}
	res, err := ParseWindowsInstallResult(raw)
	res.Duration = time.Since(start)
	return res, err
}

// runSystemTask runs one worker script (winscripts/<worker>.ps1) as SYSTEM
// through a one-shot scheduled task and returns the contents of the
// result.json it writes. Install and the Microsoft Update registration
// both need it, because Windows refuses those from a remote session.
//
//  1. install-prepare: create C:\ProgramData\Patchwright\<kind>-<id>,
//     locking the parent folder down to SYSTEM + Administrators.
//  2. Put the worker script and params.json into that directory.
//  3. install-start: register the task with schtasks.exe and run it.
//  4. install-poll every pollInterval: stream new log lines, stop when
//     result.json exists (or the worker died, or ctx was cancelled).
//  5. install-cleanup: delete the task (and the directory on success).
//
// On cancellation the task registration is deleted but the running worker
// is left alone: interrupting Windows servicing mid-install is riskier than
// letting it finish. Its log and result stay in the directory.
func (d *windowsDriver) runSystemTask(ctx context.Context, t transport.Transport, worker, kind string, params any, progress io.Writer) ([]byte, error) {
	start := time.Now()
	id := d.newRunID()
	dir := winWorkRoot + `\` + strings.ToLower(kind) + `-` + id
	task := "Patchwright-" + kind + "-" + id
	scriptPath := dir + `\worker.ps1`

	if _, err := winRun(ctx, t, "install-prepare", map[string]string{"root": winWorkRoot, "dir": dir}); err != nil {
		return nil, err
	}

	script, err := winWorkerScript(worker)
	if err != nil {
		return nil, err
	}
	pj, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	if err := t.Put(ctx, scriptPath, bytes.NewReader(script), 0o600); err != nil {
		return nil, fmt.Errorf("windows %s: upload worker: %w", worker, err)
	}
	if err := t.Put(ctx, dir+`\params.json`, bytes.NewReader(pj), 0o600); err != nil {
		return nil, fmt.Errorf("windows %s: upload params: %w", worker, err)
	}

	// From here on a task may exist, so always try to remove it. cleanup
	// uses a fresh context: the job's ctx may already be cancelled.
	removeDir := false
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_, _ = winRun(cctx, t, "install-cleanup", map[string]any{"task": task, "dir": dir, "removeDir": removeDir})
	}()

	if _, err := winRun(ctx, t, "install-start", map[string]string{"task": task, "script": scriptPath}); err != nil {
		return nil, err
	}
	fmt.Fprintf(progress, "Started scheduled task %s\n", task)

	raw, err := d.waitForWorker(ctx, t, dir, progress, start)
	if err != nil {
		return nil, err
	}
	removeDir = true
	return raw, nil
}

// waitForWorker polls until the worker writes result.json and returns it.
func (d *windowsDriver) waitForWorker(ctx context.Context, t transport.Transport, dir string, progress io.Writer, start time.Time) ([]byte, error) {
	// PWPROGRESS lines are for us, not for the job log: they become
	// structured progress, and may repeat every couple of seconds.
	lw := &winLineWriter{w: progress, onMarker: func(line string) bool {
		p, ok := parseWinProgress(line)
		if ok {
			ReportProgress(ctx, p)
		}
		return ok
	}}
	defer lw.Flush()
	var offset int64
	pollErrs := 0
	for {
		out, err := winRun(ctx, t, "install-poll", map[string]any{"dir": dir, "offset": offset})
		var st winPollJSON
		if err == nil {
			st, err = parseWinPoll(out)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, winCancelled(ctx, dir)
			}
			pollErrs++
			if pollErrs > d.maxPollErrs {
				return nil, fmt.Errorf("windows install: giving up after %d failed polls: %w", pollErrs, err)
			}
		} else {
			pollErrs = 0
			lw.Write(st.Chunk)
			offset = st.Offset
			switch {
			case st.Done && len(st.Chunk) == 0:
				return []byte(st.Result), nil
			case st.Done:
				continue // more log to drain first; no need to wait
			case st.Started && !st.Alive:
				return nil, fmt.Errorf("windows install: worker exited without a result; see %s\\progress.log", dir)
			case !st.Started && time.Since(start) > d.startTimeout:
				return nil, fmt.Errorf("windows install: scheduled task did not start within %s", d.startTimeout)
			}
		}
		timer := time.NewTimer(d.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, winCancelled(ctx, dir)
		case <-timer.C:
		}
	}
}

func winCancelled(ctx context.Context, dir string) error {
	return fmt.Errorf("windows install: %w; updates already running keep going on the server, see %s\\progress.log",
		ctx.Err(), dir)
}

// winLineWriter forwards only complete lines, so a log line split across
// two polls is written once, whole. CRLF from Windows becomes LF.
type winLineWriter struct {
	w   io.Writer
	buf []byte
	// onMarker, if set, sees every line first; true means it consumed it.
	onMarker func(line string) bool
}

func (l *winLineWriter) emit(line string) {
	if l.onMarker != nil && l.onMarker(line) {
		return
	}
	fmt.Fprintf(l.w, "%s\n", line)
}

func (l *winLineWriter) Write(b []byte) {
	l.buf = append(l.buf, b...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			return
		}
		l.emit(string(bytes.TrimRight(l.buf[:i], "\r")))
		l.buf = l.buf[i+1:]
	}
}

// Flush writes a final partial line, if any.
func (l *winLineWriter) Flush() {
	if len(l.buf) > 0 {
		sc := bufio.NewScanner(bytes.NewReader(l.buf))
		for sc.Scan() {
			l.emit(strings.TrimRight(sc.Text(), "\r"))
		}
		l.buf = nil
	}
}
