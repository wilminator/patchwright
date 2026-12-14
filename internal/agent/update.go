package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/agent/updatesign"
	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/version"
)

// Self-update, agent side (docs/agent.md, "Updating agents").
//
// The pieces, in the order they run:
//
//  1. StageUpdate (in the running agent, as its service account): receives
//     the bytes, checks size and SHA-256, runs `<new> version` to prove the
//     binary starts on this machine and is the version the server promised,
//     and leaves it in <config-dir>/update/. It writes pending.json.
//  2. ScheduleUpdate starts the NEW binary as `apply-update` in a detached,
//     elevated process (the same trick as self-uninstall: the process that
//     swaps the binary must outlive the service it stops). On Linux it runs
//     from a root-owned copy next to the installed binary, not from the
//     config directory (prepareUpdater says why).
//  3. ApplyUpdate (in that process): stop the service, keep the old binary
//     as <binary>.old, put the new one in place, start the service, then
//     wait for the new agent to confirm. Confirmation is the agent
//     reconnecting to the gateway (Agent.confirmUpdate writes
//     <config-dir>/update/confirmed). No confirmation within the timeout:
//     stop, put the old binary back, start, and record rolled_back.
//  4. The outcome is in <config-dir>/update/result.json, which the agent
//     repeats in every Hello (agentproto.UpdateReport).

const (
	updateDirName = "update"
	pendingFile   = "pending.json"
	confirmedFile = "confirmed"
	resultFile    = "result.json"
	stagedBase    = "patchwright-agent.new"
	// AllowUnsignedFile, in the config directory, makes this agent accept
	// updates without a Patchwright signature. `install
	// --allow-unsigned-updates` creates it, for labs and forks.
	AllowUnsignedFile = "allow-unsigned-updates"
	updateSmokeLimit  = 30 * time.Second
)

// DefaultUpdateConfirmTimeout is how long ApplyUpdate waits for the new
// agent to reconnect before it rolls back. Generous: a service on a slow
// or busy host can take a minute to start, and the agent backs off
// between failed dials.
const DefaultUpdateConfirmTimeout = 5 * time.Minute

// UpdateRequest is what the server asks for with the tunnel's "update" op.
type UpdateRequest struct {
	Version string
	SHA256  string
	Size    int64
	// Signature is the Sigstore bundle (JSON) over the binary.
	Signature string
}

// pendingUpdate is pending.json: what is being installed, written before
// the swap so the new agent knows to confirm.
type pendingUpdate struct {
	Target   string    `json:"target"`
	Previous string    `json:"previous"`
	At       time.Time `json:"at"`
}

func updateDir(configDir string) string { return filepath.Join(configDir, updateDirName) }

// stagedName is the file name of the staged binary.
func stagedName() string {
	if runtime.GOOS == "windows" {
		return stagedBase + ".exe"
	}
	return stagedBase
}

// StageUpdate receives an update binary from r into <configDir>/update/ and
// verifies it. It returns the path of the staged executable.
//
// Verification, each step able to refuse:
//   - exactly req.Size bytes arrive (and no more than MaxUpdateSize),
//   - their SHA-256 equals req.SHA256,
//   - the Sigstore signature in req.Signature covers those bytes and names
//     the Patchwright release workflow (unless this agent was installed
//     with --allow-unsigned-updates),
//   - the file runs `version` and prints req.Version for this OS/arch.
//
// Anything left behind by a refused update is removed.
func StageUpdate(configDir string, req UpdateRequest, r io.Reader) (string, error) {
	if req.Size <= 0 || req.Size > agentproto.MaxUpdateSize {
		return "", fmt.Errorf("update size %d is out of range", req.Size)
	}
	if req.Version == "" {
		return "", errors.New("update has no version")
	}
	want := strings.ToLower(req.SHA256)
	if len(want) != 64 {
		return "", errors.New("update has no valid SHA-256")
	}
	if _, err := hex.DecodeString(want); err != nil {
		return "", errors.New("update has no valid SHA-256")
	}
	dir := updateDir(configDir)
	// A new attempt starts clean: the old result and confirmation belong to
	// the previous one.
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create %s: %w", dir, err)
	}
	staged := filepath.Join(dir, stagedName())
	fail := func(err error) (string, error) {
		_ = os.RemoveAll(dir)
		return "", err
	}
	f, err := os.OpenFile(staged, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return fail(fmt.Errorf("write %s: %w", staged, err))
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, req.Size))
	closeErr := f.Close()
	// Drain whatever the gateway still sends so its stream ends cleanly.
	if copyErr != nil {
		return fail(copyErr)
	}
	if closeErr != nil {
		return fail(closeErr)
	}
	if n != req.Size {
		return fail(fmt.Errorf("update was cut short: got %d of %d bytes", n, req.Size))
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fail(fmt.Errorf("update SHA-256 mismatch: got %s, expected %s", got, want))
	}
	// Check the signature before anything runs the file.
	if err := checkSignature(configDir, staged, req.Signature); err != nil {
		return fail(err)
	}
	if err := os.Chmod(staged, 0o755); err != nil {
		return fail(err)
	}
	if err := smokeTest(staged, req.Version); err != nil {
		return fail(err)
	}
	pend, _ := json.Marshal(pendingUpdate{Target: req.Version, Previous: version.Version, At: time.Now().UTC()})
	if err := os.WriteFile(filepath.Join(dir, pendingFile), pend, 0o644); err != nil {
		return fail(err)
	}
	return staged, nil
}

// UnsignedAllowed reports whether this agent was installed to accept
// unsigned updates.
func UnsignedAllowed(configDir string) bool {
	_, err := os.Stat(filepath.Join(configDir, AllowUnsignedFile))
	return err == nil
}

// checkSignature refuses an update that is not signed by the Patchwright
// release workflow. A signature that is present but wrong is refused even
// when unsigned updates are allowed.
func checkSignature(configDir, path, bundle string) error {
	if bundle == "" {
		if UnsignedAllowed(configDir) {
			return nil
		}
		return errors.New("the update is not signed, and this agent only accepts updates signed by the Patchwright release workflow (a lab or fork build needs `install --allow-unsigned-updates` on this host)")
	}
	if err := updatesign.VerifyFile(path, []byte(bundle)); err != nil {
		return err
	}
	return nil
}

// smokeTest runs `<exe> version` and checks the answer. It catches the
// wrong OS/arch, a truncated or non-executable file and a blocked
// executable (antivirus, noexec mount) before the service is touched.
func smokeTest(exe, wantVersion string) error {
	ctx, cancel := context.WithTimeout(context.Background(), updateSmokeLimit)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, "version")
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the new agent does not run on this machine: %v: %s", err, strings.TrimSpace(out.String()))
	}
	return checkVersionLine(out.String(), wantVersion, runtime.GOOS, runtime.GOARCH)
}

// checkVersionLine validates the output of `patchwright-agent version`,
// "patchwright-agent <version> <os>/<arch>".
func checkVersionLine(out, wantVersion, goos, goarch string) error {
	f := strings.Fields(out)
	if len(f) != 3 || f[0] != "patchwright-agent" {
		return fmt.Errorf("the new agent printed an unexpected version line %q", strings.TrimSpace(out))
	}
	if f[1] != wantVersion {
		return fmt.Errorf("the new agent is version %s, not the %s the server sent", f[1], wantVersion)
	}
	if f[2] != goos+"/"+goarch {
		return fmt.Errorf("the new agent is built for %s, this machine is %s/%s", f[2], goos, goarch)
	}
	return nil
}

// ScheduleUpdate starts the detached updater: the staged (new) binary run
// as `apply-update`. It returns at once; the reply to the server must get
// out before the service stops. configDir and installed locate the agent
// identity and the installed executable.
func ScheduleUpdate(configDir, staged string, elev Elevation, timeout time.Duration) error {
	args := []string{"apply-update", "--config-dir", configDir, "--delay", SelfUninstallDelay.String(),
		"--confirm-timeout", timeout.String()}
	exe, discard, err := prepareUpdater(staged, InstalledBinary, elev)
	if err != nil {
		return err
	}
	if err := spawnDetached(exe, args, elev, "patchwright-agent-update"); err != nil {
		discard()
		return err
	}
	return nil
}

// ReadUpdateReport returns the last update outcome recorded in configDir,
// or nil. A pending update that never produced a result is not reported:
// the server notices that on its own (the agent never comes back, or
// comes back on the old version).
func ReadUpdateReport(configDir string) *agentproto.UpdateReport {
	b, err := os.ReadFile(filepath.Join(updateDir(configDir), resultFile))
	if err != nil {
		return nil
	}
	var r agentproto.UpdateReport
	if json.Unmarshal(b, &r) != nil || r.Status == "" {
		return nil
	}
	return &r
}

func writeUpdateReport(configDir string, r agentproto.UpdateReport) error {
	dir := updateDir(configDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, _ := json.Marshal(r)
	return os.WriteFile(filepath.Join(dir, resultFile), b, 0o644)
}

// confirmUpdate is called by a running agent right after it has connected
// to the gateway. If an update to THIS version is pending, it writes the
// confirmation the updater is waiting for.
func confirmUpdate(configDir string) error {
	b, err := os.ReadFile(filepath.Join(updateDir(configDir), pendingFile))
	if err != nil {
		return nil // no update in flight
	}
	var p pendingUpdate
	if json.Unmarshal(b, &p) != nil || p.Target != version.Version {
		return nil
	}
	return os.WriteFile(filepath.Join(updateDir(configDir), confirmedFile), []byte(time.Now().UTC().Format(time.RFC3339)), 0o644)
}

// ---- the swap, with rollback ----

// UpdateHost is what ApplyUpdate needs from the operating system. The Linux
// and Windows implementations are in update_linux.go and update_windows.go;
// tests use a fake.
type UpdateHost interface {
	StopService() error
	StartService() error
	// Swap keeps the installed binary as backup and puts staged in its
	// place. The service is stopped.
	Swap(staged, installed, backup string) error
	// Restore puts backup back as installed. The service is stopped.
	Restore(backup, installed string) error
}

// ApplyOptions control ApplyUpdate.
type ApplyOptions struct {
	ConfigDir string
	Staged    string
	Installed string
	// ConfirmTimeout: see DefaultUpdateConfirmTimeout.
	ConfirmTimeout time.Duration
	Logf           func(format string, args ...any)

	// Overridable for tests.
	Poll  time.Duration
	Now   func() time.Time
	Sleep func(time.Duration)
}

func (o ApplyOptions) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// ApplyUpdate performs steps 3 and 4 of the file comment. The returned
// report is also written to result.json. A nil error with status
// rolled_back means "the old agent is running again"; an error means the
// host is in a state a person must look at (the message says how).
func ApplyUpdate(h UpdateHost, o ApplyOptions) (agentproto.UpdateReport, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = time.Sleep
	}
	if o.Poll <= 0 {
		o.Poll = 2 * time.Second
	}
	if o.ConfirmTimeout <= 0 {
		o.ConfirmTimeout = DefaultUpdateConfirmTimeout
	}
	pb, err := os.ReadFile(filepath.Join(updateDir(o.ConfigDir), pendingFile))
	if err != nil {
		return agentproto.UpdateReport{}, fmt.Errorf("no pending update: %w", err)
	}
	var pend pendingUpdate
	if err := json.Unmarshal(pb, &pend); err != nil {
		return agentproto.UpdateReport{}, fmt.Errorf("bad pending.json: %w", err)
	}
	report := func(status, msg string) agentproto.UpdateReport {
		r := agentproto.UpdateReport{Target: pend.Target, Status: status, Message: msg, At: o.Now().UTC()}
		if err := writeUpdateReport(o.ConfigDir, r); err != nil {
			o.logf("could not write the update result: %v", err)
		}
		return r
	}
	backup := o.Installed + ".old"
	confirmed := filepath.Join(updateDir(o.ConfigDir), confirmedFile)

	// Every outcome is written BEFORE the service is started again: the old
	// agent reads result.json when it connects, and it can connect before
	// this process runs another line. A report written afterwards would miss
	// that Hello, and the server would only hear of it at the next reconnect.
	o.logf("stopping the service")
	if err := h.StopService(); err != nil {
		// Nothing was changed; the old agent may even still be running.
		r := report(agentproto.UpdateFailed, "could not stop the service: "+err.Error())
		_ = h.StartService()
		return r, nil
	}
	o.logf("replacing %s (old binary kept as %s)", o.Installed, backup)
	if err := h.Swap(o.Staged, o.Installed, backup); err != nil {
		// Swap undoes its own partial work; bring the old agent back.
		msg := "could not replace the binary: " + err.Error()
		r := report(agentproto.UpdateFailed, msg)
		if restartErr := h.StartService(); restartErr != nil {
			return r, fmt.Errorf("%s; and the service did not start again: %w", msg, restartErr)
		}
		return r, nil
	}
	o.logf("starting the service on version %s", pend.Target)
	startErr := h.StartService()
	if startErr == nil {
		deadline := o.Now().Add(o.ConfirmTimeout)
		for {
			if _, err := os.Stat(confirmed); err == nil {
				o.logf("the new agent reconnected; update complete")
				return report(agentproto.UpdateApplied, ""), nil
			}
			if !o.Now().Before(deadline) {
				break
			}
			o.Sleep(o.Poll)
		}
	}
	// The new agent never confirmed: roll back.
	why := fmt.Sprintf("the new agent (%s) did not reconnect to the gateway within %s", pend.Target, o.ConfirmTimeout)
	if startErr != nil {
		why = "the service did not start on the new binary: " + startErr.Error()
	}
	o.logf("%s; rolling back", why)
	_ = h.StopService()
	if err := h.Restore(backup, o.Installed); err != nil {
		report(agentproto.UpdateFailed, why+"; rollback failed: "+err.Error())
		return agentproto.UpdateReport{}, fmt.Errorf("%s, and putting %s back failed: %w (restore it by hand, then start the service)", why, backup, err)
	}
	r := report(agentproto.UpdateRolledBack, why)
	if err := h.StartService(); err != nil {
		report(agentproto.UpdateFailed, why+"; the old agent did not start: "+err.Error())
		return agentproto.UpdateReport{}, fmt.Errorf("%s; the old binary is back but the service did not start: %w", why, err)
	}
	return r, nil
}

// swapFiles is the shared Swap: installed -> backup, staged copied to
// installed, with the original restored if the copy fails. Both Linux and
// Windows use it (the service is stopped, so nothing holds installed open).
func swapFiles(staged, installed, backup string) error {
	_ = os.Remove(backup)
	if err := os.Rename(installed, backup); err != nil {
		return fmt.Errorf("move the old binary aside: %w", err)
	}
	if err := copyExecutable(staged, installed); err != nil {
		_ = os.Remove(installed)
		if rerr := os.Rename(backup, installed); rerr != nil {
			return fmt.Errorf("%w (and putting the old binary back failed: %v)", err, rerr)
		}
		return err
	}
	return nil
}

// restoreFiles is the shared Restore.
func restoreFiles(backup, installed string) error {
	_ = os.Remove(installed)
	return os.Rename(backup, installed)
}

// copyExecutable copies src to dst through a temporary file in dst's
// directory, so dst is never half-written and it gets the directory's
// default security labels (SELinux).
func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// SelfUpdate is Agent.OnUpdate in the real service: it checks that this
// process can update itself, stages and verifies the new binary, and
// schedules the swap. It returns as soon as the swap is scheduled.
func SelfUpdate(configDir string, elev Elevation, req UpdateRequest, r io.Reader) error {
	if req.Version == version.Version {
		return fmt.Errorf("this agent already runs version %s", version.Version)
	}
	if !runsFromInstalledBinary() {
		return errors.New("this agent was not started from the installed service binary, so it cannot replace itself")
	}
	if elev.effectiveMode() != ElevateNone && elev.effectiveMode() != ElevateSudo {
		return errors.New("this agent runs in restricted sudo mode and cannot replace its own binary; redeploy it from Patchwright instead")
	}
	staged, err := StageUpdate(configDir, req, r)
	if err != nil {
		return err
	}
	if err := ScheduleUpdate(configDir, staged, elev, DefaultUpdateConfirmTimeout); err != nil {
		_ = os.RemoveAll(updateDir(configDir))
		return fmt.Errorf("start the updater: %w", err)
	}
	return nil
}

// runsFromInstalledBinary reports whether this process is the installed
// service executable (and not, say, a foreground `run` from a download).
func runsFromInstalledBinary() bool {
	if InstalledBinary == "" {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	a, errA := filepath.EvalSymlinks(exe)
	b, errB := filepath.EvalSymlinks(InstalledBinary)
	if errA != nil || errB != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b) // Windows paths are case-insensitive
	}
	return a == b
}

// RunApplyUpdate is the body of `patchwright-agent apply-update` (the
// detached updater). It is separate from ApplyUpdate so the command can
// supply the real host and paths.
func RunApplyUpdate(configDir string, confirmTimeout time.Duration, logf func(string, ...any)) error {
	defer removeUpdater(InstalledBinary)
	r, err := ApplyUpdate(NewUpdateHost(), ApplyOptions{
		ConfigDir:      configDir,
		Staged:         filepath.Join(updateDir(configDir), stagedName()),
		Installed:      InstalledBinary,
		ConfirmTimeout: confirmTimeout,
		Logf:           logf,
	})
	if err != nil {
		return err
	}
	logf("update %s: %s %s", r.Target, r.Status, r.Message)
	return nil
}
