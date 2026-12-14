package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/version"
)

// streamHandlers are the Agent's settings and callbacks a request may need.
type streamHandlers struct {
	elev         Elevation
	onUninstall  func(UninstallRequest) error
	onSetServers func([]string) error
	onUpdate     func(UpdateRequest, io.Reader) error
}

// handleStream serves exactly one request (see package agentproto).
func handleStream(ctx context.Context, st net.Conn, log *slog.Logger, hs streamHandlers) {
	elev, onUninstall := hs.elev, hs.onUninstall
	defer st.Close()
	_ = st.SetReadDeadline(time.Now().Add(30 * time.Second))
	var h agentproto.Header
	if err := agentproto.ReadJSON(st, &h); err != nil {
		log.Warn("bad request header", "err", err)
		return
	}
	_ = st.SetReadDeadline(time.Time{})
	switch h.Op {
	case agentproto.OpPing:
		_ = agentproto.WriteExit(st, 0)
	case agentproto.OpRun:
		serveRun(ctx, st, h, log, elev)
	case agentproto.OpPut:
		if err := servePut(st, h); err != nil {
			log.Warn("put failed", "dst", h.Dst, "err", err)
			_ = agentproto.WriteError(st, err.Error())
			return
		}
		_ = agentproto.WriteExit(st, 0)
	case agentproto.OpUninstall:
		if onUninstall == nil {
			_ = agentproto.WriteError(st, "uninstall is not supported by this agent process")
			return
		}
		req := UninstallRequest{Purge: h.Purge, KeepAccount: h.KeepAccount}
		if err := onUninstall(req); err != nil {
			log.Warn("uninstall request refused", "err", err)
			_ = agentproto.WriteError(st, err.Error())
			return
		}
		log.Info("uninstall scheduled by the server", "purge", h.Purge, "keep_account", h.KeepAccount)
		_ = agentproto.WriteExit(st, 0)
	case agentproto.OpSetServers:
		if hs.onSetServers == nil {
			_ = agentproto.WriteError(st, "set_servers is not supported by this agent process")
			return
		}
		if err := hs.onSetServers(h.Servers); err != nil {
			log.Warn("set_servers refused", "err", err)
			_ = agentproto.WriteError(st, err.Error())
			return
		}
		_ = agentproto.WriteExit(st, 0)
	case agentproto.OpUpdate:
		if hs.onUpdate == nil {
			_ = agentproto.WriteError(st, "update is not supported by this agent process (it was not started as the installed service)")
			return
		}
		req := UpdateRequest{Version: h.Version, SHA256: h.SHA256, Size: h.Size, Signature: h.Signature}
		if err := hs.onUpdate(req, io.LimitReader(st, h.Size)); err != nil {
			log.Warn("update refused", "version", h.Version, "err", err)
			_ = agentproto.WriteError(st, err.Error())
			return
		}
		log.Info("update scheduled by the server", "from", version.Version, "to", h.Version)
		_ = agentproto.WriteExit(st, 0)
	default:
		_ = agentproto.WriteError(st, fmt.Sprintf("unknown op %q", h.Op))
	}
}

// lockedWriter serialises frames from the stdout and stderr goroutines of
// exec.Cmd so their bytes never interleave inside one frame.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func serveRun(ctx context.Context, st net.Conn, h agentproto.Header, log *slog.Logger, elev Elevation) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if h.TimeoutMS > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(h.TimeoutMS)*time.Millisecond)
		defer cancel()
	}
	// The gateway sends nothing after the header. If our read ever returns,
	// the gateway closed the stream (job cancelled, or tunnel lost): stop the
	// command rather than let it run on unobserved.
	go func() {
		_, _ = io.Copy(io.Discard, st)
		cancel()
	}()

	cmd, cleanup, err := buildCommand(ctx, h, elev)
	if err != nil {
		_ = agentproto.WriteError(st, err.Error())
		return
	}
	defer cleanup()
	lw := &lockedWriter{w: st}
	cmd.Stdout = agentproto.FrameWriter{W: lw, Type: agentproto.FrameStdout}
	cmd.Stderr = agentproto.FrameWriter{W: lw, Type: agentproto.FrameStderr}
	// If the script leaves a background process holding stdout open, Wait
	// would block forever; WaitDelay bounds that after the main process ends.
	cmd.WaitDelay = 10 * time.Second
	setProcessGroup(cmd, h.Sudo && elev.effectiveMode() == ElevateSudo)

	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		_ = agentproto.WriteError(st, fmt.Sprintf("%s after %dms", agentproto.TimeoutMessage, h.TimeoutMS))
	case ctx.Err() != nil:
		// Cancelled by the gateway; nobody is listening for a reply.
	case err == nil:
		_ = agentproto.WriteExit(st, 0)
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		_ = agentproto.WriteExit(st, ee.ExitCode())
	default:
		log.Warn("run failed", "err", err)
		_ = agentproto.WriteError(st, err.Error())
	}
}

// maxEncodedCommand keeps PowerShell's -EncodedCommand under the Windows
// command-line limit (32767 UTF-16 units) with room for the other args.
const maxEncodedCommand = 30000

// buildCommand turns a shell + script into an exec.Cmd. The script is never
// spliced into a command line as text, so no quoting rules apply:
//   - POSIX: /bin/sh -c SCRIPT (SCRIPT is one argv element), elevated
//     according to elev when h.Sudo is set (see posixCommand).
//   - PowerShell: -EncodedCommand base64(UTF-16LE(SCRIPT)); scripts too large
//     for the command line go to a temp .ps1 run with -File instead.
func buildCommand(ctx context.Context, h agentproto.Header, elev Elevation) (*exec.Cmd, func(), error) {
	noop := func() {}
	script := h.Script
	switch h.Shell {
	case "", agentproto.ShellPOSIX:
		return posixCommand(ctx, script, h.Sudo, elev), noop, nil
	case agentproto.ShellPowerShell:
		// Progress bars are rendered as CLIXML noise on redirected stderr.
		script = "$ProgressPreference = 'SilentlyContinue'\n" + script
		args := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"}
		enc := EncodePowerShell(script)
		if len(enc) <= maxEncodedCommand {
			return exec.CommandContext(ctx, "powershell.exe", append(args, "-EncodedCommand", enc)...), noop, nil
		}
		f, err := os.CreateTemp("", "patchwright-*.ps1")
		if err != nil {
			return nil, noop, err
		}
		// UTF-8 with BOM so Windows PowerShell 5.1 does not read it as ANSI.
		_, err = f.WriteString("\xef\xbb\xbf" + script)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(f.Name())
			return nil, noop, err
		}
		return exec.CommandContext(ctx, "powershell.exe", append(args, "-File", f.Name())...),
			func() { os.Remove(f.Name()) }, nil
	}
	return nil, noop, fmt.Errorf("unsupported shell %q", h.Shell)
}

// EncodePowerShell returns the -EncodedCommand form of script:
// base64 of its UTF-16 little-endian bytes.
func EncodePowerShell(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// servePut receives exactly h.Size bytes into h.Dst. It writes to a temp
// file in the same directory and renames it into place, so readers never
// see a partial file and an interrupted upload leaves the old file intact.
// On any error it still drains the remaining bytes, because the gateway is
// blocked writing them and will only read our error reply afterwards.
func servePut(st io.Reader, h agentproto.Header) (err error) {
	body := io.LimitReader(st, h.Size)
	defer func() {
		if err != nil {
			_, _ = io.Copy(io.Discard, body)
		}
	}()
	if h.Size < 0 {
		return errors.New("negative size")
	}
	if !filepath.IsAbs(h.Dst) {
		return fmt.Errorf("destination %q must be an absolute path", h.Dst)
	}
	dst := filepath.Clean(h.Dst)
	mode := os.FileMode(h.Mode).Perm()
	if mode == 0 {
		mode = 0o644
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".patchwright-put-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after rename
	n, err := io.Copy(f, body)
	if err == nil && n != h.Size {
		err = fmt.Errorf("short upload: got %d of %d bytes", n, h.Size)
	}
	if err == nil {
		err = f.Chmod(mode)
		if err != nil && isWindows {
			err = nil // Windows has ACLs, not mode bits
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
