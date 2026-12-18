package winrpc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

// remote is the part of SMB and the Service Control Manager that Run and
// Put use. smb.go implements it for real; tests use a fake, because there
// is no Windows server in CI.
type remote interface {
	// writeFile creates or replaces a file and copies r into it.
	writeFile(ctx context.Context, p winPath, r io.Reader) error
	// readFrom returns the bytes of a file from offset off to its
	// current end. A missing file is fs.ErrNotExist.
	readFrom(ctx context.Context, p winPath, off int64) ([]byte, error)
	// remove deletes a file; a missing file is not an error.
	remove(ctx context.Context, p winPath) error
	// start has the Service Control Manager run cmdline as LocalSystem
	// and returns once it was launched, not when it finishes.
	start(ctx context.Context, cmdline string) error
	close() error
}

// winPath is a file as SMB sees it: a share and a path inside it.
type winPath struct {
	share string // "ADMIN$" (= %SystemRoot%) or "C$" (= C:\)
	rel   string // backslash-separated, no leading backslash
}

func (p winPath) String() string { return `\\` + p.share + `\` + p.rel }

// runFiles are the four files of one Run, all in %SystemRoot%\Temp,
// which only Administrators and SYSTEM can read.
type runFiles struct {
	id                   string
	script, out, err, rc winPath
}

func newRunFiles(id string) runFiles {
	base := `Temp\patchwright-rpc-` + id
	f := func(ext string) winPath { return winPath{share: "ADMIN$", rel: base + ext} }
	return runFiles{id: id, script: f(".ps1"), out: f(".out"), err: f(".err"), rc: f(".rc")}
}

// local is the path of an ADMIN$ file as the command line on the server
// sees it. %SystemRoot% is expanded by the outer cmd.exe.
func local(p winPath) string { return `%SystemRoot%\` + p.rel }

// commandLine is what the temporary service runs. Read it inside out:
//
//	powershell.exe ... -File X.ps1 1>X.out 2>X.err
//	    runs the script; cmd.exe redirects its stdout and stderr to files
//	    that we can read through ADMIN$ while it runs.
//	& >X.rc echo !ERRORLEVEL!
//	    afterwards writes the exit code. "!" is delayed expansion (/V:ON),
//	    so the value is read after PowerShell exits, not when the line is
//	    parsed. The redirect comes first so a digit at the end of the
//	    exit code cannot be mistaken for a stream number ("echo 1>file").
//	    X.rc appearing is our signal that the command is done.
//	%COMSPEC% /D /Q /V:ON /C "..."
//	    the inner cmd.exe that does the above. /D skips any AutoRun
//	    command configured in the registry, /Q turns echo off.
//	%COMSPEC% /D /Q /V:OFF /C start "" /B ...
//	    the outer cmd.exe, which is what the service actually launches.
//	    cmd.exe is not a real service: it never reports to the Service
//	    Control Manager, which therefore gives up on it (error 1053) and
//	    would kill a long-running command. "start /B" launches the inner
//	    cmd.exe as a separate process and returns at once, so the service
//	    "fails" immediately and harmlessly while the command keeps running.
//	    /V:OFF makes sure this cmd.exe leaves !ERRORLEVEL! alone even
//	    where delayed expansion is turned on machine-wide.
//
// No part of the line comes from the script (it travels in the .ps1
// file), so there is nothing to quote or escape.
func commandLine(f runFiles) string {
	ps := strings.ReplaceAll(transport.PowerShellFileCommandLine(local(f.script)), `"`, ``)
	inner := ps + ` 1>` + local(f.out) + ` 2>` + local(f.err) + ` & >` + local(f.rc) + ` echo !ERRORLEVEL!`
	return `%COMSPEC% /D /Q /V:OFF /C start "" /B %COMSPEC% /D /Q /V:ON /C "` + inner + `"`
}

// killCommandLine stops a command whose job was cancelled: every process
// whose command line mentions the run's id (the inner cmd.exe and
// PowerShell). The kill script travels -EncodedCommand, so its own
// command line does not contain the id in clear text and it cannot match
// itself.
func killCommandLine(id string) string {
	return `%COMSPEC% /D /Q /C start "" /B ` + transport.PowerShellCommandLine(killScript(id))
}

func killScript(id string) string {
	// The cmd.exe processes go first: if PowerShell died first, its cmd.exe
	// would still write the .rc file and leave it behind after the cleanup.
	// The script then removes the run's files itself, because the files the
	// killed processes still hold open or write late are gone before the
	// caller's own removal attempts end.
	return `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*patchwright-rpc-` + id + `*' } | ` +
		`Sort-Object { $_.Name -ne 'cmd.exe' } | ` +
		`ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; ` +
		`Start-Sleep -Seconds 2; ` +
		`Remove-Item -Force -ErrorAction SilentlyContinue ($env:SystemRoot + '\Temp\patchwright-rpc-` + id + `.*')`
}

// Run executes a PowerShell script as LocalSystem (see commandLine).
//
// Like the other transports, a non-zero exit code is reported in the
// Result, not as an error. Output is streamed to cmd.Stdout/Stderr as it
// is polled. If ctx ends first the command is killed.
func (c *Client) Run(ctx context.Context, cmd transport.Command) (transport.Result, error) {
	if cmd.Shell != transport.PowerShell {
		return transport.Result{}, fmt.Errorf("%w (got %q)", ErrShellNotSupported, cmd.Shell)
	}
	if cmd.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return transport.Result{}, fmt.Errorf("rpc: %w", err)
	}
	f := newRunFiles(newID())
	script := transport.PowerShellFileBytes(transport.PreparePowerShell(cmd.Script))
	if err := c.r.writeFile(ctx, f.script, bytes.NewReader(script)); err != nil {
		return transport.Result{}, fmt.Errorf("rpc: upload script: %w", err)
	}
	finished := false
	defer func() { c.cleanup(f, finished) }()

	if err := c.r.start(ctx, commandLine(f)); err != nil {
		finished = true // nothing is running
		return transport.Result{}, fmt.Errorf("rpc: start command: %w", err)
	}
	res, err := c.wait(ctx, f, cmd.Stdout, cmd.Stderr)
	finished = err == nil || errors.Is(err, errNotStarted)
	return res, err
}

var errNotStarted = errors.New("the command did not start: its output file never appeared (is cmd.exe or powershell.exe blocked by policy or endpoint protection?)")

// wait polls the run's files until the exit-code file appears.
func (c *Client) wait(ctx context.Context, f runFiles, stdout, stderr io.Writer) (transport.Result, error) {
	out := &follower{path: f.out, w: stdout}
	serr := &follower{path: f.err, w: stderr}
	began := time.Now()
	interval := minPoll
	for {
		// Read the exit code first: once it exists PowerShell has exited
		// and closed its output, so the drains below see everything.
		rc, rcErr := c.r.readFrom(ctx, f.rc, 0)
		if rcErr != nil && !errors.Is(rcErr, fs.ErrNotExist) {
			return out.result(serr, -1), fmt.Errorf("rpc: read exit code: %w", rcErr)
		}
		code, done := parseExitCode(rc)
		if err := out.poll(ctx, c.r); err != nil {
			return out.result(serr, -1), fmt.Errorf("rpc: read output: %w", err)
		}
		if err := serr.poll(ctx, c.r); err != nil {
			return out.result(serr, -1), fmt.Errorf("rpc: read output: %w", err)
		}
		if done {
			return out.result(serr, code), nil
		}
		if !out.seen && time.Since(began) > startGrace {
			return out.result(serr, -1), fmt.Errorf("rpc: %w", errNotStarted)
		}
		select {
		case <-ctx.Done():
			return out.result(serr, -1), fmt.Errorf("rpc: command aborted: %w", ctx.Err())
		case <-time.After(interval):
		}
		interval = min(interval*2, maxPoll)
	}
}

// parseExitCode reads "0 \r\n" (cmd.exe's echo adds the space and line
// break). An empty file means cmd.exe has created it but not written yet.
func parseExitCode(b []byte) (int, bool) {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1, true // should not happen; report failure rather than hang
	}
	return n, true
}

// follower tails one output file, like "tail -f" over SMB.
type follower struct {
	path winPath
	w    io.Writer // optional live stream
	buf  bytes.Buffer
	seen bool // the file exists, so the command started
}

func (fl *follower) poll(ctx context.Context, r remote) error {
	b, err := r.readFrom(ctx, fl.path, int64(fl.buf.Len()))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	fl.seen = true
	if len(b) > 0 {
		fl.buf.Write(b)
		if fl.w != nil {
			_, _ = fl.w.Write(b) // a broken job log must not abort the command
		}
	}
	return nil
}

func (fl *follower) result(stderr *follower, code int) transport.Result {
	return transport.Result{ExitCode: code, Stdout: fl.buf.Bytes(), Stderr: stderr.buf.Bytes()}
}

// cleanup deletes the run's files, first killing the command if it may
// still be running. It uses its own context: the job's may be cancelled.
func (c *Client) cleanup(f runFiles, finished bool) {
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
	defer cancel()
	if !finished {
		_ = c.r.start(ctx, killCommandLine(f.id))
	}
	files := []winPath{f.script, f.out, f.err, f.rc}
	for attempt := 0; attempt < 3 && len(files) > 0; attempt++ {
		if attempt > 0 {
			// A killed process may hold its output file for a moment.
			select {
			case <-ctx.Done():
				return
			case <-time.After(removeRetryDelay):
			}
		}
		var left []winPath
		for _, p := range files {
			if err := c.r.remove(ctx, p); err != nil {
				left = append(left, p)
			}
		}
		files = left
	}
}
