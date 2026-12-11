package winrpc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	smb2 "github.com/oiweiwei/go-smb2.fork"

	"github.com/wilminator/patchwright/internal/transport"
)

// fakeWindows is a remote that behaves like a Windows server running our
// command lines: start parses the cmd.exe line, and a goroutine plays the
// part of PowerShell by writing the output and exit-code files.
type fakeWindows struct {
	mu      sync.Mutex
	files   map[winPath][]byte
	starts  []string
	removed []winPath
	// run decides what the "script" does. It gets the script text and a
	// function that appends to stdout/stderr; it returns the exit code.
	// Returning ok=false means the command never starts.
	run      func(script string, emit func(stream string, s string)) (code int, ok bool)
	startErr error
	closed   bool
}

func newFake() *fakeWindows { return &fakeWindows{files: map[winPath][]byte{}} }

func (f *fakeWindows) writeFile(_ context.Context, p winPath, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[p] = b
	return nil
}

func (f *fakeWindows) readFrom(_ context.Context, p winPath, off int64) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.files[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if off > int64(len(b)) {
		return nil, fmt.Errorf("offset %d past end %d", off, len(b))
	}
	return bytes.Clone(b[off:]), nil
}

func (f *fakeWindows) remove(_ context.Context, p winPath) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.files, p)
	f.removed = append(f.removed, p)
	return nil
}

var runLine = regexp.MustCompile(`-File %SystemRoot%\\(Temp\\patchwright-rpc-[0-9a-f]+)\.ps1 1>`)

func (f *fakeWindows) start(_ context.Context, cmdline string) error {
	f.mu.Lock()
	f.starts = append(f.starts, cmdline)
	err := f.startErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	m := runLine.FindStringSubmatch(cmdline)
	if m == nil {
		return nil // e.g. the kill command
	}
	base := m[1]
	p := func(ext string) winPath { return winPath{"ADMIN$", base + ext} }
	f.mu.Lock()
	script := string(f.files[p(".ps1")])
	f.mu.Unlock()
	go func() {
		emit := func(stream, s string) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.files[p("."+stream)] = append(f.files[p("."+stream)], s...)
		}
		code, started := 0, true
		if f.run != nil {
			code, started = f.run(script, emit)
		}
		if !started {
			return // no files at all, as when cmd.exe is blocked
		}
		emit("out", "")
		emit("err", "")
		emit("rc", fmt.Sprintf("%d \r\n", code))
	}()
	return nil
}

func (f *fakeWindows) close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeWindows) leftovers() []winPath {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []winPath
	for p := range f.files {
		out = append(out, p)
	}
	return out
}

func fastPolling(t *testing.T) {
	t.Helper()
	oldMin, oldMax, oldGrace, oldRetry := minPoll, maxPoll, startGrace, removeRetryDelay
	minPoll, maxPoll, startGrace, removeRetryDelay = time.Millisecond, 5*time.Millisecond, 200*time.Millisecond, time.Millisecond
	t.Cleanup(func() { minPoll, maxPoll, startGrace, removeRetryDelay = oldMin, oldMax, oldGrace, oldRetry })
}

func testClient(f *fakeWindows) *Client {
	return &Client{cfg: Config{Address: "win1", DialTimeout: time.Second}, r: f}
}

func TestRunCollectsOutputAndExitCode(t *testing.T) {
	fastPolling(t)
	f := newFake()
	var gotScript string
	f.run = func(script string, emit func(string, string)) (int, bool) {
		gotScript = script
		emit("out", "hello ")
		time.Sleep(10 * time.Millisecond) // output arrives over several polls
		emit("out", "world\r\n")
		emit("err", "warning\r\n")
		return 3, true
	}
	c := testClient(f)
	var live bytes.Buffer
	res, err := c.Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: "Write-Output 'hi'", Stdout: &live})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || string(res.Stdout) != "hello world\r\n" || string(res.Stderr) != "warning\r\n" {
		t.Errorf("result = %d %q %q", res.ExitCode, res.Stdout, res.Stderr)
	}
	if live.String() != "hello world\r\n" {
		t.Errorf("streamed %q", live.String())
	}
	// The script travels as a UTF-8 .ps1 with BOM and our prelude.
	if !strings.HasPrefix(gotScript, "\xef\xbb\xbf$ProgressPreference") || !strings.HasSuffix(gotScript, "Write-Output 'hi'") {
		t.Errorf("script file = %q", gotScript)
	}
	if left := f.leftovers(); len(left) != 0 {
		t.Errorf("files left behind: %v", left)
	}
	if len(f.starts) != 1 {
		t.Errorf("starts = %d, want 1 (no kill for a finished command)", len(f.starts))
	}
}

func TestRunRejectsPOSIX(t *testing.T) {
	_, err := testClient(newFake()).Run(context.Background(), transport.Command{Shell: transport.POSIX, Script: "uname"})
	if !errors.Is(err, ErrShellNotSupported) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunStartFailureCleansUp(t *testing.T) {
	fastPolling(t)
	f := newFake()
	f.startErr = errors.New("ERROR_ACCESS_DENIED")
	_, err := testClient(f).Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: "x"})
	if err == nil || !strings.Contains(err.Error(), "start command") {
		t.Fatalf("err = %v", err)
	}
	if left := f.leftovers(); len(left) != 0 {
		t.Errorf("script left behind: %v", left)
	}
}

func TestRunNeverStarted(t *testing.T) {
	fastPolling(t)
	f := newFake()
	f.run = func(string, func(string, string)) (int, bool) { return 0, false }
	_, err := testClient(f).Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: "x"})
	if !errors.Is(err, errNotStarted) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunCancelKillsCommand(t *testing.T) {
	fastPolling(t)
	f := newFake()
	release := make(chan struct{})
	f.run = func(_ string, emit func(string, string)) (int, bool) {
		emit("out", "working\r\n")
		<-release
		return 0, true
	}
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	res, err := testClient(f).Run(ctx, transport.Command{Shell: transport.PowerShell, Script: "Start-Sleep 600"})
	if !errors.Is(err, context.DeadlineExceeded) || res.ExitCode != -1 {
		t.Fatalf("res %+v err %v", res, err)
	}
	if string(res.Stdout) != "working\r\n" {
		t.Errorf("partial output lost: %q", res.Stdout)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.starts) != 2 || !strings.Contains(f.starts[1], "-EncodedCommand") {
		t.Fatalf("no kill command issued: %q", f.starts)
	}
	m := runLine.FindStringSubmatch(f.starts[0])
	id := strings.TrimPrefix(m[1], `Temp\patchwright-rpc-`)
	if !strings.HasSuffix(f.starts[1], " -EncodedCommand "+transport.EncodePowerShell(killScript(id))) {
		t.Errorf("kill command does not target run %s: %s", id, f.starts[1])
	}
}

func TestCommandLine(t *testing.T) {
	f := newRunFiles("abc123")
	got := commandLine(f)
	want := `%COMSPEC% /D /Q /V:OFF /C start "" /B %COMSPEC% /D /Q /V:ON /C "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File %SystemRoot%\Temp\patchwright-rpc-abc123.ps1 1>%SystemRoot%\Temp\patchwright-rpc-abc123.out 2>%SystemRoot%\Temp\patchwright-rpc-abc123.err & >%SystemRoot%\Temp\patchwright-rpc-abc123.rc echo !ERRORLEVEL!"`
	if got != want {
		t.Errorf("commandLine =\n%s\nwant\n%s", got, want)
	}
	// The service's binary path must stay well under the Service Control
	// Manager's practical limits.
	if len(got) > 1024 {
		t.Errorf("command line is %d characters", len(got))
	}
}

func TestParseExitCode(t *testing.T) {
	for in, want := range map[string]struct {
		code int
		done bool
	}{
		"":        {0, false},
		" \r\n":   {0, false},
		"0 \r\n":  {0, true},
		"42 \r\n": {42, true},
		"-1\r\n":  {-1, true},
		"junk":    {-1, true},
	} {
		code, done := parseExitCode([]byte(in))
		if code != want.code || done != want.done {
			t.Errorf("%q: got %d %v", in, code, done)
		}
	}
}

func TestPut(t *testing.T) {
	f := newFake()
	c := testClient(f)
	if err := c.Put(context.Background(), `C:\ProgramData\Patchwright\x\worker.ps1`, strings.NewReader("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := string(f.files[winPath{"C$", `ProgramData\Patchwright\x\worker.ps1`}]); got != "data" {
		t.Errorf("file = %q", got)
	}
	if err := c.Put(context.Background(), `worker.ps1`, strings.NewReader(""), 0); err == nil {
		t.Error("relative path accepted")
	}
}

func TestSharePath(t *testing.T) {
	ok := map[string]winPath{
		`C:\a\b.txt`:    {"C$", `a\b.txt`},
		`d:/x/y.msi`:    {"D$", `x\y.msi`},
		`C:\\a\b.txt`:   {"C$", `a\b.txt`},
		`E:\file.bin`:   {"E$", `file.bin`},
		`C:\Temp\a.ps1`: {"C$", `Temp\a.ps1`},
	}
	for in, want := range ok {
		got, err := sharePath(in)
		if err != nil || got != want {
			t.Errorf("%s: got %v %v, want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "file.txt", `\\server\share\f`, `C:`, `C:\`, `C:\dir\`, `C:\a\..\b`, `1:\a`, `C:a.txt`} {
		if p, err := sharePath(bad); err == nil {
			t.Errorf("%q accepted as %v", bad, p)
		}
	}
}

func TestWithDefaults(t *testing.T) {
	cfg, err := withDefaults(Config{Address: "win1", Username: "u"})
	if err != nil || cfg.Port != 445 || cfg.DialTimeout != DefaultDialTimeout {
		t.Errorf("defaults: %+v %v", cfg, err)
	}
	if _, err := withDefaults(Config{Address: "10.0.0.5", Username: "a@b.c", Auth: AuthKerberos}); err == nil {
		t.Error("Kerberos to an IP address accepted")
	}
	cfg, err = withDefaults(Config{Address: "win1.corp.example.com.", Username: "a@b.c", Auth: AuthKerberos})
	if err != nil || cfg.Address != "win1.corp.example.com" {
		t.Errorf("trailing dot: %q %v", cfg.Address, err)
	}
	if _, err := withDefaults(Config{Address: "w", Username: "u", Auth: "basic"}); err == nil {
		t.Error("unknown auth accepted")
	}
	if _, err := withDefaults(Config{Username: "u"}); err == nil {
		t.Error("missing address accepted")
	}
}

func TestSecurityOptions(t *testing.T) {
	if _, err := securityOptions(Config{Username: `CORP\alice`, Auth: AuthKerberos}); err == nil {
		t.Error("NetBIOS domain accepted for Kerberos")
	}
	opts, err := securityOptions(Config{Address: "win1.corp.example.com", Username: "alice@corp.example.com", Password: "pw", Auth: AuthKerberos})
	if err != nil || len(opts) != 4 {
		t.Errorf("kerberos options: %d %v", len(opts), err)
	}
	opts, err = securityOptions(Config{Username: `CORP\alice`, Password: "pw"})
	if err != nil || len(opts) != 3 {
		t.Errorf("ntlm options: %d %v", len(opts), err)
	}
}

func TestHint(t *testing.T) {
	cases := map[error]string{
		fmt.Errorf("logon: %w", &smb2.ResponseError{Code: statusLogonFailure}):   "wrong user name or password",
		fmt.Errorf("mount: %w", &smb2.ResponseError{Code: statusAccessDenied}):   "LocalAccountTokenFilterPolicy",
		fmt.Errorf("mount: %w", &smb2.ResponseError{Code: statusBadNetworkName}): "AutoShareServer",
		errors.New("dial tcp 10.0.0.1:445: connect: connection refused"):         "TCP 445",
		errors.New("ROpenSCManagerW: win32: ERROR_ACCESS_DENIED (0x00000005)"):   "local administrator",
		fmt.Errorf("x: %w", errNoSMB3):                                           "SMB 3 with encryption",
	}
	for in, want := range cases {
		got := hint(in)
		if !strings.Contains(got.Error(), want) || !errors.Is(got, in) {
			t.Errorf("hint(%v) = %v, want mention of %q", in, got, want)
		}
	}
	plain := errors.New("something else")
	if hint(plain) != plain {
		t.Error("unrelated error changed")
	}
}

func TestKind(t *testing.T) {
	c := testClient(newFake())
	if c.Kind() != transport.RPC || !c.Kind().WindowsOnly() {
		t.Error("kind")
	}
	f := c.r.(*fakeWindows)
	if err := c.Close(); err != nil || !f.closed {
		t.Error("close not passed on")
	}
}
