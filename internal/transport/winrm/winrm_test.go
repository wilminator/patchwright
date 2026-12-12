package winrm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/wilminator/patchwright/internal/transport"
)

// fakeRemote simulates just enough of a Windows host to exercise the
// command lines we generate: cmd.exe staging-file commands, and the
// PowerShell finalize script (emulated in Go by parsing its literals).
type fakeRemote struct {
	mu       sync.Mutex
	files    map[string]*bytes.Buffer // %TEMP%\name -> content
	written  map[string][]byte        // final destinations
	lines    []string
	corrupt  bool // flip a byte during decode to test verification
	runFn    func(line string, stdout, stderr io.Writer) (int, error)
	sessions int

	// appendFault, when set, is asked about every append command. It
	// returns an error to report, and whether the command ran anyway
	// (only its answer was lost).
	appendFault func(n int) (err error, ran bool)
	appends     int
	sizeFault   error // returned by every size query
}

func newFake() *fakeRemote {
	return &fakeRemote{files: map[string]*bytes.Buffer{}, written: map[string][]byte{}}
}

var (
	reCreate   = regexp.MustCompile(`^type nul >"%TEMP%\\([^"]+)"$`)
	reAppend   = regexp.MustCompile(`^>>"%TEMP%\\([^"]+)" echo ([A-Za-z0-9+/=]+)$`)
	reSize     = regexp.MustCompile(`^for %I in \("%TEMP%\\([^"]+)"\) do @echo %~zI$`)
	reDelete   = regexp.MustCompile(`^del /f /q "(.+)"$`)
	reEncoded  = regexp.MustCompile(`-EncodedCommand ([A-Za-z0-9+/=]+)$`)
	reSrc      = regexp.MustCompile(`Join-Path \$env:TEMP '([^']+)'`)
	reDst      = regexp.MustCompile(`(?m)^\$dst = '((?:[^']|'')*)'$`)
	reExpected = regexp.MustCompile(`if \(\$got -ne '([0-9a-f]+)'\)`)
)

func decodePS(t testing.TB, b64 string) string {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

func (f *fakeRemote) exec(line string, stdout, stderr io.Writer) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lines = append(f.lines, line)
	if len(line) > transport.MaxCommandLine {
		return 1, fmt.Errorf("command line too long: %d", len(line))
	}
	if f.runFn != nil {
		return f.runFn(line, stdout, stderr)
	}
	if m := reCreate.FindStringSubmatch(line); m != nil {
		f.files[m[1]] = &bytes.Buffer{}
		return 0, nil
	}
	if m := reAppend.FindStringSubmatch(line); m != nil {
		b, ok := f.files[m[1]]
		if !ok {
			return 1, nil
		}
		f.appends++
		if f.appendFault != nil {
			if err, ran := f.appendFault(f.appends); err != nil {
				if ran {
					b.WriteString(m[2] + "\r\n")
				}
				return -1, err
			}
		}
		b.WriteString(m[2] + "\r\n")
		return 0, nil
	}
	if m := reSize.FindStringSubmatch(line); m != nil {
		if f.sizeFault != nil {
			return -1, f.sizeFault
		}
		fmt.Fprintf(stdout, "%d\r\n", f.files[m[1]].Len())
		return 0, nil
	}
	if m := reDelete.FindStringSubmatch(line); m != nil {
		return 0, nil
	}
	if m := reEncoded.FindStringSubmatch(line); m != nil {
		script := decodePS(&testing.T{}, m[1])
		src := reSrc.FindStringSubmatch(script)
		dst := reDst.FindStringSubmatch(script)
		want := reExpected.FindStringSubmatch(script)
		if src == nil || dst == nil || want == nil {
			fmt.Fprintf(stdout, "ran: %s", script)
			return 0, nil
		}
		staged, ok := f.files[src[1]]
		if !ok {
			fmt.Fprint(stderr, "no staging file")
			return 1, nil
		}
		delete(f.files, src[1])
		data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(staged.String(), "\r\n", ""))
		if err != nil {
			return 1, nil
		}
		if f.corrupt && len(data) > 0 {
			data[0] ^= 0xff
		}
		name := strings.ReplaceAll(dst[1], "''", "'")
		f.written[name] = data
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != want[1] {
			fmt.Fprint(stderr, "SHA-256 mismatch after upload")
			return 1, nil
		}
		return 0, nil
	}
	return 9009, nil // cmd.exe: command not found
}

func (f *fakeRemote) run(_ context.Context, line string, stdout, stderr io.Writer) (int, error) {
	return f.exec(line, stdout, stderr)
}

func (f *fakeRemote) session() (session, error) {
	f.mu.Lock()
	f.sessions++
	f.mu.Unlock()
	return fakeSession{f}, nil
}

type fakeSession struct{ f *fakeRemote }

func (s fakeSession) run(_ context.Context, line string, stdout, stderr io.Writer) (int, error) {
	return s.f.exec(line, stdout, stderr)
}
func (s fakeSession) close() error { return nil }

func testClient(f *fakeRemote) *Client {
	cfg, _ := withDefaults(Config{Address: "win1", Username: `CORP\patch`})
	return &Client{cfg: cfg, r: f}
}

func TestPutRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, chunkBytes - 1, chunkBytes, 3*chunkBytes + 17} {
		f := newFake()
		c := testClient(f)
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i * 7)
		}
		dst := `C:\Program Files\Patch'wright\agent.exe`
		if err := c.Put(context.Background(), dst, bytes.NewReader(data), 0o755); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(f.written[dst], data) {
			t.Fatalf("size %d: content mismatch", size)
		}
		if len(f.files) != 0 {
			t.Errorf("size %d: staging file left behind", size)
		}
		if f.sessions != 1 {
			t.Errorf("size %d: %d shells, want 1", size, f.sessions)
		}
		for _, l := range f.lines {
			if len(l) > transport.MaxCommandLine {
				t.Errorf("line of %d chars exceeds limit", len(l))
			}
		}
	}
}

func TestPutVerifiesHash(t *testing.T) {
	f := newFake()
	f.corrupt = true
	err := testClient(f).Put(context.Background(), `C:\x.bin`, strings.NewReader("hello"), 0)
	if err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("err = %v, want hash mismatch", err)
	}
}

func TestAppendChunkCommandLength(t *testing.T) {
	line := appendChunkCommand(tempName(".b64"), make([]byte, chunkBytes))
	if len(line) > transport.MaxCommandLine-200 {
		t.Fatalf("chunk line is %d chars; leave headroom under %d", len(line), transport.MaxCommandLine)
	}
	if chunkBytes%3 != 0 {
		t.Fatal("chunkBytes must be a multiple of 3")
	}
}

func TestPsQuote(t *testing.T) {
	if got, want := psQuote(`it's`), `'it''s'`; got != want {
		t.Errorf("got %s want %s", got, want)
	}
	if got := psQuote("a\u2019b"); got != "'a\u2019\u2019b'" {
		t.Errorf("got %s", got)
	}
}

func TestRunPowerShellOnly(t *testing.T) {
	c := testClient(newFake())
	_, err := c.Run(context.Background(), transport.Command{Shell: transport.POSIX, Script: "ls"})
	if !errors.Is(err, ErrShellNotSupported) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunShortAndLong(t *testing.T) {
	f := newFake()
	c := testClient(f)
	var live bytes.Buffer
	res, err := c.Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: "Get-HotFix", Stdout: &live})
	if err != nil || res.ExitCode != 0 {
		t.Fatal(err, res.ExitCode)
	}
	if !strings.Contains(string(res.Stdout), "Get-HotFix") || live.String() != string(res.Stdout) {
		t.Fatalf("stdout %q live %q", res.Stdout, live.String())
	}

	// A long script is uploaded and run with -File, then deleted.
	f = newFake()
	c = testClient(f)
	long := strings.Repeat("Write-Output 'padding'\n", 400)
	if _, err := c.Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: long}); err != nil {
		t.Fatal(err)
	}
	var name string
	for n, data := range f.written {
		name = n
		if !bytes.Equal(data, transport.PowerShellFileBytes(transport.PreparePowerShell(long))) {
			t.Error("uploaded script content differs")
		}
	}
	if !strings.HasPrefix(name, "patchwright-") || !strings.HasSuffix(name, ".ps1") {
		t.Fatalf("uploaded %q", name)
	}
	var sawFile, sawDel bool
	for _, l := range f.lines {
		sawFile = sawFile || l == transport.PowerShellFileCommandLine(name)
		sawDel = sawDel || l == `del /f /q "`+name+`"`
	}
	if !sawFile || !sawDel {
		t.Errorf("file run %v, delete %v; lines: %d", sawFile, sawDel, len(f.lines))
	}
}

func TestRunExitCodeAndTimeout(t *testing.T) {
	f := newFake()
	f.runFn = func(string, io.Writer, io.Writer) (int, error) { return 5, nil }
	res, err := testClient(f).Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: "exit 5"})
	if err != nil || res.ExitCode != 5 {
		t.Fatalf("got %v %d", err, res.ExitCode)
	}

	f = newFake()
	f.runFn = func(string, io.Writer, io.Writer) (int, error) {
		time.Sleep(50 * time.Millisecond)
		return 0, errors.New("operation cancelled")
	}
	_, err = testClient(f).Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: "sleep", Timeout: 10 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}

func TestDefaults(t *testing.T) {
	cfg, err := withDefaults(Config{Address: "h", Username: "u"})
	if err != nil || cfg.Port != 5986 || cfg.UseHTTP {
		t.Fatalf("%+v %v", cfg, err)
	}
	cfg, _ = withDefaults(Config{Address: "h", Username: "u", UseHTTP: true})
	if cfg.Port != 5985 {
		t.Fatalf("http port %d", cfg.Port)
	}
	if _, err := withDefaults(Config{Username: "u"}); err == nil {
		t.Fatal("missing address accepted")
	}
	if isoDuration(90*time.Second) != "PT90S" {
		t.Fatal(isoDuration(90 * time.Second))
	}
}

func TestProbe(t *testing.T) {
	f := newFake()
	f.runFn = func(line string, _, _ io.Writer) (int, error) {
		if line != "echo patchwright" {
			return 1, nil
		}
		return 0, nil
	}
	if err := testClient(f).probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.runFn = func(string, io.Writer, io.Writer) (int, error) { return 0, errors.New("401 unauthorized") }
	if err := testClient(f).probe(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v", err)
	}
}
