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
	"testing/iotest"
	"time"
	"unicode/utf16"

	"github.com/wilminator/patchwright/internal/transport"
)

// fakeRemote simulates just enough of a Windows host to exercise the
// command lines we generate: PowerShell commands, and Put's receiveScript
// (emulated in Go by parsing its literals).
type fakeRemote struct {
	mu      sync.Mutex
	written map[string][]byte // final destinations
	lines   []string
	sends   [][]byte // input of the last runInput
	corrupt bool     // flip a byte on the way to test verification
	cut     bool     // lose the end line
	runFn   func(line string, stdout, stderr io.Writer) (int, error)
}

func newFake() *fakeRemote {
	return &fakeRemote{written: map[string][]byte{}}
}

var (
	reDelete  = regexp.MustCompile(`^del /f /q "(.+)"$`)
	reEncoded = regexp.MustCompile(`-EncodedCommand ([A-Za-z0-9+/=]+)$`)
	reDst     = regexp.MustCompile(`(?m)^\$dst = '((?:[^']|'')*)'$`)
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
	if m := reDelete.FindStringSubmatch(line); m != nil {
		return 0, nil
	}
	if m := reEncoded.FindStringSubmatch(line); m != nil {
		fmt.Fprintf(stdout, "ran: %s", decodePS(&testing.T{}, m[1]))
		return 0, nil
	}
	return 9009, nil // cmd.exe: command not found
}

func (f *fakeRemote) run(_ context.Context, line string, stdout, stderr io.Writer) (int, error) {
	return f.exec(line, stdout, stderr)
}

func (f *fakeRemote) runInput(_ context.Context, line string, next func() ([]byte, error), _, stderr io.Writer) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lines = append(f.lines, line)
	f.sends = nil
	var in bytes.Buffer
	for {
		b, err := next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return -1, err
		}
		f.sends = append(f.sends, append([]byte(nil), b...))
		in.Write(b)
	}
	m := reEncoded.FindStringSubmatch(line)
	if m == nil {
		return 9009, nil
	}
	dst := reDst.FindStringSubmatch(decodePS(&testing.T{}, m[1]))
	data := []byte{}
	for _, l := range strings.Split(in.String(), "\r\n") {
		if want, ok := strings.CutPrefix(l, "."); ok && !f.cut {
			if f.corrupt {
				data[0] ^= 0xff
			}
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != want {
				fmt.Fprint(stderr, "SHA-256 mismatch after upload")
				return 1, nil
			}
			f.written[strings.ReplaceAll(dst[1], "''", "'")] = data
			return 0, nil
		}
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(l, "."))
		if err == nil {
			data = append(data, b...)
		}
	}
	fmt.Fprint(stderr, "upload was cut off")
	return 1, nil
}
func testClient(f *fakeRemote) *Client {
	cfg, _ := withDefaults(Config{Address: "win1", Username: `CORP\patch`})
	return &Client{cfg: cfg, r: f}
}

func TestPutRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, inputBytes - 1, inputBytes, 3*inputBytes + 17} {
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
		if len(f.lines) != 1 {
			t.Errorf("size %d: %d commands, want 1", size, len(f.lines))
		}
		// Base64 again inside a SOAP message, with room for its headers,
		// must stay under Windows' 500 KB limit.
		for _, s := range f.sends {
			if n := base64.StdEncoding.EncodedLen(len(s)); n > 450_000 {
				t.Errorf("size %d: a request of %d characters", size, n)
			}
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

func TestPutCutOff(t *testing.T) {
	f := newFake()
	f.cut = true
	err := testClient(f).Put(context.Background(), `C:\x.bin`, strings.NewReader("hello"), 0)
	if err == nil || !strings.Contains(err.Error(), "cut off") {
		t.Fatalf("err = %v", err)
	}
}

func TestPutSourceError(t *testing.T) {
	broken := errors.New("disk gone")
	f := newFake()
	err := testClient(f).Put(context.Background(), `C:\x.bin`, iotest.ErrReader(broken), 0)
	if !errors.Is(err, broken) {
		t.Fatalf("err = %v", err)
	}
	// The stopped script leaves its partial file, so Put removes it.
	if last := f.lines[len(f.lines)-1]; !regexp.MustCompile(`^del /f /q "C:\\x\.bin\.patchwright-\w+\.part"$`).MatchString(last) {
		t.Errorf("partial file not removed; last command %q", last)
	}
}

// A path of Windows' classic maximum length must still fit the command line.
func TestPutLongPath(t *testing.T) {
	dst := `C:\` + strings.Repeat("a", 257)
	if err := testClient(newFake()).Put(context.Background(), dst, strings.NewReader("hello"), 0); err != nil {
		t.Fatal(err)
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
