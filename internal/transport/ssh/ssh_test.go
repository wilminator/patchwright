package ssh

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

func dialTest(t *testing.T, s *testServer, mutate func(*Config)) (*Client, error) {
	t.Helper()
	cfg := Config{
		Address:     s.addr,
		Port:        s.port,
		Username:    testUser,
		Password:    testPass,
		DialTimeout: 5 * time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := Dial(context.Background(), cfg)
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

func TestRunExitCodesAndStreaming(t *testing.T) {
	s := newTestServer(t)
	c, err := dialTest(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind() != transport.SSH {
		t.Fatal("wrong kind")
	}

	var live bytes.Buffer
	res, err := c.Run(context.Background(), transport.Command{
		Shell:  transport.POSIX,
		Script: "echo 'it'\"'\"'s quoted'; echo oops >&2; exit 3",
		Stdout: &live,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 {
		t.Errorf("exit code = %d, want 3", res.ExitCode)
	}
	if got := string(res.Stdout); got != "it's quoted\n" {
		t.Errorf("stdout = %q", got)
	}
	if got := string(res.Stderr); got != "oops\n" {
		t.Errorf("stderr = %q", got)
	}
	if live.String() != "it's quoted\n" {
		t.Errorf("streamed = %q", live.String())
	}

	res, err = c.Run(context.Background(), transport.Command{Script: "true"})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("true: %v %d", err, res.ExitCode)
	}
}

// A private script (it holds a secret) travels on standard input: the
// command line the server runs, which sudo would log, does not contain it.
func TestRunPrivateScript(t *testing.T) {
	s := newTestServer(t)
	c, err := dialTest(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Run(context.Background(), transport.Command{
		Shell: transport.POSIX, Private: true,
		// $0 is the shell, so /proc shows the command line it was started with.
		Script: "set -eu\nSECRET=pwe_hunter2\ncat\ntr '\\0' ' ' </proc/$$/cmdline\necho\necho \"got $SECRET\"\nexit 4",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 4 {
		t.Errorf("exit code = %d, want 4 (stderr %q)", res.ExitCode, res.Stderr)
	}
	cmdline, rest, _ := strings.Cut(string(res.Stdout), "\n")
	if !strings.Contains(cmdline, `eval "$(cat)"`) || strings.Contains(cmdline, "pwe_") {
		t.Errorf("command line = %q", cmdline)
	}
	if rest != "got pwe_hunter2\n" {
		t.Errorf("stdout after the command line = %q", rest)
	}
}

func TestRunTimeout(t *testing.T) {
	s := newTestServer(t)
	c, err := dialTest(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = c.Run(context.Background(), transport.Command{Script: "sleep 10", Timeout: 200 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout not honored promptly")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Run(ctx, transport.Command{Script: "true"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want canceled", err)
	}

	// The connection is still usable afterwards.
	if res, err := c.Run(context.Background(), transport.Command{Script: "exit 0"}); err != nil || res.ExitCode != 0 {
		t.Fatalf("after timeout: %v %d", err, res.ExitCode)
	}
}

func TestUnsupportedShell(t *testing.T) {
	s := newTestServer(t)
	c, err := dialTest(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(context.Background(), transport.Command{Shell: "fish", Script: "true"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestPosixCommandLine(t *testing.T) {
	if got, want := posixCommandLine("echo 'a'", false), `sh -c 'echo '\''a'\'''`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if got, want := posixCommandLine("id -u", true), `sudo -n sh -c 'id -u'`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}

	cases := []struct {
		user          string
		cfgSudo, need bool
		want          bool
	}{
		{"patch", true, true, true},
		{"patch", false, true, false}, // credential not allowed to sudo
		{"patch", true, false, false}, // command does not need root
		{"root", true, true, false},   // already root
	}
	for _, tc := range cases {
		c := &Client{cfg: Config{Username: tc.user, Sudo: tc.cfgSudo}}
		if got := c.useSudo(transport.Command{Sudo: tc.need}); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
}

func TestHostKeyTOFUAndMismatch(t *testing.T) {
	s := newTestServer(t)

	var seen string
	c, err := dialTest(t, s, func(cfg *Config) {
		cfg.OnNewHostKey = func(fp, ip string) error {
			seen = fp
			if ip != "127.0.0.1" {
				t.Errorf("TOFU ip = %q, want 127.0.0.1", ip)
			}
			return nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != s.fingerprint || c.HostKeyFingerprint() != s.fingerprint {
		t.Fatalf("TOFU saw %q, client %q, want %q", seen, c.HostKeyFingerprint(), s.fingerprint)
	}

	// Pinned and matching: OnNewHostKey must not be called.
	if _, err := dialTest(t, s, func(cfg *Config) {
		cfg.HostKeyFingerprint = s.fingerprint
		cfg.OnNewHostKey = func(string, string) error { t.Error("called for pinned key"); return nil }
	}); err != nil {
		t.Fatal(err)
	}

	// Pinned and different.
	_, err = dialTest(t, s, func(cfg *Config) { cfg.HostKeyFingerprint = "SHA256:not-the-key" })
	if !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("err = %v, want ErrHostKeyMismatch", err)
	}
	var mm *HostKeyMismatchError
	if !errors.As(err, &mm) || mm.Pinned != "SHA256:not-the-key" || mm.Presented != s.fingerprint || mm.RemoteIP != "127.0.0.1" {
		t.Fatalf("mismatch details = %+v, want pinned SHA256:not-the-key presented %s", mm, s.fingerprint)
	}

	// TOFU callback rejects.
	reject := errors.New("no thanks")
	_, err = dialTest(t, s, func(cfg *Config) { cfg.OnNewHostKey = func(string, string) error { return reject } })
	if !errors.Is(err, reject) {
		t.Fatalf("err = %v, want rejection", err)
	}
}

func TestAuthFailure(t *testing.T) {
	s := newTestServer(t)
	if _, err := dialTest(t, s, func(cfg *Config) { cfg.Password = "wrong" }); err == nil {
		t.Fatal("expected auth error")
	}
	if _, err := dialTest(t, s, func(cfg *Config) { cfg.Password = "" }); err == nil {
		t.Fatal("expected config error")
	}
	if _, err := dialTest(t, s, func(cfg *Config) { cfg.PrivateKey = "garbage" }); err == nil {
		t.Fatal("expected key parse error")
	}
}

func TestPut(t *testing.T) {
	s := newTestServer(t)
	c, err := dialTest(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "script.sh")
	data := strings.Repeat("patchwright\n", 50000) // > one SFTP packet
	if err := c.Put(context.Background(), dst, strings.NewReader(data), 0o750); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != data {
		t.Fatalf("content mismatch: %d bytes, want %d", len(got), len(data))
	}
	st, _ := os.Stat(dst)
	if st.Mode().Perm() != 0o750 {
		t.Errorf("mode = %v", st.Mode().Perm())
	}

	// Overwrite truncates.
	if err := c.Put(context.Background(), dst, strings.NewReader("short"), 0); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "short" {
		t.Fatalf("after overwrite = %q", got)
	}

	// The uploaded file is runnable through Run.
	res, err := c.Run(context.Background(), transport.Command{Script: "cat " + dst})
	if err != nil || string(res.Stdout) != "short" {
		t.Fatalf("cat: %v %q", err, res.Stdout)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Put(ctx, dst, strings.NewReader("x"), 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want canceled", err)
	}
}

func TestLooksLikeWindowsPath(t *testing.T) {
	for p, want := range map[string]bool{
		"C:/Temp/x": true, "/c:/x": true, "/tmp/x": false, "x": false, ".patchwright.ps1": false,
	} {
		if looksLikeWindowsPath(p) != want {
			t.Errorf("%q: want %v", p, want)
		}
	}
}

// fakePowerShell installs a "powershell.exe" shell script on the test
// server's PATH. It prints how it was invoked, and for -File it also prints
// the file's content (without the BOM), so we can check the long-script
// fallback end to end without Windows.
const fakePowerShell = `#!/bin/sh
while [ $# -gt 1 ]; do
  case "$1" in
    -EncodedCommand) echo "encoded"; exit 0 ;;
    -File) echo "file $2"; tail -c +4 "$2"; exit 7 ;;
  esac
  shift
done
exit 99
`

func TestRunPowerShell(t *testing.T) {
	s := newTestServer(t)
	if err := os.WriteFile(filepath.Join(s.binDir, "powershell.exe"), []byte(fakePowerShell), 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := dialTest(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}

	res, err := c.Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: "Get-HotFix"})
	if err != nil || string(res.Stdout) != "encoded\n" {
		t.Fatalf("short script: %v %q", err, res.Stdout)
	}

	long := "Write-Output 'x'\n" + strings.Repeat("# padding\n", 600)
	res, err = c.Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: long})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 7 {
		t.Errorf("exit = %d, want 7", res.ExitCode)
	}
	out := string(res.Stdout)
	first, body, _ := strings.Cut(out, "\n")
	if !strings.HasPrefix(first, "file .patchwright-") || !strings.HasSuffix(first, ".ps1") {
		t.Errorf("first line %q", first)
	}
	if body != transport.PreparePowerShell(long) {
		t.Errorf("uploaded script differs")
	}
	// The temporary script was removed.
	if m, _ := filepath.Glob(filepath.Join(s.home, ".patchwright-*")); len(m) != 0 {
		t.Errorf("leftover temp files: %v", m)
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	const fp = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU" // sha256("")
	for _, in := range []string{
		fp,
		"  " + fp + "\n",
		fp + "=",
		"256 " + fp + " root@web1 (ED25519)",
	} {
		got, err := NormalizeFingerprint(in)
		if err != nil || got != fp {
			t.Errorf("NormalizeFingerprint(%q) = %q, %v; want %q", in, got, err, fp)
		}
	}
	for _, in := range []string{
		"",
		"SHA256:short",
		"SHA256:not base64!",
		"MD5:aa:bb:cc",
		"2048 aa:bb:cc:dd root@x (RSA)",
	} {
		if got, err := NormalizeFingerprint(in); err == nil {
			t.Errorf("NormalizeFingerprint(%q) = %q, want error", in, got)
		}
	}
}

// With a sudo password, privileged commands run as "sudo -S": the password
// is the first line of standard input and never part of the command line,
// and a script that follows (Private) is still read by the shell.
func TestRunSudoPassword(t *testing.T) {
	dir := t.TempDir()
	out := dir + "/pw"
	fake := "#!/bin/sh\n[ \"$1\" = -S ] && [ \"$2\" = -p ] && [ -z \"$3\" ] || { echo \"bad sudo args: $*\" >&2; exit 9; }\nshift 3\nread pw\nprintf '%s' \"$pw\" > " + out + "\nprintf '%s' \"$*\" > " + out + ".args\nexec \"$@\"\n"
	if err := os.WriteFile(dir+"/sudo", []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	s := newTestServer(t)
	c, err := dialTest(t, s, func(cfg *Config) { cfg.Sudo, cfg.SudoPassword = true, "pw-for-sudo" })
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []bool{false, true} {
		res, err := c.Run(context.Background(), transport.Command{Shell: transport.POSIX, Sudo: true, Private: private,
			Script: "echo ran; read x; echo \"[$x]\""})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("private=%v: %v exit %d stderr %q", private, err, res.ExitCode, res.Stderr)
		}
		if string(res.Stdout) != "ran\n[]\n" {
			t.Errorf("private=%v stdout = %q: the password leaked into the script's input", private, res.Stdout)
		}
		got, _ := os.ReadFile(out)
		args, _ := os.ReadFile(out + ".args")
		if string(got) != "pw-for-sudo" || strings.Contains(string(args), "pw-for-sudo") {
			t.Errorf("password %q, command %q", got, args)
		}
		os.Remove(out)
	}
}
