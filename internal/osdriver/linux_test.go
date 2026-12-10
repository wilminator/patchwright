package osdriver

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// linuxFixture reads a file from testdata or fails the test.
func linuxFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// linuxPhaseTransport lets an install test see the server "before" and
// "after" the package manager ran: commands go to Before until a script
// containing Trigger runs, then to After. fake.Transport alone always
// returns the same output for a given command.
type linuxPhaseTransport struct {
	Before, After *fake.Transport
	Trigger       string
	switched      bool
	Scripts       []string
}

func (p *linuxPhaseTransport) Kind() transport.Kind { return transport.SSH }
func (p *linuxPhaseTransport) Run(ctx context.Context, c transport.Command) (transport.Result, error) {
	p.Scripts = append(p.Scripts, c.Script)
	cur := p.Before
	if p.switched {
		cur = p.After
	}
	if strings.Contains(c.Script, p.Trigger) {
		p.switched = true
	}
	return cur.Run(ctx, c)
}
func (p *linuxPhaseTransport) Put(context.Context, string, io.Reader, fs.FileMode) error { return nil }
func (p *linuxPhaseTransport) Close() error                                              { return nil }

func TestLinuxDriversRegistered(t *testing.T) {
	for _, n := range []string{"apt", "dnf", "yum", "zypper"} {
		d, ok := Get(n)
		if !ok || d.Name() != n {
			t.Errorf("driver %q not registered", n)
		}
	}
}

func TestDetectLinux(t *testing.T) {
	ft := fake.New(transport.SSH).On("os-release", fake.Response{Stdout: linuxFixture(t, "amzn-2023.os-release")})
	info, err := DetectLinux(context.Background(), ft)
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != "amzn" || info.Version != "2023" || info.Family != "linux" {
		t.Errorf("got %+v", info)
	}
}

func TestLinuxQuote(t *testing.T) {
	if got := linuxQuote("it's"); got != `'it'\''s'` {
		t.Errorf("got %s", got)
	}
}

func TestLinuxValidateNames(t *testing.T) {
	if err := linuxValidateNames([]string{"openssl-libs", "libstdc++6", "glibc.x86_64", "libc6:amd64"}); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"--allow-unauthenticated", "a;rm -rf /", "a b", "$(id)", ""} {
		if linuxValidateNames([]string{bad}) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLinuxSelectAndSettle(t *testing.T) {
	ups := []model.Update{
		{Name: "openssl", Arch: "x86_64", CurrentVersion: "1", NewVersion: "3", Security: true},
		{Name: "tzdata", Arch: "noarch", CurrentVersion: "a", NewVersion: "b"},
		{Name: "kernel", Arch: "x86_64", CurrentVersion: "5", NewVersion: "6", Security: true},
	}
	if got := linuxSelect(ups, model.InstallParams{}); len(got) != 3 {
		t.Errorf("all: %d", len(got))
	}
	if got := linuxSelect(ups, model.InstallParams{SecurityOnly: true}); len(got) != 2 {
		t.Errorf("security: %d", len(got))
	}
	if got := linuxSelect(ups, model.InstallParams{Packages: []string{"tzdata.noarch", "kernel"}, SecurityOnly: true}); len(got) != 1 || got[0].Name != "kernel" {
		t.Errorf("named+security: %+v", got)
	}
	after := []model.Update{
		{Name: "openssl", Arch: "x86_64", CurrentVersion: "2", NewVersion: "3"}, // moved: installed
		{Name: "tzdata", Arch: "noarch", CurrentVersion: "a", NewVersion: "b"},  // unchanged: failed
	}
	inst, failed := linuxSettle(ups, after)
	if len(inst) != 2 || len(failed) != 1 || failed[0].Name != "tzdata" {
		t.Errorf("installed=%v failed=%v", inst, failed)
	}
}

func TestLinuxRebootIsDelayedAndSudo(t *testing.T) {
	for _, n := range []string{"apt", "dnf", "yum", "zypper"} {
		d, _ := Get(n)
		ft := fake.New(transport.SSH).On("systemctl reboot", fake.Response{})
		if err := d.Reboot(context.Background(), ft); err != nil {
			t.Fatal(err)
		}
		c := ft.Commands[0]
		if !c.Sudo || !strings.Contains(c.Script, "nohup") || !strings.Contains(c.Script, "sleep 2") {
			t.Errorf("%s: reboot command %+v", n, c)
		}
	}
}

func TestLinuxSeverity(t *testing.T) {
	for in, want := range map[string]string{"medium": "Moderate", "Important": "Important", "critical": "Critical", "low": "Low", "unspecified": "", "": ""} {
		if got := linuxSeverity(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
