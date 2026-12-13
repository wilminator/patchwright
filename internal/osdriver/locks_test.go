package osdriver

import (
	"context"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func scripts(ft *fake.Transport) string {
	var sb strings.Builder
	for _, c := range ft.Commands {
		sb.WriteString(c.Script + "\n---\n")
	}
	return sb.String()
}

func TestAptLocks(t *testing.T) {
	ft := fake.New(transport.SSH).On("apt-mark", fake.Response{}).On("printf", fake.Response{}).On("rm -f", fake.Response{})
	d, _ := Get("apt")
	l := d.(Locker)
	res, err := l.ApplyLocks(context.Background(), ft, []LockItem{
		{Kind: LockHold, Name: "nginx"},
		{Kind: LockDeny, Name: "curl", Version: "8.5.0-2ubuntu10.4"},
		{Kind: LockDeny, Name: "openssl", Version: ">=3.0,<3.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	all := scripts(ft)
	if !strings.Contains(all, "apt-mark hold 'nginx'") || !strings.Contains(all, "Pin: version 8.5.0-2ubuntu10.4") || !strings.Contains(all, "Pin-Priority: -1") ||
		!strings.Contains(all, "/etc/apt/preferences.d/patchwright-curl-") {
		t.Errorf("commands:\n%s", all)
	}
	if len(res.Failed) != 1 || res.Failed[0].Item.Name != "openssl" {
		t.Errorf("a range cannot be an apt pin: %+v", res.Failed)
	}
	ft2 := fake.New(transport.SSH).On("apt-mark", fake.Response{}).On("rm -f", fake.Response{})
	if _, err := l.RemoveLocks(context.Background(), ft2, []LockItem{{Kind: LockHold, Name: "nginx"}, {Kind: LockDeny, Name: "curl", Version: "8.5.0-2ubuntu10.4"}}); err != nil {
		t.Fatal(err)
	}
	all = scripts(ft2)
	if !strings.Contains(all, "apt-mark unhold 'nginx'") || !strings.Contains(all, "rm -f '/etc/apt/preferences.d/patchwright-curl-") {
		t.Errorf("remove:\n%s", all)
	}
}

func TestRpmAndZypperLocks(t *testing.T) {
	ft := fake.New(transport.SSH).On("versionlock", fake.Response{})
	d, _ := Get("dnf")
	res, err := d.(Locker).ApplyLocks(context.Background(), ft, []LockItem{{Kind: LockHold, Name: "kernel"}, {Kind: LockDeny, Name: "nginx", Version: "1.24.*"}})
	if err != nil || len(res.Failed) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
	all := scripts(ft)
	for _, want := range []string{"python3-dnf-plugin-versionlock", "dnf -y versionlock add 'kernel'", "dnf -y versionlock exclude 'nginx-1.24.*'"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	y, _ := Get("yum")
	res, _ = y.(Locker).ApplyLocks(context.Background(), fake.New(transport.SSH).On("versionlock", fake.Response{}), []LockItem{{Kind: LockDeny, Name: "nginx", Version: "1.24.0"}})
	if len(res.Failed) != 1 {
		t.Errorf("yum cannot block versions: %+v", res)
	}
	z, _ := Get("zypper")
	ft = fake.New(transport.SSH).On("zypper", fake.Response{})
	res, _ = z.(Locker).ApplyLocks(context.Background(), ft, []LockItem{{Kind: LockHold, Name: "glibc"}, {Kind: LockDeny, Name: "nginx", Version: "1.24.0-1"}, {Kind: LockDeny, Name: "curl", Version: "8.*"}})
	all = scripts(ft)
	if !strings.Contains(all, "zypper -n addlock 'glibc'") || !strings.Contains(all, "zypper -n addlock 'nginx=1.24.0-1'") || len(res.Failed) != 1 || res.Failed[0].Item.Name != "curl" {
		t.Errorf("zypper:\n%s\n%+v", all, res.Failed)
	}
}

func TestLocksRejectBadInput(t *testing.T) {
	d, _ := Get("apt")
	res, _ := d.(Locker).ApplyLocks(context.Background(), fake.New(transport.SSH), []LockItem{
		{Kind: LockHold, Name: "x; rm -rf /"}, {Kind: LockDeny, Name: "x", Version: "1'; id"}, {Kind: "other", Name: "x"},
	})
	if len(res.Failed) != 3 {
		t.Errorf("all three must be refused: %+v", res.Failed)
	}
}

func TestWindowsLockWorkerScript(t *testing.T) {
	s, err := winWorkerScript("lock-worker")
	if err != nil || !strings.Contains(string(s), "IsHidden") {
		t.Fatalf("%v", err)
	}
	r, err := ParseWindowsLockResult([]byte(`{"changed":["KB5034441"],"error":""}`))
	if err != nil || len(r.Changed) != 1 {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := ParseWindowsLockResult([]byte(`{"changed":[],"error":"boom"}`)); err == nil {
		t.Error("a worker error must surface")
	}
}
