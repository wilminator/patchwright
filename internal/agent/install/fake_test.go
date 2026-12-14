package install

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

// golden compares got with testdata/name, or rewrites it with -update.
func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run go test -update to create it)", err)
	}
	if string(want) != got {
		t.Errorf("%s differs from golden file (go test -update to accept):\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

// fakeLinux records every side effect as one line in log, and keeps the
// files it "wrote" so tests can inspect them.
type fakeLinux struct {
	log      []string
	paths    map[string]string // LookPath results
	users    map[string]bool
	groups   map[string]bool
	files    map[string]string
	failRuns map[string]error // keyed by command name
	// visudoRejects makes visudo fail on files containing this text,
	// imitating a sudo that doesn't know a setting (sudo-rs: requiretty).
	visudoRejects string
}

func newFakeLinux() *fakeLinux {
	return &fakeLinux{
		paths: map[string]string{
			"systemctl": "/usr/bin/systemctl", "sudo": "/usr/bin/sudo", "visudo": "/usr/sbin/visudo",
			"useradd": "/usr/sbin/useradd", "groupadd": "/usr/sbin/groupadd", "usermod": "/usr/sbin/usermod",
			"userdel": "/usr/sbin/userdel", "groupdel": "/usr/sbin/groupdel",
			"nologin": "/usr/sbin/nologin", "/usr/sbin/nologin": "/usr/sbin/nologin",
			"apt-get": "/usr/bin/apt-get", "dpkg": "/usr/bin/dpkg", "shutdown": "/usr/sbin/shutdown",
		},
		users: map[string]bool{}, groups: map[string]bool{}, files: map[string]string{}, failRuns: map[string]error{},
	}
}

func (f *fakeLinux) LookPath(n string) (string, error) {
	if p, ok := f.paths[n]; ok {
		return p, nil
	}
	return "", fs.ErrNotExist
}

func (f *fakeLinux) Run(name string, args ...string) error {
	f.log = append(f.log, "run "+name+" "+strings.Join(args, " "))
	if err := f.failRuns[name]; err != nil {
		return err
	}
	if f.visudoRejects != "" && strings.HasSuffix(name, "visudo") && len(args) == 2 &&
		strings.Contains(f.files[args[1]], f.visudoRejects) {
		return errors.New("syntax error: unknown setting")
	}
	switch name {
	case "groupadd", "addgroup":
		f.groups[args[len(args)-1]] = true
	case "useradd", "adduser":
		f.users[args[len(args)-1]] = true
	case "userdel", "deluser":
		delete(f.users, args[0])
	case "groupdel", "delgroup":
		delete(f.groups, args[0])
	}
	return nil
}

func (f *fakeLinux) UserExists(n string) bool  { return f.users[n] }
func (f *fakeLinux) GroupExists(n string) bool { return f.groups[n] }
func (f *fakeLinux) MkdirAll(p string, m fs.FileMode) error {
	f.log = append(f.log, fmt.Sprintf("mkdir %s %#o", p, m))
	return nil
}
func (f *fakeLinux) WriteFile(p string, d []byte, m fs.FileMode) error {
	f.log = append(f.log, fmt.Sprintf("write %s %#o", p, m))
	f.files[p] = string(d)
	return nil
}
func (f *fakeLinux) Rename(a, b string) error {
	f.log = append(f.log, "rename "+a+" "+b)
	f.files[b] = f.files[a]
	delete(f.files, a)
	return nil
}
func (f *fakeLinux) Remove(p string) error    { f.log = append(f.log, "rm "+p); return nil }
func (f *fakeLinux) RemoveAll(p string) error { f.log = append(f.log, "rm -r "+p); return nil }
func (f *fakeLinux) Warn(m string)            { f.log = append(f.log, "warn "+m) }

// fakeWindows is the Windows counterpart.
type fakeWindows struct {
	log    []string
	dc     bool
	users  map[string]bool
	sids   map[string]string
	failOn string
}

func newFakeWindows() *fakeWindows {
	return &fakeWindows{users: map[string]bool{}, sids: map[string]string{
		"patchwright-svc": "S-1-5-21-1-2-3-1001", `CORP\pwagent$`: "S-1-5-21-9-9-9-2001",
	}}
}

func (f *fakeWindows) rec(s string) error {
	f.log = append(f.log, s)
	if f.failOn != "" && strings.HasPrefix(s, f.failOn) {
		return errors.New("injected failure")
	}
	return nil
}
func (f *fakeWindows) StopProcesses(prefix string) error { return f.rec("stop processes " + prefix) }

func (f *fakeWindows) IsDomainController() (bool, error) { return f.dc, nil }
func (f *fakeWindows) UserExists(n string) bool          { return f.users[n] }
func (f *fakeWindows) CreateUser(n, pw, c string) error {
	f.users[n] = true
	return f.rec(fmt.Sprintf("CreateUser %s pw=%s comment=%q", n, pw, c))
}
func (f *fakeWindows) SetPassword(n, pw string) error {
	return f.rec(fmt.Sprintf("SetPassword %s pw=%s", n, pw))
}
func (f *fakeWindows) DeleteUser(n string) error { delete(f.users, n); return f.rec("DeleteUser " + n) }
func (f *fakeWindows) LookupSID(a string) (string, error) {
	if s, ok := f.sids[a]; ok {
		return s, nil
	}
	return "", errors.New("not found")
}
func (f *fakeWindows) AddToAdministrators(s string) error { return f.rec("AddToAdministrators " + s) }
func (f *fakeWindows) RemoveFromAdministrators(s string) error {
	return f.rec("RemoveFromAdministrators " + s)
}
func (f *fakeWindows) AddRights(s string, r []string) error {
	return f.rec("AddRights " + s + " " + strings.Join(r, ","))
}
func (f *fakeWindows) RemoveRights(s string, r []string) error {
	return f.rec("RemoveRights " + s + " " + strings.Join(r, ","))
}
func (f *fakeWindows) SetDirACL(d string, sids []string) error {
	return f.rec("SetDirACL " + d + " " + strings.Join(sids, ","))
}
func (f *fakeWindows) RemoveService(n string) error { return f.rec("RemoveService " + n) }
func (f *fakeWindows) CreateService(c ServiceConfig) error {
	return f.rec(fmt.Sprintf("CreateService %s bin=%s args=%q start=%q pw=%q", c.Name, c.Binary, c.Args, c.StartName, c.Password))
}
func (f *fakeWindows) Warn(m string) { f.log = append(f.log, "warn "+m) }

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

func writeTestFile(p string, b []byte) error { return os.WriteFile(p, b, 0o600) }
