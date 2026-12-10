package install

import (
	"strings"
	"testing"
)

func fixedPW() (string, error) { return "PW", nil }

func TestInstallWindowsSequences(t *testing.T) {
	base := WindowsOptions{Binary: `C:\Program Files\Patchwright\patchwright-agent.exe`, ConfigDir: `C:\ProgramData\Patchwright\agent`}
	for _, tc := range []struct {
		name  string
		opts  func(WindowsOptions) WindowsOptions
		setup func(*fakeWindows)
		want  Record
	}{
		{"new-account", func(o WindowsOptions) WindowsOptions { return o }, nil,
			Record{OS: "windows", RunAs: RunAsService, Account: WindowsAccount, Created: true}},
		{"existing-account", func(o WindowsOptions) WindowsOptions { return o },
			func(f *fakeWindows) { f.users[WindowsAccount] = true },
			Record{OS: "windows", RunAs: RunAsService, Account: WindowsAccount}},
		{"system", func(o WindowsOptions) WindowsOptions { o.RunAs = RunAsSystem; return o }, nil,
			Record{OS: "windows", RunAs: RunAsSystem, Account: "LocalSystem"}},
		{"domain-controller", func(o WindowsOptions) WindowsOptions { return o },
			func(f *fakeWindows) { f.dc = true },
			Record{OS: "windows", RunAs: RunAsSystem, Account: "LocalSystem"}},
		{"gmsa", func(o WindowsOptions) WindowsOptions { o.GMSA = `CORP\pwagent$`; return o },
			func(f *fakeWindows) { f.dc = true }, // gMSA works on DCs too
			Record{OS: "windows", RunAs: RunAsGMSA, Account: `CORP\pwagent$`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeWindows()
			if tc.setup != nil {
				tc.setup(f)
			}
			rec, err := InstallWindows(f, tc.opts(base), fixedPW)
			if err != nil {
				t.Fatal(err)
			}
			if *rec != tc.want {
				t.Errorf("record %+v, want %+v", *rec, tc.want)
			}
			golden(t, "install-windows-"+tc.name+".golden", strings.Join(f.log, "\n")+"\n")
		})
	}
}

func TestInstallWindowsStopsOnFailure(t *testing.T) {
	f := newFakeWindows()
	f.failOn = "AddRights"
	if _, err := InstallWindows(f, WindowsOptions{ConfigDir: `C:\x`}, fixedPW); err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(strings.Join(f.log, "\n"), "CreateService") {
		t.Fatal("service registered after a failed step")
	}
}

func TestWindowsValidate(t *testing.T) {
	for _, o := range []WindowsOptions{
		{RunAs: RunAsRoot}, {GMSA: "pwagent"}, {GMSA: `CORP\pwagent`}, {GMSA: `CORP\pwagent$`, RunAs: RunAsSystem},
	} {
		if o.Validate() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

func TestUninstallWindows(t *testing.T) {
	f := newFakeWindows()
	f.users[WindowsAccount] = true
	if err := UninstallWindows(f, &Record{OS: "windows", RunAs: RunAsService, Account: WindowsAccount, Created: true}); err != nil {
		t.Fatal(err)
	}
	g := newFakeWindows()
	if err := UninstallWindows(g, &Record{OS: "windows", RunAs: RunAsGMSA, Account: `CORP\pwagent$`}); err != nil {
		t.Fatal(err)
	}
	s := newFakeWindows()
	if err := UninstallWindows(s, nil); err != nil {
		t.Fatal(err)
	}
	golden(t, "uninstall-windows.golden", "# local account\n"+strings.Join(f.log, "\n")+
		"\n# gmsa\n"+strings.Join(g.log, "\n")+"\n# no record\n"+strings.Join(s.log, "\n")+"\n")
	if f.users[WindowsAccount] {
		t.Error("account not deleted")
	}
}

func TestGeneratePassword(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		p, err := GeneratePassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 48 || seen[p] {
			t.Fatalf("bad or repeated password %q", p)
		}
		seen[p] = true
		if !strings.ContainsAny(p, "0123456789") || strings.ToLower(p) == p || strings.ToUpper(p) == p {
			t.Fatalf("not complex: %q", p)
		}
	}
}

func TestRecordRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if r, err := LoadRecord(dir); r != nil || err != nil {
		t.Fatalf("missing record: %v %v", r, err)
	}
	want := Record{OS: "linux", RunAs: RunAsService, Account: "patchwright", Created: true, SudoMode: SudoFull}
	if err := writeTestFile(dir+"/"+RecordFile, want.Marshal()); err != nil {
		t.Fatal(err)
	}
	got, err := LoadRecord(dir)
	if err != nil || *got != want {
		t.Fatalf("%+v %v", got, err)
	}
}
