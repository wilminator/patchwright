package discovery

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/pslint"
	"github.com/wilminator/patchwright/internal/transport"
)

// localSh runs POSIX scripts with the local /bin/sh, so the shell scripts
// are tested for real against a temp directory tree.
type localSh struct{ t *testing.T }

func (localSh) Kind() transport.Kind { return transport.SSH }
func (l localSh) Run(ctx context.Context, c transport.Command) (transport.Result, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", c.Script)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code, err = ee.ExitCode(), nil
	}
	return transport.Result{ExitCode: code, Stdout: out.Bytes(), Stderr: errb.Bytes()}, err
}
func (localSh) Put(context.Context, string, io.Reader, fs.FileMode) error { return nil }
func (localSh) Close() error                                              { return nil }

type memStore struct {
	defs  []Definition
	saved []Finding
	meta  ScanMeta
}

func (m *memStore) GetDefinitions(_ context.Context, ids []int64) ([]Definition, error) {
	var out []Definition
	for _, d := range m.defs {
		for _, id := range ids {
			if d.ID == id {
				out = append(out, d)
			}
		}
	}
	return out, nil
}
func (m *memStore) SaveScan(_ context.Context, meta ScanMeta, f []Finding) error {
	m.meta, m.saved = meta, f
	return nil
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// A JDK unzipped into a temp dir, a fake log4j jar and an excluded tree:
// the whole find + probe + version pipeline over a real shell.
func TestScanLinuxEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a POSIX shell with find")
	}
	root := t.TempDir()
	write(t, filepath.Join(root, "opt/jdk-17/release"), "IMPLEMENTOR=\"Eclipse\"\nJAVA_VERSION=\"17.0.9\"\n", 0o644)
	write(t, filepath.Join(root, "opt/jdk-17/bin/java"), "#!/bin/sh\necho 'openjdk version \"17.0.9\"' >&2\n", 0o755)
	write(t, filepath.Join(root, "srv/app/lib/log4j-core-2.14.1.jar"), "not really a zip", 0o644)
	write(t, filepath.Join(root, "skip/me/java"), "#!/bin/sh\n", 0o755)
	write(t, filepath.Join(root, "deep/a/b/c/d/e/java"), "#!/bin/sh\n", 0o755)
	write(t, filepath.Join(root, "lib/libssl.so.3"), "xxxx OpenSSL 3.0.2 15 Mar 2022 yyyy", 0o644)

	defs := []Definition{
		{ID: 1, Key: "java", Name: "Java", OSFamily: "any", Patterns: []string{"java"}, VersionMethods: []VersionMethod{
			{Kind: MethodReleaseFile, Arg: "../release", Regex: `JAVA_VERSION="([^"]+)"`},
			{Kind: MethodCommand, Arg: "-version", Regex: `version "([^"]+)"`}}},
		{ID: 2, Key: "log4j", Name: "Log4j", OSFamily: "any", Patterns: []string{"log4j-core-*.jar"}, VersionMethods: []VersionMethod{
			{Kind: MethodFilename, Regex: `log4j-core-(\d+(?:\.\d+)+)\.jar`}}},
		{ID: 3, Key: "openssl", Name: "OpenSSL libs", OSFamily: "any", Patterns: []string{"libssl.so*"}, VersionMethods: []VersionMethod{
			{Kind: MethodBinaryStrings, Regex: `OpenSSL ([0-9]+\.[0-9]+\.[0-9]+[a-z]*)`}}},
		{ID: 4, Key: "winonly", Name: "Windows only", OSFamily: "windows", Patterns: []string{"java"}},
	}
	st := &memStore{defs: defs}
	var log bytes.Buffer
	sum, err := (&Scanner{Store: st}).Run(context.Background(), localSh{t}, model.Server{ID: 7, Name: "lab", OSFamily: "linux"}, 99,
		JobParams{DefinitionIDs: []int64{1, 2, 3, 4}, Options: Options{
			RootsLinux: []string{root}, ExcludesLinux: []string{filepath.Join(root, "skip")}, MaxDepth: 5}}, &log)
	if err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	got := map[string]Finding{}
	for _, f := range st.saved {
		got[strings.TrimPrefix(f.Path, root)] = f
	}
	if f, ok := got["/opt/jdk-17/bin/java"]; !ok || f.Version != "17.0.9" || f.VersionFrom != MethodReleaseFile {
		t.Errorf("java: %+v\n%s", f, log.String())
	}
	if f := got["/srv/app/lib/log4j-core-2.14.1.jar"]; f.Version != "2.14.1" || f.DefinitionID != 2 || f.SHA256 == "" || f.SizeBytes == 0 {
		t.Errorf("log4j: %+v", f)
	}
	if f := got["/lib/libssl.so.3"]; f.Version != "3.0.2" {
		t.Errorf("libssl: %+v", f)
	}
	if _, ok := got["/skip/me/java"]; ok {
		t.Error("excluded directory was scanned")
	}
	if _, ok := got["/deep/a/b/c/d/e/java"]; ok {
		t.Error("max depth ignored")
	}
	for _, f := range st.saved {
		if f.DefinitionID == 4 {
			t.Error("a windows-only definition matched a Linux server")
		}
		if f.ManagedBy != "none" && f.ManagedBy != "dpkg" && f.ManagedBy != "rpm" {
			t.Errorf("odd managed_by %q", f.ManagedBy)
		}
	}
	if !sum.Complete || sum.Findings != len(st.saved) {
		t.Errorf("summary %+v", sum)
	}
}

func TestScanLinuxMaxFilesMarksIncomplete(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip()
	}
	root := t.TempDir()
	for _, n := range []string{"a", "b", "c", "d"} {
		write(t, filepath.Join(root, n, "java"), "x", 0o755)
	}
	st := &memStore{defs: []Definition{{ID: 1, Key: "java", Name: "Java", OSFamily: "any", Patterns: []string{"java"}}}}
	sum, err := (&Scanner{Store: st}).Run(context.Background(), localSh{t}, model.Server{ID: 1, OSFamily: "linux"}, 0,
		JobParams{DefinitionIDs: []int64{1}, Options: Options{RootsLinux: []string{root}, MaxFiles: 2}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Complete || len(st.saved) != 2 || st.meta.Complete || st.meta.Note == "" {
		t.Errorf("want incomplete with 2 findings: %+v meta=%+v", sum, st.meta)
	}
}

// A binary that prints structural markers must not be able to forge
// findings for other files.
func TestEvidenceCannotForgeRecords(t *testing.T) {
	out := markerBegin + "\n@@F\t/opt/java\n@@real\t/opt/java\n@@own\tnone\t\n@@M\tcommand\t-version\n" +
		"| @@F\t/etc/shadow\n| @@E\n| version \"9.9\"\n@@E\n" + markerEnd + "\n"
	res, err := parseProbe(out, false)
	if err != nil || len(res) != 1 || res[0].Path != "/opt/java" {
		t.Fatalf("%v %+v", err, res)
	}
	ev := res[0].Evidence[methodKey("command", "-version")]
	if !strings.Contains(ev, "@@F") || !strings.Contains(ev, `version "9.9"`) {
		t.Errorf("evidence not kept intact: %q", ev)
	}
}

func TestParseFindWindows(t *testing.T) {
	out := "junk banner\n" + markerBegin + "\n@@P\t" + b64(`C:\tools\jdk\bin\java.exe`) + "\n@@P\t" + b64(`C:\Users\Zoë\x\java.exe`) +
		"\n@@MISSING\t" + b64(`D:\`) + "\n@@TIMEOUT\n@@ELAPSED\t1500\n" + markerEnd + "\ntrailing\n"
	fr, err := parseFind(out, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr.Paths) != 2 || fr.Paths[1] != `C:\Users\Zoë\x\java.exe` || !fr.TimedOut || fr.ElapsedMs != 1500 || fr.Missing[0] != `D:\` {
		t.Errorf("%+v", fr)
	}
	if _, err := parseFind("no markers", false); err == nil {
		t.Error("missing markers must be an error")
	}
}

func TestWindowsScriptsArePS4AndASCII(t *testing.T) {
	o, _ := Options{RootsWindows: []string{`D:\Zoë`}, ExcludesWindows: []string{`%SystemRoot%\WinSxS`}}.Resolve()
	files := []probeFile{{Path: `C:\Users\Zoë\java.exe`, Methods: []VersionMethod{
		{Kind: MethodFileVersion, Arg: "ProductVersion"}, {Kind: MethodReleaseFile, Arg: "../release"},
		{Kind: MethodCommand, Arg: "-version"}, {Kind: MethodJarManifest}, {Kind: MethodBinaryStrings, Regex: "OpenSSL [0-9]+"}}}}
	for name, s := range map[string]string{
		"find":  findScriptWindows(o, []string{"java.exe", "Zoë*.exe"}),
		"probe": probeScriptWindows(o, files),
	} {
		if p := pslint.PS4Problems(s); len(p) > 0 {
			t.Errorf("%s not PS4: %v", name, p)
		}
		if p := pslint.ScriptProblems(s); len(p) > 0 {
			t.Errorf("%s: %v", name, p)
		}
	}
}

func TestShellScriptsAreSyntacticallyValid(t *testing.T) {
	if _, err := exec.LookPath("dash"); err != nil {
		t.Skip("dash not installed")
	}
	o, _ := Options{RootsLinux: []string{"/opt/it's"}}.Resolve()
	files := []probeFile{{Path: "/opt/a b/java", Methods: []VersionMethod{
		{Kind: MethodCommand, Arg: "-version"}, {Kind: MethodReleaseFile, Arg: "../release|../../release"},
		{Kind: MethodJarManifest}, {Kind: MethodBinaryStrings, Regex: "x"}}}}
	for name, s := range map[string]string{"find": findScriptLinux(o, []string{"java"}), "probe": probeScriptLinux(o, files)} {
		cmd := exec.Command("dash", "-n", "-c", s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

func TestBuiltinsAreValid(t *testing.T) {
	defs, err := Builtins()
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) < 20 {
		t.Errorf("only %d built-ins", len(defs))
	}
	// Every pattern in a built-in must be matched by something sensible, and
	// the java definition must understand a typical release file.
	for _, d := range defs {
		if d.Key == "java" {
			v, from := deriveVersion(d, "linux", probeResult{Path: "/opt/j/bin/java", Real: "/opt/j/bin/java",
				Evidence: map[string]string{methodKey(MethodReleaseFile, "../release|../../release"): "JAVA_VERSION=\"21.0.1\"\n"}})
			if v != "21.0.1" || from != MethodReleaseFile {
				t.Errorf("java release file: %q %q", v, from)
			}
			// On Windows without a release file the file version resource is next.
			v, from = deriveVersion(d, "windows", probeResult{Path: `C:\j\bin\java.exe`, Real: `C:\j\bin\java.exe`,
				Evidence: map[string]string{methodKey(MethodFileVersion, "ProductVersion"): "ProductVersion=8.0.3510.9\nFileVersion=8.0.3510.9\n"}})
			if v != "8.0.3510.9" || from != MethodFileVersion {
				t.Errorf("java file version: %q %q", v, from)
			}
		}
	}
}

func TestValidateDefinition(t *testing.T) {
	ok := Definition{Key: "a", Name: "A", OSFamily: "any", Patterns: []string{"a.exe"}}
	if err := ValidateDefinition(ok); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Definition){
		"path in pattern":    func(d *Definition) { d.Patterns = []string{"bin/a"} },
		"star only":          func(d *Definition) { d.Patterns = []string{"*"} },
		"no patterns":        func(d *Definition) { d.Patterns = nil },
		"bad os":             func(d *Definition) { d.OSFamily = "mac" },
		"unknown method":     func(d *Definition) { d.VersionMethods = []VersionMethod{{Kind: "magic"}} },
		"perl class in ERE":  func(d *Definition) { d.VersionMethods = []VersionMethod{{Kind: MethodBinaryStrings, Regex: `\d+`}} },
		"lazy quantifier":    func(d *Definition) { d.VersionMethods = []VersionMethod{{Kind: MethodBinaryStrings, Regex: `a.*?b`}} },
		"absolute release":   func(d *Definition) { d.VersionMethods = []VersionMethod{{Kind: MethodReleaseFile, Arg: "/etc/passwd"}} },
		"shell in arg":       func(d *Definition) { d.VersionMethods = []VersionMethod{{Kind: MethodCommand, Arg: "-v; rm -rf /"}} },
		"bad go regex":       func(d *Definition) { d.VersionMethods = []VersionMethod{{Kind: MethodFilename, Regex: `(`}} },
		"windows file_ver x": func(d *Definition) { d.VersionMethods = []VersionMethod{{Kind: MethodFileVersion, Arg: "Foo"}} },
	} {
		d := ok
		mut(&d)
		if ValidateDefinition(d) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOptionsResolve(t *testing.T) {
	o, err := Options{}.Resolve()
	if err != nil || o.MaxDepth != DefaultMaxDepth || len(o.ExcludesLinux) == 0 || o.RunBinaries != RunTrusted {
		t.Fatalf("%+v %v", o, err)
	}
	// An explicit empty exclude list means "exclude nothing", unlike omitted.
	o, _ = Options{ExcludesLinux: []string{}}.Resolve()
	if len(o.ExcludesLinux) != 0 {
		t.Errorf("explicit empty list replaced by defaults: %v", o.ExcludesLinux)
	}
	o, _ = Options{RootsLinux: []string{" /opt/ ", "", "/"}}.Resolve()
	if len(o.RootsLinux) != 2 || o.RootsLinux[0] != "/opt" || o.RootsLinux[1] != "/" {
		t.Errorf("roots %v", o.RootsLinux)
	}
	for _, bad := range []Options{{MaxDepth: 999}, {TimeLimitSec: 1}, {RunBinaries: "yes"}, {RootsLinux: []string{"opt"}}, {RootsWindows: []string{"opt"}}} {
		if _, err := bad.Resolve(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
