package catalog

import (
	"context"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func wrap(body string) string {
	return "Welcome to the server!\r\n" + markerBegin + "\r\n" + body + "\r\n" + markerEnd + "\r\n"
}

func TestParseRegistryOutput(t *testing.T) {
	out := wrap(`[{"name":"Google Chrome","version":"131.0.6778.86"},{"name":"7-Zip 24.08 (x64)","version":"24.08"}]`)
	got, err := ParseRegistryOutput(out)
	if err != nil || len(got) != 2 || got[1].Version != "24.08" {
		t.Fatalf("got %+v, %v", got, err)
	}
	// PowerShell sometimes emits a lone object instead of a 1-element array.
	got, err = ParseRegistryOutput(wrap(`{"name":"Git","version":"2.47.1"}`))
	if err != nil || len(got) != 1 || got[0].Name != "Git" {
		t.Fatalf("single object: %+v, %v", got, err)
	}
	if got, err = ParseRegistryOutput(wrap(``)); err != nil || got != nil {
		t.Fatalf("empty: %+v, %v", got, err)
	}
	if _, err = ParseRegistryOutput("no markers"); err == nil {
		t.Fatal("missing markers should fail")
	}
}

func TestMatchRegistryPicksHighest(t *testing.T) {
	entries := []RegistryEntry{
		{"Eclipse Temurin JDK with Hotspot 21.0.4+7 (x64)", "21.0.4.7"},
		{"Eclipse Temurin JDK with Hotspot 21.0.5+11 (x64)", "21.0.5.11"},
		{"Eclipse Temurin JDK with Hotspot 17.0.9+9 (x64)", "17.0.9.9"},
	}
	v, err := MatchRegistry(entries, `^Eclipse Temurin JDK with Hotspot 21\.`, "")
	if err != nil || v != "21.0.5.11" {
		t.Fatalf("got %q, %v", v, err)
	}
	v, _ = MatchRegistry(entries, `^Nothing`, "")
	if v != "" {
		t.Fatalf("no match should be empty, got %q", v)
	}
}

func TestParsePackageOutput(t *testing.T) {
	cases := map[string]string{
		"dpkg 1:1.24.0-2ubuntu7.1": "1.24.0",
		"dpkg 1.18.0-6ubuntu14.4":  "1.18.0",
		"rpm 1.20.1":               "1.20.1",
		"":                         "",
	}
	for in, want := range cases {
		got, err := ParsePackageOutput(wrap(in), "")
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestParseTextOutput(t *testing.T) {
	got, _ := ParseTextOutput(wrap("Terraform v1.9.8\non linux_amd64"), `Terraform v(\d+\.\d+\.\d+)`)
	if got != "1.9.8" {
		t.Errorf("terraform: %q", got)
	}
	got, _ = ParseTextOutput(wrap("v20.11.1"), "")
	if got != "20.11.1" {
		t.Errorf("node: %q", got)
	}
	got, _ = ParseTextOutput(wrap("8, 6, 4, 0"), "")
	if got != "8.6.4.0" {
		t.Errorf("comma ProductVersion: %q", got)
	}
}

func TestDetectorRunsRegistryOnce(t *testing.T) {
	ft := fake.New(transport.WinRM)
	ft.On("Uninstall", fake.Response{Stdout: wrap(`[{"name":"Google Chrome","version":"130.0.1"},{"name":"Notepad++ (64-bit x64)","version":"8.6.4"}]`)})
	d := &Detector{T: ft, OSFamily: "windows"}
	ctx := context.Background()
	v1, err1 := d.Detect(ctx, model.AppDefinition{DetectKind: DetectRegistry, DetectTarget: `^Google Chrome$`})
	v2, err2 := d.Detect(ctx, model.AppDefinition{DetectKind: DetectRegistry, DetectTarget: `^Notepad\+\+`})
	if err1 != nil || err2 != nil || v1 != "130.0.1" || v2 != "8.6.4" {
		t.Fatalf("got %q %q %v %v", v1, v2, err1, err2)
	}
	if len(ft.Commands) != 1 || ft.Commands[0].Shell != transport.PowerShell {
		t.Fatalf("want 1 PowerShell command, got %d", len(ft.Commands))
	}
}

func TestDetectorQuotesPaths(t *testing.T) {
	ft := fake.New(transport.SSH)
	ft.On("--version", fake.Response{Stdout: wrap("tool 1.2.3")})
	d := &Detector{T: ft, OSFamily: "linux"}
	v, err := d.Detect(context.Background(), model.AppDefinition{DetectKind: DetectFile, DetectTarget: "/opt/it's/tool"})
	if err != nil || v != "1.2.3" {
		t.Fatalf("got %q, %v", v, err)
	}
	if !strings.Contains(ft.Commands[0].Script, `'/opt/it'\''s/tool'`) {
		t.Fatalf("path not quoted: %s", ft.Commands[0].Script)
	}
	if _, err := d.Detect(context.Background(), model.AppDefinition{DetectKind: DetectPackage, DetectTarget: "x; rm -rf /"}); err == nil {
		t.Fatal("bad package name must be rejected")
	}
}

func TestBuiltinsValid(t *testing.T) {
	defs, err := Builtins()
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) < 10 {
		t.Fatalf("expected at least 10 built-ins, got %d", len(defs))
	}
	seen := map[string]bool{}
	for _, d := range defs {
		if seen[d.Key] {
			t.Errorf("duplicate key %s", d.Key)
		}
		seen[d.Key] = true
	}
}
