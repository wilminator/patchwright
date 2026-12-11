package osdriver

import (
	"context"
	"io"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func feed(t *testing.T, manager string, total int, lines ...string) []Progress {
	t.Helper()
	var got []Progress
	ctx := WithProgress(context.Background(), func(p Progress) { got = append(got, p) })
	w := linuxProgressWriter(ctx, manager, total)
	for _, l := range lines {
		io.WriteString(w, l+"\n")
	}
	return got
}

func TestAptProgress(t *testing.T) {
	got := feed(t, "apt", 2,
		"5 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.",
		"dlstatus:1:0.0:Retrieving file 1 of 6",
		"dlstatus:3:50.5:Retrieving file 3 of 6",
		"pmstatus:dpkg-exec:0.0:Running dpkg",
		"pmstatus:openssl:10.0:Preparing openssl (3.0.2)",
		"pmstatus:openssl:20.0:Unpacking openssl (3.0.2)",
		"pmstatus:libssl3:30.0:Preparing libssl3 (3.0.2)",
	)
	last := got[len(got)-1]
	if last.Phase != model.PhaseInstalling || last.Item != "libssl3" || last.Current != 2 || last.Total != 6 || last.Percent != 30 {
		t.Fatalf("last = %+v", last)
	}
	var dl Progress
	for _, p := range got {
		if p.Phase == model.PhaseDownloading {
			dl = p
		}
	}
	if dl.Current != 3 || dl.Percent != 50 {
		t.Fatalf("download = %+v", dl)
	}
}

func TestRPMProgress(t *testing.T) {
	got := feed(t, "dnf", 3,
		"Downloading Packages:",
		"(2/40): bash-5.1.8-6.el9.x86_64.rpm   1.2 MB/s | 1.8 MB  00:01",
		"  Upgrading        : bash-5.1.8-6.el9.x86_64                 7/40",
	)
	last := got[len(got)-1]
	if last.Phase != model.PhaseInstalling || last.Current != 7 || last.Total != 40 || last.Item != "bash-5.1.8-6.el9.x86_64" {
		t.Fatalf("last = %+v", last)
	}
	if got[0].Phase != model.PhaseDownloading || got[0].Current != 2 {
		t.Fatalf("first = %+v", got[0])
	}
	got = feed(t, "dnf", 3, "[3/12] Upgrading curl-8.0-1.fc40.x86_64")
	if got[0].Current != 3 || got[0].Total != 12 {
		t.Fatalf("dnf5 = %+v", got)
	}
}

func TestZypperProgress(t *testing.T) {
	got := feed(t, "zypper", 5, "Retrieving: foo-1.rpm [done]", "Retrieving: bar-2.rpm [done]", "(2/5) Installing: bar-2.x86_64 [done]")
	if got[1].Phase != model.PhaseDownloading || got[1].Current != 2 {
		t.Fatalf("download = %+v", got[1])
	}
	last := got[len(got)-1]
	if last.Phase != model.PhaseInstalling || last.Current != 2 || last.Total != 5 {
		t.Fatalf("last = %+v", last)
	}
}

func TestWinProgressMarker(t *testing.T) {
	p, ok := parseWinProgress(`2026-12-11 10:00:00 PWPROGRESS {"phase":"downloading","current":2,"total":5,"item":"KB1","percent":40}`)
	if !ok || p.Phase != "downloading" || p.Current != 2 || p.Total != 5 || p.Percent != 40 || p.Item != "KB1" {
		t.Fatalf("%+v %v", p, ok)
	}
	p, ok = parseWinProgress(`2026-12-11 10:00:00 PWPROGRESS {"phase":"scanning","current":0,"total":0,"item":""}`)
	if !ok || p.Percent != -1 {
		t.Fatalf("%+v %v", p, ok)
	}
	if _, ok := parseWinProgress("[1/5] KB1: installing"); ok {
		t.Fatal("plain line is not a marker")
	}
}

func TestWinLineWriterConsumesMarkers(t *testing.T) {
	var out, seen []string
	var sb stringsBuilder
	lw := &winLineWriter{w: &sb, onMarker: func(l string) bool {
		_, ok := parseWinProgress(l)
		if ok {
			seen = append(seen, l)
		}
		return ok
	}}
	lw.Write([]byte("hello\r\nPWPROGRESS {\"phase\":\"installing\"}\r\nbye\r\n"))
	_ = out
	if sb.String() != "hello\nbye\n" || len(seen) != 1 {
		t.Fatalf("out=%q seen=%v", sb.String(), seen)
	}
}

type stringsBuilder struct{ b []byte }

func (s *stringsBuilder) Write(p []byte) (int, error) { s.b = append(s.b, p...); return len(p), nil }
func (s *stringsBuilder) String() string              { return string(s.b) }
