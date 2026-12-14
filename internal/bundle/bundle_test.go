package bundle

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func TestRedact(t *testing.T) {
	cases := map[string]string{
		`password=hunter22 ok`:                                                         "hunter22",
		`{"api_key": "abcd1234efgh"}`:                                                  "abcd1234efgh",
		`Authorization: Bearer eyJhbGciOi.abc.def`:                                     "eyJhbGciOi",
		`curl https://bob:s3cr3tpw@host/x`:                                             "s3cr3tpw",
		`ConvertTo-SecureString "Pa55w0rd!" -AsPlain`:                                  "Pa55w0rd!",
		`token pwe_abcdefghijkl123`:                                                    "pwe_abcdefghijkl123",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----": "AAAA",
		`key AKIAABCDEFGHIJKLMNOP`:                                                     "AKIAABCDEFGHIJKLMNOP",
	}
	for in, secret := range cases {
		if out := Redact(in); strings.Contains(out, secret) || !strings.Contains(out, mask) {
			t.Errorf("Redact(%q) = %q", in, out)
		}
	}
	if got := Redact("nothing secret here: 3 updates installed"); got != "nothing secret here: 3 updates installed" {
		t.Errorf("over-redacted: %q", got)
	}
	if got := Redact("db is swordfish99", "swordfish99"); strings.Contains(got, "swordfish99") {
		t.Errorf("extra not removed: %q", got)
	}
}

func TestBuild(t *testing.T) {
	zb, err := Build(Input{
		Job:         model.Job{ID: 7, Kind: model.JobInstall, ServerID: 3, Status: model.JobFailed, Error: "boom password=x1y2z3w4", Output: "log token=abcdef123456\n"},
		Server:      model.Server{ID: 3, Name: "web1", Transports: []string{"ssh"}},
		Diagnostics: &Diagnostics{Transport: "ssh", OSName: "Ubuntu 22.04", Events: "kernel: oops secret=zzzz1111", Error: "partial"},
	})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zb), int64(len(zb)))
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
		r, _ := f.Open()
		b, _ := io.ReadAll(r)
		all += string(b)
	}
	for _, n := range []string{"manifest.json", "job.json", "output.log", "server.json", "environment.json", "events.txt"} {
		if !names[n] {
			t.Errorf("missing %s", n)
		}
	}
	for _, s := range []string{"x1y2z3w4", "abcdef123456", "zzzz1111"} {
		if strings.Contains(all, s) {
			t.Errorf("secret %q leaked", s)
		}
	}
	if !strings.Contains(all, "web1") || !strings.Contains(all, "Ubuntu 22.04") {
		t.Error("server facts missing")
	}
	// A bundle with no diagnostics and a deleted server still builds.
	if _, err := Build(Input{Job: model.Job{ID: 1}}); err != nil {
		t.Fatal(err)
	}
}
