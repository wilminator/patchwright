package osdriver

import (
	"context"
	"testing"
)

func TestParseReleaseUpdate(t *testing.T) {
	out := `
  Version 2023.12.20261209:
    Run the following command to upgrade to 2023.12.20261209:

      dnf upgrade --releasever=2023.12.20261209

  Version 2023.12.20261211:
    Run the following command to upgrade to 2023.12.20261211:

      dnf upgrade --releasever=2023.12.20261211
`
	if s := parseReleaseUpdate(out); s.Target != "2023.12.20261211" || s.Notice == "" {
		t.Errorf("got %+v", s)
	}
	if s := parseReleaseUpdate(""); s != (ReleaseStatus{}) {
		t.Errorf("nothing newer: got %+v", s)
	}
}

func TestParseRHELRelease(t *testing.T) {
	if s := parseRHELRelease("Release: 8.6\n"); s.Notice == "" || s.Target != "" {
		t.Errorf("locked: got %+v", s)
	}
	if s := parseRHELRelease("Release not set\n"); s.Notice != "" {
		t.Errorf("not set: got %+v", s)
	}
}

func TestReleaseverArg(t *testing.T) {
	ctx := context.Background()
	if a := releaseverArg(WithReleasever(ctx, "2023.12.20261211")); a != " --releasever=2023.12.20261211" {
		t.Errorf("got %q", a)
	}
	if a := releaseverArg(WithReleasever(ctx, "1; reboot")); a != "" {
		t.Errorf("an invalid version must be ignored, got %q", a)
	}
}
