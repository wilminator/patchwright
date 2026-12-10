package osdriver

import (
	"os"
	"path/filepath"
	"testing"
)

// Each fixture is a real-shaped /etc/os-release. To add a distro, drop its
// file in testdata/ and add a row here.
func TestParseOSReleaseFixtures(t *testing.T) {
	cases := []struct {
		file, id, version, driver string
	}{
		{"ubuntu-24.04.os-release", "ubuntu", "24.04", "apt"},
		{"rhel-9.4.os-release", "rhel", "9.4", "dnf"},
		{"centos-7.os-release", "centos", "7", "yum"},
		{"amzn-2.os-release", "amzn", "2", "yum"},
		{"amzn-2023.os-release", "amzn", "2023", "dnf"},
		{"ol-8.10.os-release", "ol", "8.10", "dnf"},
		{"sles-15.6.os-release", "sles", "15.6", "zypper"},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("testdata", c.file))
			if err != nil {
				t.Fatal(err)
			}
			info, err := ParseOSRelease(string(b))
			if err != nil {
				t.Fatal(err)
			}
			if info.ID != c.id || info.Version != c.version {
				t.Errorf("got %s %s, want %s %s", info.ID, info.Version, c.id, c.version)
			}
			d, err := DriverFor(info)
			if err != nil {
				t.Fatal(err)
			}
			if d != c.driver {
				t.Errorf("driver = %s, want %s", d, c.driver)
			}
		})
	}
}

func TestParseOSReleaseMissingID(t *testing.T) {
	if _, err := ParseOSRelease("NAME=foo\n"); err == nil {
		t.Fatal("expected error for missing ID")
	}
}
