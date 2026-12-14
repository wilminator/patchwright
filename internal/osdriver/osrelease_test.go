package osdriver

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Each fixture is a real-shaped /etc/os-release. To add a distro, drop its
// file in testdata/ and add a row here. driver "" means DriverFor must
// refuse it; imageBased says the refusal must be ErrImageBased.
func TestParseOSReleaseFixtures(t *testing.T) {
	cases := []struct {
		file, id, version, driver string
		imageBased                bool
	}{
		// Debian family.
		{file: "ubuntu-18.04.os-release", id: "ubuntu", version: "18.04", driver: "apt"},
		{file: "ubuntu-20.04.os-release", id: "ubuntu", version: "20.04", driver: "apt"},
		{file: "ubuntu-22.04.os-release", id: "ubuntu", version: "22.04", driver: "apt"},
		{file: "ubuntu-24.04.os-release", id: "ubuntu", version: "24.04", driver: "apt"},
		{file: "ubuntu-26.04.os-release", id: "ubuntu", version: "26.04", driver: "apt"},
		{file: "debian-11.os-release", id: "debian", version: "11", driver: "apt"},
		{file: "debian-12.os-release", id: "debian", version: "12", driver: "apt"},
		{file: "debian-13.os-release", id: "debian", version: "13", driver: "apt"},
		{file: "linuxmint-22.1.os-release", id: "linuxmint", version: "22.1", driver: "apt"}, // via ID_LIKE

		// Enterprise Linux: yum on 7, dnf on 8+.
		{file: "rhel-7.9.os-release", id: "rhel", version: "7.9", driver: "yum"},
		{file: "rhel-8.10.os-release", id: "rhel", version: "8.10", driver: "dnf"},
		{file: "rhel-9.4.os-release", id: "rhel", version: "9.4", driver: "dnf"},
		{file: "rhel-10.1.os-release", id: "rhel", version: "10.1", driver: "dnf"},
		{file: "centos-7.os-release", id: "centos", version: "7", driver: "yum"},
		{file: "centos-stream-9.os-release", id: "centos", version: "9", driver: "dnf"},
		{file: "centos-stream-10.os-release", id: "centos", version: "10", driver: "dnf"},
		{file: "ol-7.9.os-release", id: "ol", version: "7.9", driver: "yum"},
		{file: "ol-8.10.os-release", id: "ol", version: "8.10", driver: "dnf"},
		{file: "ol-9.6.os-release", id: "ol", version: "9.6", driver: "dnf"},
		{file: "ol-10.1.os-release", id: "ol", version: "10.1", driver: "dnf"},
		{file: "rocky-8.10.os-release", id: "rocky", version: "8.10", driver: "dnf"},
		{file: "rocky-9.6.os-release", id: "rocky", version: "9.6", driver: "dnf"},
		{file: "rocky-10.1.os-release", id: "rocky", version: "10.1", driver: "dnf"},
		{file: "almalinux-8.10.os-release", id: "almalinux", version: "8.10", driver: "dnf"},
		{file: "almalinux-9.6.os-release", id: "almalinux", version: "9.6", driver: "dnf"},
		{file: "almalinux-10.1.os-release", id: "almalinux", version: "10.1", driver: "dnf"},
		{file: "scientific-7.9.os-release", id: "scientific", version: "7.9", driver: "yum"},     // via ID_LIKE
		{file: "miraclelinux-9.6.os-release", id: "miraclelinux", version: "9.6", driver: "dnf"}, // via ID_LIKE

		// Amazon Linux.
		{file: "amzn-2.os-release", id: "amzn", version: "2", driver: "yum"},
		{file: "amzn-2023.os-release", id: "amzn", version: "2023", driver: "dnf"},
		{file: "amzn-2027.os-release", id: "amzn", version: "2027", driver: "dnf"},
		{file: "amzn-2018.03.os-release", id: "amzn", version: "2018.03", driver: "yum"}, // Amazon Linux 1: out of support, still yum

		// Fedora: dnf (dnf5 since 41); image-based editions refused.
		{file: "fedora-44.os-release", id: "fedora", version: "44", driver: "dnf"},
		{file: "fedora-45.os-release", id: "fedora", version: "45", driver: "dnf"},
		{file: "fedora-coreos-44.os-release", id: "fedora", version: "44", imageBased: true},
		{file: "fedora-silverblue-45.os-release", id: "fedora", version: "45", imageBased: true},

		// SUSE.
		{file: "sles-12.5.os-release", id: "sles", version: "12.5", driver: "zypper"},
		{file: "sles-15.6.os-release", id: "sles", version: "15.6", driver: "zypper"},
		{file: "sles-15.7.os-release", id: "sles", version: "15.7", driver: "zypper"},
		{file: "sles-16.0.os-release", id: "sles", version: "16.0", driver: "zypper"},
		{file: "opensuse-leap-15.6.os-release", id: "opensuse-leap", version: "15.6", driver: "zypper"},
		{file: "opensuse-leap-16.0.os-release", id: "opensuse-leap", version: "16.0", driver: "zypper"},
		{file: "sles-16.0-immutable.os-release", id: "sles", version: "16.0", imageBased: true},
		{file: "sle-micro-5.5.os-release", id: "sle-micro", version: "5.5", imageBased: true},
		{file: "sl-micro-6.1.os-release", id: "sl-micro", version: "6.1", imageBased: true},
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
			if info.Family != "linux" || info.ID != c.id || info.Version != c.version || info.Name == "" {
				t.Errorf("got %+v, want %s %s", info, c.id, c.version)
			}
			d, err := DriverFor(info)
			switch {
			case c.imageBased:
				if !errors.Is(err, ErrImageBased) {
					t.Errorf("DriverFor = %q, %v; want ErrImageBased", d, err)
				}
			case c.driver == "":
				if err == nil {
					t.Errorf("DriverFor = %q, want an error", d)
				}
			case err != nil:
				t.Fatal(err)
			case d != c.driver:
				t.Errorf("driver = %s, want %s", d, c.driver)
			}
		})
	}
}

// TestDriverForIDLike covers the fallback rules without fixtures: unknown
// IDs resolve through ID_LIKE, closest parent first, and keep their
// family's version rules.
func TestDriverForIDLike(t *testing.T) {
	cases := []struct {
		info OSInfo
		want string
	}{
		{OSInfo{ID: "pop", Version: "24.04", IDLike: "ubuntu debian"}, "apt"},
		{OSInfo{ID: "kali", Version: "2026.4", IDLike: "debian"}, "apt"},
		{OSInfo{ID: "eurolinux", Version: "9.4", IDLike: "rhel fedora centos"}, "dnf"},
		{OSInfo{ID: "someel", Version: "7.9", IDLike: "rhel"}, "yum"},
		{OSInfo{ID: "nobara", Version: "42", IDLike: "rhel centos fedora"}, "dnf"},
		{OSInfo{ID: "ultramarine", Version: "41", IDLike: "fedora"}, "dnf"},
		{OSInfo{ID: "suse-derivative", Version: "15.6", IDLike: "suse"}, "zypper"},
		{OSInfo{ID: "micro-derivative", Version: "6.1", IDLike: "sl-micro suse"}, "zypper"}, // not image-based unless VARIANT_ID says so
		{OSInfo{ID: "sled", Version: "15.7"}, "zypper"},
		{OSInfo{ID: "opensuse-tumbleweed", Version: "20261201"}, "zypper"},
		{OSInfo{ID: "fedora", Version: "45", VariantID: "cloud"}, "dnf"},
		{OSInfo{ID: "fedora", Version: "44", VariantID: "cosmic-atomic"}, ""},
		{OSInfo{ID: "opensuse-microos", Version: "20261201"}, ""},
		{OSInfo{ID: "rhel", Version: "6.10"}, "yum"}, // out of support, still yum
		{OSInfo{ID: "rhel", Version: ""}, ""},
		{OSInfo{ID: "arch", IDLike: ""}, ""},
		{OSInfo{ID: "gentoo"}, ""},
	}
	for _, c := range cases {
		got, err := DriverFor(c.info)
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("DriverFor(%+v) = %q, %v; want %q", c.info, got, err, c.want)
		}
	}
}

func TestParseOSReleaseIDLikeAndVariant(t *testing.T) {
	info, err := ParseOSRelease("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\nVARIANT_ID='server'\n")
	if err != nil {
		t.Fatal(err)
	}
	if info.IDLike != "rhel centos fedora" || info.VariantID != "server" {
		t.Errorf("got %+v", info)
	}
}

func TestParseOSReleaseMissingID(t *testing.T) {
	if _, err := ParseOSRelease("NAME=foo\n"); err == nil {
		t.Fatal("expected error for missing ID")
	}
}
