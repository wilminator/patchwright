package osdriver

import (
	"bufio"
	"fmt"
	"strings"
)

// ParseOSRelease parses the contents of /etc/os-release (see os-release(5))
// into an OSInfo. It is a pure function so it can be tested against real
// files captured from every distro, including ones we cannot run in CI.
func ParseOSRelease(content string) (OSInfo, error) {
	vals := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vals[key] = unquote(val)
	}
	if err := sc.Err(); err != nil {
		return OSInfo{}, err
	}
	if vals["ID"] == "" {
		return OSInfo{}, fmt.Errorf("os-release: missing ID")
	}
	return OSInfo{
		Family:  "linux",
		ID:      vals["ID"],
		Version: vals["VERSION_ID"],
		Name:    vals["PRETTY_NAME"],
	}, nil
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// DriverFor picks the package-manager driver name for a Linux distro.
// RHEL-family 7.x and Amazon Linux 2 still use yum; 8+ and AL2023 use dnf.
func DriverFor(info OSInfo) (string, error) {
	major, _, _ := strings.Cut(info.Version, ".")
	switch info.ID {
	case "ubuntu", "debian":
		return "apt", nil
	case "rhel", "centos", "ol", "rocky", "almalinux":
		if major == "7" {
			return "yum", nil
		}
		return "dnf", nil
	case "amzn":
		if major == "2" {
			return "yum", nil
		}
		return "dnf", nil
	case "sles", "sled", "opensuse-leap", "opensuse-tumbleweed":
		return "zypper", nil
	}
	return "", fmt.Errorf("unsupported distro %q %q", info.ID, info.Version)
}
