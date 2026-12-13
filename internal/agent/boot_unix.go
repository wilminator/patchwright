//go:build !windows

package agent

import (
	"os"
	"strconv"
	"strings"
	"time"
)

func hostBootTime() time.Time {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return time.Time{}
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return time.Time{}
	}
	secs, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(secs * float64(time.Second))).Truncate(time.Second)
}

func hostRebootNeeded() *bool {
	for _, p := range []string{"/var/run/reboot-required", "/run/reboot-required"} {
		if _, err := os.Stat(p); err == nil {
			t := true
			return &t
		}
	}
	if _, err := os.Stat("/var/lib/dpkg"); err == nil {
		f := false
		return &f
	}
	return nil // RPM-based systems need needs-restarting; the scan job finds that out
}
