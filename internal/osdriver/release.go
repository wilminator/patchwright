package osdriver

// release.go reports release gates: settings that keep a server on an older
// release of its operating system. The package manager offers nothing beyond
// the gate, so "0 updates" alone would make such a server look fully patched.
//
//   - Amazon Linux 2023 is locked to the repository version it was installed
//     from. "dnf check-release-update" lists the newer ones, and only
//     "--releasever" moves to one.
//   - RHEL can be locked to a minor release ("subscription-manager release").
//   - Windows can be held at a feature release by the TargetReleaseVersion
//     policy.

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

// ReleaseStatus is what CheckRelease found.
type ReleaseStatus struct {
	// Notice says in one sentence what holds the server back; "" when
	// nothing does.
	Notice string
	// Target is the newest release the server can be moved to from here
	// (Amazon Linux 2023 and 2027); "" when there is none.
	Target string
}

var (
	releaseVersionRe = regexp.MustCompile(`(?m)^\s*Version (\d{4}\.\d+\.\d{8}(?:\.\d+)?):`)
	releaseValidRe   = regexp.MustCompile(`^\d{4}\.\d+\.\d{8}(?:\.\d+)?$`)
)

type releaseverKey struct{}

// WithReleasever makes the dnf driver list and install updates from that
// release, which also moves the server to it. An invalid version is ignored.
func WithReleasever(ctx context.Context, version string) context.Context {
	if !releaseValidRe.MatchString(version) {
		return ctx
	}
	return context.WithValue(ctx, releaseverKey{}, version)
}

// releaseverArg is the dnf option for the release in ctx, or "".
func releaseverArg(ctx context.Context) string {
	if v, ok := ctx.Value(releaseverKey{}).(string); ok {
		return " --releasever=" + v
	}
	return ""
}

// HasReleaseLock reports whether an OS locks each instance to a repository
// version that "dnf check-release-update" lists and "dnf upgrade
// --releasever=" moves: Amazon Linux 2023 and 2027 (deterministic upgrades).
func HasReleaseLock(id, version string) bool {
	return id == "amzn" && (strings.HasPrefix(version, "2023") || strings.HasPrefix(version, "2027"))
}

const windowsReleaseScript = `$k = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
if ($k.TargetReleaseVersion -eq 1) { "$($k.ProductVersion) $($k.TargetReleaseVersionInfo)".Trim() }`

// CheckRelease looks for a release gate. It is best effort: a scan never
// fails because of it, but a check that could not run says so.
func CheckRelease(ctx context.Context, t transport.Transport, info OSInfo) ReleaseStatus {
	switch {
	case info.Family == "windows":
		res, err := t.Run(ctx, transport.Command{Shell: transport.PowerShell, Script: windowsReleaseScript})
		if err != nil {
			return ReleaseStatus{}
		}
		if v := strings.TrimSpace(string(res.Stdout)); v != "" {
			return ReleaseStatus{Notice: fmt.Sprintf("held at %s by the Windows target release policy; newer feature releases are not offered", v)}
		}
	case HasReleaseLock(info.ID, info.Version):
		res, err := linuxRun(ctx, t, "dnf check-release-update 2>&1", true, 0, 100)
		if err != nil {
			return ReleaseStatus{Notice: "could not check for a newer Amazon Linux release, so the update list may be incomplete"}
		}
		return parseReleaseUpdate(string(res.Stdout))
	case info.ID == "rhel":
		res, err := linuxRun(ctx, t, "command -v subscription-manager >/dev/null 2>&1 && subscription-manager release --show 2>/dev/null; true", true, 0)
		if err != nil {
			return ReleaseStatus{}
		}
		return parseRHELRelease(string(res.Stdout))
	}
	return ReleaseStatus{}
}

// parseReleaseUpdate reads "dnf check-release-update", which lists newer
// releases oldest first.
func parseReleaseUpdate(out string) ReleaseStatus {
	m := releaseVersionRe.FindAllStringSubmatch(out, -1)
	if len(m) == 0 {
		return ReleaseStatus{}
	}
	newest := m[len(m)-1][1]
	return ReleaseStatus{
		Notice: fmt.Sprintf("Amazon Linux %s is available; updates in newer releases are not listed until the server moves to it", newest),
		Target: newest,
	}
}

// parseRHELRelease reads "subscription-manager release --show", which prints
// "Release: 9.4" or "Release not set".
func parseRHELRelease(out string) ReleaseStatus {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Release:"); ok && strings.TrimSpace(v) != "" {
			return ReleaseStatus{Notice: fmt.Sprintf("locked to RHEL %s by subscription-manager release; updates beyond it are not offered", strings.TrimSpace(v))}
		}
	}
	return ReleaseStatus{}
}
