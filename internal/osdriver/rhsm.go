package osdriver

// rhsm.go checks that a Red Hat Enterprise Linux host's subscription works
// before a scan or an install. Without it an unregistered or expired RHEL
// box has no usable repositories, and "dnf check-update" happily reports
// "no updates", which looks like a healthy, fully patched server.
//
// The check only confirms the subscription is working normally; it does not
// manage it. It applies to os-release ID=rhel only (Rocky, Alma, Oracle,
// CentOS and Fedora need no subscription). The steps, each its own command
// so a failure names its cause:
//
//  1. Is subscription-manager installed? If not (a host that uses only
//     custom or Satellite-provided repos without RHSM), skip the status
//     steps; the repository check below still runs.
//  2. Where does it register: /etc/rhsm/rhsm.conf hostname. Anything but
//     Red Hat's CDN is reported as a Satellite or other server (information
//     only; the same checks apply).
//  3. "subscription-manager identity": exit 1 = not registered.
//  4. "subscription-manager status": "Overall Status" Current and Disabled
//     or, on newer releases, Registered (Simple Content Access, where
//     entitlements are not tracked) are fine; Invalid (expired or no valid subscription) and Unknown fail.
//     Insufficient (covered for only part of the system) still delivers
//     content, so it passes with a note.
//  5. "dnf repolist --enabled": the repositories must load. A failure means
//     CDN or Satellite is unreachable (network, proxy, certificate), and an
//     empty list means no entitlement reaches the host.
//
// A host that is not registered but has enabled custom repositories passes
// with a note: its updates come from somewhere, so it is not silently empty.

import (
	"context"
	"fmt"
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

// Causes reported in SubscriptionError.Cause.
const (
	SubNotRegistered     = "not-registered"
	SubInvalid           = "subscription-invalid"
	SubUnknown           = "status-unknown"
	SubNoRepos           = "no-repositories"
	SubReposUnreachable  = "repositories-unreachable"
	SubCheckFailed       = "check-failed"
	rhsmDefaultHostname  = "subscription.rhsm.redhat.com"
	rhsmRepoListHeader   = "repo id"
	rhsmNotRegisteredMsg = "not yet registered"
)

// SubscriptionError is a RHEL subscription that is not working normally.
type SubscriptionError struct {
	Cause  string // one of the Sub* constants
	Detail string // what to look at, with the tool's own words
}

func (e *SubscriptionError) Error() string {
	return fmt.Sprintf("RHEL subscription is not working (%s): %s", e.Cause, e.Detail)
}

// NeedsSubscriptionCheck says whether the host is RHEL itself.
func NeedsSubscriptionCheck(info OSInfo) bool {
	return info.Family == "linux" && info.ID == "rhel"
}

// CheckRHELSubscription runs the steps above. note is a one-line
// description for the job log when the check passes; err is a
// *SubscriptionError when the subscription is not working, or a plain error
// when the check itself could not run.
func CheckRHELSubscription(ctx context.Context, t transport.Transport) (note string, err error) {
	var notes []string
	hasSM := false
	if res, rerr := linuxRun(ctx, t, "command -v subscription-manager >/dev/null 2>&1", false, 0, 1); rerr != nil {
		return "", &SubscriptionError{SubCheckFailed, rerr.Error()}
	} else {
		hasSM = res.ExitCode == 0
	}

	registered := false
	if hasSM {
		if res, rerr := linuxRun(ctx, t, "grep -i '^[[:space:]]*hostname[[:space:]]*=' /etc/rhsm/rhsm.conf 2>/dev/null", false, 0, 1, 2); rerr == nil {
			if host := rhsmParseHostname(string(res.Stdout)); host != "" && host != rhsmDefaultHostname {
				notes = append(notes, "registered with "+host+" (Satellite or other server)")
			}
		}
		res, rerr := linuxRun(ctx, t, "subscription-manager identity 2>&1", true, 0, 1)
		if rerr != nil {
			return "", &SubscriptionError{SubCheckFailed, rerr.Error()}
		}
		registered = res.ExitCode == 0 && !strings.Contains(string(res.Stdout), rhsmNotRegisteredMsg)
		if registered {
			res, rerr = linuxRun(ctx, t, "subscription-manager status 2>&1", true, 0, 1)
			if rerr != nil {
				return "", &SubscriptionError{SubCheckFailed, rerr.Error()}
			}
			st := rhsmParseStatus(string(res.Stdout))
			switch st.Overall {
			case "current":
				notes = append(notes, "subscription current")
			case "disabled", "registered": // newer releases say "Registered"
				notes = append(notes, "simple content access (entitlements not tracked)")
			case "insufficient":
				notes = append(notes, "subscription status Insufficient (content still available): "+st.Details)
			case "invalid":
				return "", &SubscriptionError{SubInvalid, "subscription-manager reports status Invalid (expired or no valid subscription): " + st.Details}
			default:
				return "", &SubscriptionError{SubUnknown, "subscription-manager reports status " + strings.TrimSpace(st.Raw) + ": " + st.Details}
			}
		}
	} else {
		notes = append(notes, "subscription-manager not installed, using the configured repositories")
	}

	res, rerr := linuxRun(ctx, t, "dnf -q repolist --enabled 2>&1", true, 0, 1)
	if rerr != nil {
		return "", &SubscriptionError{SubCheckFailed, rerr.Error()}
	}
	out := string(res.Stdout)
	repos := rhsmParseRepolist(out)
	if res.ExitCode != 0 {
		return "", &SubscriptionError{SubReposUnreachable,
			"dnf could not load the enabled repositories (Red Hat CDN or Satellite unreachable, or a proxy or certificate problem): " + rhsmLastLines(out)}
	}
	switch {
	case hasSM && !registered && len(repos) == 0:
		return "", &SubscriptionError{SubNotRegistered, "this system is not registered (subscription-manager identity) and has no other enabled repositories; register it with subscription-manager register"}
	case !registered && hasSM:
		notes = append(notes, fmt.Sprintf("not registered, using %d custom repositories", len(repos)))
	case len(repos) == 0:
		return "", &SubscriptionError{SubNoRepos, "no repositories are enabled, so no updates can be found; check that a subscription or Simple Content Access is attached and the BaseOS/AppStream repositories are enabled"}
	}
	return strings.Join(notes, "; "), nil
}

// rhsmParseHostname extracts the value of a "hostname = x" line.
func rhsmParseHostname(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && strings.EqualFold(strings.TrimSpace(k), "hostname") {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return ""
}

type rhsmStatus struct {
	Overall string // lower case: current, disabled, insufficient, invalid, unknown, ...
	Raw     string // text after "Overall Status:"
	Details string // "Status Details:" text
}

// rhsmParseStatus parses `subscription-manager status`.
func rhsmParseStatus(out string) rhsmStatus {
	var s rhsmStatus
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimRight(l, "\r"), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Overall Status":
			s.Raw = strings.TrimSpace(v)
			s.Overall = strings.ToLower(s.Raw)
		case "Status Details":
			s.Details = strings.TrimSpace(v)
		}
	}
	if s.Overall == "" {
		s.Overall, s.Raw = "unknown", "(none)"
	}
	return s
}

// rhsmParseRepolist returns the repo ids from `dnf repolist` output, which
// is a table headed "repo id  repo name". Lines before the header (plugin
// warnings such as "This system is not registered...") are ignored.
func rhsmParseRepolist(out string) []string {
	var ids []string
	inTable := false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r")
		if !inTable {
			inTable = strings.HasPrefix(strings.ToLower(l), rhsmRepoListHeader)
			continue
		}
		if f := strings.Fields(l); len(f) > 0 {
			ids = append(ids, f[0])
		}
	}
	return ids
}

func rhsmLastLines(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return strings.Join(lines, " | ")
}
