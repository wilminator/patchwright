package baseline

import (
	"fmt"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
)

// releaseDecision looks at the release pins that reach a server. pin is the
// release to move to ("" when none applies); move says the install must move
// the server to it; d is the preflight line to show (nil when no baseline
// pins a release).
//
// Only Amazon Linux 2023 and 2027 have releases that Patchwright can move a server
// between (dnf --releasever). The server's scan says the newest release it
// could move to, so a pin newer than that cannot be reached. Moves go
// forward: with an older releasever dnf never downgrades.
func releaseDecision(as []Applied, srv model.Server) (pin string, move bool, d *Decision) {
	var label string
	for _, a := range as {
		if a.NotForThis || a.Release == "" {
			continue
		}
		if pin != "" && pin != a.Release {
			return "", false, &Decision{Name: "release", Want: a.Release, Baseline: a.label(), Action: ActionBlocked,
				Reason: fmt.Sprintf("%s and %s pin different releases", label, a.label())}
		}
		pin, label = a.Release, a.label()
	}
	if pin == "" {
		return "", false, nil
	}
	d = &Decision{Name: "release", Want: pin, Baseline: label, Offered: srv.ReleaseTarget}
	switch {
	case !osdriver.HasReleaseLock(srv.OSID, srv.OSVersion):
		d.Action, d.Notice = ActionOK, "release pins apply to Amazon Linux 2023 and 2027 only; this server is not moved"
		return "", false, d
	case !strings.HasPrefix(pin, srv.OSVersion+"."):
		// A release of another major version is an OS upgrade, not a move.
		d.Action, d.Reason = ActionBlocked, "the pinned release belongs to a different Amazon Linux version than this server's ("+srv.OSVersion+")"
		return "", false, d
	case srv.ReleaseTarget == "":
		d.Action, d.Reason = ActionOK, "no newer release than the server's own is available"
		return "", false, d
	case store.CompareVersions(pin, srv.ReleaseTarget) > 0:
		d.Action, d.Reason = ActionBlocked, "the pinned release is newer than the newest one this server can move to ("+srv.ReleaseTarget+")"
		return "", false, d
	}
	d.Action, d.Reason = ActionInstall, "the server moves to this release and installs everything it offers"
	return pin, true, d
}
