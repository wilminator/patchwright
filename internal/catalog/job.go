package catalog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// Checker runs JobAppCheck jobs. The worker builds one at startup and
// calls RunAppCheck with an open transport for each job.
type Checker struct {
	Store  *Store
	Latest *LatestService
}

// RunAppCheck detects every enabled definition for the server's OS family,
// looks up the latest versions (cached), saves the statuses (replacing the
// previous check) and returns them. Progress goes to out, which the worker
// stores as the job log.
//
// One broken definition must not hide the others, so per-app failures are
// logged and skipped. The job fails only if the server needs a scan first,
// the catalog cannot be read/saved, or every detection failed.
func (c *Checker) RunAppCheck(ctx context.Context, t transport.Transport, srv model.Server, out io.Writer) ([]model.AppStatus, error) {
	if out == nil {
		out = io.Discard
	}
	if srv.OSFamily == "" {
		return nil, errors.New("server OS is unknown: run a scan first")
	}
	apps, err := c.Store.ListApps(ctx, AppFilter{OSFamily: srv.OSFamily, EnabledOnly: true})
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "Checking %d %s application definitions on %s\n", len(apps), srv.OSFamily, srv.Name)

	d := &Detector{T: t, OSFamily: srv.OSFamily}
	statuses := []model.AppStatus{}
	var failures int
	var lastErr error
	for _, app := range apps {
		installed, err := d.Detect(ctx, app)
		if err != nil {
			failures++
			lastErr = fmt.Errorf("%s: %w", app.Key, err)
			fmt.Fprintf(out, "  %-28s detection failed: %v\n", app.Name, err)
			continue
		}
		if installed == "" {
			continue // not installed: no row
		}
		st := model.AppStatus{ServerID: srv.ID, AppID: app.ID, AppKey: app.Key,
			InstalledVersion: installed, CheckedAt: time.Now().UTC()}
		if c.Latest != nil {
			info, err := c.Latest.Latest(ctx, app, false)
			switch {
			case err != nil:
				fmt.Fprintf(out, "  %-28s latest lookup failed: %v\n", app.Name, err)
			case info.Error != "":
				fmt.Fprintf(out, "  %-28s latest lookup failed: %s\n", app.Name, info.Error)
			}
			st.LatestVersion = info.Version
			st.UpdateAvailable = IsNewer(info.Version, installed)
		}
		mark := ""
		if st.UpdateAvailable {
			mark = "  UPDATE AVAILABLE"
		}
		fmt.Fprintf(out, "  %-28s installed %s, latest %s%s\n", app.Name, installed, orDash(st.LatestVersion), mark)
		statuses = append(statuses, st)
	}
	if len(apps) > 0 && failures == len(apps) {
		return nil, fmt.Errorf("all %d detections failed; last error: %w", failures, lastErr)
	}
	if err := c.Store.ReplaceStatuses(ctx, srv.ID, statuses); err != nil {
		return nil, fmt.Errorf("save statuses: %w", err)
	}
	fmt.Fprintf(out, "Found %d installed, %d with updates, %d detection errors\n",
		len(statuses), countUpdates(statuses), failures)
	return statuses, nil
}

func countUpdates(s []model.AppStatus) int {
	n := 0
	for _, x := range s {
		if x.UpdateAvailable {
			n++
		}
	}
	return n
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
