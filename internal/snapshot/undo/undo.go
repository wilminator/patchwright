// Package undo answers one question before a deployment installs anything:
// if these pending updates turn out badly, can they be put back?
//
// A disk snapshot (hypervisor, cloud, snapper, LVM, ZFS, a Windows restore
// point) undoes everything. Without one, the only way back on Linux is to
// reinstall the old package versions, and that works only while the
// repositories still offer them. Ubuntu, for example, removes superseded
// versions from the archive quickly: the Hyper-V lab found 93 of 133
// pending updates on an Ubuntu server could not be reinstalled. This
// package asks the package manager, per package, whether the version that is
// installed now can still be downloaded.
//
// The check only reads. On Windows nothing reliable can be said (many
// cumulative updates cannot be uninstalled at all), so the result says
// "unknown" and the caller treats that like "cannot be undone".
package undo

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// maxListed caps how many package names a Report names.
const maxListed = 25

// Report is the outcome of Check.
type Report struct {
	// Manager is the package manager that answered (apt, dnf, yum, zypper)
	// or "" when none did.
	Manager string `json:"manager"`
	// Total counts the pending updates that replace an installed version.
	// Updates that install a brand-new package have nothing to undo and are
	// not counted.
	Total int `json:"total"`
	// NotUndoable counts those whose installed version can no longer be
	// downloaded (or, when Unknown, all of them).
	NotUndoable int `json:"not_undoable"`
	// Names lists some of the NotUndoable packages (at most 25).
	Names []string `json:"names,omitempty"`
	// Unknown means the check could not be done; Reason says why. An
	// unknown result counts as "cannot be undone".
	Unknown bool   `json:"unknown,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Undoable reports whether every pending update can be put back.
func (r Report) Undoable() bool { return !r.Unknown && r.NotUndoable == 0 }

// Summary is a one-line description for notes and errors.
func (r Report) Summary() string {
	switch {
	case r.Unknown:
		return "whether the updates can be undone is unknown: " + r.Reason
	case r.NotUndoable == 0:
		return fmt.Sprintf("all %d updates can be undone", r.Total)
	}
	return fmt.Sprintf("%d of %d updates cannot be undone: the installed versions are no longer in the repositories", r.NotUndoable, r.Total)
}

// Select returns the updates an install with params would apply.
func Select(all []model.Update, params model.InstallParams) []model.Update {
	var out []model.Update
	want := map[string]bool{}
	for _, p := range params.Packages {
		want[p] = true
	}
	for _, u := range all {
		if len(want) > 0 && !want[u.Name] {
			continue
		}
		if params.SecurityOnly && !u.Security {
			continue
		}
		out = append(out, u)
	}
	return out
}

// Check asks srv's package manager, over t, whether each update's
// currently installed version can still be downloaded.
func Check(ctx context.Context, t transport.Transport, srv model.Server, updates []model.Update) Report {
	if srv.OSFamily == "windows" {
		n := len(updates)
		return Report{Total: n, NotUndoable: n, Unknown: true,
			Reason: "Windows updates cannot be reliably uninstalled; only a restore point or hypervisor snapshot protects them"}
	}
	// Only updates that replace something have anything to put back.
	var replaced []model.Update
	for _, u := range updates {
		if u.CurrentVersion != "" {
			replaced = append(replaced, u)
		}
	}
	rep := Report{Total: len(replaced)}
	if len(replaced) == 0 {
		return rep
	}
	mgr, err := detectManager(ctx, t)
	if err != nil {
		rep.Unknown, rep.NotUndoable, rep.Reason = true, len(replaced), err.Error()
		return rep
	}
	rep.Manager = mgr
	avail, err := available(ctx, t, mgr, replaced)
	if err != nil {
		rep.Unknown, rep.NotUndoable, rep.Reason = true, len(replaced), err.Error()
		return rep
	}
	for _, u := range replaced {
		if avail[key(mgr, u.Name, u.CurrentVersion)] {
			continue
		}
		rep.NotUndoable++
		if len(rep.Names) < maxListed {
			rep.Names = append(rep.Names, u.Name+" "+u.CurrentVersion)
		}
	}
	sort.Strings(rep.Names)
	return rep
}

func detectManager(ctx context.Context, t transport.Transport) (string, error) {
	res, err := t.Run(ctx, transport.Command{Shell: transport.POSIX,
		Script: `for t in apt-get dnf yum zypper; do if command -v "$t" >/dev/null 2>&1; then echo "$t"; break; fi; done`})
	if err != nil {
		return "", fmt.Errorf("detect package manager: %w", err)
	}
	switch m := strings.TrimSpace(string(res.Stdout)); m {
	case "apt-get":
		return "apt", nil
	case "dnf", "yum", "zypper":
		return m, nil
	}
	return "", fmt.Errorf("no supported package manager found")
}

// key identifies a package version across a listing and an update. rpm
// versions drop a zero epoch ("0:1.2-3" and "1.2-3" are the same).
func key(mgr, name, version string) string {
	if mgr != "apt" {
		version = strings.TrimPrefix(version, "0:")
	}
	return name + "\x00" + version
}

// batch is how many package names go into one command line.
const batch = 100

func available(ctx context.Context, t transport.Transport, mgr string, ups []model.Update) (map[string]bool, error) {
	names := map[string]bool{}
	var list []string
	for _, u := range ups {
		if !names[u.Name] {
			names[u.Name] = true
			list = append(list, u.Name)
		}
	}
	sort.Strings(list)
	out := map[string]bool{}
	for i := 0; i < len(list); i += batch {
		chunk := list[i:min(i+batch, len(list))]
		q := make([]string, len(chunk))
		for j, n := range chunk {
			q[j] = "'" + strings.ReplaceAll(n, "'", `'\''`) + "'"
		}
		res, err := t.Run(ctx, transport.Command{Shell: transport.POSIX, Sudo: true, Script: listScript(mgr, strings.Join(q, " "))})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", mgr, err)
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("%s exited %d: %s", mgr, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
		}
		parse(mgr, string(res.Stdout), out)
	}
	return out, nil
}

// listScript prints what the repositories offer for the quoted names.
func listScript(mgr, quoted string) string {
	switch mgr {
	case "apt":
		// madison prints " name | version | source". The installed version
		// also shows with the source /var/lib/dpkg/status when no
		// repository still carries it: that is exactly the "gone" case.
		return `# pw-undo: apt
for p in ` + quoted + `; do apt-cache madison "$p" 2>/dev/null; done`
	case "zypper":
		return `# pw-undo: zypper
zypper --non-interactive -q search -s --match-exact -t package ` + quoted + ` 2>/dev/null || true`
	}
	// dnf and yum
	return `# pw-undo: ` + mgr + `
` + mgr + ` -q list --showduplicates --available ` + quoted + ` 2>/dev/null || true`
}

func parse(mgr, out string, into map[string]bool) {
	for _, line := range strings.Split(out, "\n") {
		switch mgr {
		case "apt":
			f := strings.Split(line, "|")
			if len(f) < 3 {
				continue
			}
			src := strings.TrimSpace(f[2])
			if strings.Contains(src, "/var/lib/dpkg/status") {
				continue
			}
			into[key(mgr, strings.TrimSpace(f[0]), strings.TrimSpace(f[1]))] = true
		case "zypper":
			// S | Name | Type | Version | Arch | Repository
			f := strings.Split(line, "|")
			if len(f) < 6 {
				continue
			}
			repo := strings.TrimSpace(f[5])
			if repo == "" || repo == "Repository" || strings.HasPrefix(repo, "@") || strings.Contains(repo, "System Packages") {
				continue
			}
			into[key(mgr, strings.TrimSpace(f[1]), strings.TrimSpace(f[3]))] = true
		default:
			// "name.arch   [epoch:]version-release   repo"
			f := strings.Fields(line)
			if len(f) < 3 || strings.HasPrefix(f[2], "@") {
				continue
			}
			i := strings.LastIndexByte(f[0], '.')
			if i <= 0 {
				continue
			}
			into[key(mgr, f[0][:i], f[1])] = true
		}
	}
}
