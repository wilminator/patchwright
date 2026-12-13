package osdriver

// Native locks: asking the host's own package manager to keep a package at
// its installed version (a hold) or to refuse certain versions (a deny), so
// that updates started outside Patchwright respect version baselines too.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

// Lock kinds.
const (
	LockHold = "hold" // keep the installed version
	LockDeny = "deny" // never install the versions that match
)

// LockItem is one native lock. For a hold, Version is ignored (the
// installed version is kept). For a deny, Version is a glob such as 1.24.*.
type LockItem struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"` // package name, or a KB number on Windows
	Arch    string `json:"arch,omitempty"`
	Version string `json:"version,omitempty"`
}

// LockFail is a lock that could not be applied or removed.
type LockFail struct {
	Item  LockItem `json:"item"`
	Error string   `json:"error"`
}

// LockResult says which items a call could not handle.
type LockResult struct {
	Failed []LockFail `json:"failed,omitempty"`
}

// Locker sets and clears native locks. A transport error stops the call; an
// item the host cannot lock (a version range, an unsupported manager) is
// reported in the result and the others still go ahead.
type Locker interface {
	ApplyLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error)
	RemoveLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error)
}

var denyGlob = regexp.MustCompile(`^[A-Za-z0-9_.+:~*?-]+$`)

func validateLock(it LockItem) error {
	if err := linuxValidateNames([]string{it.Name}); err != nil {
		return err
	}
	if it.Kind != LockHold && it.Kind != LockDeny {
		return fmt.Errorf("unknown lock kind %q", it.Kind)
	}
	if it.Kind == LockDeny && !denyGlob.MatchString(it.Version) {
		return fmt.Errorf("a native block takes a version or a pattern like 1.24.*, not %q", it.Version)
	}
	return nil
}

// lockRunner builds the shell command for an item, or says why it cannot.
type lockRunner func(it LockItem, remove bool) (string, error)

func runLocks(ctx context.Context, t transport.Transport, items []LockItem, remove bool, pre string, build lockRunner) (LockResult, error) {
	var res LockResult
	if pre != "" && len(items) > 0 {
		if _, err := linuxRun(ctx, t, pre, true, 0); err != nil {
			return res, err
		}
	}
	for _, it := range items {
		if err := validateLock(it); err != nil {
			res.Failed = append(res.Failed, LockFail{Item: it, Error: err.Error()})
			continue
		}
		cmd, err := build(it, remove)
		if err != nil {
			res.Failed = append(res.Failed, LockFail{Item: it, Error: err.Error()})
			continue
		}
		if _, err := linuxRun(ctx, t, cmd, true, 0); err != nil {
			res.Failed = append(res.Failed, LockFail{Item: it, Error: err.Error()})
		}
	}
	return res, nil
}

// --- apt ---

// aptPinPath is the preferences file for one deny entry: one file per
// package and pattern, owned by Patchwright, so removing it is exact.
func aptPinPath(it LockItem) string {
	sum := sha256.Sum256([]byte(it.Name + "\x00" + it.Version))
	safe := regexp.MustCompile(`[^A-Za-z0-9._-]`).ReplaceAllString(it.Name, "_")
	return "/etc/apt/preferences.d/patchwright-" + safe + "-" + hex.EncodeToString(sum[:4]) + ".pref"
}

func aptLock(it LockItem, remove bool) (string, error) {
	switch it.Kind {
	case LockHold:
		if remove {
			return "apt-mark unhold " + linuxQuote(it.Name), nil
		}
		return "apt-mark hold " + linuxQuote(it.Name), nil
	}
	p := aptPinPath(it)
	if remove {
		return "rm -f " + linuxQuote(p), nil
	}
	body := "# Managed by Patchwright: a version baseline keeps these versions out.\nPackage: " + it.Name + "\nPin: version " + it.Version + "\nPin-Priority: -1\n"
	return "printf %s " + linuxQuote(body) + " > " + linuxQuote(p) + " && chmod 644 " + linuxQuote(p), nil
}

func (aptDriver) ApplyLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error) {
	return runLocks(ctx, t, items, false, "", aptLock)
}
func (aptDriver) RemoveLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error) {
	return runLocks(ctx, t, items, true, "", aptLock)
}

// --- dnf / yum (versionlock plugin) ---

func (d rpmDriver) lockCmd(it LockItem, remove bool) (string, error) {
	pm := d.f.name
	spec := it.Name
	if it.Arch != "" {
		spec += "." + it.Arch
	}
	switch {
	case it.Kind == LockHold && remove:
		return pm + " -y versionlock delete " + linuxQuote(spec), nil
	case it.Kind == LockHold:
		return pm + " -y versionlock add " + linuxQuote(spec), nil
	case pm != "dnf":
		return "", fmt.Errorf("%s cannot block versions; use dnf, or a hold", pm)
	}
	ex := it.Name + "-" + it.Version
	if remove {
		return pm + " -y versionlock delete " + linuxQuote(ex), nil
	}
	return pm + " -y versionlock exclude " + linuxQuote(ex), nil
}

func (d rpmDriver) lockPre() string {
	if d.f.name == "dnf" {
		return "dnf versionlock list >/dev/null 2>&1 || dnf -y install python3-dnf-plugin-versionlock"
	}
	return "yum versionlock list >/dev/null 2>&1 || yum -y install yum-plugin-versionlock"
}

func (d rpmDriver) ApplyLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error) {
	return runLocks(ctx, t, items, false, d.lockPre(), d.lockCmd)
}
func (d rpmDriver) RemoveLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error) {
	return runLocks(ctx, t, items, true, "", d.lockCmd)
}

// --- zypper ---

func zypperLock(it LockItem, remove bool) (string, error) {
	verb := "addlock"
	if remove {
		verb = "removelock"
	}
	if it.Kind == LockHold {
		return "zypper -n " + verb + " " + linuxQuote(it.Name), nil
	}
	if strings.ContainsAny(it.Version, "*?") {
		return "", fmt.Errorf("zypper locks one exact version, not the pattern %q", it.Version)
	}
	return "zypper -n " + verb + " " + linuxQuote(it.Name+"="+it.Version), nil
}

func (zypperDriver) ApplyLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error) {
	return runLocks(ctx, t, items, false, "", zypperLock)
}
func (zypperDriver) RemoveLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error) {
	return runLocks(ctx, t, items, true, "", zypperLock)
}

// --- windows: hidden updates ---

var kbName = regexp.MustCompile(`(?i)^KB\d{4,8}$`)

type winLockParams struct {
	Hide   []string `json:"hide"`
	Unhide []string `json:"unhide"`
}

// winLocks hides (or unhides) updates by KB number. A hidden update is not
// offered by Windows Update, so neither Patchwright nor the host installs it.
func (d *windowsDriver) winLocks(ctx context.Context, t transport.Transport, items []LockItem, remove bool) (LockResult, error) {
	var res LockResult
	var kbs []string
	var ok []LockItem
	for _, it := range items {
		if !kbName.MatchString(it.Name) {
			res.Failed = append(res.Failed, LockFail{Item: it, Error: "Windows locks apply to KB numbers only"})
			continue
		}
		kbs = append(kbs, strings.ToUpper(it.Name))
		ok = append(ok, it)
	}
	if len(kbs) == 0 {
		return res, nil
	}
	p := winLockParams{Hide: kbs}
	if remove {
		p = winLockParams{Unhide: kbs}
	}
	raw, err := d.runSystemTask(ctx, t, "lock-worker", "Lock", p, winProgress(ctx))
	if err != nil {
		return res, err
	}
	r, err := ParseWindowsLockResult(raw)
	if err != nil {
		return res, err
	}
	done := map[string]bool{}
	for _, k := range r.Changed {
		done[strings.ToUpper(k)] = true
	}
	for _, it := range ok {
		if !done[strings.ToUpper(it.Name)] {
			res.Failed = append(res.Failed, LockFail{Item: it, Error: "that update was not found on this server"})
		}
	}
	return res, nil
}

func (d *windowsDriver) ApplyLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error) {
	return d.winLocks(ctx, t, items, false)
}
func (d *windowsDriver) RemoveLocks(ctx context.Context, t transport.Transport, items []LockItem) (LockResult, error) {
	return d.winLocks(ctx, t, items, true)
}
