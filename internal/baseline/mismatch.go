package baseline

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
)

// ActionMismatch marks an alert about the baseline itself, not about one
// package: it does not fit the server that follows it.
const ActionMismatch Action = "mismatch"

// Problem is one reason a baseline does not fit a server.
type Problem struct {
	Code    string `json:"code"` // baseline_not_applicable | baseline_entries_foreign
	Message string `json:"message"`
}

// Marker is a distribution release that a package version string names, such
// as ".el9" (RHEL family 9) or "ubuntu0.24.04".
type Marker struct {
	Distro  string // ubuntu | el | amzn | debian | fedora
	Release string
}

// Label reads like "Ubuntu 24.04".
func (m Marker) Label() string {
	switch m.Distro {
	case "ubuntu":
		return "Ubuntu " + m.Release
	case "el":
		return "RHEL-family " + m.Release
	case "amzn":
		return "Amazon Linux " + m.Release
	case "debian":
		return "Debian " + m.Release
	case "fedora":
		return "Fedora " + m.Release
	}
	return m.Distro + " " + m.Release
}

var (
	reUbuntu = regexp.MustCompile(`ubuntu[0-9.~+-]*?(\d\d\.(?:04|10))`)
	reEL     = regexp.MustCompile(`\.el(\d+)`)
	reAmzn   = regexp.MustCompile(`\.amzn(\d+)`)
	reDeb    = regexp.MustCompile(`[+~]deb(\d+)`)
	reFC     = regexp.MustCompile(`\.fc(\d+)`)
)

// versionMarkers finds the distribution releases a version string names.
func versionMarkers(v string) []Marker {
	v = strings.ToLower(v)
	var out []Marker
	if m := reUbuntu.FindStringSubmatch(v); m != nil {
		out = append(out, Marker{"ubuntu", m[1]})
	}
	if m := reEL.FindStringSubmatch(v); m != nil {
		out = append(out, Marker{"el", m[1]})
	}
	if m := reAmzn.FindStringSubmatch(v); m != nil {
		out = append(out, Marker{"amzn", m[1]})
	}
	if m := reDeb.FindStringSubmatch(v); m != nil {
		out = append(out, Marker{"debian", m[1]})
	}
	if m := reFC.FindStringSubmatch(v); m != nil {
		out = append(out, Marker{"fedora", m[1]})
	}
	return out
}

// EntryMarkers returns the distinct releases the entries' versions name,
// in a stable order. Release pins carry no package version and are skipped.
func EntryMarkers(entries []Entry) []Marker {
	seen := map[Marker]bool{}
	var out []Marker
	for _, e := range entries {
		// An entry limited to a release is not applied anywhere else.
		if e.Name == ReleaseEntry || e.OS != "" {
			continue
		}
		for _, m := range versionMarkers(e.Version) {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label() < out[j].Label() })
	return out
}

func majorOf(v string) string {
	m, _, _ := strings.Cut(v, ".")
	return m
}

// fits reports whether a server runs the release a marker names. A server
// whose OS is not known yet fits everything.
func (m Marker) fits(srv model.Server) bool {
	if srv.OSID == "" && srv.OSVersion == "" {
		return true
	}
	id := strings.ToLower(srv.OSID)
	switch m.Distro {
	case "ubuntu":
		return id == "ubuntu" && srv.OSVersion == m.Release
	case "el":
		switch id {
		case "rhel", "centos", "rocky", "almalinux", "ol", "oracle":
			return majorOf(srv.OSVersion) == m.Release
		}
		return false
	case "amzn":
		return id == "amzn" && majorOf(srv.OSVersion) == m.Release
	case "debian":
		return id == "debian" && majorOf(srv.OSVersion) == m.Release
	case "fedora":
		return id == "fedora" && srv.OSVersion == m.Release
	}
	return true
}

func serverOS(srv model.Server) string {
	s := strings.TrimSpace(srv.OSName)
	if s == "" {
		s = strings.TrimSpace(srv.OSID + " " + srv.OSVersion)
	}
	if s == "" {
		s = srv.OSFamily
	}
	return s
}

// Scope describes where a baseline is meant to apply, for messages.
func (b Baseline) Scope() string {
	var parts []string
	if b.OSFamily != "" {
		parts = append(parts, b.OSFamily)
	}
	if b.OSRelease != "" {
		parts = append(parts, b.OSRelease)
	}
	return strings.Join(parts, " ")
}

// Problems lists why a baseline (with its newest approved entries) does not
// fit a server that follows it: the OS family or release is outside its
// scope, or its entries name another release than the one the server runs.
func Problems(b Baseline, entries []Entry, srv model.Server) []Problem {
	if !b.AppliesTo(srv) {
		return []Problem{{"baseline_not_applicable", fmt.Sprintf(
			"Baseline %q is scoped to %s, but this server runs %s, so it is not applied.", b.Name, b.Scope(), serverOS(srv))}}
	}
	var out []Problem
	if len(entries) > 0 && len(EntriesFor(entries, srv)) == 0 {
		out = append(out, foreignProblem(b, srv))
	}
	if b.OSRelease == "" {
		for _, m := range EntryMarkers(entries) {
			if !m.fits(srv) {
				out = append(out, Problem{"baseline_entries_foreign", fmt.Sprintf(
					"Baseline %q has no release scope, but its versions look built for %s and this server runs %s.", b.Name, m.Label(), serverOS(srv))})
			}
		}
	}
	return out
}

func foreignProblem(b Baseline, srv model.Server) Problem {
	return Problem{"baseline_entries_foreign", fmt.Sprintf(
		"Baseline %q has no versions for %s (none of its sources runs that release), so nothing in it applies to this server.", b.Name, serverOS(srv))}
}

// AssignWarnings explains, before an assignment is saved, which servers it
// reaches that the baseline does not fit. An empty result means no problem.
func (s *Service) AssignWarnings(ctx context.Context, b Baseline, groupID, serverID *int64) []string {
	var ids []int64
	switch {
	case serverID != nil:
		ids = []int64{*serverID}
	case groupID != nil:
		g, err := s.Servers.GetGroup(ctx, *groupID)
		if err != nil {
			return nil
		}
		ids = g.ServerIDs
	}
	var entries []Entry
	var warns []string
	if rev, err := s.Store.GetRevision(ctx, b.ID, 0); err == nil {
		entries = rev.Entries
	} else {
		warns = append(warns, fmt.Sprintf("Baseline %q has no approved revision yet, so it changes nothing until one is approved.", b.Name))
	}
	var names []string
	for _, id := range ids {
		srv, err := s.Servers.GetServer(ctx, id)
		if err != nil {
			continue
		}
		if ps := Problems(b, entries, srv); len(ps) > 0 {
			names = append(names, srv.Name)
			if len(ids) == 1 {
				warns = append(warns, ps[0].Message)
			}
		}
	}
	if len(ids) > 1 && len(names) > 0 {
		shown := names
		if len(shown) > 5 {
			shown = append(append([]string{}, shown[:5]...), fmt.Sprintf("and %d more", len(names)-5))
		}
		what := fmt.Sprintf("does not apply to any of its %d servers", len(ids))
		if len(names) < len(ids) {
			what = fmt.Sprintf("does not fit %d of its %d servers", len(names), len(ids))
		}
		warns = append(warns, fmt.Sprintf("Baseline %q %s (%s). Check the baseline's OS scope or the group's members.",
			b.Name, what, strings.Join(shown, ", ")))
	}
	return warns
}
