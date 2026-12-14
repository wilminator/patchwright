package auth

import (
	"net/http"
	"slices"
	"strings"
)

// Scopes limit what an API key may do. A scope is "<area>:read" (GET) or
// "<area>:write" (every other method), where the area is the first path
// segment after /api/v1. "all:read" and "all:write" cover every area in
// ScopeAreas. write includes read. The key's service account still needs
// the role for what it does: a scope only ever narrows.
//
// A path whose area is not in ScopeAreas is refused to keys, so a new
// endpoint is closed to scripts until its area is added here.
var ScopeAreas = []string{
	"agents", "apps", "artifacts", "audit", "baseline-assignments", "baselines",
	"credentials", "deployment-plans", "deployments", "discovery", "error-bundles",
	"gmsa", "groups", "holds", "import", "import-runs", "import-sources", "jobs",
	"microsoft-catalog", "patch-cache", "reboot-dependencies", "reports", "schedules",
	"servers", "settings", "snapshot-providers", "snapshots", "validation-scripts",
	"windows-update", "winrm-https",
}

// ScopeCatalog is every grantable scope, for the UI and for validation.
func ScopeCatalog() []string {
	out := []string{"all:read", "all:write"}
	for _, a := range ScopeAreas {
		out = append(out, a+":read", a+":write")
	}
	return out
}

// ValidScope reports whether s can be put on a key.
func ValidScope(s string) bool { return slices.Contains(ScopeCatalog(), s) }

// areaOf returns the area of an /api/v1 path, or "" if it has none.
func areaOf(path string) string {
	rest, ok := strings.CutPrefix(path, "/api/v1/")
	if !ok {
		return ""
	}
	seg, _, _ := strings.Cut(rest, "/")
	return seg
}

// ScopeAllows reports whether a key with these scopes may make the request.
func ScopeAllows(scopes []string, r *http.Request) bool {
	area := areaOf(r.URL.Path)
	if !slices.Contains(ScopeAreas, area) {
		return false
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	for _, sc := range scopes {
		a, level, ok := strings.Cut(sc, ":")
		if !ok || (a != area && a != "all") {
			continue
		}
		if level == "write" || (level == "read" && read) {
			return true
		}
	}
	return false
}
