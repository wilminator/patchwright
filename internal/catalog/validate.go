package catalog

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
)

var keyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidateApp checks a definition before it is saved. Catching a bad regex
// or missing source here gives the admin an immediate 400 instead of a
// confusing failure inside a job hours later.
func ValidateApp(a model.AppDefinition) error {
	var errs []string
	bad := func(f string, args ...any) { errs = append(errs, fmt.Sprintf(f, args...)) }
	if !keyRe.MatchString(a.Key) {
		bad("key must be lowercase letters, digits and dashes (max 63)")
	}
	if strings.TrimSpace(a.Name) == "" {
		bad("name is required")
	}
	if a.OSFamily != "linux" && a.OSFamily != "windows" {
		bad("os_family must be linux or windows")
	}
	if strings.TrimSpace(a.DetectTarget) == "" {
		bad("detect_target is required")
	}
	switch a.DetectKind {
	case DetectRegistry:
		if a.OSFamily != "windows" {
			bad("registry_display_name requires os_family windows")
		}
		if _, err := regexp.Compile(a.DetectTarget); err != nil {
			bad("detect_target regex: %v", err)
		}
	case DetectPackage:
		if a.OSFamily != "linux" {
			bad("package_name requires os_family linux")
		}
		if !packageNameRe.MatchString(a.DetectTarget) {
			bad("detect_target is not a valid package name")
		}
	case DetectFile, DetectCommand:
	default:
		bad("detect_kind must be one of registry_display_name, package_name, file_version, command")
	}
	if a.VersionRegex != "" {
		if _, err := regexp.Compile(a.VersionRegex); err != nil {
			bad("version_regex: %v", err)
		}
	}
	switch a.LatestKind {
	case LatestManual:
	case LatestGitHub:
		owner, repo, ok := strings.Cut(a.LatestSource, "/")
		if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
			bad("latest_source must be owner/repo for github_release")
		}
		if a.LatestExpr != "" {
			if _, err := regexp.Compile(a.LatestExpr); err != nil {
				bad("latest_expr regex: %v", err)
			}
		}
	case LatestURLRegex, LatestJSONPath:
		if u, err := url.Parse(a.LatestSource); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			bad("latest_source must be an http(s) URL")
		}
		if a.LatestExpr == "" {
			bad("latest_expr is required for %s", a.LatestKind)
		} else if a.LatestKind == LatestURLRegex {
			if _, err := regexp.Compile(a.LatestExpr); err != nil {
				bad("latest_expr regex: %v", err)
			}
		}
	default:
		bad("latest_kind must be one of github_release, url_regex, json_path, manual")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
