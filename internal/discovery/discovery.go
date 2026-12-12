// Package discovery finds executables and libraries that were not put on a
// server by an installer or a package manager: a JDK unzipped into /opt, a
// portable PuTTY, a log4j jar copied next to an application.
//
// It only reports. Nothing here updates, removes or manages what it finds.
//
// How a scan works (see scan.go):
//
//  1. FIND: one script walks the configured roots with a bounded depth,
//     time limit and exclusion list and prints every file whose name matches
//     a selected definition's patterns.
//  2. PROBE: a second script collects, for each file, a SHA-256, who owns it
//     (dpkg, rpm, a Windows installer entry, the OS) and the raw evidence the
//     definition's version methods ask for (a file version resource, the
//     JDK "release" file, a jar manifest, `-version` output ...).
//  3. Go applies the definitions' regexes to the evidence and stores the
//     findings.
//
// Definitions are data (built-in YAML plus admin-created rows), so the
// catalog is user-extensible. See docs/discovery.md.
package discovery

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
)

// Version method kinds (VersionMethod.Kind).
const (
	// MethodFileVersion reads the Windows file version resource.
	// Arg: ProductVersion (default) or FileVersion. Windows only.
	MethodFileVersion = "file_version"
	// MethodReleaseFile reads a text file relative to the executable's
	// directory (the JDK/JRE "release" file). Arg: one or more relative
	// paths separated by "|", tried in order, e.g. "../release|../../release".
	MethodReleaseFile = "release_file"
	// MethodCommand runs the file with Arg as its arguments and reads the
	// output. Only done for trusted files unless the scan says otherwise.
	MethodCommand = "command"
	// MethodJarManifest reads META-INF/MANIFEST.MF from a jar.
	MethodJarManifest = "jar_manifest"
	// MethodBinaryStrings greps the file for Regex (POSIX ERE subset) and
	// returns the matches: "OpenSSL 3.0.2" inside libcrypto.
	MethodBinaryStrings = "binary_strings"
	// MethodFilename applies Regex to the real file name
	// (log4j-core-2.14.1.jar). Nothing is read from the host.
	MethodFilename = "filename"
)

var methodKinds = map[string]bool{
	MethodFileVersion: true, MethodReleaseFile: true, MethodCommand: true,
	MethodJarManifest: true, MethodBinaryStrings: true, MethodFilename: true,
}

// Exec policies for MethodCommand (Options.RunBinaries).
const (
	// RunTrusted runs a file only when it is owned by root/Administrators
	// (or SYSTEM/TrustedInstaller) and not writable by group/others.
	RunTrusted = "trusted"
	RunNever   = "never"
	RunAlways  = "always"
)

// VersionMethod is one way to learn a file's version. A definition lists
// several; the first that produces a version wins.
type VersionMethod struct {
	Kind  string `json:"kind"`
	Arg   string `json:"arg"`
	Regex string `json:"regex"` // Go (RE2); group 1 is the version if present
}

// Definition says what to look for and how to read its version.
type Definition struct {
	ID          int64    `json:"id"`
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	BuiltIn     bool     `json:"built_in"`
	Enabled     bool     `json:"enabled"`
	OSFamily    string   `json:"os_family"` // linux | windows | any
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Patterns    []string `json:"patterns"`
	// CPEs name the product in the CVE feed as "vendor:product" (lowercase,
	// as in NVD's cpe:2.3:a:vendor:product). Empty: no CVE matching.
	CPEs           []string        `json:"cpes"`
	VersionMethods []VersionMethod `json:"version_methods"`
	CreatedAt      time.Time       `json:"created_at"`
}

// AppliesTo reports whether the definition is for servers of this OS.
func (d Definition) AppliesTo(osFamily string) bool {
	return d.OSFamily == "any" || d.OSFamily == osFamily
}

// Finding is one file found on one server.
type Finding struct {
	ServerID     int64      `json:"server_id"`
	DefinitionID int64      `json:"definition_id"`
	Path         string     `json:"path"`
	RealPath     string     `json:"real_path"`
	Version      string     `json:"version"`
	VersionFrom  string     `json:"version_from"`
	SHA256       string     `json:"sha256"`
	SizeBytes    int64      `json:"size_bytes"`
	ModifiedAt   *time.Time `json:"modified_at"`
	ManagedBy    string     `json:"managed_by"` // none | dpkg | rpm | installer | os | snap | flatpak
	ManagedName  string     `json:"managed_name"`
}

// PackageManaged is true when something other than "someone unzipped it"
// owns the file.
func (f Finding) PackageManaged() bool { return f.ManagedBy != "" && f.ManagedBy != "none" }

// Options bound a scan. Zero values mean "use the default"; see Resolve.
type Options struct {
	// Roots to walk, per OS family. Empty: "/" on Linux, every fixed drive
	// on Windows.
	RootsLinux   []string `json:"roots_linux"`
	RootsWindows []string `json:"roots_windows"`
	// Excludes are directories (and everything below them) to skip. nil
	// means the built-in list; an explicit empty list means none.
	ExcludesLinux   []string `json:"excludes_linux"`
	ExcludesWindows []string `json:"excludes_windows"`
	MaxDepth        int      `json:"max_depth"`      // directories below a root
	TimeLimitSec    int      `json:"time_limit_sec"` // for the file walk, per server
	MaxFiles        int      `json:"max_files"`      // matching files probed per server
	// IncludeNetwork also walks network file systems (NFS, SMB, ...). Off by
	// default: a walk over a remote share is slow and loads someone else's
	// file server.
	IncludeNetwork bool   `json:"include_network"`
	RunBinaries    string `json:"run_binaries"` // trusted (default) | never | always
}

// Defaults and hard limits.
const (
	DefaultMaxDepth     = 12
	DefaultTimeLimitSec = 600
	DefaultMaxFiles     = 5000
	maxMaxDepth         = 64
	maxTimeLimitSec     = 6 * 3600
	maxMaxFiles         = 50000
)

// DefaultExcludesLinux are skipped unless an admin changes them: kernel
// file systems and container storage (images there are not "installed").
var DefaultExcludesLinux = []string{
	"/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/snapd",
	"/var/lib/docker", "/var/lib/containers", "/var/lib/containerd", "/var/lib/kubelet",
}

// DefaultExcludesWindows are component stores and caches that hold many
// copies of OS files. %Variables% are expanded on the server.
var DefaultExcludesWindows = []string{
	`%SystemRoot%\WinSxS`, `%SystemRoot%\Installer`, `%SystemRoot%\servicing`,
	`%SystemRoot%\assembly`, `%SystemRoot%\SoftwareDistribution`,
}

// Resolve fills defaults and validates. The result is stored in the job so
// a scan is reproducible.
func (o Options) Resolve() (Options, error) {
	if o.MaxDepth == 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	if o.TimeLimitSec == 0 {
		o.TimeLimitSec = DefaultTimeLimitSec
	}
	if o.MaxFiles == 0 {
		o.MaxFiles = DefaultMaxFiles
	}
	if o.RunBinaries == "" {
		o.RunBinaries = RunTrusted
	}
	if o.ExcludesLinux == nil {
		o.ExcludesLinux = append([]string{}, DefaultExcludesLinux...)
	}
	if o.ExcludesWindows == nil {
		o.ExcludesWindows = append([]string{}, DefaultExcludesWindows...)
	}
	if o.RootsLinux == nil {
		o.RootsLinux = []string{}
	}
	if o.RootsWindows == nil {
		o.RootsWindows = []string{}
	}
	var errs []string
	if o.MaxDepth < 1 || o.MaxDepth > maxMaxDepth {
		errs = append(errs, fmt.Sprintf("max_depth must be 1-%d", maxMaxDepth))
	}
	if o.TimeLimitSec < 5 || o.TimeLimitSec > maxTimeLimitSec {
		errs = append(errs, fmt.Sprintf("time_limit_sec must be 5-%d", maxTimeLimitSec))
	}
	if o.MaxFiles < 1 || o.MaxFiles > maxMaxFiles {
		errs = append(errs, fmt.Sprintf("max_files must be 1-%d", maxMaxFiles))
	}
	switch o.RunBinaries {
	case RunTrusted, RunNever, RunAlways:
	default:
		errs = append(errs, "run_binaries must be trusted, never or always")
	}
	o.RootsLinux, o.ExcludesLinux = clean(o.RootsLinux), clean(o.ExcludesLinux)
	o.RootsWindows, o.ExcludesWindows = clean(o.RootsWindows), clean(o.ExcludesWindows)
	for _, l := range [][]string{o.RootsLinux, o.ExcludesLinux} {
		for _, p := range l {
			if !strings.HasPrefix(p, "/") {
				errs = append(errs, fmt.Sprintf("Linux path %q must be absolute", p))
			}
			if strings.ContainsAny(p, "\t\n\r\x00") {
				errs = append(errs, fmt.Sprintf("path %q has a control character", p))
			}
		}
	}
	for _, l := range [][]string{o.RootsWindows, o.ExcludesWindows} {
		for _, p := range l {
			if len(p) < 2 || !(p[1] == ':' || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "%")) {
				errs = append(errs, fmt.Sprintf("Windows path %q must start with a drive, \\\\server or %%VARIABLE%%", p))
			}
			if strings.ContainsAny(p, "\t\n\r\x00") {
				errs = append(errs, fmt.Sprintf("path %q has a control character", p))
			}
		}
	}
	if len(errs) > 0 {
		return o, errors.New(strings.Join(errs, "; "))
	}
	return o, nil
}

// clean trims entries, drops blanks and trailing separators ("/opt/" ->
// "/opt", but "/" stays).
func clean(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if len(s) > 1 {
			t := strings.TrimRight(s, `/\`)
			if t != "" && !(len(t) == 2 && t[1] == ':') { // keep "C:\"
				s = t
			}
		}
		out = append(out, s)
	}
	return out
}

var (
	keyRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	relPathRe = regexp.MustCompile(`^[A-Za-z0-9._ +()-]+(?:/[A-Za-z0-9._ +()-]+)*$`)
	cpeKeyRe  = regexp.MustCompile(`^[a-z0-9._+~-]+:[a-z0-9._+~-]+$`)
	argRe     = regexp.MustCompile(`^[A-Za-z0-9 ._=:/+,-]*$`)
	// ereBad lists RE2/Perl syntax that POSIX ERE (grep -E) and .NET read
	// differently or not at all. binary_strings regexes run on the server.
	ereBad = regexp.MustCompile(`\\[dDwWsSbBAzZ]|\(\?|[*+?}]\?`)
)

// ValidateDefinition checks a definition the same way for built-ins and
// admin-created ones.
func ValidateDefinition(d Definition) error {
	var errs []string
	bad := func(f string, args ...any) { errs = append(errs, fmt.Sprintf(f, args...)) }
	if !keyRe.MatchString(d.Key) {
		bad("key must be lowercase letters, digits and dashes (max 63)")
	}
	if strings.TrimSpace(d.Name) == "" {
		bad("name is required")
	}
	switch d.OSFamily {
	case "linux", "windows", "any":
	default:
		bad("os_family must be linux, windows or any")
	}
	if len(d.Patterns) == 0 {
		bad("at least one file name pattern is required")
	}
	for _, p := range d.Patterns {
		if strings.TrimSpace(p) == "" || strings.ContainsAny(p, `/\`+"\t\n\r\x00") {
			bad("pattern %q must be a file name (no path separators)", p)
			continue
		}
		if _, err := path.Match(p, "x"); err != nil {
			bad("pattern %q: %v", p, err)
		}
		if p == "*" || strings.Trim(p, "*?") == "" {
			bad("pattern %q is too broad", p)
		}
	}
	for _, c := range d.CPEs {
		if !cpeKeyRe.MatchString(c) {
			bad("cpe %q must look like vendor:product (lowercase letters, digits and . _ + ~ -)", c)
		}
	}
	if len(d.VersionMethods) > 8 {
		bad("at most 8 version methods")
	}
	for i, m := range d.VersionMethods {
		w := fmt.Sprintf("version method %d (%s)", i+1, m.Kind)
		if !methodKinds[m.Kind] {
			bad("version method %d: unknown kind %q", i+1, m.Kind)
			continue
		}
		if m.Regex != "" {
			if _, err := regexp.Compile(m.Regex); err != nil {
				bad("%s regex: %v", w, err)
			}
		}
		if strings.ContainsAny(m.Arg, "\t\n\r\x00") {
			bad("%s: arg has a control character", w)
		}
		switch m.Kind {
		case MethodFileVersion:
			if m.Arg != "" && m.Arg != "ProductVersion" && m.Arg != "FileVersion" {
				bad("%s: arg must be ProductVersion or FileVersion", w)
			}
		case MethodReleaseFile:
			if m.Arg == "" {
				bad("%s: arg (relative file path) is required", w)
			}
			for _, rel := range strings.Split(m.Arg, "|") {
				if rel == "" || strings.HasPrefix(rel, "/") || !relPathRe.MatchString(strings.ReplaceAll(strings.ReplaceAll(rel, "../", ""), "./", "")) {
					bad("%s: %q must be a relative path using / (e.g. ../release)", w, rel)
				}
			}
		case MethodCommand:
			if !argRe.MatchString(m.Arg) {
				bad("%s: arg may only contain letters, digits and . _ = : / + , - space", w)
			}
		case MethodBinaryStrings:
			if m.Regex == "" {
				bad("%s: regex is required", w)
			} else if ereBad.MatchString(m.Regex) {
				bad("%s: regex is run by grep -E / .NET on the server, so no \\d \\w \\s \\b, (?...) or lazy quantifiers; use [0-9] and friends", w)
			}
		case MethodFilename:
			if m.Regex == "" {
				bad("%s: regex is required", w)
			}
		case MethodJarManifest:
			// arg is the manifest attribute to read; default Implementation-Version.
			if m.Arg != "" && !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`).MatchString(m.Arg) {
				bad("%s: arg must be a manifest attribute name", w)
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// MatchName reports whether a base file name matches any of the patterns.
// Windows names compare case-insensitively.
func MatchName(patterns []string, base string, caseFold bool) bool {
	if caseFold {
		base = strings.ToLower(base)
	}
	for _, p := range patterns {
		if caseFold {
			p = strings.ToLower(p)
		}
		if ok, _ := path.Match(p, base); ok {
			return true
		}
	}
	return false
}

// baseName returns the last element of a Linux or Windows path.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}
