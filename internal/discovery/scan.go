package discovery

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// probeFile is one file to inspect and the evidence wanted for it.
type probeFile struct {
	Path    string
	Methods []VersionMethod // only methods that need the host, deduplicated
}

// remoteArg is what the probe script receives for a method.
func (m VersionMethod) remoteArg() string {
	if m.Kind == MethodBinaryStrings {
		return m.Regex
	}
	return m.Arg
}

func (m VersionMethod) needsHost(osFamily string) bool {
	switch m.Kind {
	case MethodFilename:
		return false
	case MethodFileVersion:
		return osFamily == "windows"
	}
	return true
}

func methodKey(kind, arg string) string { return kind + "\x00" + arg }

// JobParams is the payload of a discovery_scan job. Options are already
// resolved, so re-running a job repeats the same scan.
type JobParams struct {
	DefinitionIDs []int64 `json:"definition_ids"`
	Options       Options `json:"options"`
}

// Summary is the job result.
type Summary struct {
	FilesMatched int    `json:"files_matched"`
	Findings     int    `json:"findings"`
	Unmanaged    int    `json:"unmanaged"`
	Complete     bool   `json:"complete"`
	Note         string `json:"note,omitempty"`
}

// ScanStore is what a scan needs from the database; *Store implements it.
type ScanStore interface {
	GetDefinitions(ctx context.Context, ids []int64) ([]Definition, error)
	SaveScan(ctx context.Context, m ScanMeta, findings []Finding) error
}

// Scanner runs discovery_scan jobs.
type Scanner struct{ Store ScanStore }

const (
	probeBatch   = 150
	probeTimeout = 15 * time.Minute
)

// Run scans one server. Per-file problems are logged and skipped; the job
// fails only when the walk itself cannot run.
func (s *Scanner) Run(ctx context.Context, t transport.Transport, srv model.Server, jobID int64, p JobParams, out io.Writer) (Summary, error) {
	if out == nil {
		out = io.Discard
	}
	if srv.OSFamily != "linux" && srv.OSFamily != "windows" {
		return Summary{}, errors.New("server OS is unknown: run a scan first")
	}
	windows := srv.OSFamily == "windows"
	opts, err := p.Options.Resolve()
	if err != nil {
		return Summary{}, err
	}
	all, err := s.Store.GetDefinitions(ctx, p.DefinitionIDs)
	if err != nil {
		return Summary{}, err
	}
	var defs []Definition
	for _, d := range all {
		if d.AppliesTo(srv.OSFamily) {
			defs = append(defs, d)
		}
	}
	if len(defs) == 0 {
		return Summary{}, fmt.Errorf("none of the %d selected definitions applies to %s servers", len(all), srv.OSFamily)
	}
	fmt.Fprintf(out, "Looking for %d kinds of file on %s (%s)\n", len(defs), srv.Name, srv.OSFamily)

	// 1. FIND
	var names []string
	seen := map[string]bool{}
	for _, d := range defs {
		for _, pat := range d.Patterns {
			k := pat
			if windows {
				k = strings.ToLower(pat)
			}
			if !seen[k] {
				seen[k] = true
				names = append(names, pat)
			}
		}
	}
	findCmd := transport.Command{Shell: transport.POSIX, Sudo: true}
	if windows {
		findCmd.Shell, findCmd.Script = transport.PowerShell, findScriptWindows(opts, names)
	} else {
		findCmd.Script = findScriptLinux(opts, names)
	}
	findCmd.Timeout = time.Duration(opts.TimeLimitSec)*time.Second + 2*time.Minute
	started := time.Now()
	res, err := t.Run(ctx, findCmd)
	if err != nil {
		return Summary{}, fmt.Errorf("file walk: %w", err)
	}
	fr, err := parseFind(string(res.Stdout), windows)
	if err != nil {
		return Summary{}, err
	}
	for _, m := range fr.Missing {
		fmt.Fprintf(out, "  root %s does not exist, skipped\n", m)
	}
	for _, m := range fr.SkippedMounts {
		fmt.Fprintf(out, "  network mount %s skipped (enable \"include network file systems\" to scan it)\n", m)
	}
	complete := true
	var notes []string
	if fr.TimedOut {
		complete = false
		notes = append(notes, fmt.Sprintf("the file walk stopped at the %d s time limit", opts.TimeLimitSec))
	}
	if fr.Truncated {
		complete = false
		notes = append(notes, fmt.Sprintf("more than %d files matched; the rest were ignored", opts.MaxFiles))
	}
	fmt.Fprintf(out, "Walk finished in %.1f s: %d matching files\n", float64(fr.ElapsedMs)/1000, len(fr.Paths))

	// Which definitions claim which file.
	byPath := map[string][]Definition{}
	for _, pth := range fr.Paths {
		for _, d := range defs {
			if MatchName(d.Patterns, baseName(pth), windows) {
				byPath[pth] = append(byPath[pth], d)
			}
		}
	}

	// 2. PROBE in batches.
	var findings []Finding
	var files []probeFile
	for _, pth := range fr.Paths {
		pf := probeFile{Path: pth}
		have := map[string]bool{}
		for _, d := range byPath[pth] {
			for _, m := range d.VersionMethods {
				if !m.needsHost(srv.OSFamily) || have[methodKey(m.Kind, m.remoteArg())] {
					continue
				}
				have[methodKey(m.Kind, m.remoteArg())] = true
				pf.Methods = append(pf.Methods, m)
			}
		}
		files = append(files, pf)
	}
	for i := 0; i < len(files); i += probeBatch {
		end := min(i+probeBatch, len(files))
		cmd := transport.Command{Shell: transport.POSIX, Sudo: true, Timeout: probeTimeout}
		if windows {
			cmd.Shell, cmd.Script = transport.PowerShell, probeScriptWindows(opts, files[i:end])
		} else {
			cmd.Script = probeScriptLinux(opts, files[i:end])
		}
		pr, err := t.Run(ctx, cmd)
		if err != nil {
			return Summary{}, fmt.Errorf("inspecting files %d-%d: %w", i+1, end, err)
		}
		results, err := parseProbe(string(pr.Stdout), windows)
		if err != nil {
			return Summary{}, fmt.Errorf("inspecting files %d-%d: %w", i+1, end, err)
		}
		for _, r := range results {
			if r.Missing {
				fmt.Fprintf(out, "  %s disappeared during the scan\n", r.Path)
				continue
			}
			for _, d := range byPath[r.Path] {
				f := buildFinding(srv, d, r, windows)
				findings = append(findings, f)
			}
		}
		if len(files) > probeBatch {
			fmt.Fprintf(out, "  inspected %d of %d files\n", end, len(files))
		}
	}

	unmanaged := 0
	for _, f := range findings {
		if !f.PackageManaged() {
			unmanaged++
		}
		d := defByID(defs, f.DefinitionID)
		fmt.Fprintf(out, "  %-24s %-14s %-9s %s\n", d.Name, orDash(f.Version), f.ManagedBy, f.Path)
	}

	// 3. STORE. An incomplete walk must not delete what an earlier,
	// complete one found, so stale rows are kept in that case.
	ids := make([]int64, len(defs))
	for i, d := range defs {
		ids[i] = d.ID
	}
	note := strings.Join(notes, "; ")
	meta := ScanMeta{ServerID: srv.ID, JobID: jobID, Complete: complete, Note: note,
		DefinitionIDs: ids, FilesMatched: len(fr.Paths), ElapsedMs: time.Since(started).Milliseconds()}
	if err := s.Store.SaveScan(ctx, meta, findings); err != nil {
		return Summary{}, fmt.Errorf("save findings: %w", err)
	}
	if ru, ok := s.Store.(interface {
		RecomputeRisk(ctx context.Context, ids []int64) error
	}); ok {
		if err := ru.RecomputeRisk(ctx, ids); err != nil {
			fmt.Fprintf(out, "warning: could not update CVE matches: %v\n", err)
		}
	}
	if note != "" {
		fmt.Fprintf(out, "INCOMPLETE: %s. Older findings were kept.\n", note)
	}
	fmt.Fprintf(out, "Found %d (%d not managed by a package manager or installer)\n", len(findings), unmanaged)
	return Summary{FilesMatched: len(fr.Paths), Findings: len(findings), Unmanaged: unmanaged, Complete: complete, Note: note}, nil
}

func defByID(defs []Definition, id int64) Definition {
	for _, d := range defs {
		if d.ID == id {
			return d
		}
	}
	return Definition{}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// buildFinding combines the probe evidence with a definition.
func buildFinding(srv model.Server, d Definition, r probeResult, windows bool) Finding {
	f := Finding{ServerID: srv.ID, DefinitionID: d.ID, Path: r.Path, RealPath: r.Real,
		SHA256: r.SHA256, SizeBytes: r.Size, ManagedBy: r.Own, ManagedName: r.OwnName}
	if f.ManagedBy == "" {
		f.ManagedBy = "none"
	}
	if r.Mtime > 0 {
		t := time.Unix(r.Mtime, 0).UTC()
		f.ModifiedAt = &t
	}
	if f.ManagedBy == "none" && !windows {
		switch {
		case strings.HasPrefix(r.Path, "/snap/") || strings.HasPrefix(r.Path, "/var/lib/snapd/"):
			f.ManagedBy = "snap"
		case strings.HasPrefix(r.Path, "/var/lib/flatpak/"):
			f.ManagedBy = "flatpak"
		}
	}
	f.Version, f.VersionFrom = deriveVersion(d, srv.OSFamily, r)
	return f
}

var (
	dottedRe     = regexp.MustCompile(`\d+(?:\.\d+)+`)
	attrNameRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)
	controlCharR = regexp.MustCompile(`[\x00-\x1f\x7f]`)
)

// deriveVersion tries the definition's methods in order.
func deriveVersion(d Definition, osFamily string, r probeResult) (version, from string) {
	for _, m := range d.VersionMethods {
		if !m.needsHost(osFamily) && m.Kind != MethodFilename {
			continue
		}
		var text string
		if m.Kind == MethodFilename {
			text = baseName(r.Real)
			if v := extractVersion(text, m.Regex); v != "" {
				return v, m.Kind
			}
			text = baseName(r.Path)
		} else {
			text = r.Evidence[methodKey(m.Kind, m.remoteArg())]
		}
		re := m.Regex
		if re == "" && m.Kind == MethodJarManifest {
			attr := m.Arg
			if attr == "" || !attrNameRe.MatchString(attr) {
				attr = "Implementation-Version"
			}
			re = `(?mi)^` + regexp.QuoteMeta(attr) + `:\s*(\S+)`
		}
		if v := extractVersion(text, re); v != "" {
			return v, m.Kind
		}
	}
	return "", ""
}

// extractVersion applies re (default: first dotted number) to text. If re
// has a capture group, group 1 is the version. Definitions are validated on
// save; a bad regex here simply finds nothing.
func extractVersion(text, re string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	rx := dottedRe
	if re != "" {
		c, err := regexp.Compile(re)
		if err != nil {
			return ""
		}
		rx = c
	}
	m := rx.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	v := m[0]
	if len(m) > 1 && m[1] != "" {
		v = m[1]
	}
	v = strings.TrimSpace(controlCharR.ReplaceAllString(v, ""))
	if len(v) > 64 {
		v = v[:64]
	}
	return v
}

// ---------------------------------------------------------------------
// Parsing the scripts' output

type findResult struct {
	Paths         []string
	Missing       []string
	SkippedMounts []string
	TimedOut      bool
	Truncated     bool
	ElapsedMs     int64
}

type probeResult struct {
	Path     string
	Real     string
	Size     int64
	Mtime    int64
	SHA256   string
	Own      string
	OwnName  string
	Trusted  bool
	Missing  bool
	Evidence map[string]string
	Skips    []string
}

func between(out string) (string, bool) {
	out = strings.ReplaceAll(out, "\r\n", "\n")
	i := strings.Index(out, markerBegin)
	if i < 0 {
		return "", false
	}
	rest := out[i+len(markerBegin):]
	j := strings.LastIndex(rest, markerEnd)
	if j < 0 {
		return "", false
	}
	return rest[:j], true
}

func dec(s string, windows bool) string {
	if !windows {
		return s
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return string(b)
}

func parseFind(stdout string, windows bool) (findResult, error) {
	body, ok := between(stdout)
	if !ok {
		return findResult{}, errors.New("file walk: output markers not found (the script did not finish)")
	}
	var fr findResult
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case line == "":
		case line == tagTime:
			fr.TimedOut = true
		case line == tagTrunc:
			fr.Truncated = true
		case strings.HasPrefix(line, "@@ELAPSED\t"):
			fr.ElapsedMs, _ = strconv.ParseInt(strings.TrimPrefix(line, "@@ELAPSED\t"), 10, 64)
			if !windows {
				fr.ElapsedMs *= 1000 // the shell reports whole seconds
			}
		case strings.HasPrefix(line, "@@MISSING\t"):
			fr.Missing = append(fr.Missing, dec(strings.TrimPrefix(line, "@@MISSING\t"), windows))
		case strings.HasPrefix(line, "@@SKIPMOUNT\t"):
			fr.SkippedMounts = append(fr.SkippedMounts, strings.TrimPrefix(line, "@@SKIPMOUNT\t"))
		case strings.HasPrefix(line, "@@P\t"):
			if p := dec(strings.TrimPrefix(line, "@@P\t"), true); p != "" {
				fr.Paths = append(fr.Paths, p)
			}
		case strings.HasPrefix(line, "@@"):
			// unknown structural line: ignore
		case windows:
			// Windows prints only @@ lines.
		case strings.HasPrefix(line, "/"):
			if !strings.ContainsAny(line, "\t") {
				fr.Paths = append(fr.Paths, line)
			}
		}
	}
	return fr, nil
}

func parseProbe(stdout string, windows bool) ([]probeResult, error) {
	body, ok := between(stdout)
	if !ok {
		return nil, errors.New("output markers not found (the script did not finish)")
	}
	var (
		out []probeResult
		cur *probeResult
		key string // current evidence key
		ev  *strings.Builder
	)
	flush := func() {
		if cur != nil && key != "" && ev != nil {
			cur.Evidence[key] = ev.String()
		}
		key, ev = "", nil
	}
	end := func() {
		flush()
		if cur != nil {
			out = append(out, *cur)
			cur = nil
		}
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, evPrefix) || line == strings.TrimRight(evPrefix, " ") {
			if ev != nil {
				ev.WriteString(strings.TrimPrefix(line, evPrefix))
				ev.WriteByte('\n')
			}
			continue
		}
		fields := strings.SplitN(line, "\t", 3)
		switch fields[0] {
		case tagFile:
			end()
			if len(fields) < 2 {
				continue
			}
			cur = &probeResult{Path: dec(fields[1], windows), Evidence: map[string]string{}, Own: "none"}
		case tagEnd:
			end()
		case "@@MISSING":
			if cur != nil {
				cur.Missing = true
			}
		}
		if cur == nil || len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "@@real":
			cur.Real = dec(fields[1], windows)
		case "@@size":
			cur.Size, _ = strconv.ParseInt(strings.TrimSpace(fields[1]), 10, 64)
		case "@@mtime":
			cur.Mtime, _ = strconv.ParseInt(strings.TrimSpace(fields[1]), 10, 64)
		case "@@sha256":
			if h := strings.ToLower(strings.TrimSpace(fields[1])); len(h) == 64 {
				cur.SHA256 = h
			}
		case "@@trust":
			cur.Trusted = strings.TrimSpace(fields[1]) == "1"
		case "@@own":
			cur.Own = fields[1]
			if len(fields) == 3 {
				cur.OwnName = fields[2]
				if windows {
					cur.OwnName = dec(fields[2], true)
				}
			}
			if cur.Own != "none" && cur.Own != "dpkg" && cur.Own != "rpm" && cur.Own != "installer" && cur.Own != "os" {
				cur.Own = "none"
			}
		case "@@skip":
			cur.Skips = append(cur.Skips, fields[1])
		case tagMethod:
			flush()
			arg := ""
			if len(fields) == 3 {
				arg = fields[2]
			}
			key = methodKey(fields[1], arg)
			ev = &strings.Builder{}
		}
	}
	end()
	for i := range out {
		if out[i].Real == "" {
			out[i].Real = out[i].Path
		}
	}
	return out, nil
}
