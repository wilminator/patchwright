package forensics

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/bundle"
)

// Bundle is an opened error bundle.
type Bundle struct {
	Manifest bundle.Manifest
	Files    map[string]string // file name -> text
}

// Open reads a bundle zip.
func Open(zipBytes []byte) (*Bundle, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, err
	}
	b := &Bundle{Files: map[string]string{}}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(r, 256<<20))
		r.Close()
		if err != nil {
			return nil, err
		}
		b.Files[f.Name] = string(data)
	}
	m, ok := b.Files["manifest.json"]
	if !ok {
		return nil, fmt.Errorf("not an error bundle: manifest.json missing")
	}
	if err := json.Unmarshal([]byte(m), &b.Manifest); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	return b, nil
}

// A rule recognises a known failure pattern in the job log or event logs.
type rule struct {
	re   *regexp.Regexp
	what string
}

var rules = []rule{
	{regexp.MustCompile(`(?i)no space left on device|not enough space|insufficient disk`), "Disk full on the target: free space, then retry."},
	{regexp.MustCompile(`(?i)could not resolve|name or service not known|temporary failure in name resolution|no such host`), "Name resolution failed on the target or the server: check DNS and the repository or WSUS host name."},
	{regexp.MustCompile(`(?i)connection (refused|timed out|reset)|i/o timeout|no route to host`), "Network connection failed: check firewall, routing and that the service is listening."},
	{regexp.MustCompile(`(?i)could not get lock|dpkg frontend lock|another app is currently holding|unable to acquire the dpkg`), "Another package manager run holds the lock (unattended-upgrades, a running update?): wait and retry."},
	{regexp.MustCompile(`(?i)permission denied|access is denied|0x80070005`), "Permission problem: the credential lacks rights (sudo, or an elevated Windows account)."},
	{regexp.MustCompile(`(?i)authentication failed|unable to authenticate|logon failure|401 unauthorized`), "Login failed: credential wrong or expired."},
	{regexp.MustCompile(`(?i)host key (verification|mismatch)|REMOTE HOST IDENTIFICATION`), "SSH host key changed: verify the server, then accept the new key."},
	{regexp.MustCompile(`(?i)0x8024[0-9a-f]{4}|WU_E_[A-Z_]+`), "Windows Update error code: look it up in Microsoft's WU error list; check the update source (WSUS / Microsoft Update) and the Windows Update service."},
	{regexp.MustCompile(`(?i)0x800f0[0-9a-f]{3}|CBS_E_|component store`), "Windows servicing (CBS) error: consider DISM /RestoreHealth and a restart."},
	{regexp.MustCompile(`(?i)gpg|signature.*(invalid|failed)|NO_PUBKEY|GPG check FAILED`), "Repository signature problem: the repository key is missing or expired."},
	{regexp.MustCompile(`(?i)subscription|not registered|entitlement`), "Red Hat subscription problem: register the host or renew the subscription."},
	{regexp.MustCompile(`(?i)did not come back|timed out waiting for|reboot.*timeout`), "The server did not return after a reboot in time: check its console; raise the reboot timeout if it is just slow."},
	{regexp.MustCompile(`(?i)out of memory|oom-killer|killed process`), "The target ran out of memory during the job."},
	{regexp.MustCompile(`(?i)broken packages|unmet dependencies|conflicts with|depsolve|nothing provides`), "Package dependency problem: see the package manager lines in output.log and events.txt."},
}

var severeLine = regexp.MustCompile(`(?i)\b(error|fatal|fail(ed|ure)?|critical|panic|denied|timed out|unable to)\b`)

// Report returns a human-readable post-mortem summary.
func (b *Bundle) Report() string {
	var sb strings.Builder
	m := b.Manifest
	fmt.Fprintf(&sb, "Job %d (%s) on %s: %s\n", m.JobID, m.JobKind, orDash(m.ServerName), m.JobStatus)
	fmt.Fprintf(&sb, "Error: %s\n", orDash(m.Error))
	fmt.Fprintf(&sb, "Patchwright %s, bundle format %d, created %s\n", m.Patchwright, m.FormatVersion, m.CreatedAt.Format("2006-01-02 15:04:05 MST"))
	var srv map[string]any
	if json.Unmarshal([]byte(b.Files["server.json"]), &srv) == nil {
		fmt.Fprintf(&sb, "Server: %v (%v) transports %v\n", srv["os_name"], srv["address"], srv["transports"])
	}
	var env map[string]any
	if json.Unmarshal([]byte(b.Files["environment.json"]), &env) == nil && env["transport"] != nil {
		fmt.Fprintf(&sb, "Transport at failure: %v\n", env["transport"])
	}
	for _, n := range m.Notes {
		fmt.Fprintf(&sb, "Note: %s\n", n)
	}

	out, ev := b.Files["output.log"], b.Files["events.txt"]
	var found []string
	seen := map[string]bool{}
	for _, text := range []string{m.Error, out, ev} {
		for _, r := range rules {
			if r.re.MatchString(text) && !seen[r.what] {
				seen[r.what] = true
				found = append(found, r.what)
			}
		}
	}
	sort.Strings(found)
	sb.WriteString("\nFindings\n")
	if len(found) == 0 {
		sb.WriteString("  none matched a known pattern; read the sections below\n")
	}
	for _, f := range found {
		fmt.Fprintf(&sb, "  - %s\n", f)
	}

	sb.WriteString("\nLast lines of the job log\n")
	for _, l := range tail(out, 15) {
		fmt.Fprintf(&sb, "  %s\n", l)
	}
	sb.WriteString("\nSuspicious lines in the job log\n")
	writeMatches(&sb, out, 10)
	sb.WriteString("\nServer event log: errors and failures (most recent last)\n")
	if ev == "" {
		sb.WriteString("  no events captured\n")
	} else {
		writeMatches(&sb, ev, 25)
	}
	return sb.String()
}

func writeMatches(sb *strings.Builder, text string, max int) {
	var hits []string
	for _, l := range strings.Split(text, "\n") {
		if severeLine.MatchString(l) && !strings.HasPrefix(l, "###") {
			hits = append(hits, strings.TrimSpace(l))
		}
	}
	if len(hits) == 0 {
		sb.WriteString("  none\n")
		return
	}
	if len(hits) > max {
		fmt.Fprintf(sb, "  (%d earlier lines not shown)\n", len(hits)-max)
		hits = hits[len(hits)-max:]
	}
	for _, h := range hits {
		if len(h) > 300 {
			h = h[:300] + "…"
		}
		fmt.Fprintf(sb, "  %s\n", h)
	}
}

func tail(s string, n int) []string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
