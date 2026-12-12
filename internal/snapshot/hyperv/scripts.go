package hyperv

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

// The PowerShell lives in scripts/ as real .ps1 files (editor highlighting,
// can be run by hand on a Hyper-V host while debugging) and is compiled in
// with go:embed. This mirrors internal/osdriver's Windows scripts; the
// helpers there are unexported, and the Hyper-V scripts are a separate,
// small set, so the few lines of plumbing are repeated here.
//
//go:embed scripts/*.ps1
var scriptFS embed.FS

// Marker lines around the one JSON document each script prints, the same
// convention as every other Patchwright Windows script. Anything outside
// them (profile banners, warnings) is ignored.
const (
	beginMarker = "===PW-BEGIN==="
	endMarker   = "===PW-END==="
)

// buildScript returns common.ps1 + scripts/<name>.ps1 with the parameters
// prepended and comments/indentation removed.
//
// Parameters travel as base64-encoded JSON, decoded by the script into $PW.
// That way no value (a checkpoint label with quotes or $ signs, a VM name
// with "smart quotes", which PowerShell also treats as quote characters)
// can break out of a string literal and run as code.
//
// The first line, "# pw-script: hyperv-<name>", names the script in logs
// and lets tests route fake responses by substring.
func buildScript(name string, params any) (string, error) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# pw-script: hyperv-%s\n", name)
	if params != nil {
		js, err := json.Marshal(params)
		if err != nil {
			return "", fmt.Errorf("hyperv %s: encode params: %w", name, err)
		}
		fmt.Fprintf(&sb, "$PW = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s')))\n",
			base64.StdEncoding.EncodeToString(js))
	}
	for _, part := range []string{"common", name} {
		b, err := scriptFS.ReadFile("scripts/" + part + ".ps1")
		if err != nil {
			return "", fmt.Errorf("hyperv: unknown script %q: %w", part, err)
		}
		sb.WriteString(compact(string(b)))
	}
	return sb.String(), nil
}

// compact drops comment lines, blank lines and indentation. Scripts travel
// as -EncodedCommand (UTF-16 then base64, about 2.7x the size) and over
// SSH the command line goes through cmd.exe, capped at 8191 characters.
// Safe because the scripts use no here-strings (pslint checks).
func compact(src string) string {
	var sb strings.Builder
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sb.WriteString(line)
		sb.WriteString("\n")
	}
	return sb.String()
}

// envelope is the part every script's JSON shares. A script catches its
// own exceptions and reports them as {"error": "..."}, so a Hyper-V error
// message reaches the admin verbatim instead of as a bare exit code.
// NotFound is "vm" or "checkpoint" when the object is missing, which is
// an expected answer (e.g. deleting an already-deleted checkpoint), not
// an error.
type envelope struct {
	Error    string `json:"error"`
	NotFound string `json:"notFound"`
}

// runScript runs one script on the Hyper-V host and decodes its JSON into
// out. The envelope is returned so callers can react to NotFound.
func runScript(ctx context.Context, t transport.Transport, name string, params, out any) (envelope, error) {
	var env envelope
	script, err := buildScript(name, params)
	if err != nil {
		return env, err
	}
	res, err := t.Run(ctx, transport.Command{Shell: transport.PowerShell, Script: script})
	if err != nil {
		return env, fmt.Errorf("hyperv %s: %w", name, err)
	}
	payload, ok := extractJSON(res.Stdout)
	if !ok {
		return env, fmt.Errorf("hyperv %s: no result (exit %d): %s", name, res.ExitCode, clip(transport.ErrorText(res.Stderr)+string(res.Stdout)))
	}
	if err := json.Unmarshal(payload, &env); err != nil {
		return env, fmt.Errorf("hyperv %s: decode result: %w", name, err)
	}
	if env.Error != "" {
		return env, fmt.Errorf("hyperv %s: %s%s", name, env.Error, hint(env.Error))
	}
	if out != nil && env.NotFound == "" {
		if err := json.Unmarshal(payload, out); err != nil {
			return env, fmt.Errorf("hyperv %s: decode result: %w", name, err)
		}
	}
	return env, nil
}

// hint adds a next step to the two errors an admin is most likely to see
// on first setup.
func hint(msg string) string {
	l := strings.ToLower(msg)
	switch {
	case strings.Contains(l, "is not recognized") && strings.Contains(l, "hyper-v\\"):
		return " (the Hyper-V PowerShell module is missing on this host: enable the Windows feature \"Hyper-V Module for Windows PowerShell\")"
	case strings.Contains(l, "permission") || strings.Contains(l, "access is denied") || strings.Contains(l, "authorization"):
		return " (the account must be in the local \"Hyper-V Administrators\" or \"Administrators\" group on the Hyper-V host)"
	}
	return ""
}

// extractJSON returns the text between the last pair of markers.
func extractJSON(stdout []byte) ([]byte, bool) {
	s := string(stdout)
	begin := strings.LastIndex(s, beginMarker)
	if begin < 0 {
		return nil, false
	}
	rest := s[begin+len(beginMarker):]
	end := strings.Index(rest, endMarker)
	if end < 0 {
		return nil, false
	}
	payload := strings.TrimPrefix(strings.TrimSpace(rest[:end]), "\ufeff")
	if payload == "" {
		return nil, false
	}
	return []byte(payload), true
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 500 {
		return s[:500] + "..."
	}
	if s == "" {
		return "no output"
	}
	return s
}

// psList decodes a JSON value that should be an array but may arrive in
// any of the shapes Windows PowerShell produces:
//
//   - a normal array: [a, b]
//   - a bare value: PowerShell often unwraps a one-element array to the
//     element itself, so one VM arrives as {...} and one IP as "10.0.0.5"
//   - null: an empty collection can become null
//   - {"value": [...], "Count": n}: an array wrapped in a PSObject (seen
//     on PowerShell 4/5 when an array went through the pipeline)
type psList[T any] []T

func (l *psList[T]) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case len(b) == 0 || string(b) == "null":
		*l = nil
		return nil
	case b[0] == '[':
		var items []T
		if err := json.Unmarshal(b, &items); err != nil {
			return err
		}
		*l = items
		return nil
	case b[0] == '{':
		var wrapped struct {
			Value json.RawMessage `json:"value"`
			Count *int            `json:"Count"`
		}
		if err := json.Unmarshal(b, &wrapped); err == nil && wrapped.Count != nil && len(wrapped.Value) > 0 {
			return l.UnmarshalJSON(wrapped.Value)
		}
	}
	var one T
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*l = psList[T]{one}
	return nil
}
