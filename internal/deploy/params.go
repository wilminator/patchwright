package deploy

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

// Script settings ("params").
//
// A script declares each setting in a header comment, directly naming the
// variable it overrides:
//
//	# @param SERVICES services "Services that must be active" default="sshd"
//
// Types: services (names), ports (1-65535), number (whole, 0 or more),
// text (one line) and bool (true or false). The value of a setting is kept
// outside the script (on a plan, a group or a server) and is written into
// the script text just before it runs, as a quoted assignment that replaces
// the script's own line for that variable. Values are checked against their
// type first, so a value can never end a quote and run as code. A script
// that declares nothing is run exactly as written.

// Param types.
const (
	ParamServices = "services"
	ParamPorts    = "ports"
	ParamNumber   = "number"
	ParamText     = "text"
	ParamBool     = "bool"
)

// ParamDef is one declared setting.
type ParamDef struct {
	Name    string `json:"name"` // the variable in the script
	Type    string `json:"type"`
	Label   string `json:"label"`
	Default string `json:"default"` // the declared default, in the value syntax of Type
}

var paramLine = regexp.MustCompile(`^\s*#\s*@param\s+([A-Za-z_][A-Za-z0-9_]{0,63})\s+(services|ports|number|text|bool)\s+"([^"]*)"(?:\s+default="([^"]*)")?\s*$`)

// ParseParams reads the @param declarations of a script. Later duplicates of
// a name are ignored.
func ParseParams(script string) []ParamDef {
	var out []ParamDef
	seen := map[string]bool{}
	for _, line := range strings.Split(script, "\n") {
		m := paramLine.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil || seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		out = append(out, ParamDef{Name: m[1], Type: m[2], Label: m[3], Default: m[4]})
	}
	return out
}

var serviceNameRE = regexp.MustCompile(`^[A-Za-z0-9_.@:$-]{1,256}$`)

// NormalizeParam checks a value against a type and returns it in canonical
// form (list items separated by single spaces). The empty value is valid for
// every type: it means "none" or "not set".
func NormalizeParam(typ, value string) (string, error) {
	value = strings.TrimSpace(value)
	switch typ {
	case ParamServices:
		items := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' || r == '\r' || r == '\t' })
		for _, s := range items {
			if !serviceNameRE.MatchString(s) {
				return "", fmt.Errorf("%q is not a valid service name", s)
			}
		}
		return strings.Join(items, " "), nil
	case ParamPorts:
		items := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' || r == '\r' || r == '\t' })
		for _, s := range items {
			if n, err := strconv.Atoi(s); err != nil || n < 1 || n > 65535 {
				return "", fmt.Errorf("%q is not a port number (1 to 65535)", s)
			}
		}
		return strings.Join(items, " "), nil
	case ParamNumber:
		if value == "" {
			return "", nil
		}
		if n, err := strconv.Atoi(value); err != nil || n < 0 || n > 1_000_000 {
			return "", fmt.Errorf("%q is not a whole number from 0 to 1000000", value)
		}
		return value, nil
	case ParamBool:
		switch strings.ToLower(value) {
		case "":
			return "", nil
		case "true", "yes", "1":
			return "true", nil
		case "false", "no", "0":
			return "false", nil
		}
		return "", fmt.Errorf("%q is not true or false", value)
	case ParamText:
		if len(value) > 2048 {
			return "", fmt.Errorf("text is longer than 2048 characters")
		}
		for _, r := range value {
			if r == 0 || r == '\n' || r == '\r' {
				return "", fmt.Errorf("text must be one line without control characters")
			}
		}
		return value, nil
	}
	return "", fmt.Errorf("unknown parameter type %q", typ)
}

// CheckParams validates values against the declarations of a script and
// returns them normalized. A name the script does not declare is an error.
func CheckParams(defs []ParamDef, values map[string]string) (map[string]string, error) {
	byName := map[string]ParamDef{}
	for _, d := range defs {
		byName[d.Name] = d
	}
	out := make(map[string]string, len(values))
	for name, v := range values {
		d, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("the script has no setting %q", name)
		}
		n, err := NormalizeParam(d.Type, v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d.Label, err)
		}
		out[name] = n
	}
	return out, nil
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
func psQuote(s string) string { return transport.QuotePowerShell(s) }

func assignment(shell ScriptShell, d ParamDef, v string) string {
	if shell == ShellPowerShell {
		lhs := "$" + d.Name + " = "
		switch d.Type {
		case ParamServices:
			parts := strings.Fields(v)
			for i := range parts {
				parts[i] = psQuote(parts[i])
			}
			return lhs + "@(" + strings.Join(parts, ", ") + ")"
		case ParamPorts:
			return lhs + "@(" + strings.Join(strings.Fields(v), ", ") + ")"
		case ParamNumber:
			if v == "" {
				v = "0"
			}
			return lhs + v
		case ParamBool:
			return lhs + "$" + strconv.FormatBool(v == "true")
		}
		return lhs + psQuote(v)
	}
	switch d.Type {
	case ParamNumber:
		if v == "" {
			v = "0"
		}
		return d.Name + "=" + v
	case ParamBool:
		if v == "true" {
			return d.Name + "=1"
		}
		return d.Name + "=0"
	}
	return d.Name + "=" + shQuote(v)
}

// ApplyParams writes values into the script text. For each declared name
// with a value, the script's first assignment line for that variable is
// replaced; when it has none, the assignment is put on top. Values must
// already be normalized (CheckParams).
func ApplyParams(script string, shell ScriptShell, defs []ParamDef, values map[string]string) string {
	names := make([]string, 0, len(values))
	byName := map[string]ParamDef{}
	for _, d := range defs {
		byName[d.Name] = d
	}
	for n := range values {
		if _, ok := byName[n]; ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	lines := strings.Split(script, "\n")
	var prefix []string
	for _, n := range names {
		d := byName[n]
		repl := assignment(shell, d, values[n])
		pat := `^` + regexp.QuoteMeta(n) + `=`
		if shell == ShellPowerShell {
			pat = `(?i)^\$` + regexp.QuoteMeta(n) + `\s*=`
		}
		re := regexp.MustCompile(pat)
		done := false
		for i, l := range lines {
			if re.MatchString(strings.TrimRight(l, "\r")) {
				lines[i] = repl
				done = true
				break
			}
		}
		if !done {
			prefix = append(prefix, repl)
		}
	}
	out := strings.Join(lines, "\n")
	if len(prefix) == 0 {
		return out
	}
	// Keep a shebang line first.
	if strings.HasPrefix(out, "#!") {
		if i := strings.Index(out, "\n"); i >= 0 {
			return out[:i+1] + strings.Join(prefix, "\n") + "\n" + out[i+1:]
		}
	}
	return strings.Join(prefix, "\n") + "\n" + out
}

// MergeParams overlays layers, later ones winning.
func MergeParams(layers ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, l := range layers {
		for k, v := range l {
			out[k] = v
		}
	}
	return out
}

// EffectiveParams lists what a run uses: the declared default, then each
// layer in order (later layers win). Layers with unknown names are skipped.
func EffectiveParams(defs []ParamDef, layers ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, d := range defs {
		if d.Default != "" {
			out[d.Name] = d.Default
		}
	}
	for _, l := range layers {
		for k, v := range l {
			for _, d := range defs {
				if d.Name == k {
					out[k] = v
				}
			}
		}
	}
	return out
}

// ParamStore keeps the values set on a group or a server. Scope is "group"
// or "server". Implemented by *PG.
type ParamStore interface {
	GetScriptParams(ctx context.Context, scope string, scopeID, scriptID int64) (map[string]string, error)
	ListScriptParams(ctx context.Context, scope string, scopeID int64) (map[int64]map[string]string, error)
	SetScriptParams(ctx context.Context, scope string, scopeID, scriptID int64, values map[string]string) error
}
