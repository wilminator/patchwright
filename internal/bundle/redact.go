// Package bundle builds error bundles: one zip per failed job holding what
// an engineer needs for a post-mortem, with secrets removed.
package bundle

import "regexp"

const mask = "[REDACTED]"

var redactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	// PEM blocks (private keys, certificates' keys, PGP).
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----.*?(-----END [A-Z ]*PRIVATE KEY[A-Z ]*-----|\z)`), mask},
	// Authorization headers and bearer tokens.
	{regexp.MustCompile(`(?i)(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "$1 " + mask},
	// Patchwright API tokens and enrollment-style tokens.
	{regexp.MustCompile(`\b(pwk|pwu|pwr|pwd|pwe)_[A-Za-z0-9_-]{8,}`), mask},
	// user:password@ inside URLs.
	{regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^\s:/@]+):[^\s@/]+@`), "$1:" + mask + "@"},
	// key=value, key: value and "key": "value" for sensitive names.
	{regexp.MustCompile(`(?i)(["']?[A-Za-z0-9_.-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|private[_-]?key|credential|community)[A-Za-z0-9_.-]*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)`), "${1}" + mask},
	// PowerShell: ConvertTo-SecureString "x", -Password x, -AsPlainText.
	{regexp.MustCompile(`(?i)(ConvertTo-SecureString\s+)("[^"]*"|'[^']*'|\S+)`), "${1}" + mask},
	{regexp.MustCompile(`(?i)(-(?:Password|Secret|Token|AccessKey)\s+)("[^"]*"|'[^']*'|\S+)`), "${1}" + mask},
	// AWS access key ids and secret-looking 40-char keys after a known label are covered above.
	{regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`), mask},
}

// Redact removes passwords, keys and tokens from text. extra are exact
// values (for example credentials in use) to remove as well.
func Redact(s string, extra ...string) string {
	for _, e := range extra {
		if len(e) >= 4 {
			s = regexp.MustCompile(regexp.QuoteMeta(e)).ReplaceAllString(s, mask)
		}
	}
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}
