package transport

import (
	"html"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

const clixmlMarker = "#< CLIXML"

var (
	// clixmlText matches one piece of error, warning or verbose text. A
	// progress record is an <Obj>, so it never matches.
	clixmlText = regexp.MustCompile(`(?s)<S S="[^"]*">(.*?)</S>`)
	// clixmlEscape matches runs of _xHHHH_, one per UTF-16 code unit.
	clixmlEscape = regexp.MustCompile(`(?:_x[0-9A-Fa-f]{4}_)+`)
)

// ErrorText returns a command's stderr as text for people. Windows
// PowerShell started with -EncodedCommand writes its errors as XML after the
// line "#< CLIXML"; that is turned back into the message PowerShell would
// have shown. Anything else is returned unchanged except for surrounding
// white space.
func ErrorText(stderr []byte) string {
	before, xml, ok := strings.Cut(string(stderr), clixmlMarker)
	if !ok {
		return strings.TrimSpace(before)
	}
	var b strings.Builder
	b.WriteString(before)
	for _, m := range clixmlText.FindAllStringSubmatch(xml, -1) {
		b.WriteString(clixmlEscape.ReplaceAllStringFunc(html.UnescapeString(m[1]), unescapeCLIXML))
	}
	return strings.TrimSpace(strings.ReplaceAll(b.String(), "\r\n", "\n"))
}

// unescapeCLIXML decodes a run of _xHHHH_ escapes.
func unescapeCLIXML(s string) string {
	var units []uint16
	for ; len(s) >= 7; s = s[7:] {
		n, _ := strconv.ParseUint(s[2:6], 16, 16) // the pattern allows hex digits only
		units = append(units, uint16(n))
	}
	return string(utf16.Decode(units))
}
