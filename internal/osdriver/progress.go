package osdriver

// Structured install progress. A driver reports what it is doing through a
// ProgressFunc carried on the context (Driver.Install has no parameter for
// it, the same way the Windows update source travels). The jobs package
// stores what it receives and the UI shows it; drivers never touch the
// database. Package managers' output is parsed by small pure functions
// with fixture tests, so every OS is covered without running it.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
)

// Progress is one report from a driver. Unset fields mean "not known".
type Progress struct {
	Phase   string
	Current int
	Total   int
	Item    string
	Percent int // -1 when the OS does not report one
}

// ProgressFunc receives driver progress.
type ProgressFunc func(Progress)

type progressKey struct{}

// WithProgress returns a context whose drivers report progress to f.
func WithProgress(ctx context.Context, f ProgressFunc) context.Context {
	return context.WithValue(ctx, progressKey{}, f)
}

// ReportProgress sends p to the context's ProgressFunc, if any. Drivers
// call it freely; it costs nothing when nobody listens.
func ReportProgress(ctx context.Context, p Progress) {
	if f, ok := ctx.Value(progressKey{}).(ProgressFunc); ok && f != nil {
		f(p)
	}
}

// lineWriter calls fn for every complete line written to it (without the
// newline or CR). It never fails, so it cannot break a running command.
type lineWriter struct {
	buf []byte
	fn  func(line string)
}

func (l *lineWriter) Write(b []byte) (int, error) {
	l.buf = append(l.buf, b...)
	for {
		i := bytes.IndexAny(l.buf, "\r\n")
		if i < 0 {
			break
		}
		if line := string(l.buf[:i]); line != "" {
			l.fn(line)
		}
		l.buf = l.buf[i+1:]
	}
	if len(l.buf) > 64<<10 { // a runaway line without a newline
		l.buf = nil
	}
	return len(b), nil
}

// linuxProgressWriter returns a writer that turns the package manager's
// output into progress reports. total is how many updates the install was
// asked for; it is used until the tool says how many there really are.
func linuxProgressWriter(ctx context.Context, manager string, total int) io.Writer {
	var parse func(string, *linuxProg)
	switch manager {
	case "apt":
		parse = parseAptProgress
	case "dnf", "yum":
		parse = parseRPMProgress
	case "zypper":
		parse = parseZypperProgress
	default:
		return io.Discard
	}
	st := &linuxProg{total: total, percent: -1}
	return &lineWriter{fn: func(line string) {
		before := *st
		parse(line, st)
		if *st != before {
			ReportProgress(ctx, Progress{Phase: st.phase, Current: st.current, Total: st.total, Item: st.item, Percent: st.percent})
		}
	}}
}

// linuxProg is the parsers' running state.
type linuxProg struct {
	phase   string
	current int
	total   int
	item    string
	percent int
}

func (s *linuxProg) set(phase string, current int, item string) {
	if phase != s.phase {
		s.percent = -1
	}
	s.phase, s.current, s.item = phase, current, item
}

// apt: we run apt-get with -o APT::Status-Fd=1, which adds machine-readable
// lines to stdout:
//
//	dlstatus:2:35.2:Retrieving file 2 of 6
//	pmstatus:openssl:61.5:Installing openssl (3.0.2-0ubuntu1.18)
//
// plus the human summary "5 upgraded, 1 newly installed, 0 to remove ...".
var (
	aptStatusLine = regexp.MustCompile(`^(dlstatus|pmstatus):([^:]*):([0-9.]+):(.*)$`)
	aptSummary    = regexp.MustCompile(`^(\d+) upgraded, (\d+) newly installed`)
	aptRetrieving = regexp.MustCompile(`Retrieving file (\d+) of (\d+)`)
	aptSetupLine  = regexp.MustCompile(`^(?:Unpacking|Setting up) (\S+)`)
	aptUnpackLine = regexp.MustCompile(`^Unpacking (\S+)`)
)

func parseAptProgress(line string, s *linuxProg) {
	line = strings.TrimSpace(line)
	if m := aptSummary.FindStringSubmatch(line); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		if a+b > 0 {
			s.total = a + b
		}
		return
	}
	if m := aptStatusLine.FindStringSubmatch(line); m != nil {
		pct, _ := strconv.ParseFloat(m[3], 64)
		p := int(pct)
		if m[1] == "dlstatus" {
			cur := s.current
			if r := aptRetrieving.FindStringSubmatch(m[4]); r != nil {
				cur, _ = strconv.Atoi(r[1])
			}
			s.set(model.PhaseDownloading, cur, "")
			s.percent = p
			return
		}
		item := m[2]
		if item == "" || strings.HasPrefix(m[4], "Running dpkg") {
			if s.phase == model.PhaseInstalling {
				s.percent = p
			}
			return
		}
		cur := s.current
		if s.phase != model.PhaseInstalling {
			cur = 0 // the count from the download phase does not carry over
		}
		if item != s.item {
			cur++
		}
		s.set(model.PhaseInstalling, cur, item)
		s.percent = p
		return
	}
	// Without Status-Fd lines (an apt that ignores the option), dpkg's own
	// lines still give "Unpacking X" for the count.
	if m := aptUnpackLine.FindStringSubmatch(line); m != nil && s.phase != model.PhaseInstalling {
		s.set(model.PhaseInstalling, s.current+1, m[1])
	}
}

// dnf and yum print "Downloading Packages:", then "(3/40): name.rpm ...",
// then in the transaction "  Upgrading : name-1.2   3/40" (dnf 4, yum) or
// "[3/40] Upgrading name-1.2" (dnf 5).
var (
	rpmDownload = regexp.MustCompile(`^\((\d+)/(\d+)\):\s+(\S+)`)
	rpmTxTail   = regexp.MustCompile(`^\s*(Upgrading|Installing|Updating|Obsoleting|Erasing)\s*:\s*(\S+)\s+(\d+)/(\d+)\s*$`)
	rpmTxHead   = regexp.MustCompile(`^\[(\d+)/(\d+)\]\s+(Upgrading|Installing|Updating|Obsoleting)\s+(\S+)`)
)

func parseRPMProgress(line string, s *linuxProg) {
	if m := rpmDownload.FindStringSubmatch(line); m != nil {
		cur, _ := strconv.Atoi(m[1])
		tot, _ := strconv.Atoi(m[2])
		s.total = tot
		s.set(model.PhaseDownloading, cur, strings.TrimSuffix(m[3], ".rpm"))
		return
	}
	if m := rpmTxTail.FindStringSubmatch(line); m != nil {
		cur, _ := strconv.Atoi(m[3])
		tot, _ := strconv.Atoi(m[4])
		s.total = tot
		s.set(model.PhaseInstalling, cur, m[2])
		return
	}
	if m := rpmTxHead.FindStringSubmatch(line); m != nil {
		cur, _ := strconv.Atoi(m[1])
		tot, _ := strconv.Atoi(m[2])
		s.total = tot
		s.set(model.PhaseInstalling, cur, m[4])
	}
}

// zypper prints "Retrieving: name-1.2.rpm [done]" without counts, then
// "(3/12) Installing: name-1.2 ...".
var (
	zypInstall  = regexp.MustCompile(`^\((\d+)/(\d+)\)\s+(?:Installing|Updating|Upgrading):?\s+(\S+)`)
	zypRetrieve = regexp.MustCompile(`^(?:\((\d+)/(\d+)\)\s+)?Retrieving:?\s+(?:package\s+)?(\S+)`)
)

func parseZypperProgress(line string, s *linuxProg) {
	if m := zypInstall.FindStringSubmatch(line); m != nil {
		cur, _ := strconv.Atoi(m[1])
		tot, _ := strconv.Atoi(m[2])
		s.total = tot
		s.set(model.PhaseInstalling, cur, m[3])
		return
	}
	if m := zypRetrieve.FindStringSubmatch(line); m != nil {
		cur := s.current
		if m[1] != "" {
			cur, _ = strconv.Atoi(m[1])
			s.total, _ = strconv.Atoi(m[2])
		} else if s.phase == model.PhaseDownloading {
			cur++
		} else {
			cur = 1
		}
		s.set(model.PhaseDownloading, cur, m[3])
	}
}

// winProgressMarker starts the lines the Windows install worker writes for
// the driver (not for people): PWPROGRESS {"phase":...}.
const winProgressMarker = "PWPROGRESS "

// parseWinProgress decodes one marker line. ok is false for other lines.
func parseWinProgress(line string) (Progress, bool) {
	i := strings.Index(line, winProgressMarker)
	if i < 0 {
		return Progress{}, false
	}
	var v struct {
		Phase   string `json:"phase"`
		Current int    `json:"current"`
		Total   int    `json:"total"`
		Item    string `json:"item"`
		Percent *int   `json:"percent"`
	}
	if err := json.Unmarshal([]byte(line[i+len(winProgressMarker):]), &v); err != nil || v.Phase == "" {
		return Progress{}, false
	}
	p := Progress{Phase: v.Phase, Current: v.Current, Total: v.Total, Item: v.Item, Percent: -1}
	if v.Percent != nil {
		p.Percent = *v.Percent
	}
	return p, true
}
