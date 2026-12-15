package winrm

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/masterzen/winrm"
)

// faultError is a WS-Management fault: Windows refused a request.
type faultError struct {
	code     string // WSManFault code, "" if the server gave none
	provider string // the WinRM plugin that failed, "" if none is named
	text     string
}

func (f *faultError) Error() string {
	if f.code == "" {
		return f.text
	}
	return strings.TrimSpace("WSMan fault " + f.code + " " + f.text)
}

// faultProfileUnloading (0x800703FA, "registry key that has been marked for
// deletion") is what Windows answers when the account logs on just while its
// profile from the previous session is being unloaded. It passes in seconds.
const faultProfileUnloading = "2147943418"

// faultClassMissing (0x80040154, "Class not registered") from the winrs
// shell plugin is what Windows can answer in the first seconds after it
// booted: WinRM listens already, but cannot start a shell or command yet.
const (
	faultClassMissing = "2147746132"
	shellPlugin       = "Shell cmd plugin"
)

// How often a start is tried again for each of the faults above.
const (
	profileRetries      = 10
	classMissingRetries = 3
)

var startRetryDelay = 3 * time.Second // a variable so tests need not wait

// retryStart calls start again while Windows is not ready for it: the
// account's profile is being unloaded, or Windows has only just booted.
// start may only open a shell and start a command, so that a fault from it
// means that nothing ran and no input was sent. logf is told of each retry.
func retryStart(ctx context.Context, logf func(format string, args ...any), start func() error) error {
	for attempt := 0; ; attempt++ {
		err := start()
		var f *faultError
		if !errors.As(err, &f) {
			return err
		}
		var limit int
		var why string
		switch {
		case f.code == faultProfileUnloading:
			limit, why = profileRetries, "the account's profile is being unloaded"
		case f.code == faultClassMissing && f.provider == shellPlugin:
			limit, why = classMissingRetries, "Class not registered, as just after a boot"
		}
		if attempt >= limit || ctx.Err() != nil {
			return err
		}
		logf("winrm: Windows could not start the command (%s); trying again in %s (retry %d of %d)", why, startRetryDelay, attempt+1, limit)
		select {
		case <-ctx.Done():
			return err
		case <-time.After(startRetryDelay):
		}
		if ctx.Err() != nil {
			return err
		}
	}
}

// withFault adds the reason Windows gave to err. The library reports a
// WS-Management fault as "received error response" and keeps the server's
// answer, which says what was wrong, in the error's Body. Its Kerberos
// transport instead puts the answer in the error's text.
func withFault(err error) error {
	if err == nil {
		return nil
	}
	var body string
	var ce *winrm.ExecuteCommandError
	if errors.As(err, &ce) {
		body = ce.Body
	} else if i := strings.IndexByte(err.Error(), '<'); i >= 0 {
		body = err.Error()[i:]
	}
	if f := parseFault(body); f != nil {
		return fmt.Errorf("%w: %w", err, f)
	}
	return err
}

// parseFault returns the fault in a SOAP answer, nil if there is none. The
// parts used are <f:WSManFault Code="...">, <f:ProviderFault provider="...">
// and <s:Reason><s:Text>.
func parseFault(body string) *faultError {
	dec := xml.NewDecoder(strings.NewReader(body))
	var f *faultError
	for {
		tok, err := dec.Token()
		if err != nil {
			return f // end of the document, or not XML: use what we have
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if f == nil {
			if el.Name.Local == "Fault" {
				f = &faultError{text: "request refused"}
			}
			continue
		}
		switch el.Name.Local {
		case "WSManFault":
			for _, a := range el.Attr {
				if a.Name.Local == "Code" {
					f.code = a.Value
				}
			}
		case "ProviderFault":
			for _, a := range el.Attr {
				if a.Name.Local == "provider" {
					f.provider = a.Value
				}
			}
		case "Text":
			var s string
			if dec.DecodeElement(&s, &el) == nil && strings.TrimSpace(s) != "" {
				f.text = strings.Join(strings.Fields(s), " ")
			}
		}
	}
}
