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
	code string // WSManFault code, "" if the server gave none
	text string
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

// faultClassMissing (0x80040154, "Class not registered") was seen from a
// host that accepted the same logon seconds before and after, right after
// another session of the account ended. Treated as the same short state.
const faultClassMissing = "2147746132"

var profileRetryDelay = 3 * time.Second // a variable so tests need not wait

// retryProfile calls start again, up to five times, while the account's
// profile is being unloaded. start must not have run any command when it
// returns that fault.
func retryProfile(ctx context.Context, start func() error) error {
	for attempt := 0; ; attempt++ {
		err := start()
		var f *faultError
		if attempt == 5 || !errors.As(err, &f) || (f.code != faultProfileUnloading && f.code != faultClassMissing) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(profileRetryDelay):
		}
	}
}

// withFault adds the reason Windows gave to err. The library reports a
// WS-Management fault only as "received error response" and keeps the
// server's answer, which says what was wrong, in the error's Body.
func withFault(err error) error {
	var ce *winrm.ExecuteCommandError
	if !errors.As(err, &ce) {
		return err
	}
	if f := parseFault(ce.Body); f != nil {
		return fmt.Errorf("%w: %w", err, f)
	}
	return err
}

// parseFault returns the fault in a SOAP answer, nil if there is none. The
// parts used are <f:WSManFault Code="..."> and <s:Reason><s:Text>.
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
		case "Text":
			var s string
			if dec.DecodeElement(&s, &el) == nil && strings.TrimSpace(s) != "" {
				f.text = strings.Join(strings.Fields(s), " ")
			}
		}
	}
}
