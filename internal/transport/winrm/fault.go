package winrm

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"

	"github.com/masterzen/winrm"
)

// withFault adds the reason Windows gave to err. The library reports a
// WS-Management fault only as "received error response" and keeps the
// server's answer, which says what was wrong, in the error's Body.
func withFault(err error) error {
	var ce *winrm.ExecuteCommandError
	if !errors.As(err, &ce) {
		return err
	}
	if reason := faultReason(ce.Body); reason != "" {
		return fmt.Errorf("%w: %s", err, reason)
	}
	return err
}

// faultReason returns the code and text of a SOAP fault, "" if there is
// none: <f:WSManFault Code="..."> and <s:Reason><s:Text>.
func faultReason(body string) string {
	dec := xml.NewDecoder(strings.NewReader(body))
	var code, text string
	for {
		tok, err := dec.Token()
		if err != nil {
			break // end of the document, or not XML: use what we have
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch el.Name.Local {
		case "WSManFault":
			for _, a := range el.Attr {
				if a.Name.Local == "Code" {
					code = a.Value
				}
			}
		case "Text":
			var s string
			if dec.DecodeElement(&s, &el) == nil && text == "" {
				text = strings.Join(strings.Fields(s), " ")
			}
		}
	}
	if code != "" {
		return strings.TrimSpace("WSMan fault " + code + " " + text)
	}
	return text
}
