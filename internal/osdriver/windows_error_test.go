package osdriver

import (
	"context"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/transport"
)

// failingPS answers every command the way PowerShell does when a script
// stops on an exception.
type failingPS struct{ transport.Transport }

func (failingPS) Run(context.Context, transport.Command) (transport.Result, error) {
	return transport.Result{ExitCode: 1, Stderr: []byte("#< CLIXML\r\n" +
		`<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">` +
		`<S S="Error">Exception from HRESULT: 0x8024500C_x000D__x000A_</S>` +
		`<S S="Error">At line:79 char:1_x000D__x000A_</S></Objs>`)}, nil
}

func TestWindowsErrorIsReadable(t *testing.T) {
	_, err := winRun(context.Background(), failingPS{}, "detect", nil)
	if err == nil || !strings.HasSuffix(err.Error(), "no result: Exception from HRESULT: 0x8024500C") {
		t.Fatalf("got %v", err)
	}
}
