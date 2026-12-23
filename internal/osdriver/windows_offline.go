package osdriver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// WindowsScanCabPath is where the offline scan package is kept on a server.
const WindowsScanCabPath = `C:\ProgramData\Patchwright\wsusscn2.cab`

// WindowsScanCabURL is Microsoft's published offline scan package.
const WindowsScanCabURL = "http://download.windowsupdate.com/microsoftupdate/v6/wsusscan/wsusscn2.cab"

// PutWindowsScanCab copies the offline scan package to the server.
// The server checks Microsoft's signature on it before use.
func PutWindowsScanCab(ctx context.Context, t transport.Transport, r io.Reader) error {
	if err := t.Put(ctx, WindowsScanCabPath, r, fs.FileMode(0o644)); err != nil {
		return fmt.Errorf("copy the scan package: %w", err)
	}
	return nil
}

// OfflineScanWindows lists applicable updates from the scan package already
// on the server (PutWindowsScanCab), without contacting any update service.
func OfflineScanWindows(ctx context.Context, t transport.Transport) ([]model.Update, error) {
	out, err := winRunFile(ctx, t, "updates-offline", map[string]string{"cab": WindowsScanCabPath})
	if err != nil {
		return nil, winSearchError(ctx, t, err)
	}
	return ParseWindowsUpdates(out)
}

// winRunFile is winRun for a script too long for a command line: the
// assembled script is copied to the server, run with -File, and removed.
func winRunFile(ctx context.Context, t transport.Transport, name string, params any) ([]byte, error) {
	src, err := winAssemble(name)
	if err != nil {
		return nil, err
	}
	js, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	body := "$PW = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
		base64.StdEncoding.EncodeToString(js) + "')))\r\n" + strings.ReplaceAll(src, "\n", "\r\n")
	path := `C:\ProgramData\Patchwright\` + name + "-" + winRandomID() + ".ps1"
	if err := t.Put(ctx, path, strings.NewReader(body), fs.FileMode(0o644)); err != nil {
		return nil, fmt.Errorf("windows %s: copy script: %w", name, err)
	}
	defer func() {
		_, _ = t.Run(context.WithoutCancel(ctx), transport.Command{Shell: transport.PowerShell, Script: "Remove-Item -LiteralPath '" + path + "' -ErrorAction SilentlyContinue"})
	}()
	res, err := t.Run(ctx, transport.Command{Shell: transport.PowerShell,
		Script: "& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '" + path + "'"})
	if err != nil {
		return nil, fmt.Errorf("windows %s: %w", name, err)
	}
	if _, ok := winExtractJSON(res.Stdout); !ok {
		return nil, fmt.Errorf("windows %s: exit code %d, no result: %s", name, res.ExitCode, winSnippet([]byte(transport.ErrorText(res.Stderr)), res.Stdout))
	}
	return res.Stdout, nil
}
