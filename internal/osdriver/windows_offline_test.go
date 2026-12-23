package osdriver

import (
	"context"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func TestOfflineScanWindows(t *testing.T) {
	ctx := context.Background()
	ft := fake.New(transport.WinRM).
		// The script runs from an uploaded file; any -File run returns the
		// recorded output of a normal updates search.
		On("-File", fake.Response{Stdout: string(winFixture(t, "windows-2022-updates.out"))}).
		On("Remove-Item", fake.Response{})
	if err := PutWindowsScanCab(ctx, ft, strings.NewReader("CAB")); err != nil {
		t.Fatal(err)
	}
	if string(ft.Files[WindowsScanCabPath]) != "CAB" {
		t.Fatalf("cab not copied: %v", ft.Files)
	}
	ups, err := OfflineScanWindows(ctx, ft)
	if err != nil || len(ups) != 4 {
		t.Fatalf("%v %d", err, len(ups))
	}
	// The script went up as a file that carries the cab path and the
	// Microsoft-signature check, and was removed afterwards.
	var script string
	for p, b := range ft.Files {
		if strings.Contains(p, "updates-offline-") {
			script = string(b)
		}
	}
	if !strings.Contains(script, "AddScanPackageService") || !strings.Contains(script, "O=Microsoft Corporation") {
		t.Fatalf("uploaded script lacks the scan or the signature check:\n%.300s", script)
	}
	var removed bool
	for _, c := range ft.Commands {
		if strings.Contains(c.Script, "Remove-Item") {
			removed = true
		}
	}
	if !removed {
		t.Fatal("script file was not removed")
	}
}
