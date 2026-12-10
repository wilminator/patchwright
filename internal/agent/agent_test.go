package agent

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/agentproto"
)

func TestEncodePowerShell(t *testing.T) {
	// Known value: "dir" in UTF-16LE is 64 00 69 00 72 00.
	if got := EncodePowerShell("dir"); got != base64.StdEncoding.EncodeToString([]byte{'d', 0, 'i', 0, 'r', 0}) {
		t.Fatalf("got %s", got)
	}
	// Non-BMP rune becomes a surrogate pair (4 bytes).
	b, _ := base64.StdEncoding.DecodeString(EncodePowerShell("😀"))
	if len(b) != 4 {
		t.Fatalf("len %d", len(b))
	}
}

func TestServePutDrainsOnError(t *testing.T) {
	body := bytes.NewBufferString("abcdefTRAILER")
	err := servePut(body, agentproto.Header{Op: agentproto.OpPut, Dst: "relative", Size: 6})
	if err == nil {
		t.Fatal("want error for relative path")
	}
	if body.String() != "TRAILER" {
		t.Fatalf("body not drained exactly: %q", body.String())
	}
}

func TestServePutShort(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "f")
	err := servePut(strings.NewReader("abc"), agentproto.Header{Dst: dst, Size: 10})
	if err == nil || !strings.Contains(err.Error(), "short") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("partial file left behind")
	}
}

func TestBuildCommandRejectsUnknownShell(t *testing.T) {
	if _, _, err := buildCommand(t.Context(), agentproto.Header{Shell: "cmd.exe", Script: "dir"}, Elevation{}); err == nil {
		t.Fatal("want error")
	}
}
