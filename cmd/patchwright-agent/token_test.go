package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadToken(t *testing.T) {
	if got, err := readToken("-", strings.NewReader("pwe_abc\r\n")); err != nil || got != "pwe_abc" {
		t.Errorf("stdin: %q %v", got, err)
	}
	f := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(f, []byte("pwe_def\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readToken(f, nil); err != nil || got != "pwe_def" {
		t.Errorf("file: %q %v", got, err)
	}
	if _, err := readToken(f+".missing", nil); err == nil {
		t.Error("a missing file is not an error")
	}
}
