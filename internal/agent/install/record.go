package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// RecordFile is written into the agent's config directory at install time.
// `run` reads it to know how to elevate, and `uninstall` reads it to know
// exactly what install created (for example, whether the account is ours to
// delete, or a gMSA that belongs to Active Directory).
const RecordFile = "install.json"

// Run-as choices.
const (
	RunAsService = "service" // dedicated account (default)
	RunAsRoot    = "root"    // Linux: plain root, the pre-account behaviour
	RunAsSystem  = "system"  // Windows: LocalSystem
	RunAsGMSA    = "gmsa"    // Windows: group managed service account
)

// Sudo modes (Linux, RunAsService only).
const (
	SudoFull       = "full"       // patchwright ALL=(root) NOPASSWD: ALL
	SudoRestricted = "restricted" // allow-list of package/reboot commands
)

// Record describes a completed install.
type Record struct {
	OS       string `json:"os"`
	RunAs    string `json:"run_as"`
	Account  string `json:"account,omitempty"`   // the account the service runs as
	Created  bool   `json:"created,omitempty"`   // true if install created Account (so uninstall deletes it)
	SudoMode string `json:"sudo_mode,omitempty"` // Linux
	ShimDir  string `json:"shim_dir,omitempty"`  // Linux restricted mode
	StateDir string `json:"state_dir,omitempty"` // Linux: the account's home / work dir
}

// Marshal renders r as the bytes stored in RecordFile.
func (r Record) Marshal() []byte {
	b, _ := json.MarshalIndent(r, "", "  ") // cannot fail: only strings and bools
	return append(b, '\n')
}

// LoadRecord reads RecordFile from dir. A missing file returns
// (nil, nil): agents installed before this file existed ran as root/SYSTEM.
func LoadRecord(dir string) (*Record, error) {
	b, err := os.ReadFile(filepath.Join(dir, RecordFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("parse %s: %w", RecordFile, err)
	}
	return &r, nil
}
