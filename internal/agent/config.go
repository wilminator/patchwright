// Package agent is the client half of the agent tunnel: enrollment, the
// reconnecting tunnel loop, command execution and OS service integration.
//
// The agent is deliberately dumb (docs/architecture.md §6): it runs scripts
// and writes files on behalf of the gateway and knows nothing about
// patching, so server upgrades rarely need agent upgrades.
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// File names inside the config directory.
const (
	ConfigFile = "agent.json"
	KeyFile    = "agent.key" // private key; mode 0600, never leaves the host
	CertFile   = "agent.crt" // client cert issued by the gateway CA
	CAFile     = "ca.crt"    // the pinned Patchwright CA
)

// DefaultDir is where install puts the agent's identity.
func DefaultDir() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "Patchwright", "agent")
	}
	return "/etc/patchwright-agent"
}

// Config is the agent's persisted settings (agent.json). Keys and certs are
// separate PEM files next to it so admins can inspect them with openssl.
type Config struct {
	// Server is the gateway's host:port.
	Server string `json:"server"`
	// AgentID is assigned by the gateway at enrollment; it is also the CN of
	// the client certificate.
	AgentID string `json:"agent_id"`
	// CAFingerprint is the pin given at install time, kept for reference.
	CAFingerprint string `json:"ca_fingerprint"`

	// Dir is where the files live; not serialized.
	Dir string `json:"-"`
}

// Path joins name onto the config directory.
func (c *Config) Path(name string) string { return filepath.Join(c.Dir, name) }

// LoadConfig reads agent.json from dir.
func LoadConfig(dir string) (*Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, ConfigFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("agent is not enrolled (no %s in %s): run `patchwright-agent install` first", ConfigFile, dir)
		}
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ConfigFile, err)
	}
	if c.Server == "" || c.AgentID == "" {
		return nil, fmt.Errorf("%s is incomplete", ConfigFile)
	}
	c.Dir = dir
	return &c, nil
}

// Save writes agent.json.
func (c *Config) Save() error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(c.Path(ConfigFile), append(b, '\n'), 0o600)
}

// writeFileAtomic writes to a temp file and renames it over path, so a crash
// or power loss never leaves a half-written key or certificate behind.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
