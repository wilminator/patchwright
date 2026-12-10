//go:build linux

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// OSLinuxHost is the real LinuxHost.
type OSLinuxHost struct {
	// Warnf receives non-fatal notes for the person running install.
	Warnf func(format string, args ...any)
}

func (OSLinuxHost) LookPath(name string) (string, error) {
	if filepath.IsAbs(name) {
		if st, err := os.Stat(name); err == nil && !st.IsDir() {
			return name, nil
		}
		return "", fs.ErrNotExist
	}
	return exec.LookPath(name)
}

func (OSLinuxHost) Run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UserExists and GroupExists use os/user, which (in a CGO_ENABLED=0
// build) reads /etc/passwd and /etc/group directly. That is what we want:
// a same-named account in LDAP/SSSD is not a local system account.
func (OSLinuxHost) UserExists(name string) bool {
	_, err := user.Lookup(name)
	return err == nil
}

func (OSLinuxHost) GroupExists(name string) bool {
	_, err := user.LookupGroup(name)
	return err == nil
}

func (OSLinuxHost) MkdirAll(path string, mode fs.FileMode) error { return os.MkdirAll(path, mode) }

func (OSLinuxHost) WriteFile(path string, data []byte, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pw-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (OSLinuxHost) Rename(from, to string) error { return os.Rename(from, to) }

func (OSLinuxHost) Remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (OSLinuxHost) RemoveAll(path string) error { return os.RemoveAll(path) }

func (h OSLinuxHost) Warn(msg string) {
	if h.Warnf != nil {
		h.Warnf("%s", msg)
	}
}
