//go:build windows

package agent

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/wilminator/patchwright/internal/agent/install"
)

// spawnDetached runs a *copy* of the agent executable, detached, as the
// uninstaller.
//
// Why a copy: Windows locks a running .exe, so the installed binary can be
// deleted only once no process runs from it. The copy lives in the system
// temp directory and is started with --self-delete, which makes it
// schedule its own deletion when it is done (ScheduleOwnDeletion).
//
// DETACHED_PROCESS + CREATE_NEW_PROCESS_GROUP: the child has no console and
// does not get our Ctrl+C/close events, so it keeps running when the Service
// Control Manager stops the service process that started it. (Windows does
// not kill child processes of a stopped service unless they share a job
// object, and we do not create one.)
//
// The service account is a local administrator, so no extra elevation is
// needed; elev is unused on Windows.
func spawnDetached(exe string, args []string, _ Elevation, _ string) error {
	tmpDir := filepath.Join(systemRoot(), "Temp")
	copyPath := filepath.Join(tmpDir, install.WindowsUninstallerPrefix+strconv.FormatInt(time.Now().UnixNano(), 36)+".exe")
	if err := copyFile(exe, copyPath); err != nil {
		return fmt.Errorf("copy uninstaller: %w", err)
	}
	cmd := exec.Command(copyPath, append(args, "--self-delete")...)
	cmd.Dir = tmpDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(copyPath)
		return fmt.Errorf("start uninstaller: %w", err)
	}
	return cmd.Process.Release()
}

// CancelPendingUninstall stops a removal the server scheduled that has not
// finished, so it cannot undo the install that follows.
func CancelPendingUninstall(warnf func(format string, args ...any)) {
	install.CancelWindowsPendingUninstall(install.OSWindowsHost{Warnf: warnf})
	// A stopped copy never deleted itself.
	left, _ := filepath.Glob(filepath.Join(systemRoot(), "Temp", install.WindowsUninstallerPrefix+"*.exe"))
	for _, f := range left {
		_ = os.Remove(f) // one still locked is only a stray file
	}
}

func systemRoot() string {
	if s := os.Getenv("SystemRoot"); s != "" {
		return s
	}
	return `C:\Windows`
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	return out.Close()
}

// ScheduleOwnDeletion arranges for the running executable to be deleted
// after this process exits.
func ScheduleOwnDeletion() {
	if exe, err := os.Executable(); err == nil {
		deleteLater(exe)
	}
}

// deleteLater deletes an executable that is still running, once it has
// exited. A running .exe cannot be deleted, so two mechanisms are used:
//
//  1. a detached `cmd.exe` that waits ~3 seconds (ping is the classic
//     portable sleep) and then deletes the file: normally done in seconds;
//  2. MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT) as a safety net: Windows
//     deletes the file at the next boot if step 1 failed (e.g. antivirus
//     held the file open). It needs admin rights, which we have.
func deleteLater(exe string) {
	if p, err := windows.UTF16PtrFromString(exe); err == nil {
		_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	comspec := os.Getenv("ComSpec")
	if comspec == "" {
		comspec = filepath.Join(systemRoot(), "System32", "cmd.exe")
	}
	cmd := exec.Command(comspec)
	// cmd.exe has its own quoting rules, so the command line is passed raw
	// instead of letting Go quote each argument.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       fmt.Sprintf(`/d /c ping -n 4 127.0.0.1 >nul & del /f /q "%s"`, exe),
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
	if cmd.Start() == nil {
		_ = cmd.Process.Release()
	}
}
