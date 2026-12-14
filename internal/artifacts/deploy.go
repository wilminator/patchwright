package artifacts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// DeployParams is the JSON params of a JobDeployArtifact job. Name and
// Version are copied in for readability of the job list; ArtifactID is
// authoritative.
type DeployParams struct {
	ArtifactID int64  `json:"artifact_id"`
	Name       string `json:"name,omitempty"`
	Version    string `json:"version,omitempty"`
}

// Remote staging directories. Linux uses /tmp because every user can write
// there without sudo; the per-artifact subdirectory is created 0700.
// Windows uses ProgramData, which survives reboots and is not tied to the
// connecting user's profile.
const (
	LinuxStageDir   = "/tmp/patchwright"
	WindowsStageDir = `C:\ProgramData\Patchwright\artifacts`
)

const (
	markerBegin = "===PW-BEGIN==="
	markerEnd   = "===PW-END==="
)

// Windows installer exit codes that mean "success, reboot needed". Treating
// them as failures would be wrong; we log the reboot hint instead (the next
// scan picks up the pending reboot).
var windowsRebootCodes = map[int]bool{3010: true, 1641: true}

// Deployer runs JobDeployArtifact jobs.
type Deployer struct {
	Store   *Store
	Storage Storage
	// InstallTimeout bounds the install command (default 1h).
	InstallTimeout time.Duration
}

// RunDeploy copies artifact a to srv, verifies its SHA-256 on the server,
// runs a.InstallCommand with {file} replaced by the quoted remote path,
// records the deployed version, and removes the staged file.
//
// Why verify remotely? The copy crosses SSH/WinRM/agent layers that each
// have their own chunking; a hash check on the far side proves the
// installer we run is byte-for-byte what the admin uploaded.
func (d *Deployer) RunDeploy(ctx context.Context, t transport.Transport, srv model.Server, a model.Artifact, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	if srv.OSFamily != "" && srv.OSFamily != a.OSFamily {
		return fmt.Errorf("artifact is for %s but server is %s", a.OSFamily, srv.OSFamily)
	}
	_, key, err := d.Store.Get(ctx, a.ID)
	if err != nil {
		return fmt.Errorf("load artifact %d: %w", a.ID, err)
	}
	win := a.OSFamily == "windows"
	dir, remote := RemotePath(a)
	fmt.Fprintf(out, "Deploying %s %s (%s, %d bytes) to %s\n", a.Name, a.Version, a.FileName, a.Size, srv.Name)

	// 1. Staging directory.
	mk := transport.Command{Shell: transport.POSIX, Script: linuxStageScript(dir)}
	if win {
		mk = transport.Command{Shell: transport.PowerShell, Script: "New-Item -ItemType Directory -Force -Path " + psQuote(dir) + " | Out-Null"}
	}
	if err := runOK(ctx, t, mk, "create staging directory"); err != nil {
		return err
	}
	// Clean up the staged file whatever happens next. A fresh context is
	// used so cleanup still runs after a cancellation.
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		rm := transport.Command{Shell: transport.POSIX, Script: "rm -rf " + shQuote(dir)}
		if win {
			rm = transport.Command{Shell: transport.PowerShell, Script: "Remove-Item -Recurse -Force -LiteralPath " + psQuote(dir) + " -ErrorAction SilentlyContinue"}
		}
		_, _ = t.Run(cctx, rm)
	}()

	// 2. Copy, hashing what we send so local storage corruption is caught too.
	f, err := d.Storage.Open(ctx, key)
	if err != nil {
		return fmt.Errorf("open artifact file: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	fmt.Fprintf(out, "Copying to %s\n", remote)
	if err := t.Put(ctx, remote, io.TeeReader(f, h), 0o600); err != nil {
		return fmt.Errorf("copy: %w", err)
	}
	if sent := hex.EncodeToString(h.Sum(nil)); sent != strings.ToLower(a.SHA256) {
		return fmt.Errorf("stored file is corrupt: sha256 %s, expected %s", sent, a.SHA256)
	}

	// 3. Verify on the server.
	got, err := remoteSHA256(ctx, t, win, remote)
	if err != nil {
		return err
	}
	if got != strings.ToLower(a.SHA256) {
		return fmt.Errorf("checksum mismatch on server: got %s, expected %s", got, a.SHA256)
	}
	fmt.Fprintf(out, "SHA-256 verified on server: %s\n", got)

	// 4. Install.
	cmd := InstallCommand(a, remote)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Timeout = d.InstallTimeout
	if cmd.Timeout <= 0 {
		cmd.Timeout = time.Hour
	}
	fmt.Fprintf(out, "Running install command\n")
	res, err := t.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("install: %w", err)
	}
	switch {
	case res.ExitCode == 0:
	case win && windowsRebootCodes[res.ExitCode]:
		fmt.Fprintf(out, "Installer exit code %d: succeeded, reboot required\n", res.ExitCode)
	default:
		return fmt.Errorf("install command exited with code %d", res.ExitCode)
	}

	// 5. Record.
	if err := d.Store.RecordDeployment(ctx, srv.ID, a); err != nil {
		return fmt.Errorf("record deployment: %w", err)
	}
	fmt.Fprintf(out, "Deployed %s %s\n", a.Name, a.Version)
	return nil
}

// linuxStageScript creates the staging directory under /tmp and refuses to
// use it when someone else got there first. /tmp is writable by every local
// user, so another user could create /tmp/patchwright ahead of time (or make
// it a symlink) and then swap the installer after its checksum was verified
// but before the root-level install command runs. Each level must be a real
// directory, owned by the login user, closed to everyone else.
func linuxStageScript(dir string) string {
	parent := path.Dir(dir)
	q, qp := shQuote(dir), shQuote(parent)
	return "set -e\n" +
		"mkdir -p -m 700 " + qp + "\n" +
		"mkdir -p -m 700 " + q + "\n" +
		"for d in " + qp + " " + q + "; do\n" +
		"  if [ -L \"$d\" ] || [ ! -d \"$d\" ] || [ ! -O \"$d\" ]; then echo \"refusing to stage in $d: not a directory owned by this user\" >&2; exit 1; fi\n" +
		"  chmod 700 \"$d\"\n" +
		"done\n"
}

// RemotePath returns the staging directory and file path for a on its OS.
// The directory includes part of the hash so two versions never collide,
// and the original file name is kept because some installers (setup.exe
// bundles) behave differently when renamed.
func RemotePath(a model.Artifact) (dir, file string) {
	sub := a.SHA256
	if len(sub) > 16 {
		sub = sub[:16]
	}
	name := SafeFileName(a.FileName)
	if a.OSFamily == "windows" {
		dir = WindowsStageDir + `\` + sub
		return dir, dir + `\` + name
	}
	dir = path.Join(LinuxStageDir, sub)
	return dir, path.Join(dir, name)
}

// InstallCommand builds the install command with {file} replaced by the
// remote path, quoted for the target shell.
//
// On Linux the command runs with Sudo, because installing packages needs
// root; the transport skips sudo when already root. On Windows we reset
// $LASTEXITCODE and exit with it afterwards so the job sees a native
// installer's exit code instead of PowerShell's own 0.
func InstallCommand(a model.Artifact, remote string) transport.Command {
	if a.OSFamily == "windows" {
		body := strings.ReplaceAll(a.InstallCommand, "{file}", psQuote(remote))
		return transport.Command{Shell: transport.PowerShell, Script: "$ErrorActionPreference = 'Stop'\n" +
			"$global:LASTEXITCODE = 0\n" + body + "\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\n"}
	}
	body := strings.ReplaceAll(a.InstallCommand, "{file}", shQuote(remote))
	return transport.Command{Shell: transport.POSIX, Sudo: true, Script: "set -e\n" + body + "\n"}
}

var hexRe = regexp.MustCompile(`(?i)\b[0-9a-f]{64}\b`)

func remoteSHA256(ctx context.Context, t transport.Transport, win bool, remote string) (string, error) {
	// Get-FileHash exists from PowerShell 4.0 (Server 2012 R2).
	cmd := transport.Command{Shell: transport.PowerShell, Script: "Write-Output '" + markerBegin + "'\n" +
		"(Get-FileHash -Algorithm SHA256 -LiteralPath " + psQuote(remote) + ").Hash\n" +
		"Write-Output '" + markerEnd + "'\n"}
	if !win {
		q := shQuote(remote)
		cmd = transport.Command{Shell: transport.POSIX, Script: "echo '" + markerBegin + "'\n" +
			"if command -v sha256sum >/dev/null 2>&1; then sha256sum " + q + "; else shasum -a 256 " + q + "; fi\n" +
			"echo '" + markerEnd + "'\n"}
	}
	res, err := t.Run(ctx, cmd)
	if err != nil {
		return "", fmt.Errorf("verify checksum: %w", err)
	}
	s := string(res.Stdout)
	if i := strings.Index(s, markerBegin); i >= 0 {
		s = s[i+len(markerBegin):]
	}
	if j := strings.Index(s, markerEnd); j >= 0 {
		s = s[:j]
	}
	m := hexRe.FindString(s)
	if m == "" {
		return "", errors.New("verify checksum: no SHA-256 in output (exit " + fmt.Sprint(res.ExitCode) + ")")
	}
	return strings.ToLower(m), nil
}

func runOK(ctx context.Context, t transport.Transport, cmd transport.Command, what string) error {
	res, err := t.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%s: exit %d: %s", what, res.ExitCode, transport.ErrorText(res.Stderr))
	}
	return nil
}

// shQuote quotes s for POSIX sh by wrapping it in single quotes and
// replacing each embedded single quote with: close quote, escaped quote,
// reopen quote.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// psQuote quotes s as a PowerShell single-quoted literal.
func psQuote(s string) string { return transport.QuotePowerShell(s) }

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._+-]+`)

// SafeFileName reduces an uploaded file name to a plain base name with
// safe characters, so it cannot escape the staging directory or confuse a
// shell, whatever the browser sent.
func SafeFileName(name string) string {
	name = strings.ReplaceAll(name, `\`, "/")
	name = path.Base(name)
	name = unsafeName.ReplaceAllString(name, "_")
	name = strings.TrimLeft(name, ".")
	if name == "" || name == "_" {
		name = "artifact.bin"
	}
	if len(name) > 128 {
		name = name[len(name)-128:]
	}
	return name
}
