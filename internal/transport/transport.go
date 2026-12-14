// Package transport defines how Patchwright reaches a server. Every job
// talks to a Transport, never to SSH or WinRM directly, so the agent tunnel
// can be added without touching the drivers above it.
package transport

import (
	"context"
	"io"
	"io/fs"
	"time"
)

// Kind names a transport implementation.
type Kind string

const (
	SSH   Kind = "ssh"   // Linux, and Windows with OpenSSH Server
	WinRM Kind = "winrm" // Windows
	RPC   Kind = "rpc"   // Windows: SMB 445 + Service Control Manager RPC
	Agent Kind = "agent" // outbound tunnel from patchwright-agent
)

// WindowsOnly reports whether a transport can only reach Windows, so a
// server reached through it needs no Linux-or-Windows detection.
func (k Kind) WindowsOnly() bool { return k == WinRM || k == RPC }

// Shell tells the transport how to wrap a script.
type Shell string

const (
	// POSIX runs the script with /bin/sh (optionally through sudo -n).
	POSIX Shell = "posix"
	// PowerShell runs the script with powershell -NoProfile -EncodedCommand,
	// which sidesteps all cmd.exe quoting when Windows is reached over SSH.
	PowerShell Shell = "powershell"
)

// Command is one script to run on a target.
type Command struct {
	Shell  Shell
	Script string
	Sudo   bool // POSIX only: run as root via sudo -n
	// Private says the script holds a secret. POSIX over SSH then feeds it
	// on standard input, so it is not part of any command line: sudo logs
	// every command line it runs. PowerShell ignores this, and Windows logs
	// script text too (event 4104), so a PowerShell script must never
	// contain a secret; upload it as a file with Put instead.
	Private bool
	Timeout time.Duration // zero means the caller's context decides
	Stdout  io.Writer     // optional live stream (job log)
	Stderr  io.Writer
}

// Result is the outcome of a Command.
type Result struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// Transport is an open connection to one server.
type Transport interface {
	Kind() Kind
	Run(ctx context.Context, cmd Command) (Result, error)
	Put(ctx context.Context, dst string, r io.Reader, mode fs.FileMode) error
	Close() error
}
