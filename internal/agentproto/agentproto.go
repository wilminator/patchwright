// Package agentproto is the wire format spoken between the Patchwright
// gateway and patchwright-agent (decision #8 in docs/decisions.md).
//
// The layers, from the bottom up:
//
//  1. A TLS 1.3 connection with client certificates (mTLS), dialed OUT by the
//     agent so no inbound firewall rule is needed on managed hosts.
//  2. One Hello message (WriteJSON) from the agent, so the gateway learns the
//     hostname/OS/version before anything else happens.
//  3. yamux multiplexing on top of the TLS connection. The gateway is the
//     party that opens streams; the agent only accepts them.
//  4. Each yamux stream carries exactly ONE request. It starts with a Header
//     (WriteJSON), then:
//     - op "run":  the agent replies with a sequence of Frames (stdout,
//     stderr, ..., and finally exit or error).
//     - op "put":  the gateway sends exactly Header.Size raw bytes; the agent
//     replies with one exit frame (code 0) or an error frame.
//     - op "ping": the agent replies with one exit frame (code 0).
//     - op "uninstall": the agent schedules its own removal and replies with
//     one exit frame (code 0) BEFORE it starts, or an error frame if it
//     cannot remove itself (e.g. restricted sudo mode). The actual removal
//     runs a few seconds later in a separate process, so the reply always
//     gets out before the service stops and the tunnel closes.
//
// "One request per stream" means there is no request ID bookkeeping: closing
// the stream is how either side says "I'm done" or "cancel", and a slow
// command never blocks another one.
//
// Why length-prefixed JSON rather than a json.Decoder on the stream? A
// Decoder reads ahead into its own buffer, which would swallow the first raw
// bytes of a "put" upload. A length prefix tells us exactly where the JSON
// ends.
package agentproto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ALPNTunnel is the TLS ALPN protocol name the agent asks for when it opens
// its long-lived tunnel. The gateway serves plain HTTPS (enrollment,
// renewal, downloads) and the tunnel on ONE port and uses ALPN to tell the
// two apart during the TLS handshake.
const ALPNTunnel = "patchwright-tunnel/1"

// Op is the kind of request carried by a stream.
type Op string

const (
	OpRun  Op = "run"
	OpPut  Op = "put"
	OpPing Op = "ping"
	// OpUninstall asks the agent to remove itself (central removal, see
	// docs/agent.md). Older agents answer it with an "unknown op" error
	// frame, which the server treats like "agent cannot do it" and falls
	// back to SSH/WinRM.
	OpUninstall Op = "uninstall"
)

// Shell values mirror transport.Shell; they are repeated here as strings so
// the agent binary does not have to import server-side packages.
const (
	ShellPOSIX      = "posix"
	ShellPowerShell = "powershell"
)

// Hello is the first message the agent sends on a new tunnel connection.
// The agent ID is NOT part of it: the gateway takes the ID from the verified
// client certificate, so an agent cannot claim to be someone else.
type Hello struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`   // runtime.GOOS
	Arch     string `json:"arch"` // runtime.GOARCH
	Version  string `json:"version"`
}

// Header opens every stream.
type Header struct {
	Op        Op     `json:"op"`
	Shell     string `json:"shell,omitempty"`      // run
	Script    string `json:"script,omitempty"`     // run
	TimeoutMS int64  `json:"timeout_ms,omitempty"` // run; 0 = no agent-side limit
	// Sudo asks the agent to run the script with elevated rights (POSIX
	// only). It mirrors transport.Command.Sudo. An agent that already runs
	// as root ignores it; an agent running as its dedicated service account
	// elevates through sudo (see docs/agent.md). Older agents ignore the
	// field, which is safe because they always run as root.
	Sudo bool   `json:"sudo,omitempty"` // run
	Dst  string `json:"dst,omitempty"`  // put
	Mode uint32 `json:"mode,omitempty"` // put; unix permission bits
	Size int64  `json:"size,omitempty"` // put; exact number of raw bytes that follow
	// Purge (uninstall) also deletes the identity, config and logs.
	Purge bool `json:"purge,omitempty"`
	// KeepAccount (uninstall) leaves the service account in place (its
	// sudo rules and logon rights are still removed).
	KeepAccount bool `json:"keep_account,omitempty"`
}

// TimeoutMessage starts the error frame an agent sends when a run request
// hits its own TimeoutMS. The gateway recognises it and reports
// context.DeadlineExceeded, exactly as if its own deadline had fired first.
// Both deadlines are derived from the same instant, so which side notices
// first is a coin toss; without a shared marker the caller would see a
// different error type depending on who won.
const TimeoutMessage = "command timed out"

// IsTimeout reports whether an error-frame payload is the agent's timeout
// message.
func IsTimeout(payload []byte) bool {
	return strings.HasPrefix(string(payload), TimeoutMessage)
}

// FrameType is the first byte of every reply frame.
type FrameType byte

const (
	FrameStdout FrameType = 1
	FrameStderr FrameType = 2
	// FrameExit ends a request successfully from the protocol's point of
	// view. Its payload is a 4-byte big-endian signed exit code. For put and
	// ping it is the "ack" and carries code 0.
	FrameExit FrameType = 3
	// FrameError ends a request that the agent could not carry out at all
	// (shell not found, cannot write file, ...). Payload is a UTF-8 message.
	// This is different from a command that ran and exited non-zero.
	FrameError FrameType = 4
)

func (t FrameType) String() string {
	switch t {
	case FrameStdout:
		return "stdout"
	case FrameStderr:
		return "stderr"
	case FrameExit:
		return "exit"
	case FrameError:
		return "error"
	}
	return fmt.Sprintf("frame(%d)", byte(t))
}

// MaxFrame bounds a single frame payload and a single JSON message. It keeps
// a corrupt or hostile peer from making us allocate gigabytes from one
// length field. Output larger than this is simply split into several frames.
const MaxFrame = 1 << 20

// ErrTooLarge is returned when a peer announces a frame above MaxFrame.
var ErrTooLarge = errors.New("agentproto: frame too large")

// WriteJSON writes v as a 4-byte big-endian length followed by its JSON.
func WriteJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > MaxFrame {
		return ErrTooLarge
	}
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b)))
	copy(buf[4:], b)
	_, err = w.Write(buf) // one Write so the message is never interleaved
	return err
}

// ReadJSON reads one message written by WriteJSON into v.
func ReadJSON(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return ErrTooLarge
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return unexpected(err)
	}
	return json.Unmarshal(b, v)
}

// WriteFrame writes one reply frame: type byte, 4-byte big-endian length,
// payload. Payloads above MaxFrame are split into several frames of the
// same type, so callers can pass any size.
func WriteFrame(w io.Writer, t FrameType, payload []byte) error {
	for {
		chunk := payload
		if len(chunk) > MaxFrame {
			chunk = chunk[:MaxFrame]
		}
		buf := make([]byte, 5+len(chunk))
		buf[0] = byte(t)
		binary.BigEndian.PutUint32(buf[1:5], uint32(len(chunk)))
		copy(buf[5:], chunk)
		if _, err := w.Write(buf); err != nil {
			return err
		}
		payload = payload[len(chunk):]
		if len(payload) == 0 {
			return nil
		}
	}
}

// ReadFrame reads one frame written by WriteFrame.
func ReadFrame(r io.Reader) (FrameType, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > MaxFrame {
		return 0, nil, ErrTooLarge
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, unexpected(err)
	}
	return FrameType(hdr[0]), b, nil
}

// WriteExit writes an exit frame carrying code.
func WriteExit(w io.Writer, code int) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(int32(code)))
	return WriteFrame(w, FrameExit, b[:])
}

// WriteError writes an error frame carrying msg.
func WriteError(w io.Writer, msg string) error {
	return WriteFrame(w, FrameError, []byte(msg))
}

// ExitCode decodes the payload of an exit frame.
func ExitCode(payload []byte) (int, error) {
	if len(payload) != 4 {
		return 0, fmt.Errorf("agentproto: exit frame has %d bytes, want 4", len(payload))
	}
	return int(int32(binary.BigEndian.Uint32(payload))), nil
}

// FrameWriter adapts one frame type to an io.Writer, so it can be plugged
// straight into exec.Cmd.Stdout. Wrap the underlying writer with a mutex
// (see LockedWriter) when stdout and stderr share a stream.
type FrameWriter struct {
	W    io.Writer
	Type FrameType
}

func (f FrameWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := WriteFrame(f.W, f.Type, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// HTTP API paths served by the gateway next to the tunnel.
const (
	PathEnroll   = "/agent/v1/enroll"
	PathRenew    = "/agent/v1/renew"
	PathDownload = "/agent/v1/download/" // + {os}/{arch}[.sha256]
)

// EnrollRequest is the body of POST /agent/v1/enroll. It is sent over TLS
// without a client certificate (the agent does not have one yet); the
// one-time token is what authorizes it.
type EnrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Version  string `json:"version"`
	CSRPEM   string `json:"csr_pem"`
}

// EnrollResponse is returned by enroll and renew.
type EnrollResponse struct {
	AgentID string `json:"agent_id"`
	CertPEM string `json:"cert_pem"`
	CAPEM   string `json:"ca_pem"`
}

// RenewRequest is the body of POST /agent/v1/renew, sent with the agent's
// current (still valid) client certificate, which is what authorizes it.
type RenewRequest struct {
	CSRPEM string `json:"csr_pem"`
}

// ErrorResponse is the JSON body of any non-2xx gateway HTTP reply.
type ErrorResponse struct {
	Error string `json:"error"`
}
