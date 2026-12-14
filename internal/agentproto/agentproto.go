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
//     - op "set_servers": the agent validates Header.Servers, saves it as
//     its new list of gateway addresses and replies with one exit frame
//     (code 0) or an error frame. The current tunnel stays up; the new list
//     is used from the next reconnect on.
//     - op "update": the gateway sends Header.Size raw bytes (a new agent
//     executable). The agent checks them against Header.SHA256, smoke-tests
//     the new binary, schedules a detached swap-and-restart and replies with
//     one exit frame (code 0) BEFORE the swap starts, or an error frame. The
//     service then restarts on the new binary; if the new agent does not
//     reconnect in time the swap is rolled back (docs/agent.md,
//     "Updating agents").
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
	"net"
	"strconv"
	"strings"
	"time"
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
	// OpSetServers replaces the agent's list of gateway addresses (see
	// docs/agent.md, "Changing the gateway address"). Older agents answer
	// it with an "unknown op" error frame; they also do not report their
	// list in Hello, which is how the gateway knows not to try.
	OpSetServers Op = "set_servers"
	// OpUpdate pushes a new agent executable (see the package comment).
	// Agents that can handle it list FeatureUpdate in their Hello; older
	// ones answer "unknown op" and must be redeployed instead.
	OpUpdate Op = "update"
)

// FeatureUpdate is the Hello.Features entry of an agent that understands
// OpUpdate.
const FeatureUpdate = "update"

// UpdateStatus values of an UpdateReport.
const (
	UpdateApplied    = "applied"     // the new binary is running and reconnected
	UpdateRolledBack = "rolled_back" // the new binary did not reconnect; the old one is back
	UpdateFailed     = "failed"      // the swap itself failed; the old binary kept running
)

// UpdateReport is the outcome of the agent's last self-update attempt, kept
// on disk by the updater and repeated in every Hello until the next attempt
// begins. Target is the version that was being installed.
type UpdateReport struct {
	Target  string    `json:"target"`
	Status  string    `json:"status"`
	Message string    `json:"message,omitempty"`
	At      time.Time `json:"at"`
}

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
	// Servers is the agent's current list of gateway addresses (host:port,
	// first = primary). The gateway compares it with the list it wants the
	// agent to have and sends set_servers when they differ, which is how an
	// agent that was offline during a central address change catches up.
	// nil from agents that predate the field (and cannot apply the change).
	Servers []string `json:"servers,omitempty"`
	// BootTime is when the host last booted and RebootNeeded whether it
	// still has a pending reboot (nil when the agent cannot tell). They let
	// a reboot job see the host come back the moment the agent reconnects.
	BootTime     time.Time `json:"boot_time,omitempty"`
	RebootNeeded *bool     `json:"reboot_needed,omitempty"`
	// Features lists optional ops this agent handles (FeatureUpdate).
	// Agents that predate a feature do not list it.
	Features []string `json:"features,omitempty"`
	// Update is the result of the agent's last self-update, if any.
	Update *UpdateReport `json:"update,omitempty"`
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
	// Servers (set_servers) is the new list of gateway addresses.
	Servers []string `json:"servers,omitempty"`
	// Version and SHA256 (update) name the binary that follows (Size bytes):
	// its version as `patchwright-agent version` prints it, and its
	// lowercase hex SHA-256.
	Version string `json:"version,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	// Signature (update) is the Sigstore bundle (JSON) that signs the
	// binary. The agent installs nothing it cannot verify (docs/agent.md,
	// "Signed updates").
	Signature string `json:"signature,omitempty"`
}

// MaxUpdateSize bounds the binary an update may carry. Agents are a few
// megabytes; the cap keeps a bad request from filling the disk.
const MaxUpdateSize = 256 << 20

// MaxServers bounds a gateway address list. A handful of fallbacks is
// plenty; the cap keeps a typo (or a hostile peer) from making the agent
// spend minutes dialing garbage.
const MaxServers = 16

// SRVPrefix marks a gateway address list entry that is not an address but
// a DNS domain to discover gateways in: "srv:corp.example.com" means "look
// up the SRV records _patchwright._tcp.corp.example.com and connect to
// their targets" (RFC 2782 priority and weight order). Only agents resolve
// it; the server stores and forwards it as text. See docs/agent.md
// "DNS discovery" and decision #40.
const SRVPrefix = "srv:"

// SRVService and SRVProto name the SRV records agents look up:
// _patchwright._tcp.<domain>.
const (
	SRVService = "patchwright"
	SRVProto   = "tcp"
)

// SRVDomain returns the domain of a "srv:<domain>" entry, and false for a
// plain host:port address.
func SRVDomain(s string) (string, bool) {
	return strings.CutPrefix(s, SRVPrefix)
}

// ValidateServers checks a list of gateway addresses: non-empty, at most
// MaxServers, each one "host:port" with a non-empty host and a numeric
// port in 1-65535, or "srv:<domain>" (see SRVPrefix), no duplicates. Both
// ends call it: the server before it stores or sends a list, the agent
// before it writes one to agent.json, so a bad list can never leave an
// agent unable to reconnect.
func ValidateServers(servers []string) error {
	if len(servers) == 0 {
		return errors.New("at least one gateway address is required")
	}
	if len(servers) > MaxServers {
		return fmt.Errorf("at most %d gateway addresses are allowed", MaxServers)
	}
	seen := map[string]bool{}
	for _, s := range servers {
		if err := ValidateServer(s); err != nil {
			return err
		}
		if seen[s] {
			return fmt.Errorf("gateway address %q is listed twice", s)
		}
		seen[s] = true
	}
	return nil
}

// ValidateServer checks one gateway address: "host:port" or
// "srv:<domain>".
func ValidateServer(s string) error {
	if domain, ok := SRVDomain(s); ok {
		return validateSRVDomain(s, domain)
	}
	if len(s) > len(SRVPrefix) && strings.EqualFold(s[:len(SRVPrefix)], SRVPrefix) {
		return fmt.Errorf("gateway address %q: write the DNS discovery prefix in lower case (%s<domain>)", s, SRVPrefix)
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("gateway address %q must be host:port (IPv6 as [addr]:port) or %s<domain>: %v", s, SRVPrefix, err)
	}
	if host == "" || strings.ContainsAny(host, " /\\\t\r\n") {
		return fmt.Errorf("gateway address %q has an invalid host", s)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("gateway address %q has an invalid port", s)
	}
	return nil
}

// validateSRVDomain checks the domain of a "srv:" entry: a DNS name (one
// or more labels of letters, digits, '-' and '_', at most 63 bytes each,
// 253 in all, optionally with a trailing dot). There is no port: the SRV
// records carry it.
func validateSRVDomain(entry, domain string) error {
	if strings.Contains(domain, ":") {
		return fmt.Errorf("gateway address %q: a %s entry takes a DNS domain without a port (the SRV records carry the ports)", entry, SRVPrefix)
	}
	if net.ParseIP(domain) != nil {
		return fmt.Errorf("gateway address %q: a %s entry takes a DNS domain, not an IP address", entry, SRVPrefix)
	}
	name := strings.TrimSuffix(domain, ".")
	if name == "" || len(name) > 253 {
		return fmt.Errorf("gateway address %q: invalid DNS domain", entry)
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("gateway address %q: invalid DNS domain", entry)
		}
		for _, r := range label {
			ok := r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !ok {
				return fmt.Errorf("gateway address %q: invalid DNS domain", entry)
			}
		}
	}
	return nil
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
	// PathRenewChallenge and PathRenewExpired are the two steps of renewing
	// an EXPIRED certificate (see RenewExpiredRequest). They are called
	// without a client certificate, because the TLS layer rejects an
	// expired one before any handler could look at it.
	PathRenewChallenge = "/agent/v1/renew-expired/challenge"
	PathRenewExpired   = "/agent/v1/renew-expired"
)

// ExitReenrollRequired is the process exit code of `patchwright-agent run`
// when the gateway says this identity can never connect again (revoked,
// removed, or its certificate expired longer ago than the grace window).
// The systemd unit lists it in RestartPreventExitStatus, so the service
// stops instead of restarting every few seconds forever; the fix is a new
// `install --force` with a fresh enrollment token.
const ExitReenrollRequired = 3

// CodeReenrollRequired is the ErrorResponse.Code that tells the agent to
// stop retrying (see ExitReenrollRequired).
const CodeReenrollRequired = "reenroll_required"

// RenewChallenge is the reply to POST PathRenewChallenge: a short-lived,
// gateway-signed random value the agent must sign with its private key.
type RenewChallenge struct {
	Nonce string `json:"nonce"`
}

// RenewExpiredRequest is the body of POST PathRenewExpired. It proves two
// things without mTLS:
//
//   - "I was issued this certificate": CertPEM chains to our CA (its expiry
//     is ignored, but it must have expired less than the grace window ago
//     and must be the agent's most recently issued certificate);
//   - "I hold its private key": Signature is an ECDSA (ASN.1) signature,
//     made with that key, over RenewExpiredSigningInput(Nonce, CSRPEM).
//
// Signing a fresh gateway nonce (rather than, say, a timestamp) means a
// recorded request cannot be replayed later.
type RenewExpiredRequest struct {
	CertPEM   string `json:"cert_pem"`
	CSRPEM    string `json:"csr_pem"`
	Nonce     string `json:"nonce"`
	Signature []byte `json:"signature"` // base64 in JSON
}

// RenewExpiredSigningInput is the exact byte string that is hashed
// (SHA-256) and signed for RenewExpiredRequest. The fixed prefix is a
// "domain separator": the agent key never signs anything else with this
// prefix, so a signature cannot be lifted from some other context.
func RenewExpiredSigningInput(nonce, csrPEM string) []byte {
	return []byte("patchwright renew-expired v1\n" + nonce + "\n" + csrPEM)
}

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
	// Code is a machine-readable reason, set where the agent must act on
	// it (CodeReenrollRequired). Empty otherwise.
	Code string `json:"code,omitempty"`
}
