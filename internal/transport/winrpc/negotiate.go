package winrpc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
)

// Why this file exists: the SMB client is told to require signing and to
// use encryption, but it only uses encryption "when supported". If a
// server (or a man in the middle rewriting the unprotected negotiate
// packet) picked SMB 2.x, the session would quietly run unencrypted. The
// library does not tell us what was negotiated, so we read it ourselves:
// negotiateGuard wraps the TCP connection and inspects the first packet
// the server sends, which is always the NEGOTIATE response.
//
// The check sees the same bytes the library acts on, so a downgraded
// response is refused whoever sent it. With SMB 3.1.1 (Windows Server
// 2016 and later) the negotiate exchange is also hashed into the session
// keys ("pre-authentication integrity"), so a tampered response breaks
// logon on its own.

// SMB2 constants (MS-SMB2 §2.2.3, §2.2.4).
const (
	smb2HeaderLen        = 64
	smb2NegotiateCommand = 0x0000
	dialect300           = 0x0300
	dialect302           = 0x0302
	dialect311           = 0x0311
	capEncryption        = 0x00000040
	ctxEncryption        = 0x0002 // SMB2_ENCRYPTION_CAPABILITIES
	maxNegotiateFrame    = 1 << 16
)

var errNoSMB3 = errors.New("smb3 required: the server did not agree to an encrypted SMB 3 session")

// negotiateGuard is a net.Conn that captures the server's first SMB
// frame. Call check after the SMB dial.
type negotiateGuard struct {
	net.Conn
	mu   sync.Mutex
	buf  []byte
	done bool
}

func (g *negotiateGuard) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	if n > 0 {
		g.mu.Lock()
		if !g.done {
			g.buf = append(g.buf, p[:n]...)
			if frameLen, ok := directTCPLen(g.buf); ok && len(g.buf) >= 4+frameLen || len(g.buf) > maxNegotiateFrame {
				g.done = true
			}
		}
		g.mu.Unlock()
	}
	return n, err
}

// check returns nil if the captured NEGOTIATE response chose SMB 3 with
// encryption.
func (g *negotiateGuard) check() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return checkNegotiate(g.buf)
}

// directTCPLen reads the 4-byte "direct TCP transport" header in front of
// every SMB message: a zero byte and a 24-bit big-endian length.
func directTCPLen(b []byte) (int, bool) {
	if len(b) < 4 {
		return 0, false
	}
	return int(b[1])<<16 | int(b[2])<<8 | int(b[3]), true
}

// checkNegotiate parses a NEGOTIATE response frame (with its 4-byte
// length prefix) and decides whether the session will be encrypted:
//
//   - SMB 3.0 / 3.0.2: the server sets SMB2_GLOBAL_CAP_ENCRYPTION.
//   - SMB 3.1.1: encryption is agreed in a negotiate context listing the
//     chosen cipher (AES-128-CCM or -GCM). No context, no encryption.
//   - SMB 2.x: no encryption exists; refused.
func checkNegotiate(frame []byte) error {
	n, ok := directTCPLen(frame)
	if !ok || len(frame) < 4+n {
		return fmt.Errorf("%w (no complete negotiate response seen)", errNoSMB3)
	}
	msg := frame[4 : 4+n]
	if len(msg) < smb2HeaderLen+64 || string(msg[:4]) != "\xfeSMB" {
		return fmt.Errorf("%w (not an SMB2 negotiate response)", errNoSMB3)
	}
	le := binary.LittleEndian
	if le.Uint16(msg[12:]) != smb2NegotiateCommand {
		return fmt.Errorf("%w (first response is not NEGOTIATE)", errNoSMB3)
	}
	body := msg[smb2HeaderLen:]
	dialect := le.Uint16(body[4:])
	switch dialect {
	case dialect300, dialect302:
		if le.Uint32(body[24:])&capEncryption == 0 {
			return fmt.Errorf("%w (SMB %s without the encryption capability)", errNoSMB3, dialectName(dialect))
		}
		return nil
	case dialect311:
		if hasCipher(msg, body) {
			return nil
		}
		return fmt.Errorf("%w (SMB 3.1.1 without a cipher)", errNoSMB3)
	default:
		return fmt.Errorf("%w (server chose SMB %s)", errNoSMB3, dialectName(dialect))
	}
}

// hasCipher walks the 3.1.1 negotiate contexts looking for an encryption
// context that names a cipher. Contexts start at NegotiateContextOffset
// (from the start of the SMB2 header), each 8-byte aligned:
// ContextType(2) DataLength(2) Reserved(4) Data(DataLength).
func hasCipher(msg, body []byte) bool {
	le := binary.LittleEndian
	count := int(le.Uint16(body[6:]))
	off := int(le.Uint32(body[60:]))
	for i := 0; i < count; i++ {
		if off+8 > len(msg) {
			return false
		}
		typ, dlen := le.Uint16(msg[off:]), int(le.Uint16(msg[off+2:]))
		data := off + 8
		if data+dlen > len(msg) {
			return false
		}
		if typ == ctxEncryption && dlen >= 4 {
			cipherCount := le.Uint16(msg[data:])
			cipher := le.Uint16(msg[data+2:])
			return cipherCount == 1 && cipher != 0
		}
		off = (data + dlen + 7) &^ 7
	}
	return false
}

func dialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "2.0.2"
	case 0x0210:
		return "2.1"
	case 0x02FF:
		return "2.x (multi-protocol)"
	case dialect300:
		return "3.0"
	case dialect302:
		return "3.0.2"
	case dialect311:
		return "3.1.1"
	}
	return fmt.Sprintf("0x%04x", d)
}
