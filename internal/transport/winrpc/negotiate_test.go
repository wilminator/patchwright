package winrpc

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

// negotiateResponse builds a NEGOTIATE response frame as a server would
// send it: length prefix, 64-byte SMB2 header, 64-byte fixed body, and
// optional 3.1.1 negotiate contexts.
func negotiateResponse(dialect uint16, caps uint32, contexts ...[]byte) []byte {
	msg := make([]byte, smb2HeaderLen+64)
	copy(msg, "\xfeSMB")
	le := binary.LittleEndian
	le.PutUint16(msg[4:], smb2HeaderLen)
	le.PutUint16(msg[12:], smb2NegotiateCommand)
	body := msg[smb2HeaderLen:]
	le.PutUint16(body[0:], 65)
	le.PutUint16(body[4:], dialect)
	le.PutUint16(body[6:], uint16(len(contexts)))
	le.PutUint32(body[24:], caps)
	if len(contexts) > 0 {
		for len(msg)%8 != 0 {
			msg = append(msg, 0)
		}
		le.PutUint32(msg[smb2HeaderLen+60:], uint32(len(msg)))
		for i, c := range contexts {
			msg = append(msg, c...)
			if i < len(contexts)-1 {
				for len(msg)%8 != 0 {
					msg = append(msg, 0)
				}
			}
		}
	}
	frame := []byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}
	return append(frame, msg...)
}

func negContext(typ uint16, data []byte) []byte {
	c := make([]byte, 8, 8+len(data))
	binary.LittleEndian.PutUint16(c[0:], typ)
	binary.LittleEndian.PutUint16(c[2:], uint16(len(data)))
	return append(c, data...)
}

var (
	preauthCtx = negContext(0x0001, []byte{1, 0, 32, 0, 1, 0, 0, 0, 0, 0}) // SHA-512, 32-byte salt (truncated: we only skip it)
	aesGCMCtx  = negContext(ctxEncryption, []byte{1, 0, 2, 0})             // one cipher: AES-128-GCM
	noCipher   = negContext(ctxEncryption, []byte{1, 0, 0, 0})             // "no common cipher"
	signCtx    = negContext(0x0008, []byte{1, 0, 1, 0})                    // signing capabilities
)

func TestCheckNegotiate(t *testing.T) {
	cases := []struct {
		name  string
		frame []byte
		ok    bool
	}{
		{"3.1.1 with AES-GCM after another context", negotiateResponse(dialect311, 0, preauthCtx, aesGCMCtx), true},
		{"3.1.1 with cipher after signing context", negotiateResponse(dialect311, 0, preauthCtx, signCtx, aesGCMCtx), true},
		{"3.1.1 without encryption context", negotiateResponse(dialect311, 0, preauthCtx), false},
		{"3.1.1 with no common cipher", negotiateResponse(dialect311, 0, preauthCtx, noCipher), false},
		{"3.0.2 with encryption capability", negotiateResponse(dialect302, capEncryption|0x1), true},
		{"3.0 with encryption capability", negotiateResponse(dialect300, capEncryption), true},
		{"3.0.2 without encryption capability", negotiateResponse(dialect302, 0x1), false},
		{"2.1", negotiateResponse(0x0210, capEncryption), false},
		{"2.0.2", negotiateResponse(0x0202, 0), false},
		{"truncated", negotiateResponse(dialect311, 0, aesGCMCtx)[:40], false},
		{"empty", nil, false},
	}
	for _, c := range cases {
		err := checkNegotiate(c.frame)
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, errNoSMB3) {
			t.Errorf("%s: accepted (err %v)", c.name, err)
		}
	}
	// A context list pointing past the end must not panic.
	bad := negotiateResponse(dialect311, 0, aesGCMCtx)
	binary.LittleEndian.PutUint32(bad[4+smb2HeaderLen+60:], 1<<20)
	if checkNegotiate(bad) == nil {
		t.Error("out-of-range context offset accepted")
	}
}

// The guard must capture the first frame even when TCP delivers it in
// small pieces, and must not keep buffering after it.
func TestNegotiateGuard(t *testing.T) {
	server, client := net.Pipe()
	g := &negotiateGuard{Conn: client}
	frame := negotiateResponse(dialect311, 0, preauthCtx, aesGCMCtx)
	go func() {
		for i := 0; i < len(frame); i += 7 {
			_, _ = server.Write(frame[i:min(i+7, len(frame))])
		}
		_, _ = server.Write(make([]byte, 4096)) // later traffic
		_ = server.Close()
	}()
	buf := make([]byte, 5)
	for {
		if _, err := g.Read(buf); err != nil {
			break
		}
	}
	if err := g.check(); err != nil {
		t.Fatal(err)
	}
	if len(g.buf) > len(frame)+8 {
		t.Errorf("guard kept buffering: %d bytes", len(g.buf))
	}
}
