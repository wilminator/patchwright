package gateway

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"

	"github.com/wilminator/patchwright/internal/pki"
)

// nonceTTL is how long a renew-expired challenge stays valid. The agent
// asks for it and uses it within the same second or two.
const nonceTTL = 5 * time.Minute

// The nonce is "stateless": instead of remembering every nonce it handed
// out, the gateway signs it with an HMAC key and later checks the
// signature and the embedded timestamp. That keeps working when several
// gateway replicas sit behind a load balancer and the challenge and the
// renewal land on different replicas, because they all derive the same
// key from the shared CA private key. (Replay within the TTL is harmless:
// a renewal changes the agent's current certificate serial, and a second
// request with the old certificate then fails the "newest certificate"
// check.)
//
// Layout before base64: 8-byte big-endian unix time | 16 random bytes |
// 32-byte HMAC-SHA256 of the first 24 bytes.

func deriveNonceKey(ca *pki.CA) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(ca.Key)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, der)
	m.Write([]byte("patchwright renew-expired nonce key v1"))
	return m.Sum(nil), nil
}

func (g *Gateway) newNonce(now time.Time) (string, error) {
	b := make([]byte, 24, 56)
	binary.BigEndian.PutUint64(b, uint64(now.Unix()))
	if _, err := rand.Read(b[8:24]); err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, g.nonceKey)
	m.Write(b)
	return base64.RawURLEncoding.EncodeToString(m.Sum(b)), nil
}

func (g *Gateway) checkNonce(nonce string, now time.Time) error {
	b, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(b) != 56 {
		return errors.New("malformed nonce")
	}
	m := hmac.New(sha256.New, g.nonceKey)
	m.Write(b[:24])
	if !hmac.Equal(m.Sum(nil), b[24:]) {
		return errors.New("nonce was not issued by this gateway")
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)
	if now.Sub(issued) > nonceTTL || issued.Sub(now) > time.Minute {
		return errors.New("nonce expired; request a new one")
	}
	return nil
}
