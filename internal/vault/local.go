package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Environment variables that supply the lab master key (docs/decisions.md #12).
const (
	EnvMasterKey     = "PATCHWRIGHT_MASTER_KEY"      // base64 of 32 random bytes
	EnvMasterKeyFile = "PATCHWRIGHT_MASTER_KEY_FILE" // path to a file holding the same base64 text (or 32 raw bytes)
)

// MasterKeySize is the AES-256 key length in bytes.
const MasterKeySize = 32

// formatV1 is the version byte at the front of every blob we produce.
// Storing a version lets a future release change algorithms or rotate
// master keys while still reading old rows: Open looks at the first byte
// and picks the matching code path.
const formatV1 byte = 1

// ErrDecrypt is returned when a ciphertext or wrapped key fails
// authentication. GCM cannot tell "wrong key" from "tampered data", and we
// deliberately don't try to: both mean "do not trust these bytes".
var ErrDecrypt = errors.New("vault: decryption failed (wrong key or tampered data)")

// LoadMasterKey reads the 32-byte master key from PATCHWRIGHT_MASTER_KEY
// (base64) or, if that is unset, from the file named by
// PATCHWRIGHT_MASTER_KEY_FILE. Patchwright refuses to start without one:
// silently generating a key would make every stored secret unreadable after
// the next restart.
//
// Generate a key with: head -c 32 /dev/urandom | base64
func LoadMasterKey() ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv(EnvMasterKey)); v != "" {
		return decodeMasterKey([]byte(v), EnvMasterKey)
	}
	if path := os.Getenv(EnvMasterKeyFile); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("vault: read %s: %w", EnvMasterKeyFile, err)
		}
		// Accept exactly 32 raw bytes too, for people who wrote
		// /dev/urandom straight into a file (e.g. a Kubernetes secret).
		if len(raw) == MasterKeySize {
			return raw, nil
		}
		return decodeMasterKey([]byte(strings.TrimSpace(string(raw))), path)
	}
	return nil, fmt.Errorf("vault: no master key: set %s (base64 of 32 bytes) or %s", EnvMasterKey, EnvMasterKeyFile)
}

func decodeMasterKey(b64 []byte, source string) ([]byte, error) {
	key := make([]byte, base64.StdEncoding.DecodedLen(len(b64)))
	n, err := base64.StdEncoding.Decode(key, b64)
	if err != nil {
		return nil, fmt.Errorf("vault: master key from %s is not valid base64: %w", source, err)
	}
	if n != MasterKeySize {
		return nil, fmt.Errorf("vault: master key from %s is %d bytes, want %d", source, n, MasterKeySize)
	}
	return key[:n], nil
}

// LocalKeyWrapper wraps data keys with AES-256-GCM under a master key held
// in process memory. It is the "lab" KeyWrapper; enterprises can swap in a
// KMS-backed one without touching the Sealer or the database layout.
type LocalKeyWrapper struct {
	aead cipher.AEAD
}

// NewLocalKeyWrapper builds a wrapper from a 32-byte master key. The caller
// may zero masterKey afterwards; the AES cipher keeps its own expanded copy.
func NewLocalKeyWrapper(masterKey []byte) (*LocalKeyWrapper, error) {
	if len(masterKey) != MasterKeySize {
		return nil, fmt.Errorf("vault: master key is %d bytes, want %d", len(masterKey), MasterKeySize)
	}
	aead, err := newGCM(masterKey)
	if err != nil {
		return nil, err
	}
	return &LocalKeyWrapper{aead: aead}, nil
}

// Wrap encrypts a data key. Output: version | nonce | GCM(dataKey).
func (w *LocalKeyWrapper) Wrap(_ context.Context, dataKey []byte) ([]byte, error) {
	return sealV1(w.aead, dataKey)
}

// Unwrap reverses Wrap.
func (w *LocalKeyWrapper) Unwrap(_ context.Context, wrapped []byte) ([]byte, error) {
	return openV1(w.aead, wrapped)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vault: %w", err)
	}
	return cipher.NewGCM(block)
}

// sealV1 produces version | random 12-byte nonce | ciphertext+tag. The
// version byte is also passed as GCM "additional data", so flipping it is
// detected just like flipping any ciphertext byte.
//
// A random nonce is safe here because each data key encrypts exactly one
// message, and the master key wraps far fewer than the ~2^32 messages at
// which random 96-bit nonces start to risk a collision.
func sealV1(aead cipher.AEAD, plaintext []byte) ([]byte, error) {
	out := make([]byte, 1+aead.NonceSize(), 1+aead.NonceSize()+len(plaintext)+aead.Overhead())
	out[0] = formatV1
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, fmt.Errorf("vault: random nonce: %w", err)
	}
	return aead.Seal(out, out[1:], plaintext, out[:1]), nil
}

func openV1(aead cipher.AEAD, blob []byte) ([]byte, error) {
	if len(blob) < 1+aead.NonceSize()+aead.Overhead() {
		return nil, ErrDecrypt
	}
	if blob[0] != formatV1 {
		return nil, fmt.Errorf("vault: unsupported format version %d", blob[0])
	}
	nonce := blob[1 : 1+aead.NonceSize()]
	pt, err := aead.Open(nil, nonce, blob[1+aead.NonceSize():], blob[:1])
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}
