package vault

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"

	"github.com/wilminator/patchwright/internal/model"
)

// dataKeySize is the per-secret AES-256 key length.
const dataKeySize = 32

// envelope is the Sealer implementation. It holds no key material itself:
// every Seal invents a fresh data key, and every Open asks the KeyWrapper
// to recover one. That is the point of envelope encryption: the database
// only ever holds (ciphertext, wrapped data key), and the key that unwraps
// data keys lives somewhere else (env var, file, KMS).
type envelope struct {
	kw KeyWrapper
}

// New returns a Sealer that uses kw to protect per-secret data keys.
func New(kw KeyWrapper) Sealer { return &envelope{kw: kw} }

// Seal encrypts plaintext under a brand-new random data key and returns
// the ciphertext plus the data key wrapped by the master key.
func (e *envelope) Seal(ctx context.Context, plaintext []byte) (ciphertext, wrappedKey []byte, err error) {
	dk := make([]byte, dataKeySize)
	defer zero(dk)
	if _, err := rand.Read(dk); err != nil {
		return nil, nil, fmt.Errorf("vault: random data key: %w", err)
	}
	aead, err := newGCM(dk)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, err = sealV1(aead, plaintext)
	if err != nil {
		return nil, nil, err
	}
	wrappedKey, err = e.kw.Wrap(ctx, dk)
	if err != nil {
		return nil, nil, fmt.Errorf("vault: wrap data key: %w", err)
	}
	return ciphertext, wrappedKey, nil
}

// Open unwraps the data key and decrypts ciphertext. Any tampering with
// either blob yields ErrDecrypt.
func (e *envelope) Open(ctx context.Context, ciphertext, wrappedKey []byte) ([]byte, error) {
	dk, err := e.kw.Unwrap(ctx, wrappedKey)
	if err != nil {
		return nil, err
	}
	defer zero(dk)
	if len(dk) != dataKeySize {
		return nil, ErrDecrypt
	}
	aead, err := newGCM(dk)
	if err != nil {
		return nil, err
	}
	return openV1(aead, ciphertext)
}

// zero overwrites key material so it doesn't linger in memory longer than
// needed. Go's GC may already have copied the slice, so this is
// best-effort hygiene, not a guarantee.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SealSecret JSON-encodes a model.Secret and seals it. This is the form
// credentials are stored in.
func SealSecret(ctx context.Context, s Sealer, sec model.Secret) (ciphertext, wrappedKey []byte, err error) {
	pt, err := json.Marshal(sec)
	if err != nil {
		return nil, nil, err
	}
	defer zero(pt)
	return s.Seal(ctx, pt)
}

// OpenSecret reverses SealSecret. Only workers should call it, at job time.
func OpenSecret(ctx context.Context, s Sealer, ciphertext, wrappedKey []byte) (model.Secret, error) {
	pt, err := s.Open(ctx, ciphertext, wrappedKey)
	if err != nil {
		return model.Secret{}, err
	}
	defer zero(pt)
	var sec model.Secret
	if err := json.Unmarshal(pt, &sec); err != nil {
		return model.Secret{}, fmt.Errorf("vault: decode secret: %w", err)
	}
	return sec, nil
}
