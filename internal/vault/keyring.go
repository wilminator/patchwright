package vault

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Key rotation (the "key ring").
//
// A master key cannot simply be replaced: every data key in the database
// was wrapped with the old one, so a process holding only the new key could
// no longer open any secret. Rotation therefore happens in three steps:
//
//  1. Start Patchwright with the new key as PATCHWRIGHT_MASTER_KEY and the
//     old one as PATCHWRIGHT_MASTER_KEY_PREVIOUS. New secrets are wrapped
//     with the new key; old secrets still open with the previous one.
//  2. Run `patchwright rewrap-secrets`, which re-wraps every stored data key
//     with the current key. Only the small wrapped key changes; the
//     ciphertext of the secret itself is untouched.
//  3. Remove the previous key.
//
// To know which key wrapped a blob, the ring writes format version 2:
//
//	2 | key id (8 bytes) | nonce | GCM(dataKey)
//
// The key id is the first 8 bytes of SHA-256("patchwright-vault-key-id" ||
// key). It identifies a key without revealing it: the hash is one-way, and a
// prefix of a domain-separated hash cannot be used to test guesses any
// faster than the key itself could. Version 1 blobs (written before key ids
// existed, by LocalKeyWrapper) carry no id, so the ring simply tries every
// key; GCM authentication tells us which one was right.

const formatV2 byte = 2

// KeyIDSize is the length of a key id in a v2 wrapped key.
const KeyIDSize = 8

// ErrUnknownKey means a wrapped key names a key id that is not in the ring,
// typically because the previous master key was removed before
// `patchwright rewrap-secrets` was run.
var ErrUnknownKey = errors.New("vault: wrapped with a master key that is not configured (missing PATCHWRIGHT_MASTER_KEY_PREVIOUS?)")

// KeyID returns the 8-byte identifier of a master key, as written into v2
// wrapped keys. Hex-encode it for logs (see KeyIDString).
func KeyID(masterKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte("patchwright-vault-key-id"))
	h.Write(masterKey)
	return h.Sum(nil)[:KeyIDSize]
}

// KeyIDString is KeyID as lowercase hex, safe to log.
func KeyIDString(masterKey []byte) string { return hex.EncodeToString(KeyID(masterKey)) }

// ParseMasterKey accepts a master key as base64 text (surrounding
// whitespace ignored) or as exactly 32 raw bytes, the two forms a key file
// may hold. source names where it came from, for error messages only.
func ParseMasterKey(raw []byte, source string) ([]byte, error) {
	if len(raw) == MasterKeySize {
		// 32 raw bytes. Valid base64 text of a 32-byte key is 44
		// characters, so this cannot be confused with it.
		return bytes.Clone(raw), nil
	}
	return decodeMasterKey([]byte(strings.TrimSpace(string(raw))), source)
}

type ringKey struct {
	id   []byte
	aead cipher.AEAD
}

// KeyRing is a KeyWrapper holding one current wrapping key, used for every
// new Wrap, plus any number of previous keys that are only used to Unwrap.
//
// The current key is either a local master key or, in an enterprise
// deployment, a Remote key held by a KMS/HSM (see remote.go). With a Remote,
// every local key in the ring is unwrap-only: that is how an existing
// installation moves its secrets from a key file into a KMS.
type KeyRing struct {
	current  ringKey // zero value when remote is set
	remote   Remote
	previous []ringKey
	// previousRemotes can only unwrap: a KMS being moved away from.
	previousRemotes []Remote
}

// AddPreviousRemote adds a KMS key that is only used to unwrap, for moving
// from one KMS to another or from a KMS back to a local master key.
func (r *KeyRing) AddPreviousRemote(p Remote) {
	if p != nil {
		r.previousRemotes = append(r.previousRemotes, p)
	}
}

// NewKeyRing builds a ring. current is required; previous keys are
// optional (nil or empty entries are skipped, so an empty "previous key"
// Docker secret is harmless). A previous key equal to the current one is
// ignored.
func NewKeyRing(current []byte, previous ...[]byte) (*KeyRing, error) {
	cur, err := newRingKey(current)
	if err != nil {
		return nil, err
	}
	r := &KeyRing{current: cur}
	for _, p := range previous {
		if len(p) == 0 {
			continue
		}
		k, err := newRingKey(p)
		if err != nil {
			return nil, fmt.Errorf("previous key: %w", err)
		}
		if bytes.Equal(k.id, cur.id) {
			continue
		}
		r.previous = append(r.previous, k)
	}
	return r, nil
}

func newRingKey(key []byte) (ringKey, error) {
	if len(key) != MasterKeySize {
		return ringKey{}, fmt.Errorf("vault: master key is %d bytes, want %d", len(key), MasterKeySize)
	}
	aead, err := newGCM(key)
	if err != nil {
		return ringKey{}, err
	}
	return ringKey{id: KeyID(key), aead: aead}, nil
}

// NewRemoteKeyRing builds a ring whose current key lives in a KMS. Local
// keys (the old master key and its predecessor) may be added so data
// wrapped before the move can still be opened until rewrap-secrets has run.
func NewRemoteKeyRing(remote Remote, local ...[]byte) (*KeyRing, error) {
	if remote == nil {
		return nil, errors.New("vault: nil remote key")
	}
	r := &KeyRing{remote: remote}
	for _, p := range local {
		if len(p) == 0 {
			continue
		}
		k, err := newRingKey(p)
		if err != nil {
			return nil, fmt.Errorf("local key: %w", err)
		}
		if _, dup := r.find(k.id); dup {
			continue
		}
		r.previous = append(r.previous, k)
	}
	return r, nil
}

// CurrentKeyID describes the wrapping key, for logs: the hex id of a local
// key, or the KMS key reference.
func (r *KeyRing) CurrentKeyID() string {
	if r.remote != nil {
		return r.remote.CurrentRef()
	}
	return hex.EncodeToString(r.current.id)
}

// Remote returns the KMS key the ring wraps with, or nil for a local key.
func (r *KeyRing) Remote() Remote { return r.remote }

// Wrap encrypts a data key with the current key: format v2 for a local
// master key, v3 for a KMS key.
func (r *KeyRing) Wrap(ctx context.Context, dataKey []byte) ([]byte, error) {
	if r.remote != nil {
		return wrapRemote(ctx, r.remote, dataKey)
	}
	aead := r.current.aead
	head := 1 + KeyIDSize
	out := make([]byte, head+aead.NonceSize(), head+aead.NonceSize()+len(dataKey)+aead.Overhead())
	out[0] = formatV2
	copy(out[1:head], r.current.id)
	if _, err := rand.Read(out[head:]); err != nil {
		return nil, fmt.Errorf("vault: random nonce: %w", err)
	}
	// The version byte and key id are authenticated data: changing either
	// makes Open fail instead of silently trying another key.
	return aead.Seal(out, out[head:], dataKey, out[:head]), nil
}

// Unwrap opens a v3 blob with the KMS, a v2 blob with the local key it
// names, or a v1 blob with whichever local key authenticates it.
func (r *KeyRing) Unwrap(ctx context.Context, wrapped []byte) ([]byte, error) {
	if len(wrapped) == 0 {
		return nil, ErrDecrypt
	}
	switch wrapped[0] {
	case formatV3:
		return unwrapRemote(ctx, append([]Remote{r.remote}, r.previousRemotes...), wrapped)
	case formatV2:
		head := 1 + KeyIDSize
		if len(wrapped) < head {
			return nil, ErrDecrypt
		}
		k, ok := r.find(wrapped[1:head])
		if !ok {
			return nil, ErrUnknownKey
		}
		ns := k.aead.NonceSize()
		if len(wrapped) < head+ns+k.aead.Overhead() {
			return nil, ErrDecrypt
		}
		pt, err := k.aead.Open(nil, wrapped[head:head+ns], wrapped[head+ns:], wrapped[:head])
		if err != nil {
			return nil, ErrDecrypt
		}
		return pt, nil
	case formatV1:
		for _, k := range r.all() {
			if pt, err := openV1(k.aead, wrapped); err == nil {
				return pt, nil
			}
		}
		return nil, ErrDecrypt
	default:
		return nil, fmt.Errorf("vault: unsupported format version %d", wrapped[0])
	}
}

// NeedsRewrap reports whether wrapped was not produced by the current key in
// the current format. rewrap-secrets uses it to skip rows that are already
// done, which is what makes that command idempotent and cheap to re-run.
func (r *KeyRing) NeedsRewrap(wrapped []byte) bool {
	if r.remote != nil {
		ref, ct, err := parseV3(wrapped)
		if err != nil {
			return true // a local (v1/v2) blob, or garbage that Unwrap will reject
		}
		return !r.remote.IsCurrent(ref, ct)
	}
	if len(wrapped) < 1+KeyIDSize || wrapped[0] != formatV2 {
		return true
	}
	return !bytes.Equal(wrapped[1:1+KeyIDSize], r.current.id)
}

// Rewrap unwraps with any key in the ring and wraps again with the current
// key. changed is false (and wrapped is returned as is) when it already
// used the current key.
func (r *KeyRing) Rewrap(ctx context.Context, wrapped []byte) (out []byte, changed bool, err error) {
	if !r.NeedsRewrap(wrapped) {
		return wrapped, false, nil
	}
	dk, err := r.Unwrap(ctx, wrapped)
	if err != nil {
		return nil, false, err
	}
	defer zero(dk)
	out, err = r.Wrap(ctx, dk)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func (r *KeyRing) find(id []byte) (ringKey, bool) {
	for _, k := range r.all() {
		if bytes.Equal(k.id, id) {
			return k, true
		}
	}
	return ringKey{}, false
}

func (r *KeyRing) all() []ringKey {
	if r.remote != nil {
		return r.previous
	}
	return append([]ringKey{r.current}, r.previous...)
}

// GenerateMasterKey returns a new random master key as base64 text, the
// format PATCHWRIGHT_MASTER_KEY expects (`patchwright gen-key`).
func GenerateMasterKey() (string, error) {
	k := make([]byte, MasterKeySize)
	if _, err := rand.Read(k); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k), nil
}
