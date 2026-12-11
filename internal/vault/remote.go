package vault

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Remote (KMS/HSM) wrapping keys.
//
// With a local master key, anyone who has both the key file and a database
// backup can decrypt every stored credential, and nothing records that it
// happened. A Remote key never leaves the key service: Patchwright sends a
// data key to it and gets back an opaque blob (Wrap), and later sends the
// blob back to get the data key (Unwrap). The key service authenticates
// Patchwright (IAM role, managed identity, Vault token), logs every call,
// and lets an administrator disable the key, which makes every stored
// secret unreadable at once.
//
// Implementations live in internal/vault/kms (HashiCorp Vault/OpenBao
// Transit, AWS KMS, Azure Key Vault / Managed HSM).
//
// Remote blobs are stored as format version 3:
//
//	3 | ref length (2 bytes, big endian) | ref | provider ciphertext
//
// ref says which key wrapped the blob, as "<kind>:<provider key reference>"
// (for example "awskms:arn:aws:kms:eu-west-1:111122223333:key/…"), so a
// rotation inside the KMS, or a move to a different key, never loses track
// of what can open old data.

const formatV3 byte = 3

// maxRefLen bounds the ref field; real references are well under 1 KiB.
const maxRefLen = 4096

// Remote is a wrapping key held by an external key service.
type Remote interface {
	// Kind is the short provider name that starts every ref ("transit",
	// "awskms", "azurekv").
	Kind() string
	// CurrentRef is the ref new wraps are expected to carry, for logs and
	// for deciding what rewrap-secrets must touch.
	CurrentRef() string
	// Wrap encrypts a data key and returns the ref of the key actually
	// used (it may carry a version the configuration did not name) and
	// the provider's ciphertext.
	Wrap(ctx context.Context, dataKey []byte) (ref string, ciphertext []byte, err error)
	// Unwrap decrypts ciphertext produced by the key named in ref, which
	// may be an older key or key version than the current one.
	Unwrap(ctx context.Context, ref string, ciphertext []byte) ([]byte, error)
	// IsCurrent reports whether a blob was produced by the current key
	// (and key version, where the provider exposes one). rewrap-secrets
	// re-wraps every blob for which it is false.
	IsCurrent(ref string, ciphertext []byte) bool
}

// ErrNoRemote means a blob was wrapped by a KMS but Patchwright was started
// without PATCHWRIGHT_KMS.
var ErrNoRemote = errors.New("vault: secret was wrapped by a KMS key, but that KMS is not configured")

func wrapRemote(ctx context.Context, r Remote, dataKey []byte) ([]byte, error) {
	ref, ct, err := r.Wrap(ctx, dataKey)
	if err != nil {
		return nil, fmt.Errorf("vault: %s wrap: %w", r.Kind(), err)
	}
	if len(ref) == 0 || len(ref) > maxRefLen {
		return nil, fmt.Errorf("vault: %s returned an invalid key reference", r.Kind())
	}
	out := make([]byte, 0, 3+len(ref)+len(ct))
	out = append(out, formatV3)
	out = binary.BigEndian.AppendUint16(out, uint16(len(ref)))
	out = append(out, ref...)
	return append(out, ct...), nil
}

func parseV3(wrapped []byte) (ref string, ct []byte, err error) {
	if len(wrapped) < 3 || wrapped[0] != formatV3 {
		return "", nil, ErrDecrypt
	}
	n := int(binary.BigEndian.Uint16(wrapped[1:3]))
	if n == 0 || len(wrapped) < 3+n+1 {
		return "", nil, ErrDecrypt
	}
	return string(wrapped[3 : 3+n]), wrapped[3+n:], nil
}

// unwrapRemote opens a v3 blob with whichever remote matches its kind:
// the current one or an unwrap-only previous one (PATCHWRIGHT_KMS_PREVIOUS).
func unwrapRemote(ctx context.Context, remotes []Remote, wrapped []byte) ([]byte, error) {
	ref, ct, err := parseV3(wrapped)
	if err != nil {
		return nil, err
	}
	kind, _, _ := strings.Cut(ref, ":")
	var r Remote
	for _, c := range remotes {
		if c != nil && c.Kind() == kind {
			r = c
			break
		}
	}
	if r == nil {
		return nil, fmt.Errorf("%w; it needs %q (key %s): set PATCHWRIGHT_KMS or PATCHWRIGHT_KMS_PREVIOUS to it", ErrNoRemote, kind, ref)
	}
	dk, err := r.Unwrap(ctx, ref, ct)
	if err != nil {
		return nil, fmt.Errorf("vault: %s unwrap: %w", r.Kind(), err)
	}
	return dk, nil
}
