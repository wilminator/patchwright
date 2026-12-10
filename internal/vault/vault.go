// Package vault encrypts credential secrets with envelope encryption
// (docs/architecture.md §7.3): each secret gets its own random data key,
// and data keys are wrapped by a master key that never touches the DB.
package vault

import "context"

// KeyWrapper wraps and unwraps data keys with the master key. The local
// implementation uses a 32-byte key from env/file; KMS-backed ones
// (Vault Transit, AWS KMS, Azure Key Vault) can be added later.
type KeyWrapper interface {
	Wrap(ctx context.Context, dataKey []byte) ([]byte, error)
	Unwrap(ctx context.Context, wrapped []byte) ([]byte, error)
}

// Sealer is what the rest of Patchwright uses.
type Sealer interface {
	Seal(ctx context.Context, plaintext []byte) (ciphertext, wrappedKey []byte, err error)
	Open(ctx context.Context, ciphertext, wrappedKey []byte) ([]byte, error)
}
