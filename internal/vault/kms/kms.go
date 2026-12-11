// Package kms holds the enterprise key wrappers for the vault: the master
// key stays inside an external key service and Patchwright only ever asks
// it to wrap or unwrap per-secret data keys (see vault/remote.go).
//
// Providers:
//
//	transit  HashiCorp Vault or OpenBao Transit secrets engine
//	awskms   AWS KMS symmetric key (Encrypt/Decrypt)
//	azurekv  Azure Key Vault or Managed HSM key (wrapkey/unwrapkey)
//
// Every provider is probed once at start-up (a test wrap and unwrap of a
// random key) so a wrong address, key name or permission fails the start
// with a clear message instead of failing the first scan hours later.
package kms

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/wilminator/patchwright/internal/vault"
)

// Provider kinds, as used in PATCHWRIGHT_KMS and in stored key references.
const (
	KindTransit = "transit"
	KindAWS     = "awskms"
	KindAzure   = "azurekv"
)

// Settings configures the KMS. Nothing in here is secret except the fields
// tagged yaml:"-", which only come from the environment or secret files.
type Settings struct {
	// Provider wraps new data keys: "" (use the local master key),
	// "transit", "awskms" or "azurekv". PATCHWRIGHT_KMS.
	Provider string `yaml:"provider"`
	// Previous is a provider that is only used to unwrap, while moving
	// from one KMS to another or back to a local key.
	// PATCHWRIGHT_KMS_PREVIOUS.
	Previous string `yaml:"previous"`

	Transit TransitSettings `yaml:"transit"`
	AWS     AWSSettings     `yaml:"aws"`
	Azure   AzureSettings   `yaml:"azure"`
}

// Enabled reports whether a KMS wraps new data keys.
func (s Settings) Enabled() bool { return s.Provider != "" }

// Validate checks the provider names.
func (s Settings) Validate() error {
	for _, k := range []string{s.Provider, s.Previous} {
		switch k {
		case "", KindTransit, KindAWS, KindAzure:
		default:
			return fmt.Errorf("kms: unknown provider %q (want transit, awskms or azurekv)", k)
		}
	}
	if s.Previous != "" && s.Previous == s.Provider {
		return errors.New("kms: PATCHWRIGHT_KMS_PREVIOUS must differ from PATCHWRIGHT_KMS (a key change inside one provider needs no previous setting)")
	}
	return nil
}

// probeTimeout bounds the start-up check.
const probeTimeout = 30 * time.Second

// Open builds the Remote for one provider kind and checks that it works.
func Open(ctx context.Context, kind string, s Settings) (vault.Remote, error) {
	var (
		r   vault.Remote
		err error
	)
	switch kind {
	case KindTransit:
		r, err = NewTransit(s.Transit)
	case KindAWS:
		r, err = NewAWS(ctx, s.AWS)
	case KindAzure:
		r, err = NewAzure(s.Azure)
	default:
		return nil, fmt.Errorf("kms: unknown provider %q", kind)
	}
	if err != nil {
		return nil, err
	}
	if err := Probe(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

// Probe wraps and unwraps a random key. Besides proving the settings and
// permissions, it teaches the Remote which key version is current, which
// IsCurrent (and so rewrap-secrets) relies on.
func Probe(ctx context.Context, r vault.Remote) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	dk := make([]byte, 32)
	if _, err := rand.Read(dk); err != nil {
		return err
	}
	ref, ct, err := r.Wrap(ctx, dk)
	if err != nil {
		return fmt.Errorf("kms %s: test wrap failed: %w", r.Kind(), err)
	}
	got, err := r.Unwrap(ctx, ref, ct)
	if err != nil {
		return fmt.Errorf("kms %s: test unwrap failed (the identity needs both wrap/encrypt and unwrap/decrypt permission): %w", r.Kind(), err)
	}
	if subtle.ConstantTimeCompare(got, dk) != 1 {
		return fmt.Errorf("kms %s: test unwrap returned different bytes", r.Kind())
	}
	return nil
}
