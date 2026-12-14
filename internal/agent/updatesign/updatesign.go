// Package updatesign checks that an agent update was built and signed by
// the Patchwright release workflow on GitHub.
//
// The release workflow signs every agent binary "keyless" with Sigstore
// (free, run by the Linux Foundation): GitHub gives the workflow run a
// short-lived identity token, Sigstore's Fulcio CA turns it into a
// certificate that names the workflow ("repo/.github/workflows/image.yml
// at refs/heads/main"), and the signature goes into the public Rekor log.
// There is no private key to store, rotate or leak, and the project runs no
// CA of its own.
//
// An agent trusts an update only if
//   - the bundle's certificate chains to the Sigstore root embedded in this
//     package (trusted_root.json), and its signature is in the Rekor log,
//   - the certificate's issuer is GitHub Actions and its subject matches
//     the pinned workflow identity (Identity), and
//   - the signature covers exactly the bytes being installed.
//
// All of that is checked offline from the bundle; the agent needs no
// network access to Sigstore. A server that is taken over can therefore
// still not hand an agent a binary the real workflow did not build.
package updatesign

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/wilminator/patchwright/internal/version"
)

//go:embed trusted_root.json
var trustedRootJSON []byte

// The pinned signer. A fork that builds its own agents overrides these at
// build time (-X .../updatesign.SANRegex=...); see docs/agent.md.
var (
	// Issuer is the OIDC issuer GitHub Actions uses for workflow identities.
	Issuer = "https://token.actions.githubusercontent.com"
	// SANRegex must match the whole certificate subject: the workflow file
	// and the ref it ran on. A PRODUCTION build trusts only what the release
	// workflow signed on main or a release tag.
	SANRegex = `^https://github\.com/wilminator/patchwright/\.github/workflows/image\.yml@refs/(heads/main|tags/v[0-9][^/]*)$`
	// DevSANRegex is what a non-production build trusts: also the branch
	// build workflow, on any branch. A production build ignores it.
	DevSANRegex = `^https://github\.com/wilminator/patchwright/\.github/workflows/(image|branch-agents)\.yml@refs/(heads|tags)/.+$`
)

// identityRegex is the signer this binary trusts, by its build channel.
func identityRegex() string {
	if version.IsProduction() {
		return SANRegex
	}
	return DevSANRegex
}

// MaxBundleSize bounds a bundle. Real ones are about 6 KB.
const MaxBundleSize = 256 << 10

// BundleSuffix is appended to an agent binary's name for its bundle.
const BundleSuffix = ".sigstore.json"

// Verify checks bundleJSON against the binary read from artifact, using the
// embedded Sigstore root and the pinned workflow identity.
func Verify(bundleJSON []byte, artifact io.Reader) error {
	tm, err := root.NewTrustedRootFromJSON(trustedRootJSON)
	if err != nil {
		return fmt.Errorf("the built-in Sigstore root is unreadable: %w", err)
	}
	return verifyWith(tm, Issuer, identityRegex(), bundleJSON, artifact)
}

// VerifyFile is Verify for a binary on disk.
func VerifyFile(binaryPath string, bundleJSON []byte) error {
	f, err := os.Open(binaryPath)
	if err != nil {
		return err
	}
	defer f.Close()
	return Verify(bundleJSON, f)
}

func verifyWith(tm root.TrustedMaterial, issuer, sanRegex string, bundleJSON []byte, artifact io.Reader) error {
	if len(bundleJSON) == 0 {
		return errors.New("the update carries no signature")
	}
	if len(bundleJSON) > MaxBundleSize {
		return errors.New("the update signature is too large")
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return fmt.Errorf("the update signature is not a valid Sigstore bundle: %w", err)
	}
	return verifyEntity(tm, issuer, sanRegex, &b, artifact, true)
}

func verifyEntity(tm root.TrustedMaterial, issuer, sanRegex string, e verify.SignedEntity, artifact io.Reader, requireSCT bool) error {
	opts := []verify.VerifierOption{verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)}
	if requireSCT { // always true in production; the test CA issues no SCTs
		opts = append(opts, verify.WithSignedCertificateTimestamps(1))
	}
	v, err := verify.NewVerifier(tm, opts...)
	if err != nil {
		return err
	}
	id, err := verify.NewShortCertificateIdentity(issuer, "", "", sanRegex)
	if err != nil {
		return fmt.Errorf("bad pinned identity: %w", err)
	}
	if _, err := v.Verify(e, verify.NewPolicy(verify.WithArtifact(artifact), verify.WithCertificateIdentity(id))); err != nil {
		return fmt.Errorf("the update is not signed by the Patchwright release workflow: %w", err)
	}
	return nil
}
