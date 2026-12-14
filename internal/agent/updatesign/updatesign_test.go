package updatesign

import (
	"bytes"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/wilminator/patchwright/internal/version"
)

const (
	testIssuer = "https://token.actions.githubusercontent.com"
	goodSAN    = "https://github.com/wilminator/patchwright/.github/workflows/image.yml@refs/heads/main"
)

func TestVerifyEntity(t *testing.T) {
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	art := []byte("agent binary bytes")
	sign := func(san, issuer string, data []byte) *ca.TestEntity {
		e, err := vs.Sign(san, issuer, data)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	cases := []struct {
		name     string
		san, iss string
		signed   []byte
		given    []byte
		ok       bool
	}{
		{"main workflow", goodSAN, testIssuer, art, art, true},
		{"release tag", "https://github.com/wilminator/patchwright/.github/workflows/image.yml@refs/tags/v1.2.3", testIssuer, art, art, true},
		{"other branch", "https://github.com/wilminator/patchwright/.github/workflows/image.yml@refs/heads/evil", testIssuer, art, art, false},
		{"pull request ref", "https://github.com/wilminator/patchwright/.github/workflows/image.yml@refs/pull/9/merge", testIssuer, art, art, false},
		{"other workflow", "https://github.com/wilminator/patchwright/.github/workflows/ci.yml@refs/heads/main", testIssuer, art, art, false},
		{"other repo", "https://github.com/evil/patchwright/.github/workflows/image.yml@refs/heads/main", testIssuer, art, art, false},
		{"prefix trick", goodSAN + "x/../../y", testIssuer, art, art, false},
		{"other issuer", goodSAN, "https://accounts.example.com", art, art, false},
		{"different bytes", goodSAN, testIssuer, art, []byte("tampered"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := sign(c.san, c.iss, c.signed)
			err := verifyEntity(vs, testIssuer, SANRegex, e, bytes.NewReader(c.given), false)
			if c.ok && err != nil {
				t.Fatalf("want ok, got %v", err)
			}
			if !c.ok && err == nil {
				t.Fatal("want refusal, got ok")
			}
		})
	}
}

func TestUntrustedRootRefused(t *testing.T) {
	vs, _ := ca.NewVirtualSigstore()
	other, _ := ca.NewVirtualSigstore()
	art := []byte("x")
	e, _ := other.Sign(goodSAN, testIssuer, art)
	if err := verifyEntity(vs, testIssuer, SANRegex, e, bytes.NewReader(art), false); err == nil {
		t.Fatal("a signature from another Sigstore deployment must be refused")
	}
}

func TestBadBundleInputs(t *testing.T) {
	if err := Verify(nil, bytes.NewReader(nil)); err == nil {
		t.Fatal("missing bundle accepted")
	}
	if err := Verify([]byte("{not json"), bytes.NewReader(nil)); err == nil {
		t.Fatal("garbage bundle accepted")
	}
	if err := Verify(make([]byte, MaxBundleSize+1), bytes.NewReader(nil)); err == nil {
		t.Fatal("oversized bundle accepted")
	}
}

func TestEmbeddedRootLoads(t *testing.T) {
	// A wrong bundle still reaches the verifier, which proves the embedded
	// root parsed (the error is about the bundle, not the root).
	err := Verify([]byte(`{}`), bytes.NewReader(nil))
	if err == nil || bytes.Contains([]byte(err.Error()), []byte("built-in Sigstore root")) {
		t.Fatalf("embedded root failed to load: %v", err)
	}
}

func TestChannelDecidesWhoIsTrusted(t *testing.T) {
	defer func(c string) { version.Channel = c }(version.Channel)
	branch := "https://github.com/wilminator/patchwright/.github/workflows/branch-agents.yml@refs/heads/feat/x"
	mainBuild := goodSAN
	other := "https://github.com/evil/patchwright/.github/workflows/branch-agents.yml@refs/heads/x"
	cases := []struct {
		channel, san string
		ok           bool
	}{
		{version.ChannelProduction, mainBuild, true},
		{version.ChannelProduction, branch, false}, // production agents ignore branch builds
		{"dev", mainBuild, true},                   // a dev agent may move to a production build
		{"dev", branch, true},
		{"dev", other, false},
	}
	vs, _ := ca.NewVirtualSigstore()
	art := []byte("agent")
	for _, c := range cases {
		version.Channel = c.channel
		e, _ := vs.Sign(c.san, testIssuer, art)
		err := verifyEntity(vs, testIssuer, identityRegex(), e, bytes.NewReader(art), false)
		if (err == nil) != c.ok {
			t.Errorf("%s agent, signer %s: err=%v want ok=%v", c.channel, c.san, err, c.ok)
		}
	}
}
