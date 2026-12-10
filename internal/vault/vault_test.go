package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, MasterKeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func testSealer(t *testing.T) Sealer {
	t.Helper()
	kw, err := NewLocalKeyWrapper(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return New(kw)
}

func TestSealOpenRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := testSealer(t)
	for _, pt := range [][]byte{{}, []byte("x"), bytes.Repeat([]byte("secret"), 1000)} {
		ct, wk, err := s.Seal(ctx, pt)
		if err != nil {
			t.Fatal(err)
		}
		if ct[0] != formatV1 || wk[0] != formatV1 {
			t.Fatalf("missing version byte")
		}
		got, err := s.Open(ctx, ct, wk)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("round trip mismatch")
		}
	}
}

func TestSealUsesFreshKeyAndNonce(t *testing.T) {
	ctx := context.Background()
	s := testSealer(t)
	ct1, wk1, _ := s.Seal(ctx, []byte("same"))
	ct2, wk2, _ := s.Seal(ctx, []byte("same"))
	if bytes.Equal(ct1, ct2) || bytes.Equal(wk1, wk2) {
		t.Fatal("two seals of the same plaintext must differ")
	}
}

func TestTamperDetection(t *testing.T) {
	ctx := context.Background()
	s := testSealer(t)
	ct, wk, err := s.Seal(ctx, []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 0x01
		return c
	}
	// Flip every byte of each blob in turn; every variant must fail.
	for i := range ct {
		if _, err := s.Open(ctx, flip(ct, i), wk); err == nil {
			t.Fatalf("tampered ciphertext byte %d accepted", i)
		}
	}
	for i := range wk {
		if _, err := s.Open(ctx, ct, flip(wk, i)); err == nil {
			t.Fatalf("tampered wrapped key byte %d accepted", i)
		}
	}
	if _, err := s.Open(ctx, ct[:len(ct)-1], wk); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("truncated ciphertext: got %v", err)
	}
	if _, err := s.Open(ctx, nil, wk); err == nil {
		t.Fatal("empty ciphertext accepted")
	}
	// Swapping in another secret's wrapped key must fail too.
	_, wk2, _ := s.Seal(ctx, []byte("other"))
	if _, err := s.Open(ctx, ct, wk2); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("mismatched wrapped key: got %v", err)
	}
}

func TestWrongMasterKey(t *testing.T) {
	ctx := context.Background()
	ct, wk, _ := testSealer(t).Seal(ctx, []byte("x"))
	if _, err := testSealer(t).Open(ctx, ct, wk); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt, got %v", err)
	}
}

func TestSecretHelpers(t *testing.T) {
	ctx := context.Background()
	s := testSealer(t)
	in := model.Secret{Password: "p", PrivateKey: "-----BEGIN-----", Passphrase: "pp"}
	ct, wk, err := SealSecret(ctx, s, in)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, []byte("BEGIN")) {
		t.Fatal("plaintext visible in ciphertext")
	}
	out, err := OpenSecret(ctx, s, ct, wk)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("got %+v", out)
	}
}

func TestLoadMasterKey(t *testing.T) {
	key := testKey(t)
	b64 := base64.StdEncoding.EncodeToString(key)

	t.Run("env", func(t *testing.T) {
		t.Setenv(EnvMasterKey, b64)
		t.Setenv(EnvMasterKeyFile, "")
		got, err := LoadMasterKey()
		if err != nil || !bytes.Equal(got, key) {
			t.Fatalf("got %v %v", got, err)
		}
	})
	t.Run("file base64", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "k")
		os.WriteFile(p, []byte(b64+"\n"), 0o600)
		t.Setenv(EnvMasterKey, "")
		t.Setenv(EnvMasterKeyFile, p)
		got, err := LoadMasterKey()
		if err != nil || !bytes.Equal(got, key) {
			t.Fatalf("got %v %v", got, err)
		}
	})
	t.Run("file raw", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "k")
		os.WriteFile(p, key, 0o600)
		t.Setenv(EnvMasterKey, "")
		t.Setenv(EnvMasterKeyFile, p)
		got, err := LoadMasterKey()
		if err != nil || !bytes.Equal(got, key) {
			t.Fatalf("got %v %v", got, err)
		}
	})
	t.Run("absent", func(t *testing.T) {
		t.Setenv(EnvMasterKey, "")
		t.Setenv(EnvMasterKeyFile, "")
		if _, err := LoadMasterKey(); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("wrong length", func(t *testing.T) {
		t.Setenv(EnvMasterKey, base64.StdEncoding.EncodeToString(key[:16]))
		if _, err := LoadMasterKey(); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("bad base64", func(t *testing.T) {
		t.Setenv(EnvMasterKey, "!!!not base64!!!")
		if _, err := LoadMasterKey(); err == nil {
			t.Fatal("want error")
		}
	})
	if _, err := NewLocalKeyWrapper(key[:31]); err == nil {
		t.Fatal("short key accepted")
	}
}
