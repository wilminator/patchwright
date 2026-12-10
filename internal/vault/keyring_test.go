package vault

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, MasterKeySize) }

func TestKeyRingRotation(t *testing.T) {
	ctx := context.Background()
	oldKey, newKey := key(1), key(2)

	// Data sealed before key ids existed (v1, LocalKeyWrapper).
	lw, _ := NewLocalKeyWrapper(oldKey)
	ct1, wk1, err := New(lw).Seal(ctx, []byte("legacy"))
	if err != nil {
		t.Fatal(err)
	}
	// Data sealed by a ring that only had the old key (v2, old id).
	oldRing, _ := NewKeyRing(oldKey)
	ct2, wk2, _ := New(oldRing).Seal(ctx, []byte("v2-old"))

	ring, err := NewKeyRing(newKey, oldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := New(ring)
	for _, c := range []struct {
		ct, wk []byte
		want   string
	}{{ct1, wk1, "legacy"}, {ct2, wk2, "v2-old"}} {
		pt, err := s.Open(ctx, c.ct, c.wk)
		if err != nil || string(pt) != c.want {
			t.Fatalf("open %q: %q %v", c.want, pt, err)
		}
		if !ring.NeedsRewrap(c.wk) {
			t.Fatal("old wrapped key should need rewrap")
		}
		nwk, changed, err := ring.Rewrap(ctx, c.wk)
		if err != nil || !changed {
			t.Fatalf("rewrap: %v %v", changed, err)
		}
		if _, changed, _ := ring.Rewrap(ctx, nwk); changed {
			t.Fatal("rewrap is not idempotent")
		}
		// After rewrap only the new key is needed.
		only, _ := NewKeyRing(newKey)
		if pt, err := New(only).Open(ctx, c.ct, nwk); err != nil || string(pt) != c.want {
			t.Fatalf("open after rewrap: %v", err)
		}
	}

	// Without the previous key, v2 data names an unknown key.
	only, _ := NewKeyRing(newKey)
	if _, err := New(only).Open(ctx, ct2, wk2); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("want ErrUnknownKey, got %v", err)
	}
	// Tampering with the key id is detected.
	ct3, wk3, _ := s.Seal(ctx, []byte("x"))
	wk3[1] ^= 1
	if _, err := s.Open(ctx, ct3, wk3); err == nil {
		t.Fatal("tampered key id accepted")
	}
}

func TestParseMasterKey(t *testing.T) {
	g, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseMasterKey([]byte(g+"\n"), "test")
	if err != nil || len(k) != MasterKeySize {
		t.Fatalf("%v %d", err, len(k))
	}
	if _, err := ParseMasterKey(key(7), "raw"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMasterKey([]byte("short"), "bad"); err == nil {
		t.Fatal("want error")
	}
}
