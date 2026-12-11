package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
)

// fakeRemote "encrypts" by XOR with a per-version byte so tests can tell
// versions apart.
type fakeRemote struct {
	kind    string
	version byte
}

func (f *fakeRemote) Kind() string       { return f.kind }
func (f *fakeRemote) CurrentRef() string { return fmt.Sprintf("%s:key/v%d", f.kind, f.version) }
func (f *fakeRemote) Wrap(_ context.Context, dk []byte) (string, []byte, error) {
	out := make([]byte, len(dk))
	for i := range dk {
		out[i] = dk[i] ^ f.version
	}
	return f.CurrentRef(), out, nil
}
func (f *fakeRemote) Unwrap(_ context.Context, ref string, ct []byte) ([]byte, error) {
	var v byte
	if _, err := fmt.Sscanf(ref, f.kind+":key/v%d", &v); err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	for i := range ct {
		out[i] = ct[i] ^ v
	}
	return out, nil
}
func (f *fakeRemote) IsCurrent(ref string, _ []byte) bool { return ref == f.CurrentRef() }

func TestRemoteRingMigration(t *testing.T) {
	ctx := context.Background()
	local := key(7)
	localRing, _ := NewKeyRing(local)
	ct, wk, err := New(localRing).Seal(ctx, []byte("ssh-key"))
	if err != nil {
		t.Fatal(err)
	}

	// Move to the KMS: local key becomes unwrap-only.
	rem := &fakeRemote{kind: "fake", version: 1}
	ring, err := NewRemoteKeyRing(rem, local, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := New(ring).Open(ctx, ct, wk); err != nil || string(pt) != "ssh-key" {
		t.Fatalf("open local blob via remote ring: %q %v", pt, err)
	}
	if !ring.NeedsRewrap(wk) {
		t.Fatal("local blob must need rewrap once a KMS is current")
	}
	wk2, changed, err := ring.Rewrap(ctx, wk)
	if err != nil || !changed || wk2[0] != formatV3 {
		t.Fatalf("rewrap: %v %v %x", changed, err, wk2[:1])
	}
	if ring.NeedsRewrap(wk2) {
		t.Fatal("fresh v3 blob should be current")
	}

	// Rotation inside the KMS: new version, old blob is stale but opens.
	rem.version = 2
	if !ring.NeedsRewrap(wk2) {
		t.Fatal("old key version must need rewrap")
	}
	if pt, err := New(ring).Open(ctx, ct, wk2); err != nil || string(pt) != "ssh-key" {
		t.Fatalf("open old version: %q %v", pt, err)
	}

	// A ring without the KMS cannot open it, and says why.
	if _, err := New(localRing).Open(ctx, ct, wk2); !errors.Is(err, ErrNoRemote) {
		t.Fatalf("want ErrNoRemote, got %v", err)
	}

	// Leaving the KMS: local current key + KMS as previous remote.
	back, _ := NewKeyRing(key(8))
	back.AddPreviousRemote(&fakeRemote{kind: "fake", version: 2})
	wk3, changed, err := back.Rewrap(ctx, wk2)
	if err != nil || !changed || wk3[0] != formatV2 {
		t.Fatalf("rewrap back to local: %v %v", changed, err)
	}
	if pt, err := New(back).Open(ctx, ct, wk3); err != nil || string(pt) != "ssh-key" {
		t.Fatalf("open after moving back: %q %v", pt, err)
	}

	// Corrupt v3 headers are rejected, not panicking.
	for _, bad := range [][]byte{{3}, {3, 0, 0, 1}, {3, 0, 9, 'f'}, append([]byte{3, 0, 4}, "fake"...)} {
		if _, err := New(ring).Open(ctx, ct, bad); err == nil {
			t.Fatalf("corrupt %x accepted", bad)
		}
	}
	_ = bytes.Equal
}
