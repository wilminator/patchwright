package all

import (
	"slices"
	"testing"

	"github.com/wilminator/patchwright/internal/snapshot"
)

func TestAllKindsRegistered(t *testing.T) {
	want := []string{snapshot.KindAWS, snapshot.KindAzure, snapshot.KindNutanix, snapshot.KindOS, snapshot.KindVMware}
	if got := snapshot.Kinds(); !slices.Equal(got, want) {
		t.Fatalf("kinds %v, want %v", got, want)
	}
}
