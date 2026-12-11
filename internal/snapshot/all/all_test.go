package all

import (
	"slices"
	"testing"

	"github.com/wilminator/patchwright/internal/snapshot"
)

func TestAllKindsRegistered(t *testing.T) {
	// Contains rather than Equal, so adding a provider kind only means
	// adding it to this list.
	want := []string{snapshot.KindAWS, snapshot.KindAzure, snapshot.KindNutanix, snapshot.KindVMware, snapshot.KindOS, "hyperv", "kvm", "truenas"}
	got := snapshot.Kinds()
	for _, k := range want {
		if !slices.Contains(got, k) {
			t.Errorf("kind %q not registered (have %v)", k, got)
		}
	}
}
