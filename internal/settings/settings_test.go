package settings

import "testing"

func TestValidate(t *testing.T) {
	if err := Defaults().PlanDefaults.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := Defaults().PlanDefaults
	bad.SnapshotMode = "x"
	if bad.Validate() == nil {
		t.Fatal("bad snapshot mode accepted")
	}
	bad = Defaults().PlanDefaults
	bad.MaxParallel = -1
	if bad.Validate() == nil {
		t.Fatal("negative accepted")
	}
}
