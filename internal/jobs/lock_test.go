package jobs

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
)

type memLocks struct{ set, cleared []osdriver.LockItem }

func (m *memLocks) Applied(_ context.Context, _ int64, set, cleared []osdriver.LockItem) error {
	m.set, m.cleared = append(m.set, set...), append(m.cleared, cleared...)
	return nil
}

func TestLockJobRecordsOnlyWhatWorked(t *testing.T) {
	good := osdriver.LockItem{Kind: osdriver.LockHold, Name: "nginx"}
	bad := osdriver.LockItem{Kind: osdriver.LockDeny, Name: "curl", Version: "8.*"}
	old := osdriver.LockItem{Kind: osdriver.LockHold, Name: "bash"}
	testDriver.lockFail = []osdriver.LockFail{{Item: bad, Error: "unsupported"}}
	defer func() { testDriver.lockFail, testDriver.lockSet, testDriver.lockCleared = nil, nil, nil }()
	h := newHarness(t, nil)
	rec := &memLocks{}
	h.r.SetNativeLocks(rec)
	j := h.run(t, context.Background(), model.JobLock, LockParams{Set: []osdriver.LockItem{good, bad}, Clear: []osdriver.LockItem{old}})
	if j.Status != model.JobFailed {
		t.Fatalf("a lock that could not be set must fail the job, got %s", j.Status)
	}
	if len(rec.set) != 1 || rec.set[0] != good || len(rec.cleared) != 1 || rec.cleared[0] != old {
		t.Fatalf("recorded set %v cleared %v", rec.set, rec.cleared)
	}
	var res LockJobResult
	if err := json.Unmarshal(j.Result, &res); err != nil || res.Set != 1 || res.Cleared != 1 || len(res.Failed) != 1 {
		t.Fatalf("%s", j.Result)
	}
	if bad2 := h.run(t, context.Background(), model.JobLock, LockParams{}); bad2.Status != model.JobFailed {
		t.Error("an empty lock job must fail")
	}
}
