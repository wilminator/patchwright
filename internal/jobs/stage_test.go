package jobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

type memCache struct {
	files  map[string][]byte
	refs   []int
	staged [][]int
	fail   []string
}

func (c *memCache) Has(_ context.Context, sha string) (bool, error) {
	_, ok := c.files[sha]
	return ok, nil
}
func (c *memCache) Store(_ context.Context, f CacheFile, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != f.SHA256 {
		return errors.New("checksum mismatch")
	}
	c.files[f.SHA256] = b
	return nil
}
func (c *memCache) Open(_ context.Context, sha string) (io.ReadCloser, error) {
	b, ok := c.files[sha]
	if !ok {
		return nil, errors.New("not cached")
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}
func (c *memCache) Ref(_ context.Context, _ int64, rev int, _ []CacheFile) error {
	c.refs = append(c.refs, rev)
	return nil
}
func (c *memCache) Staged(_ context.Context, _, _ int64, rev, total, done int, f []string) error {
	c.staged = append(c.staged, []int{rev, total, done})
	c.fail = f
	return nil
}

func TestStageCapturesIntoCache(t *testing.T) {
	content := bytes.Repeat([]byte("package bytes "), 100)
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	testDriver.stageFiles = []osdriver.StagedFile{{Name: "a_1_amd64.deb", Size: int64(len(content)), SHA256: sha, Package: "a", Version: "1", Arch: "amd64"}}
	defer func() { testDriver.stageFiles = nil }()

	h := newHarness(t, nil)
	h.fakeT.On("mkdir -p", fakeOK()).On("dd if=", fakeOut(base64.StdEncoding.EncodeToString(content)))
	cache := &memCache{files: map[string][]byte{}}
	h.r.SetPatchCache(cache)
	params := StageParams{Items: []osdriver.StageItem{{Name: "a", Version: "1"}}, BaselineID: 4, Rev: 3, Capture: true}
	j := h.run(t, context.Background(), model.JobStage, params)
	if j.Status != model.JobSucceeded {
		t.Fatalf("%s: %s", j.Status, j.Error)
	}
	if !bytes.Equal(cache.files[sha], content) {
		t.Fatalf("file not cached: %d files", len(cache.files))
	}
	if len(cache.refs) != 1 || cache.refs[0] != 3 || len(cache.staged) != 1 || cache.staged[0][1] != 1 || cache.staged[0][2] != 1 {
		t.Fatalf("refs %v staged %v", cache.refs, cache.staged)
	}
	var res StageJobResult
	if err := json.Unmarshal(j.Result, &res); err != nil || res.Captured != 1 || res.Staged != 1 {
		t.Fatalf("%s", j.Result)
	}
	// A second run finds the file cached and copies nothing.
	j = h.run(t, context.Background(), model.JobStage, params)
	_ = json.Unmarshal(j.Result, &res)
	if res.Captured != 0 || res.Skipped != 1 {
		t.Fatalf("second run: %+v", res)
	}
}

func TestStageReportsFailures(t *testing.T) {
	testDriver.stageFail = []osdriver.StageFail{{Item: osdriver.StageItem{Name: "bad", Version: "9"}, Error: "not found"}}
	defer func() { testDriver.stageFail = nil }()
	h := newHarness(t, nil)
	cache := &memCache{files: map[string][]byte{}}
	h.r.SetPatchCache(cache)
	j := h.run(t, context.Background(), model.JobStage, StageParams{Items: []osdriver.StageItem{{Name: "bad", Version: "9"}, {Name: "ok", Version: "1"}}, BaselineID: 1, Rev: 1})
	if j.Status != model.JobFailed {
		t.Fatalf("a package that could not be staged must fail the job, got %s", j.Status)
	}
	if len(cache.staged) != 1 || cache.staged[0][2] != 1 || len(cache.fail) != 1 {
		t.Fatalf("staged %v failures %v", cache.staged, cache.fail)
	}
}

func TestInstallFromCache(t *testing.T) {
	content := []byte("deb bytes")
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	h := newHarness(t, nil)
	h.fakeT.On("mkdir -p", fakeOK()).On("sha256sum", fakeOK())
	h.r.SetPatchCache(&memCache{files: map[string][]byte{sha: content}})
	before := len(testDriver.installed)
	j := h.run(t, context.Background(), model.JobInstall, model.InstallParams{Files: []model.InstallFile{{SHA256: sha, Name: "a_1_amd64.deb", Package: "a", Version: "1", Arch: "amd64"}}})
	if j.Status != model.JobSucceeded {
		t.Fatalf("%s: %s", j.Status, j.Error)
	}
	if len(testDriver.installed) != before {
		t.Fatal("the repository install ran although only cache files were named")
	}
	if len(testDriver.filesPassed) == 0 || testDriver.filesPassed[len(testDriver.filesPassed)-1] != "a_1_amd64.deb" {
		t.Fatalf("files passed to the driver: %v", testDriver.filesPassed)
	}
	var found bool
	for p, b := range h.fakeT.Files {
		if bytes.Equal(b, content) && len(p) > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("the cached file was not uploaded: %v", h.fakeT.Files)
	}
	var res InstallJobResult
	if err := json.Unmarshal(j.Result, &res); err != nil || len(res.Install.Installed) != 1 || res.Install.Installed[0].Name != "a" {
		t.Fatalf("%s", j.Result)
	}
}

func fakeOK() fake.Response          { return fake.Response{} }
func fakeOut(s string) fake.Response { return fake.Response{Stdout: s} }
