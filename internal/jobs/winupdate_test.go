package jobs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

type fakePolicy struct {
	src      model.UpdateSource
	detected map[int64]osdriver.WindowsUpdateSource
}

func (p *fakePolicy) EffectiveSource(_ context.Context, srv model.Server) (model.UpdateSource, string, error) {
	return p.src, "set on the server", nil
}

func (p *fakePolicy) RecordDetected(_ context.Context, id int64, d osdriver.WindowsUpdateSource) error {
	p.detected[id] = d
	return nil
}

func osFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../osdriver/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A Windows scan uses the policy's source for the update search and
// records the device's own configuration from the inventory.
func TestWindowsScanUsesUpdateSource(t *testing.T) {
	policy := &fakePolicy{src: model.UpdateSourceMicrosoftUpdate, detected: map[int64]osdriver.WindowsUpdateSource{}}
	h := newHarness(t, func(c *Config) {
		c.WindowsUpdate = policy
		c.Detect = func(context.Context, transport.Transport) (osdriver.OSInfo, error) {
			return osdriver.OSInfo{Family: "windows", ID: "windows", Version: "10.0.20348", Name: "Windows Server 2022"}, nil
		}
	})
	h.fakeT = fake.New(transport.WinRM).
		On("# pw-script: inventory\n", fake.Response{Stdout: osFixture(t, "windows-2022-inventory.out")}).
		On("# pw-script: updates\n", fake.Response{Stdout: osFixture(t, "windows-2022-updates.out")}).
		On("# pw-script: pendingreboot\n", fake.Response{Stdout: osFixture(t, "windows-pendingreboot.out")})

	j := h.run(t, context.Background(), model.JobScan, nil)
	if j.Status != model.JobSucceeded {
		t.Fatalf("status %s err %q\n%s", j.Status, j.Error, j.Output)
	}
	if !contains(j.Output, "Windows update source: microsoft_update (set on the server)") ||
		!contains(j.Output, "device update configuration: wsus:http://wsus01.corp.example:8530") {
		t.Errorf("output %q", j.Output)
	}
	if d := policy.detected[1]; d.WSUSServer != "http://wsus01.corp.example:8530" || !d.UseWSUS {
		t.Errorf("detected %+v", d)
	}
	var source any
	re := regexp.MustCompile(`FromBase64String\('([^']*)'\)`)
	for _, c := range h.fakeT.Commands {
		if strings.HasPrefix(c.Script, "# pw-script: updates\n") {
			raw, _ := base64.StdEncoding.DecodeString(re.FindStringSubmatch(c.Script)[1])
			var p map[string]any
			_ = json.Unmarshal(raw, &p)
			source = p["source"]
		}
	}
	if source != "microsoft_update" {
		t.Errorf("updates.ps1 source = %v", source)
	}
	if sc := h.st.scans[1]; sc.Driver != "windows" || len(sc.Updates) != 4 {
		t.Errorf("scan %+v", sc)
	}
}
