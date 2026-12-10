package cloud

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/snapshot"
	snapnutanix "github.com/wilminator/patchwright/internal/snapshot/nutanix"
)

// NutanixSettings is a "nutanix" import source's settings JSON.
//
//	{"include_powered_off": false, "tags": ["ahv"]}
//
// Prism Central's VM list has no reliable guest-OS field, so candidates
// carry no OS hint unless NGT reports one; pick transports in the apply
// options (or let the first scan settle it).
type NutanixSettings struct {
	IncludePoweredOff bool     `json:"include_powered_off,omitempty"`
	Tags              []string `json:"tags,omitempty"`
}

// NutanixSource implements importer.Source with the Prism Central v4 API:
// GET /api/vmm/v4.0/ahv/config/vms, paged with $page / $limit.
type NutanixSource struct {
	ProviderID int64
	Settings   NutanixSettings
	Base       string // https://pc:9440/api
	User, Pass string
	HTTP       *http.Client
}

func buildNutanix(ctx context.Context, cfg importer.SourceConfig, env importer.Env) (importer.Source, error) {
	var s NutanixSettings
	if err := importer.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	pc, secret, err := provider(ctx, cfg, env)
	if err != nil {
		return nil, err
	}
	var ps snapnutanix.Settings
	if err := snapshot.DecodeSettings(pc.Settings, &ps); err != nil {
		return nil, err
	}
	var sec snapnutanix.Secret
	if err := snapshot.DecodeSecret(secret, &sec); err != nil {
		return nil, err
	}
	if ps.Endpoint == "" || sec.Username == "" {
		return nil, errors.New("nutanix: provider needs an endpoint, username and password")
	}
	ep := ps.Endpoint
	if !strings.Contains(ep, "://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return nil, fmt.Errorf("nutanix: endpoint: %w", err)
	}
	if u.Port() == "" && u.Scheme == "https" {
		u.Host = net.JoinHostPort(u.Hostname(), "9440")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if ps.Insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // admin opted in, lab only
	}
	return &NutanixSource{ProviderID: pc.ID, Settings: s, Base: strings.TrimRight(u.String(), "/") + "/api",
		User: sec.Username, Pass: sec.Password, HTTP: &http.Client{Transport: tr, Timeout: 60 * time.Second}}, nil
}

// nxIP / nxNetInfo / nxVM are the few wire fields we read. Both the v4.0
// ("networkInfo") and v4.1+ ("nicNetworkInfo") NIC layouts are accepted.
type nxIP struct {
	Value string `json:"value"`
}

type nxNetInfo struct {
	IPv4Config *struct {
		IPAddress *nxIP `json:"ipAddress"`
	} `json:"ipv4Config"`
	IPv4Info *struct {
		LearnedIPAddresses []nxIP `json:"learnedIpAddresses"`
	} `json:"ipv4Info"`
}

type nxVM struct {
	ExtID       string `json:"extId"`
	Name        string `json:"name"`
	PowerState  string `json:"powerState"`
	Description string `json:"description"`
	GuestTools  *struct {
		GuestOsVersion string `json:"guestOsVersion"`
	} `json:"guestTools"`
	Nics []struct {
		NetworkInfo    *nxNetInfo `json:"networkInfo"`
		NicNetworkInfo *nxNetInfo `json:"nicNetworkInfo"`
	} `json:"nics"`
}

func (v nxVM) ips() []string {
	var out []string
	for _, n := range v.Nics {
		for _, ni := range []*nxNetInfo{n.NetworkInfo, n.NicNetworkInfo} {
			if ni == nil {
				continue
			}
			if ni.IPv4Config != nil && ni.IPv4Config.IPAddress != nil && ni.IPv4Config.IPAddress.Value != "" {
				out = append(out, ni.IPv4Config.IPAddress.Value)
			}
			if ni.IPv4Info != nil {
				for _, a := range ni.IPv4Info.LearnedIPAddresses {
					out = append(out, a.Value)
				}
			}
		}
	}
	return out
}

// Enumerate pages through every VM.
func (n *NutanixSource) Enumerate(ctx context.Context) ([]importer.Candidate, error) {
	const limit = 100
	var out []importer.Candidate
	for page := 0; ; page++ {
		var body struct {
			Data []nxVM `json:"data"`
		}
		if err := n.get(ctx, fmt.Sprintf("/vmm/v4.0/ahv/config/vms?$page=%d&$limit=%d", page, limit), &body); err != nil {
			return nil, err
		}
		for _, vm := range body.Data {
			if !n.Settings.IncludePoweredOff && vm.PowerState != "ON" {
				continue
			}
			out = append(out, n.Map(vm))
		}
		if len(body.Data) < limit {
			break
		}
	}
	return importer.FinishCandidates(importer.KindNutanix, out), nil
}

// Map turns one VM into a candidate.
func (n *NutanixSource) Map(vm nxVM) importer.Candidate {
	c := importer.Candidate{SourceID: vm.ExtID, Name: strings.ToLower(vm.Name), Address: firstIPv4(vm.ips())}
	if vm.GuestTools != nil {
		c.OSName = vm.GuestTools.GuestOsVersion
		c.OSFamily = osFromText(c.OSName)
	}
	c.Target = &importer.SnapshotTarget{ProviderID: n.ProviderID, VMID: vm.ExtID, VMName: vm.Name}
	return finish(c, n.Settings.Tags, "")
}

func (n *NutanixSource) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.Base+path, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(n.User, n.Pass)
	req.Header.Set("Accept", "application/json")
	resp, err := n.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("nutanix: GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		b := string(data)
		if len(b) > 300 {
			b = b[:300] + "..."
		}
		return fmt.Errorf("nutanix: HTTP %d: %s", resp.StatusCode, b)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("nutanix: decode: %w", err)
	}
	return nil
}
