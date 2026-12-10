// Package nutanix snapshots AHV VMs through the Prism Central v4 REST API
// using recovery points (the v4 replacement for v3 "vm snapshots").
//
// Endpoints used (all under https://<prism-central>:9440/api):
//
//	GET    /vmm/v4.0/ahv/config/vms                       list VMs (paged, for Locate)
//	GET    /vmm/v4.0/ahv/config/vms/{vmExtId}             read a VM (+ ETag)
//	POST   /vmm/v4.0/ahv/config/vms/{vmExtId}/$actions/revert    revert to a VM recovery point
//	POST   /vmm/v4.0/ahv/config/vms/{vmExtId}/$actions/power-on  power on after revert
//	POST   /dataprotection/v4.0/config/recovery-points   create a recovery point
//	GET    /dataprotection/v4.0/config/recovery-points/{extId}   read it (+ ETag)
//	DELETE /dataprotection/v4.0/config/recovery-points/{extId}   delete it
//	GET    /prism/v4.0/config/tasks/{taskExtId}          poll an async task
//
// v4 conventions this code follows: every mutating call sends a unique
// NTNX-Request-Id header (idempotency key) and, for an existing entity,
// If-Match with the ETag from a fresh GET (optimistic concurrency). Mutating
// calls return a task reference that we poll until SUCCEEDED or FAILED.
//
// Settings JSON:
//
//	{"endpoint": "pc.example.com" | "https://pc:9440",
//	 "insecure": false,   // skip TLS verification (lab only)
//	 "quiesce": false}    // APPLICATION_CONSISTENT recovery point (needs NGT)
//
// Secret JSON: {"username": "...", "password": "..."} (HTTP basic auth;
// use a Prism Central local or directory account with the "VM Admin" or a
// custom role allowing recovery-point create/revert/delete).
package nutanix

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/snapshot"
)

func init() { snapshot.Register(snapshot.KindNutanix, New) }

// Settings is the provider's settings JSON.
type Settings struct {
	Endpoint string `json:"endpoint"`
	Insecure bool   `json:"insecure,omitempty"`
	Quiesce  bool   `json:"quiesce,omitempty"`
}

// Secret is the provider's secret JSON.
type Secret struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Provider implements snapshot.Provider for Nutanix AHV.
type Provider struct {
	base         string // https://pc:9440/api
	user, pass   string
	hc           *http.Client
	settings     Settings
	pollInterval time.Duration
}

// New validates the config and returns a Provider.
func New(cfg snapshot.ProviderConfig, secret []byte) (snapshot.Provider, error) {
	var s Settings
	if err := snapshot.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var sec Secret
	if err := snapshot.DecodeSecret(secret, &sec); err != nil {
		return nil, err
	}
	if s.Endpoint == "" {
		return nil, errors.New("nutanix: settings.endpoint is required")
	}
	if sec.Username == "" || sec.Password == "" {
		return nil, errors.New("nutanix: secret needs username and password")
	}
	ep := s.Endpoint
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
	if s.Insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // admin opted in, lab only
	}
	return &Provider{
		base: strings.TrimRight(u.String(), "/") + "/api",
		user: sec.Username, pass: sec.Password,
		hc:           &http.Client{Transport: tr, Timeout: 60 * time.Second},
		settings:     s,
		pollInterval: 3 * time.Second,
	}, nil
}

func (p *Provider) Kind() string { return snapshot.KindNutanix }

// apiError is a non-2xx response.
type apiError struct {
	Status int
	Body   string
}

func (e *apiError) Error() string {
	b := e.Body
	if len(b) > 300 {
		b = b[:300] + "..."
	}
	return fmt.Sprintf("nutanix: HTTP %d: %s", e.Status, b)
}

func isStatus(err error, code int) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == code
}

func requestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40 // UUID v4
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// call does one request. in is JSON-encoded when non-nil; out, when
// non-nil, receives the JSON body. It returns the response ETag.
func (p *Provider) call(ctx context.Context, method, path, ifMatch string, in, out any) (string, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return "", err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, body)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(p.user, p.pass)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("NTNX-Request-Id", requestID())
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	resp, err := p.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("nutanix: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode/100 != 2 {
		return "", &apiError{Status: resp.StatusCode, Body: string(data)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return "", fmt.Errorf("nutanix: decode %s: %w", path, err)
		}
	}
	return resp.Header.Get("ETag"), nil
}

// ---- wire types (only the fields we use) ----

type ipValue struct {
	Value string `json:"value"`
}

type nicNetInfo struct {
	IPv4Config *struct {
		IPAddress *ipValue `json:"ipAddress"`
	} `json:"ipv4Config"`
	IPv4Info *struct {
		LearnedIPAddresses []ipValue `json:"learnedIpAddresses"`
	} `json:"ipv4Info"`
}

type vm struct {
	ExtID      string `json:"extId"`
	Name       string `json:"name"`
	PowerState string `json:"powerState"` // ON | OFF | ...
	Nics       []struct {
		NetworkInfo    *nicNetInfo `json:"networkInfo"`    // v4.0
		NicNetworkInfo *nicNetInfo `json:"nicNetworkInfo"` // v4.1+
	} `json:"nics"`
}

func (v vm) ips() []string {
	var out []string
	for _, n := range v.Nics {
		for _, ni := range []*nicNetInfo{n.NetworkInfo, n.NicNetworkInfo} {
			if ni == nil {
				continue
			}
			if ni.IPv4Config != nil && ni.IPv4Config.IPAddress != nil {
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

type taskRef struct {
	Data struct {
		ExtID string `json:"extId"`
	} `json:"data"`
}

type task struct {
	Data struct {
		Status           string `json:"status"` // QUEUED RUNNING SUCCEEDED FAILED CANCELED
		EntitiesAffected []struct {
			ExtID string `json:"extId"`
			Rel   string `json:"rel"`
		} `json:"entitiesAffected"`
		ErrorMessages []struct {
			Message string `json:"message"`
		} `json:"errorMessages"`
	} `json:"data"`
}

type recoveryPoint struct {
	Data struct {
		ExtID            string `json:"extId"`
		VMRecoveryPoints []struct {
			ExtID   string `json:"extId"`
			VMExtID string `json:"vmExtId"`
		} `json:"vmRecoveryPoints"`
	} `json:"data"`
}

// ---- operations ----

// Test lists one VM: proves endpoint, TLS and credentials.
func (p *Provider) Test(ctx context.Context) error {
	_, err := p.call(ctx, http.MethodGet, "/vmm/v4.0/ahv/config/vms?$limit=1", "", nil, nil)
	return err
}

func (p *Provider) getVM(ctx context.Context, id string) (vm, string, error) {
	var out struct {
		Data vm `json:"data"`
	}
	etag, err := p.call(ctx, http.MethodGet, "/vmm/v4.0/ahv/config/vms/"+url.PathEscape(id), "", nil, &out)
	return out.Data, etag, err
}

// listVMs pages through all VMs. Prism's $filter cannot match NIC IPs, so
// address matching has to happen client-side anyway.
func (p *Provider) listVMs(ctx context.Context) ([]vm, error) {
	const limit = 100
	var all []vm
	for page := 0; ; page++ {
		var out struct {
			Data []vm `json:"data"`
		}
		if _, err := p.call(ctx, http.MethodGet, fmt.Sprintf("/vmm/v4.0/ahv/config/vms?$page=%d&$limit=%d", page, limit), "", nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Data...)
		if len(out.Data) < limit {
			return all, nil
		}
	}
}

// Locate: explicit extId, else VM name, else NIC IP, else VM name equal
// to the server's hostname (short or full).
func (p *Provider) Locate(ctx context.Context, t snapshot.Target) (snapshot.VMRef, error) {
	if t.VMID != "" {
		v, _, err := p.getVM(ctx, t.VMID)
		if isStatus(err, http.StatusNotFound) {
			return snapshot.VMRef{}, fmt.Errorf("nutanix: %w: extId %s", snapshot.ErrVMNotFound, t.VMID)
		}
		if err != nil {
			return snapshot.VMRef{}, err
		}
		return ref(v), nil
	}
	vms, err := p.listVMs(ctx)
	if err != nil {
		return snapshot.VMRef{}, err
	}
	var match []vm
	pick := func(keep func(vm) bool) {
		if len(match) > 0 {
			return
		}
		for _, v := range vms {
			if keep(v) {
				match = append(match, v)
			}
		}
	}
	if t.VMName != "" {
		pick(func(v vm) bool { return v.Name == t.VMName })
	} else {
		if ip := net.ParseIP(t.Address); ip != nil {
			pick(func(v vm) bool {
				for _, a := range v.ips() {
					if x := net.ParseIP(a); x != nil && x.Equal(ip) {
						return true
					}
				}
				return false
			})
		}
		pick(func(v vm) bool { return sameHost(v.Name, t.Hostname) || sameHost(v.Name, t.Address) })
	}
	switch len(match) {
	case 0:
		return snapshot.VMRef{}, fmt.Errorf("nutanix: %w for server %q (%s)", snapshot.ErrVMNotFound, t.Hostname, t.Address)
	case 1:
		return ref(match[0]), nil
	}
	ids := make([]string, len(match))
	for i, m := range match {
		ids[i] = m.Name + " (" + m.ExtID + ")"
	}
	return snapshot.VMRef{}, fmt.Errorf("nutanix: %w: %s", snapshot.ErrAmbiguous, strings.Join(ids, ", "))
}

func sameHost(vmName, host string) bool {
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	a, b := strings.ToLower(vmName), strings.ToLower(host)
	if a == b {
		return true
	}
	short := func(s string) string { return strings.SplitN(s, ".", 2)[0] }
	return short(a) == short(b) && (a == short(a) || b == short(b))
}

func ref(v vm) snapshot.VMRef {
	return snapshot.VMRef{Kind: snapshot.KindNutanix, ID: v.ExtID, Name: v.Name}
}

// wait polls a task until it finishes and returns it.
func (p *Provider) wait(ctx context.Context, taskID string) (task, error) {
	var t task
	err := snapshot.Poll(ctx, p.pollInterval, func(ctx context.Context) (bool, error) {
		t = task{}
		if _, err := p.call(ctx, http.MethodGet, "/prism/v4.0/config/tasks/"+url.PathEscape(taskID), "", nil, &t); err != nil {
			return false, err
		}
		switch t.Data.Status {
		case "SUCCEEDED":
			return true, nil
		case "FAILED", "CANCELED":
			msgs := make([]string, 0, len(t.Data.ErrorMessages))
			for _, m := range t.Data.ErrorMessages {
				msgs = append(msgs, m.Message)
			}
			return false, fmt.Errorf("nutanix: task %s %s: %s", taskID, strings.ToLower(t.Data.Status), strings.Join(msgs, "; "))
		}
		return false, nil
	})
	return t, err
}

// Snapshot creates a recovery point for the VM and waits for the task.
// The VM recovery point id inside it is stored too because revert
// addresses the per-VM recovery point, not the parent.
func (p *Provider) Snapshot(ctx context.Context, v snapshot.VMRef, name string, opts snapshot.Options) (snapshot.SnapshotRef, error) {
	out := snapshot.SnapshotRef{Kind: snapshot.KindNutanix, VM: v, Name: name, Extra: map[string]string{}}
	cur, _, err := p.getVM(ctx, v.ID)
	if err != nil {
		return out, err
	}
	out.Extra["power_state"] = cur.PowerState
	typ := "CRASH_CONSISTENT"
	if opts.Quiesce || p.settings.Quiesce {
		typ = "APPLICATION_CONSISTENT"
	}
	body := map[string]any{
		"name":              name,
		"recoveryPointType": typ,
		"vmRecoveryPoints":  []map[string]string{{"vmExtId": v.ID}},
	}
	var tr taskRef
	if _, err := p.call(ctx, http.MethodPost, "/dataprotection/v4.0/config/recovery-points", "", body, &tr); err != nil {
		return out, err
	}
	t, err := p.wait(ctx, tr.Data.ExtID)
	if err != nil {
		return out, err
	}
	for _, e := range t.Data.EntitiesAffected {
		if strings.Contains(e.Rel, "recovery-point") && !strings.Contains(e.Rel, "vm-recovery-point") {
			out.ID = e.ExtID
		}
	}
	if out.ID == "" {
		return out, errors.New("nutanix: task finished without a recovery point id")
	}
	var rp recoveryPoint
	if _, err := p.call(ctx, http.MethodGet, "/dataprotection/v4.0/config/recovery-points/"+url.PathEscape(out.ID), "", nil, &rp); err != nil {
		return out, err
	}
	for _, vrp := range rp.Data.VMRecoveryPoints {
		if vrp.VMExtID == v.ID {
			out.Extra["vm_recovery_point_id"] = vrp.ExtID
		}
	}
	if out.Extra["vm_recovery_point_id"] == "" {
		return out, errors.New("nutanix: recovery point has no entry for the vm")
	}
	out.CreatedAt = time.Now().UTC()
	return out, nil
}

// Revert reverts the VM in place to its VM recovery point, then powers it
// on if it was on when the recovery point was taken.
func (p *Provider) Revert(ctx context.Context, s snapshot.SnapshotRef) error {
	vmPath := "/vmm/v4.0/ahv/config/vms/" + url.PathEscape(s.VM.ID)
	_, etag, err := p.getVM(ctx, s.VM.ID)
	if err != nil {
		return err
	}
	var tr taskRef
	if _, err := p.call(ctx, http.MethodPost, vmPath+"/$actions/revert", etag,
		map[string]string{"vmRecoveryPointExtId": s.Extra["vm_recovery_point_id"]}, &tr); err != nil {
		return err
	}
	if _, err := p.wait(ctx, tr.Data.ExtID); err != nil {
		return err
	}
	if s.Extra["power_state"] != "ON" {
		return nil
	}
	cur, etag, err := p.getVM(ctx, s.VM.ID)
	if err != nil || cur.PowerState == "ON" {
		return err
	}
	tr = taskRef{}
	if _, err := p.call(ctx, http.MethodPost, vmPath+"/$actions/power-on", etag, nil, &tr); err != nil {
		return fmt.Errorf("nutanix: power on after revert: %w", err)
	}
	_, err = p.wait(ctx, tr.Data.ExtID)
	return err
}

// Delete deletes the recovery point; already gone (404) is success.
func (p *Provider) Delete(ctx context.Context, s snapshot.SnapshotRef) error {
	path := "/dataprotection/v4.0/config/recovery-points/" + url.PathEscape(s.ID)
	etag, err := p.call(ctx, http.MethodGet, path, "", nil, nil)
	if isStatus(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var tr taskRef
	if _, err := p.call(ctx, http.MethodDelete, path, etag, nil, &tr); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return nil
		}
		return err
	}
	_, err = p.wait(ctx, tr.Data.ExtID)
	return err
}
