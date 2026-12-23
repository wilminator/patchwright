package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

type itemsResp[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor"`
}

type errResp struct {
	Error struct{ Code, Message string } `json:"error"`
}

func ids(srvs []model.Server) []int64 {
	var out []int64
	for _, s := range srvs {
		out = append(out, s.ID)
	}
	return out
}

func TestListServersRBAC(t *testing.T) {
	f := newFixture()
	cases := []struct {
		name string
		p    *auth.Principal
		code int
		want int
	}{
		{"global viewer sees all", &viewer, 200, 3},
		{"group operator sees own group", &webOp, 200, 1},
		{"multi-group user sees both", &webAdmin, 200, 2},
		{"no roles forbidden", &nobody, 403, 0},
		{"unauthenticated", nil, 401, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var resp itemsResp[model.Server]
			code := f.do(t, c.p, "GET", "/api/v1/servers", nil, &resp)
			if code != c.code || len(resp.Items) != c.want {
				t.Fatalf("code %d items %v", code, ids(resp.Items))
			}
		})
	}
}

func TestGetServerHidesOtherGroups(t *testing.T) {
	f := newFixture()
	if code := f.do(t, &webOp, "GET", "/api/v1/servers/11", nil, nil); code != 200 {
		t.Fatalf("own server: %d", code)
	}
	var e errResp
	if code := f.do(t, &webOp, "GET", "/api/v1/servers/12", nil, &e); code != 404 || e.Error.Code != "not_found" {
		t.Fatalf("other group's server: %d %+v", code, e)
	}
	if code := f.do(t, &viewer, "GET", "/api/v1/servers/999", nil, nil); code != 404 {
		t.Fatalf("missing: %d", code)
	}
	if code := f.do(t, &viewer, "GET", "/api/v1/servers/abc", nil, nil); code != 400 {
		t.Fatalf("bad id: %d", code)
	}
}

func TestScanInstallRebootRBAC(t *testing.T) {
	f := newFixture()
	// Global viewer may not scan.
	if code := f.do(t, &viewer, "POST", "/api/v1/servers/11/scan", nil, nil); code != 403 {
		t.Fatalf("viewer scan: %d", code)
	}
	// Group operator may scan/install/reboot own server.
	var j model.Job
	if code := f.do(t, &webOp, "POST", "/api/v1/servers/11/scan", nil, &j); code != 202 || j.Kind != model.JobScan || j.RequestedBy != "wes" {
		t.Fatalf("scan: %d %+v", code, j)
	}
	if a := f.st.lastAudit(); a.Action != "job.scan" || a.Target != "server:11" || a.Actor != "wes" {
		t.Fatalf("audit %+v", a)
	}
	if code := f.do(t, &webOp, "POST", "/api/v1/servers/11/install", map[string]any{"security_only": true}, &j); code != 202 || string(j.Params) != `{"security_only":true}` {
		t.Fatalf("install: %d %s", code, j.Params)
	}
	if code := f.do(t, &webOp, "POST", "/api/v1/servers/11/install", nil, &j); code != 202 {
		t.Fatalf("install with empty body: %d", code)
	}
	if code := f.do(t, &webOp, "POST", "/api/v1/servers/11/install", `{"securty_only":true}`, nil); code != 400 {
		t.Fatalf("unknown field must be rejected: %d", code)
	}
	if code := f.do(t, &webOp, "POST", "/api/v1/servers/11/reboot", nil, &j); code != 202 || j.Kind != model.JobReboot {
		t.Fatalf("reboot: %d", code)
	}
	// Not on another group's server (404: cannot see it at all).
	if code := f.do(t, &webOp, "POST", "/api/v1/servers/12/reboot", nil, nil); code != 404 {
		t.Fatalf("other group reboot: %d", code)
	}
	// Viewer on db group sees server 12 but may not reboot it: 403.
	if code := f.do(t, &webAdmin, "POST", "/api/v1/servers/12/reboot", nil, nil); code != 403 {
		t.Fatalf("viewer-on-group reboot: %d", code)
	}
	// Conflicting mutating job: 409.
	f.q.conflict = true
	var e errResp
	if code := f.do(t, &admin, "POST", "/api/v1/servers/11/install", nil, &e); code != 409 || e.Error.Code != "conflict" {
		t.Fatalf("conflict: %d %+v", code, e)
	}
}

func TestBulkScan(t *testing.T) {
	f := newFixture()
	var resp itemsResp[model.Job]
	if code := f.do(t, &webOp, "POST", "/api/v1/servers/scan", map[string]any{}, &resp); code != 202 || len(resp.Items) != 1 || resp.Items[0].ServerID != 11 {
		t.Fatalf("group bulk: %d %+v", code, resp.Items)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/servers/scan", nil, &resp); code != 202 || len(resp.Items) != 3 {
		t.Fatalf("admin bulk: %d %d", code, len(resp.Items))
	}
	before := len(f.st.jobs)
	if code := f.do(t, &webOp, "POST", "/api/v1/servers/scan", map[string]any{"server_ids": []int64{11, 12}}, nil); code != 404 {
		t.Fatalf("bulk with forbidden id: %d", code)
	}
	if len(f.st.jobs) != before {
		t.Fatal("no job may be created when any id is refused")
	}
}

func TestServerCRUD(t *testing.T) {
	f := newFixture()
	body := map[string]any{"name": "new", "address": "10.0.0.99", "transports": []string{"winrm"}, "winrm_https": true}
	if code := f.do(t, &webAdmin, "POST", "/api/v1/servers", body, nil); code != 403 {
		t.Fatalf("group admin create: %d", code)
	}
	var s model.Server
	if code := f.do(t, &admin, "POST", "/api/v1/servers", body, &s); code != 201 || s.ID == 0 || !s.WinRMHTTPS {
		t.Fatalf("create: %d %+v", code, s)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/servers", map[string]any{"name": "x", "address": "y", "transports": []string{"telnet"}}, nil); code != 400 {
		t.Fatalf("bad transport: %d", code)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/servers", map[string]any{"name": "x", "address": "y", "credential_id": 999}, nil); code != 400 {
		t.Fatalf("missing credential: %d", code)
	}
	// Group admin edits own server; PATCH keeps unsent fields.
	f.st.servers[11] = model.Server{ID: 11, Name: "web1", Address: "10.0.0.11", Transports: []string{"ssh"}, GroupIDs: []int64{1}, HostKeyFingerprint: "SHA256:x"}
	if code := f.do(t, &webAdmin, "PATCH", "/api/v1/servers/11", map[string]any{"host_key_fingerprint": "", "tags": []string{"prod"}}, &s); code != 200 || s.HostKeyFingerprint != "" || s.Address != "10.0.0.11" || s.Tags[0] != "prod" {
		t.Fatalf("patch: %d %+v", code, s)
	}
	// The pin change is audited on its own, with the old value.
	if a := f.st.audits[len(f.st.audits)-2]; a.Action != "server.update" || strings.Contains(string(a.Details), "host_key") {
		t.Fatalf("audit %+v", a)
	}
	if a := f.st.lastAudit(); a.Action != "server.host_key_reset" || !strings.Contains(string(a.Details), `"previous":"SHA256:x"`) {
		t.Fatalf("audit %+v", a)
	}
	if code := f.do(t, &webAdmin, "PATCH", "/api/v1/servers/12", map[string]any{"name": "x"}, nil); code != 403 {
		t.Fatalf("patch other group: %d", code)
	}
	// A group admin must not redirect a server (and so its credential) to a
	// machine they control, nor swap in another credential.
	for name, body := range map[string]map[string]any{
		"address":    {"address": "evil.example"},
		"port":       {"port": 2222},
		"transports": {"transports": []string{"winrm"}},
		"insecure":   {"winrm_insecure": true},
		"credential": {"credential_id": 1},
	} {
		if code := f.do(t, &webAdmin, "PATCH", "/api/v1/servers/11", body, nil); code != 403 {
			t.Fatalf("group admin changing %s: %d, want 403", name, code)
		}
	}
	if code := f.do(t, &admin, "PATCH", "/api/v1/servers/11", map[string]any{"address": "10.0.0.50"}, &s); code != 200 || s.Address != "10.0.0.50" {
		t.Fatalf("global admin address change: %d %+v", code, s)
	}
	if code := f.do(t, &webAdmin, "PATCH", "/api/v1/servers/11", map[string]any{"group_ids": []int64{2}}, nil); code != 400 {
		t.Fatalf("group_ids must not be editable here: %d", code)
	}
	if code := f.do(t, &webAdmin, "DELETE", "/api/v1/servers/11", nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
}

func TestJobsRBAC(t *testing.T) {
	f := newFixture()
	var resp itemsResp[model.Job]
	if code := f.do(t, &webOp, "GET", "/api/v1/jobs", nil, &resp); code != 200 || len(resp.Items) != 1 || resp.Items[0].ID != 50 || resp.Items[0].Output != "" {
		t.Fatalf("list: %d %+v", code, resp.Items)
	}
	if code := f.do(t, &viewer, "GET", "/api/v1/jobs?server_id=12", nil, &resp); code != 200 || len(resp.Items) != 1 {
		t.Fatalf("filtered: %d %+v", code, resp.Items)
	}
	if code := f.do(t, &webOp, "GET", "/api/v1/jobs?status=bogus", nil, nil); code != 400 {
		t.Fatalf("bad status: %d", code)
	}
	var j model.Job
	if code := f.do(t, &webOp, "GET", "/api/v1/jobs/50", nil, &j); code != 200 || j.Output != "log" {
		t.Fatalf("get: %d %+v", code, j)
	}
	if code := f.do(t, &webOp, "GET", "/api/v1/jobs/51", nil, nil); code != 404 {
		t.Fatalf("other group's job: %d", code)
	}
	if code := f.do(t, &viewer, "POST", "/api/v1/jobs/50/cancel", nil, nil); code != 403 {
		t.Fatalf("viewer cancel: %d", code)
	}
	if code := f.do(t, &webOp, "POST", "/api/v1/jobs/50/cancel", nil, &j); code != 200 || j.Status != model.JobCancelled {
		t.Fatalf("cancel: %d %+v", code, j)
	}
	if code := f.do(t, &webOp, "POST", "/api/v1/jobs/50/cancel", nil, nil); code != 409 {
		t.Fatalf("cancel twice: %d", code)
	}
	if a := f.st.lastAudit(); a.Action != "job.cancel" || a.Target != "job:50" {
		t.Fatalf("audit %+v", a)
	}
}

func TestCredentials(t *testing.T) {
	f := newFixture()
	body := map[string]any{"name": "root", "account_type": "linux_local", "username": "root", "secret": map[string]string{"password": "hunter2"}}
	if code := f.do(t, &webAdmin, "POST", "/api/v1/credentials", body, nil); code != 403 {
		t.Fatalf("group admin: %d", code)
	}
	rec := map[string]any{}
	if code := f.do(t, &admin, "POST", "/api/v1/credentials", body, &rec); code != 201 {
		t.Fatalf("create: %d %v", code, rec)
	}
	id := int64(rec["id"].(float64))
	if _, leaked := rec["secret"]; leaked {
		t.Fatal("secret returned")
	}
	if ct := string(f.st.secrets[id][0]); !strings.HasPrefix(ct, "sealed:") || !strings.Contains(ct, "hunter2") {
		t.Fatalf("not sealed: %q", ct)
	}
	for _, a := range f.st.audits {
		if strings.Contains(string(a.Details), "hunter2") {
			t.Fatal("secret in audit log")
		}
	}
	if code := f.do(t, &admin, "POST", "/api/v1/credentials", map[string]any{"name": "k", "account_type": "linux_local", "ssh_auth": "key", "username": "u", "secret": map[string]string{"password": "x"}}, nil); code != 400 {
		t.Fatalf("ssh_key without key: %d", code)
	}
	if code := f.do(t, &admin, "PATCH", "/api/v1/credentials/"+itoa(id), map[string]any{"ssh_auth": "key"}, nil); code != 400 {
		t.Fatalf("key sign-in without a stored key: %d", code)
	}
	if code := f.do(t, &admin, "PATCH", "/api/v1/credentials/"+itoa(id), map[string]any{"secret": map[string]string{"password": "new"}}, nil); code != 200 || !strings.Contains(string(f.st.secrets[id][0]), "new") {
		t.Fatalf("replace secret: %d", code)
	}
	// One account, two sign-ins: adding a key keeps the password, and
	// replacing the password later keeps the key.
	if code := f.do(t, &admin, "PATCH", "/api/v1/credentials/"+itoa(id), map[string]any{"ssh_auth": "key", "secret": map[string]string{"private_key": "KEYDATA"}}, nil); code != 200 {
		t.Fatalf("add key: %d", code)
	}
	if code := f.do(t, &admin, "PATCH", "/api/v1/credentials/"+itoa(id), map[string]any{"secret": map[string]string{"password": "newer"}}, nil); code != 200 {
		t.Fatalf("replace password: %d", code)
	}
	if ct := string(f.st.secrets[id][0]); !strings.Contains(ct, "KEYDATA") || !strings.Contains(ct, "newer") {
		t.Fatalf("a secret change dropped the other half: %q", ct)
	}
	// A local Linux account is not written user@domain.
	if code := f.do(t, &admin, "POST", "/api/v1/credentials", map[string]any{"name": "bad", "account_type": "linux_local", "username": "svc@corp", "secret": map[string]string{"password": "x"}}, nil); code != 400 {
		t.Fatalf("domain name on a local Linux account: %d", code)
	}
	f.st.servers[13] = model.Server{ID: 13, Name: "misc", CredentialID: &id}
	if code := f.do(t, &admin, "DELETE", "/api/v1/credentials/"+itoa(id), nil, nil); code != 409 {
		t.Fatalf("delete in use: %d", code)
	}
}

func TestGroups(t *testing.T) {
	f := newFixture()
	var resp itemsResp[model.Group]
	if code := f.do(t, &webOp, "GET", "/api/v1/groups", nil, &resp); code != 200 || len(resp.Items) != 1 || resp.Items[0].Name != "web" {
		t.Fatalf("scoped list: %d %+v", code, resp.Items)
	}
	if code := f.do(t, &viewer, "GET", "/api/v1/groups", nil, &resp); code != 200 || len(resp.Items) != 2 {
		t.Fatalf("global list: %d", code)
	}
	if code := f.do(t, &webOp, "GET", "/api/v1/groups/2", nil, nil); code != 404 {
		t.Fatalf("other group: %d", code)
	}
	// A group admin cannot change membership (would escalate their scope).
	if code := f.do(t, &webAdmin, "PATCH", "/api/v1/groups/1", map[string]any{"server_ids": []int64{11, 12}}, nil); code != 403 {
		t.Fatalf("group admin patch: %d", code)
	}
	var g model.Group
	if code := f.do(t, &admin, "POST", "/api/v1/groups", map[string]any{"name": "app", "server_ids": []int64{13, 13}}, &g); code != 201 || len(g.ServerIDs) != 1 {
		t.Fatalf("create: %d %+v", code, g)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/groups", map[string]any{"name": "app"}, nil); code != 409 {
		t.Fatalf("duplicate: %d", code)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/groups", map[string]any{"name": " "}, nil); code != 400 {
		t.Fatalf("blank name: %d", code)
	}
	if code := f.do(t, &admin, "PATCH", "/api/v1/groups/"+itoa(g.ID), map[string]any{"description": "apps"}, &g); code != 200 || g.Name != "app" || g.Description != "apps" {
		t.Fatalf("patch: %d %+v", code, g)
	}
	if code := f.do(t, &admin, "DELETE", "/api/v1/groups/"+itoa(g.ID), nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if a := f.st.lastAudit(); a.Action != "group.delete" {
		t.Fatalf("audit %+v", a)
	}
}

func TestRebootDependencies(t *testing.T) {
	f := newFixture()
	edge := model.RebootDependency{BeforeServerID: 12, AfterServerID: 11}
	if code := f.do(t, &webAdmin, "POST", "/api/v1/reboot-dependencies", edge, nil); code != 403 {
		t.Fatalf("needs admin on both: %d", code)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/reboot-dependencies", edge, nil); code != 201 {
		t.Fatalf("create: %d", code)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/reboot-dependencies", model.RebootDependency{BeforeServerID: 11, AfterServerID: 12}, nil); code != 409 {
		t.Fatalf("cycle: %d", code)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/reboot-dependencies", model.RebootDependency{BeforeServerID: 11, AfterServerID: 11}, nil); code != 400 {
		t.Fatalf("self edge: %d", code)
	}
	var resp itemsResp[model.RebootDependency]
	if code := f.do(t, &webOp, "GET", "/api/v1/reboot-dependencies", nil, &resp); code != 200 || len(resp.Items) != 0 {
		t.Fatalf("edge to hidden server leaked: %+v", resp.Items)
	}
	if code := f.do(t, &viewer, "GET", "/api/v1/reboot-dependencies?server_id=11", nil, &resp); code != 200 || len(resp.Items) != 1 {
		t.Fatalf("list: %d %+v", code, resp.Items)
	}
	if code := f.do(t, &admin, "DELETE", "/api/v1/reboot-dependencies", edge, nil); code != 204 || len(f.st.deps) != 0 {
		t.Fatalf("delete: %d", code)
	}
}

func TestAuditAdminOnly(t *testing.T) {
	f := newFixture()
	if code := f.do(t, &webAdmin, "GET", "/api/v1/audit", nil, nil); code != 403 {
		t.Fatalf("group admin: %d", code)
	}
	var resp itemsResp[model.AuditEntry]
	if code := f.do(t, &admin, "GET", "/api/v1/audit?limit=10", nil, &resp); code != 200 || resp.Items == nil {
		t.Fatalf("admin: %d", code)
	}
	if code := f.do(t, &admin, "GET", "/api/v1/audit?limit=0", nil, nil); code != 400 {
		t.Fatalf("bad limit: %d", code)
	}
}

func TestBodyLimitsAndTrailingData(t *testing.T) {
	f := newFixture()
	big := `{"name":"` + strings.Repeat("a", MaxBodyBytes) + `"}`
	if code := f.do(t, &admin, "POST", "/api/v1/groups", big, nil); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("big body: %d", code)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/groups", `{"name":"a"} {"name":"b"}`, nil); code != 400 {
		t.Fatalf("trailing data: %d", code)
	}
	if code := f.do(t, &admin, "POST", "/api/v1/groups", "", nil); code != 400 {
		t.Fatalf("empty body: %d", code)
	}
}

func itoa(i int64) string { return strconv.FormatInt(i, 10) }

func TestHostKeyRotation(t *testing.T) {
	const (
		oldFP = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
		newFP = "SHA256:ypeBEsobvcr6wjGzmiPcTaeG7/gUfE5yuYB3ha/uSLs"
		other = "SHA256:PiPoFgA5WUoziU9lZOGxNIu9egCI1CxKy3PurtWcAJ0"
	)
	f := newFixture()
	at := time.Now()
	f.st.servers[11] = model.Server{ID: 11, Name: "web1", Address: "web1.lab", Transports: []string{"ssh"}, GroupIDs: []int64{1},
		HostKeyFingerprint: oldFP, HostKeyIP: "10.0.0.11",
		HostKeyPresented: newFP, HostKeyPresentedIP: "10.0.0.99", HostKeyMismatchAt: &at}
	accept := func(p *auth.Principal, body map[string]any, out any) int {
		return f.do(t, p, "POST", "/api/v1/servers/11/host-key/accept", body, out)
	}

	// RBAC: operators (who can run jobs) cannot change trust; admins of
	// another group cannot either.
	if code := accept(&webOp, map[string]any{"fingerprint": newFP}, nil); code != 403 {
		t.Fatalf("operator accept: %d", code)
	}
	if code := f.do(t, &webAdmin, "POST", "/api/v1/servers/12/host-key/accept", map[string]any{"fingerprint": newFP}, nil); code != 403 {
		t.Fatalf("other group accept: %d", code)
	}
	if code := f.do(t, &webOp, "DELETE", "/api/v1/servers/11/host-key", nil, nil); code != 403 {
		t.Fatalf("operator reset: %d", code)
	}
	// Garbage and MD5 fingerprints are rejected.
	for _, bad := range []string{"", "SHA256:short", "aa:bb:cc:dd"} {
		if code := accept(&webAdmin, map[string]any{"fingerprint": bad}, nil); code != 400 {
			t.Fatalf("accept %q: %d", bad, code)
		}
	}
	// Stale view: the admin saw another pin, so nothing changes.
	if code := accept(&webAdmin, map[string]any{"fingerprint": newFP, "previous": other}, nil); code != 409 {
		t.Fatalf("stale accept: %d", code)
	}
	if f.st.servers[11].HostKeyFingerprint != oldFP {
		t.Fatal("stale accept changed the pin")
	}

	// Accept the presented key, pasted as ssh-keygen -lf output.
	var s model.Server
	if code := accept(&webAdmin, map[string]any{"fingerprint": "256 " + newFP + " root@web1 (ED25519)", "previous": oldFP}, &s); code != 200 {
		t.Fatalf("accept: %d", code)
	}
	if s.HostKeyFingerprint != newFP || s.HostKeyIP != "10.0.0.99" || s.HostKeyPresented != "" || s.HostKeyMismatchAt != nil {
		t.Fatalf("after accept: %+v", s)
	}
	a := f.st.lastAudit()
	var d map[string]any
	_ = json.Unmarshal(a.Details, &d)
	if a.Action != "server.host_key_accept" || a.Actor != "wanda" || a.Target != "server:11" ||
		d["previous"] != oldFP || d["previous_ip"] != "10.0.0.11" || d["fingerprint"] != newFP ||
		d["ip"] != "10.0.0.99" || d["ip_changed"] != true || d["source"] != "presented" || d["address"] != "web1.lab" {
		t.Fatalf("accept audit %+v %v", a, d)
	}

	// Planned rotation: pin a fingerprint read on the host before the
	// change. No IP is known for it yet.
	if code := accept(&webAdmin, map[string]any{"fingerprint": other}, &s); code != 200 || s.HostKeyFingerprint != other || s.HostKeyIP != "" {
		t.Fatalf("manual accept: %d %+v", code, s)
	}
	_ = json.Unmarshal(f.st.lastAudit().Details, &d)
	if d["source"] != "manual" || d["ip_changed"] != false || d["previous_ip"] != "10.0.0.99" {
		t.Fatalf("manual accept audit %v", d)
	}

	// PATCH with a fingerprint goes through the same validation and audit.
	if code := f.do(t, &webAdmin, "PATCH", "/api/v1/servers/11", map[string]any{"host_key_fingerprint": "nope", "name": "renamed"}, nil); code != 400 {
		t.Fatalf("patch bad fp: %d", code)
	}
	if f.st.servers[11].Name != "web1" {
		t.Fatal("a rejected PATCH must not apply other fields")
	}
	if code := f.do(t, &webAdmin, "PATCH", "/api/v1/servers/11", map[string]any{"host_key_fingerprint": oldFP}, &s); code != 200 || s.HostKeyFingerprint != oldFP {
		t.Fatalf("patch fp: %d %+v", code, s)
	}
	if a := f.st.lastAudit(); a.Action != "server.host_key_accept" {
		t.Fatalf("patch audit %+v", a)
	}

	// Reset: back to trust on first use, old value in the audit.
	if code := f.do(t, &webAdmin, "DELETE", "/api/v1/servers/11/host-key", nil, &s); code != 200 || s.HostKeyFingerprint != "" {
		t.Fatalf("reset: %d %+v", code, s)
	}
	_ = json.Unmarshal(f.st.lastAudit().Details, &d)
	if f.st.lastAudit().Action != "server.host_key_reset" || d["previous"] != oldFP {
		t.Fatalf("reset audit %v", d)
	}
}

func TestKerberosCredentialNeedsDNSDomain(t *testing.T) {
	f := newFixture()
	mk := func(user string) int {
		return f.do(t, &admin, "POST", "/api/v1/credentials", map[string]any{"name": "ad-" + user, "account_type": "directory", "username": user, "secret": map[string]string{"password": "x"}}, nil)
	}
	if code := mk(`CORP\svc`); code != 400 {
		t.Errorf("NetBIOS name: %d", code)
	}
	if code := mk("svc"); code != 400 {
		t.Errorf("bare name: %d", code)
	}
	if code := mk("svc@corp.example.com"); code != 201 {
		t.Errorf("UPN: %d", code)
	}
}

func TestDynamicGroupInput(t *testing.T) {
	f := newFixture()
	post := func(body map[string]any) int {
		return f.do(t, &admin, "POST", "/api/v1/groups", body, nil)
	}
	if code := post(map[string]any{"name": "dyn", "rule": "tag:prod", "server_ids": []int64{11}}); code != 400 {
		t.Fatalf("rule with a member list: %d", code)
	}
	if code := post(map[string]any{"name": "dyn", "rule": "tag:(prod"}); code != 400 {
		t.Fatalf("malformed rule: %d", code)
	}
	if code := post(map[string]any{"name": "dyn", "rule": "group:web"}); code != 400 {
		t.Fatalf("group: in a rule: %d", code)
	}
	var g model.Group
	if code := f.do(t, &admin, "POST", "/api/v1/groups", map[string]any{"name": "dyn", "rule": " tag:prod "}, &g); code != 201 || g.Rule == nil || *g.Rule != "tag:prod" {
		t.Fatalf("create dynamic: %d %+v", code, g)
	}
}

func TestSavedSearchInput(t *testing.T) {
	f := newFixture()
	for _, body := range []map[string]any{
		{"name": "", "query": "web"},
		{"name": "x", "query": ""},
		{"name": "x", "query": "(web"},
	} {
		if code := f.do(t, &viewer, "POST", "/api/v1/saved-searches", body, nil); code != 400 {
			t.Fatalf("%v: %d", body, code)
		}
	}
}
