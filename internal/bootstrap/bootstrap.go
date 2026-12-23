// Package bootstrap sets up Patchwright's own ongoing access to servers in
// one pass, whatever their operating system. An administrator supplies a
// privileged login once (or lets each server's stored credential do it); for
// each server Patchwright then
//
//   - Linux: trusts its SSH CA and, if asked, adds the passwordless sudo
//     rule (internal/sshca),
//   - Windows: installs and starts OpenSSH Server, opens the firewall and
//     trusts the CA (internal/winaccess),
//
// checks that it can now sign in with a certificate credential, and, if
// asked, switches the server to that credential over SSH. A login typed
// here is used for this run only: it is never stored, logged or audited.
package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/sshca"
	"github.com/wilminator/patchwright/internal/winaccess"
)

// Login is a one-time privileged login: an account that can use sudo (Linux)
// or is an administrator (Windows). Never stored.
type Login struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Service runs the bootstrap. The hooks are implemented by the server
// process, which owns credentials and connections.
type Service struct {
	GetServer     func(ctx context.Context, id int64) (model.Server, error)
	GetCredential func(ctx context.Context, id int64) (model.Credential, error)
	// Linux runs the SSH CA setup on a Linux server. A nil login means the
	// server's own credential.
	Linux func(ctx context.Context, serverID int64, o sshca.SetupOptions, login *Login) (string, error)
	// Windows runs the remote access tool on a Windows server.
	Windows func(ctx context.Context, serverID int64, o winaccess.Options, login *Login) (winaccess.Report, error)
	// Verify signs in to the server over SSH with credential credID, and
	// for Linux checks that sudo works. Apply points the server at it.
	Verify func(ctx context.Context, serverID, credID int64) error
	Apply  func(ctx context.Context, serverID, credID int64) error
	CAKeys func(ctx context.Context) (string, error)
	Audit  func(ctx context.Context, e model.AuditEntry) error
}

// Input is the request.
type Input struct {
	ServerIDs []int64 `json:"server_ids"`
	// Login is the one-time privileged login; nil uses each server's own
	// stored credential.
	Login *Login `json:"login"`
	// CredentialID is the ssh_cert credential Patchwright signs in with
	// afterwards. 0 skips the check and the switch.
	CredentialID int64 `json:"credential_id"`
	// Apply switches each server that passed the check to CredentialID
	// over SSH.
	Apply bool `json:"apply"`
	// Account (or group) gets passwordless sudo on Linux. Empty: no rule.
	Account string `json:"account"`
	Group   bool   `json:"group"`
	Refresh bool   `json:"refresh"`
	// WinRM also enables WinRM on Windows servers.
	WinRM bool `json:"winrm"`
}

// Step is one stage on one server.
type Step struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, failed, skipped
	Detail string `json:"detail,omitempty"`
}

// Result is what happened on one server.
type Result struct {
	ServerID int64  `json:"server_id"`
	OK       bool   `json:"ok"`
	Applied  bool   `json:"applied"`
	Steps    []Step `json:"steps"`
}

// MaxServers bounds one request: it runs while the caller waits.
const MaxServers = 50

func (in Input) validate() error {
	if len(in.ServerIDs) == 0 || len(in.ServerIDs) > MaxServers {
		return fmt.Errorf("choose between 1 and %d servers", MaxServers)
	}
	if in.Login != nil && (strings.TrimSpace(in.Login.Username) == "" || in.Login.Password == "") {
		return errors.New("the one-time login needs a user name and a password")
	}
	if in.Account != "" && !sshca.ValidAccount(in.Account) {
		return errors.New("the sudo account name may only hold letters, digits and . _ @ \\ -")
	}
	if in.Apply && in.CredentialID == 0 {
		return errors.New("choose the certificate credential to switch the servers to")
	}
	return nil
}

// Run bootstraps the servers (six at a time) and returns one result each.
func (s *Service) Run(ctx context.Context, in Input) ([]Result, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	if in.CredentialID != 0 {
		c, err := s.GetCredential(ctx, in.CredentialID)
		if err != nil {
			return nil, err
		}
		if c.SSHAuth != model.SSHAuthCert {
			return nil, fmt.Errorf("credential %q is not an SSH certificate credential", c.Name)
		}
	}
	keys := ""
	if s.CAKeys != nil {
		keys, _ = s.CAKeys(ctx)
	}
	out := make([]Result, len(in.ServerIDs))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, id := range in.ServerIDs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = s.one(ctx, id, in, keys)
		}()
	}
	wg.Wait()
	return out, nil
}

func (s *Service) one(ctx context.Context, id int64, in Input, caKeys string) Result {
	r := Result{ServerID: id}
	step := func(name string, err error, detail string) bool {
		st := Step{Name: name, Status: "ok", Detail: detail}
		if err != nil {
			st = Step{Name: name, Status: "failed", Detail: err.Error()}
		}
		r.Steps = append(r.Steps, st)
		return err == nil
	}
	srv, err := s.GetServer(ctx, id)
	if err != nil {
		step("find the server", err, "")
		return r
	}
	switch srv.OSFamily {
	case "linux":
		_, err := s.Linux(ctx, id, sshca.SetupOptions{Account: in.Account, Group: in.Group, Refresh: in.Refresh}, in.Login)
		detail := "the server trusts Patchwright's CA"
		if in.Account != "" {
			detail += "; passwordless sudo for " + in.Account
		}
		if !step("set up Linux access", err, detail) {
			return r
		}
	case "windows":
		if strings.TrimSpace(caKeys) == "" {
			step("set up Windows access", errors.New("the SSH certificate authority is not available"), "")
			return r
		}
		rep, err := s.Windows(ctx, id, winaccess.Options{Mode: winaccess.ModeConfigure, OpenSSH: true, WinRM: in.WinRM,
			OpenFirewall: true, CAKeys: caKeys}, in.Login)
		if err == nil && rep.Error != "" {
			err = errors.New(rep.Error)
		}
		if err == nil {
			for _, a := range rep.Actions {
				if a.Status == "failed" {
					err = fmt.Errorf("%s: %s", a.Action, a.Detail)
					break
				}
			}
		}
		if !step("set up Windows access", err, "OpenSSH Server runs and trusts Patchwright's CA") {
			return r
		}
	default:
		step("set up access", errors.New("the operating system is not known yet: scan the server first"), "")
		return r
	}
	if in.CredentialID == 0 {
		r.OK = true
		return r
	}
	if !step("sign in with a certificate", s.Verify(ctx, id, in.CredentialID), "signed in over SSH with a certificate") {
		return r
	}
	if in.Apply {
		if !step("switch the server to certificates", s.Apply(ctx, id, in.CredentialID), "the server now uses the certificate credential over SSH") {
			return r
		}
		r.Applied = true
	}
	r.OK = true
	return r
}

// API serves POST /api/v1/bootstrap (global admin).
type API struct{ S *Service }

// Routes registers the endpoint.
func (a *API) Routes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/bootstrap", auth.Require(model.RoleAdmin, http.HandlerFunc(a.run)))
}

func (a *API) run(w http.ResponseWriter, r *http.Request) {
	var in Input
	if err := api.DecodeJSON(w, r, &in); err != nil {
		api.WriteErr(w, err)
		return
	}
	res, err := a.S.Run(r.Context(), in)
	if err != nil {
		api.WriteErr(w, api.BadRequest("%s", err.Error()))
		return
	}
	ok := 0
	for _, x := range res {
		if x.OK {
			ok++
		}
	}
	if a.S.Audit != nil {
		p, _ := auth.FromContext(r.Context())
		// The one-time login's name is recorded, its password never.
		login := ""
		if in.Login != nil {
			login = in.Login.Username
		}
		d, _ := json.Marshal(map[string]any{"servers": in.ServerIDs, "one_time_login": login, "credential_id": in.CredentialID,
			"apply": in.Apply, "account": in.Account, "group": in.Group, "refresh": in.Refresh, "winrm": in.WinRM,
			"succeeded": ok, "failed": len(res) - ok})
		_ = a.S.Audit(context.WithoutCancel(r.Context()), model.AuditEntry{Actor: p.Username, Action: "server.bootstrap", Target: "servers", Details: d})
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": res})
}
