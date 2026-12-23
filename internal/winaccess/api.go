package winaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
)

// Connector reaches managed servers. The server process implements it
// with the same credential handling jobs use.
type Connector interface {
	// ConnectBootstrap opens the server's own transports in their order
	// and, when none works, RPC (SMB + Service Control Manager).
	ConnectBootstrap(ctx context.Context, serverID int64) (transport.Transport, model.Server, error)
	// Probe logs on with the server's credential over one transport on
	// port (0 = default), exactly as a job would, without changing the
	// stored server. WinRM is tried over HTTP (or HTTPS when https).
	Probe(ctx context.Context, serverID int64, kind transport.Kind, port int, https bool) error
}

// API serves:
//
//	GET  /api/v1/servers/{id}/remote-access            operator: check (read only)
//	POST /api/v1/servers/{id}/remote-access/configure  admin: set up (what_if previews)
//	GET  /api/v1/windows-remote-access/script          any user: the standalone script
type API struct {
	Servers interface {
		GetServer(ctx context.Context, id int64) (model.Server, error)
	}
	Conn  Connector
	Audit func(ctx context.Context, e model.AuditEntry) error
	// CAKeys returns the SSH CA public keys for TrustedUserCAKeys; nil
	// or an error means the CA is not available.
	CAKeys func(ctx context.Context) (string, error)
	Runner Runner
}

// Routes registers the endpoints.
func (a *API) Routes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/servers/{id}/remote-access", auth.RequireAny(model.RoleOperator, http.HandlerFunc(a.check)))
	mux.Handle("POST /api/v1/servers/{id}/remote-access/configure", auth.RequireAny(model.RoleAdmin, http.HandlerFunc(a.configure)))
	mux.Handle("GET /api/v1/windows-remote-access/script", auth.RequireAny(model.RoleViewer, http.HandlerFunc(a.script)))
}

// ConfigureInput is the configure request body.
type ConfigureInput struct {
	WinRM                 bool     `json:"winrm"`
	OpenSSH               bool     `json:"openssh"`
	OpenFirewall          bool     `json:"open_firewall"`
	FirewallRemoteAddress []string `json:"firewall_remote_address"`
	TrustCA               bool     `json:"trust_ca"`
	RemoveCA              bool     `json:"remove_ca"`
	PowerShellShell       bool     `json:"powershell_shell"`
	MsiURL                string   `json:"msi_url"`
	MsiSHA256             string   `json:"msi_sha256"`
	WhatIf                bool     `json:"what_if"`
}

// Verified says which transports Patchwright could log on with after the
// run, using the server's credential.
type Verified struct {
	Tested bool   `json:"tested"`
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	Port   int    `json:"port"`
}

// Result is the body of both endpoints.
type Result struct {
	ServerID      int64    `json:"server_id"`
	Address       string   `json:"address"`
	TransportUsed string   `json:"transport_used"`
	Report        Report   `json:"report"`
	WinRM         Verified `json:"winrm"`
	SSH           Verified `json:"ssh"`
	Transports    []string `json:"transports"` // the server's current list
}

var sha256Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func (in ConfigureInput) validate() error {
	if in.TrustCA && in.RemoveCA {
		return errors.New("trust_ca and remove_ca are exclusive")
	}
	if !in.WinRM && !in.OpenSSH && !in.TrustCA && !in.RemoveCA && !in.PowerShellShell {
		return errors.New("choose what to set up")
	}
	if in.MsiURL != "" {
		if !strings.HasPrefix(in.MsiURL, "https://") {
			return errors.New("msi_url must be an https:// address")
		}
		if !sha256Re.MatchString(in.MsiSHA256) {
			return errors.New("msi_sha256 must be the 64 hex characters of the MSI's SHA-256")
		}
	}
	for _, a := range in.FirewallRemoteAddress {
		if a = strings.TrimSpace(a); a != "" && strings.ContainsAny(a, " ;\"'`$") {
			return fmt.Errorf("firewall remote address %q is not valid", a)
		}
	}
	return nil
}

func (a *API) check(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.server(w, r, model.RoleOperator)
	if !ok {
		return
	}
	opts := Options{Mode: ModeCheck}
	opts.CAKeys, _ = a.caKeys(r.Context())
	res, err := a.run(r.Context(), srv, opts, false)
	if err != nil {
		auth.WriteError(w, http.StatusBadGateway, "check_failed", err.Error())
		return
	}
	writeJSON(w, res)
}

func (a *API) configure(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.server(w, r, model.RoleAdmin)
	if !ok {
		return
	}
	var in ConfigureInput
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON: "+err.Error())
		return
	}
	if err := in.validate(); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	opts := Options{
		Mode: ModeConfigure, WinRM: in.WinRM, OpenSSH: in.OpenSSH, OpenFirewall: in.OpenFirewall,
		FirewallRemoteAddress: in.FirewallRemoteAddress, RemoveCA: in.RemoveCA,
		PowerShellShell: in.PowerShellShell, MsiURL: in.MsiURL, MsiSHA256: in.MsiSHA256, WhatIf: in.WhatIf,
	}
	if in.TrustCA {
		keys, err := a.caKeys(r.Context())
		if err != nil || strings.TrimSpace(keys) == "" {
			auth.WriteError(w, http.StatusConflict, "no_ca", "the SSH certificate authority is not available: "+errString(err))
			return
		}
		opts.CAKeys = keys
	}
	res, runErr := a.run(r.Context(), srv, opts, !in.WhatIf)
	if !in.WhatIf && a.Audit != nil {
		p, _ := auth.FromContext(r.Context())
		in2 := in
		details, _ := json.Marshal(map[string]any{
			"options": in2, "actions": res.Report.Actions, "error": errString(runErr),
			"winrm_ok": res.WinRM.OK, "ssh_ok": res.SSH.OK,
		})
		_ = a.Audit(r.Context(), model.AuditEntry{Actor: p.Username, Action: "server.remote_access.configure",
			Target: "server:" + strconv.FormatInt(srv.ID, 10), Details: details})
	}
	if runErr != nil {
		auth.WriteError(w, http.StatusBadGateway, "configure_failed", runErr.Error())
		return
	}
	writeJSON(w, res)
}

func (a *API) script(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+ScriptName+`"`)
	_, _ = w.Write(transport.PowerShellFileBytes(string(Script())))
}

func (a *API) caKeys(ctx context.Context) (string, error) {
	if a.CAKeys == nil {
		return "", errors.New("not configured")
	}
	return a.CAKeys(ctx)
}

func (a *API) run(ctx context.Context, srv model.Server, opts Options, verify bool) (Result, error) {
	res := Result{ServerID: srv.ID, Address: srv.Address, Transports: nonNil(srv.Transports)}
	t, _, err := a.Conn.ConnectBootstrap(ctx, srv.ID)
	if err != nil {
		return res, fmt.Errorf("cannot reach the server by any transport, not even RPC (SMB 445): %w. Download the script and run it on the server instead", err)
	}
	res.TransportUsed = string(t.Kind())
	rep, err := a.Runner.Run(ctx, t, opts)
	_ = t.Close()
	res.Report = rep
	if err != nil {
		return res, err
	}
	if verify {
		if opts.OpenSSH || opts.CAKeys != "" || rep.Facts.SSH.Installed {
			res.SSH = a.probe(ctx, srv.ID, transport.SSH, portOr(rep.Facts.SSH.Port, 22), false)
		}
		if opts.WinRM || rep.Facts.WinRM.HTTP || rep.Facts.WinRM.HTTPS {
			res.WinRM = a.probe(ctx, srv.ID, transport.WinRM, 0, false)
		}
	}
	return res, nil
}

func (a *API) probe(ctx context.Context, id int64, k transport.Kind, port int, https bool) Verified {
	v := Verified{Tested: true, Port: port}
	pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err := a.Conn.Probe(pctx, id, k, port, https); err != nil {
		v.Error = err.Error()
	} else {
		v.OK = true
	}
	return v
}

func portOr(p, def int) int {
	if p > 0 {
		return p
	}
	return def
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (a *API) server(w http.ResponseWriter, r *http.Request, role model.Role) (model.Server, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return model.Server{}, false
	}
	srv, err := a.Servers.GetServer(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			auth.WriteError(w, http.StatusNotFound, "not_found", "server not found")
		} else {
			auth.WriteError(w, http.StatusInternalServerError, "internal", err.Error())
		}
		return srv, false
	}
	p, _ := auth.FromContext(r.Context())
	if !p.CanOnServer(model.RoleViewer, srv.GroupIDs) {
		auth.WriteError(w, http.StatusNotFound, "not_found", "server not found")
		return srv, false
	}
	if !p.CanOnServer(role, srv.GroupIDs) {
		auth.WriteError(w, http.StatusForbidden, "forbidden", "requires role "+string(role)+" on this server")
		return srv, false
	}
	if srv.OSFamily != "" && srv.OSFamily != "windows" {
		auth.WriteError(w, http.StatusBadRequest, "not_windows", "this is only for Windows servers")
		return srv, false
	}
	return srv, true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
