package winrmhttps

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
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
	// Connect opens the server's normal transport (its configured list).
	Connect(ctx context.Context, serverID int64) (transport.Transport, model.Server, error)
	// LoginHTTPS opens WinRM over HTTPS on port with the server's
	// credential, exactly as a job would after switching the server to
	// HTTPS, with TLS verification unless insecure. A nil error means
	// Patchwright can use HTTPS for this server.
	LoginHTTPS(ctx context.Context, serverID int64, port int, insecure bool) error
}

// API serves the WinRM HTTPS endpoints:
//
//	GET  /api/v1/servers/{id}/winrm-https            operator on server: check (read only)
//	POST /api/v1/servers/{id}/winrm-https/configure  admin on server: configure (what_if previews)
//	GET  /api/v1/winrm-https/script                  any user: the standalone script
type API struct {
	Servers interface {
		GetServer(ctx context.Context, id int64) (model.Server, error)
	}
	Conn   Connector
	Audit  func(ctx context.Context, e model.AuditEntry) error
	Runner Runner
	// Roots verifies the TLS probe; nil means the system pool, which is
	// what the WinRM transport uses.
	Roots *x509.CertPool
	now   func() time.Time
}

// Routes registers the endpoints.
func (a *API) Routes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/servers/{id}/winrm-https", auth.RequireAny(model.RoleOperator, http.HandlerFunc(a.check)))
	mux.Handle("POST /api/v1/servers/{id}/winrm-https/configure", auth.RequireAny(model.RoleAdmin, http.HandlerFunc(a.configure)))
	mux.Handle("GET /api/v1/winrm-https/script", auth.RequireAny(model.RoleViewer, http.HandlerFunc(a.script)))
}

// ServerSettings is how Patchwright currently reaches the server.
type ServerSettings struct {
	Transports    []string `json:"transports"`
	Port          int      `json:"port"`
	WinRMHTTPS    bool     `json:"winrm_https"`
	WinRMInsecure bool     `json:"winrm_insecure"`
	// UsesHTTPS: WinRM is in the transport list and set to HTTPS.
	UsesHTTPS bool `json:"uses_https"`
}

// Login is the result of a real WinRM login over HTTPS.
type Login struct {
	Tested   bool   `json:"tested"`
	OK       bool   `json:"ok"`
	Insecure bool   `json:"insecure"` // tested with TLS verification off
	Error    string `json:"error"`
}

// Advice is one conclusion drawn from the server report and what
// Patchwright saw from the outside.
type Advice struct {
	Level   string `json:"level"` // ok, info, warn, fail
	Message string `json:"message"`
}

// Result is the body of the check and configure endpoints.
type Result struct {
	ServerID      int64          `json:"server_id"`
	Address       string         `json:"address"`
	Port          int            `json:"port"`
	TransportUsed string         `json:"transport_used"` // how the script reached the server
	Report        Report         `json:"report"`
	TLS           *TLSProbe      `json:"tls"`
	Login         Login          `json:"login"`
	Patchwright   ServerSettings `json:"patchwright"`
	Advice        []Advice       `json:"advice"`
	// Ready: Patchwright can log on over HTTPS with this server's
	// credential and current TLS settings.
	Ready bool `json:"ready"`
}

// ConfigureInput is the configure request body.
type ConfigureInput struct {
	Port                  int      `json:"port"`
	Thumbprint            string   `json:"thumbprint"`
	CreateSelfSigned      bool     `json:"create_self_signed"`
	OpenFirewall          bool     `json:"open_firewall"`
	FirewallRemoteAddress []string `json:"firewall_remote_address"`
	HardenAuth            bool     `json:"harden_auth"`
	InstallRenewalTask    bool     `json:"install_renewal_task"`
	RemoveRenewalTask     bool     `json:"remove_renewal_task"`
	WhatIf                bool     `json:"what_if"`
}

func (a *API) check(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.server(w, r, model.RoleOperator)
	if !ok {
		return
	}
	port, err := portParam(r, srv)
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	res, err := a.run(r.Context(), srv, Options{Mode: ModeCheck, Port: port})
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
	port := in.Port
	if port == 0 {
		port = defaultPort(srv)
	}
	opts := Options{
		Mode: ModeConfigure, Port: port,
		Thumbprint: in.Thumbprint, CreateSelfSigned: in.CreateSelfSigned,
		OpenFirewall: in.OpenFirewall, FirewallRemoteAddress: in.FirewallRemoteAddress,
		HardenAuth: in.HardenAuth, InstallRenewalTask: in.InstallRenewalTask,
		RemoveRenewalTask: in.RemoveRenewalTask, WhatIf: in.WhatIf,
	}
	res, runErr := a.run(r.Context(), srv, opts)
	if !in.WhatIf && a.Audit != nil {
		// Audit every real attempt, including failed ones: the script may
		// have changed something before it failed.
		p, _ := auth.FromContext(r.Context())
		details, _ := json.Marshal(map[string]any{
			"options": in, "actions": res.Report.Actions, "error": errString(runErr),
			"healthy": res.Report.Summary.Healthy, "ready": res.Ready,
		})
		_ = a.Audit(r.Context(), model.AuditEntry{Actor: p.Username, Action: "server.winrm_https.configure",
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
	// With a BOM, Windows PowerShell 5.1 reads the file as UTF-8.
	_, _ = w.Write(transport.PowerShellFileBytes(string(Script())))
}

func (in ConfigureInput) validate() error {
	if in.Port < 0 || in.Port > 65535 {
		return errors.New("port must be 1-65535")
	}
	tp := strings.ReplaceAll(in.Thumbprint, " ", "")
	if tp != "" {
		if len(tp) != 40 || strings.Trim(strings.ToUpper(tp), "0123456789ABCDEF") != "" {
			return errors.New("thumbprint must be 40 hex characters")
		}
	}
	for _, a := range in.FirewallRemoteAddress {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if !validRemoteAddress(a) {
			return fmt.Errorf("firewall remote address %q: use an IP, a CIDR range, a range a-b, or a keyword such as LocalSubnet", a)
		}
	}
	if in.InstallRenewalTask && in.RemoveRenewalTask {
		return errors.New("install_renewal_task and remove_renewal_task are exclusive")
	}
	return nil
}

// validRemoteAddress accepts what New-NetFirewallRule -RemoteAddress
// takes; anything else would only fail later on the server.
func validRemoteAddress(s string) bool {
	switch strings.ToLower(s) {
	case "any", "localsubnet", "dns", "dhcp", "wins", "defaultgateway", "internet", "intranet", "intranetremoteaccess", "playtodevice":
		return true
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return true
	}
	if net.ParseIP(s) != nil {
		return true
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		return net.ParseIP(lo) != nil && net.ParseIP(hi) != nil
	}
	return false
}

// server loads the server and checks role on it.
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
		auth.WriteError(w, http.StatusBadRequest, "not_windows", "WinRM is only available on Windows servers")
		return srv, false
	}
	return srv, true
}

// run runs the script on the server, then looks at the listener from
// Patchwright's side.
func (a *API) run(ctx context.Context, srv model.Server, opts Options) (Result, error) {
	res := Result{ServerID: srv.ID, Address: srv.Address, Port: opts.Port, Patchwright: settings(srv), Advice: []Advice{}}
	// The certificate must match the name Patchwright uses.
	opts.Hostname = []string{srv.Address}
	t, _, err := a.Conn.Connect(ctx, srv.ID)
	if err != nil {
		return res, fmt.Errorf("cannot reach the server to run the check (download the script and run it on the server instead): %w", err)
	}
	res.TransportUsed = transportLabel(t, srv)
	rep, err := a.Runner.Run(ctx, t, opts)
	_ = t.Close()
	res.Report = rep
	if err != nil {
		return res, err
	}
	now := time.Now()
	if a.now != nil {
		now = a.now()
	}
	probe := probeTLS(ctx, srv.Address, opts.Port, a.Roots, now)
	res.TLS = &probe
	if probe.Reachable && (probe.Trusted || srv.WinRMInsecure) {
		res.Login.Tested = true
		res.Login.Insecure = srv.WinRMInsecure
		if err := a.Conn.LoginHTTPS(ctx, srv.ID, opts.Port, srv.WinRMInsecure); err != nil {
			res.Login.Error = err.Error()
		} else {
			res.Login.OK = true
		}
	}
	res.Ready = res.Login.OK
	res.Advice = advise(res)
	return res, nil
}

func settings(srv model.Server) ServerSettings {
	tr := srv.Transports
	if tr == nil {
		tr = []string{}
	}
	return ServerSettings{
		Transports: tr, Port: srv.Port, WinRMHTTPS: srv.WinRMHTTPS, WinRMInsecure: srv.WinRMInsecure,
		UsesHTTPS: slices.Contains(srv.Transports, string(transport.WinRM)) && srv.WinRMHTTPS,
	}
}

func transportLabel(t transport.Transport, srv model.Server) string {
	k := string(t.Kind())
	if t.Kind() == transport.WinRM {
		if srv.WinRMHTTPS {
			return k + " (https)"
		}
		return k + " (http)"
	}
	return k
}

// defaultPort is the HTTPS port to check: the server's port when WinRM
// over HTTPS is its first transport and a port is set, else 5986.
func defaultPort(srv model.Server) int {
	if srv.Port > 0 && srv.WinRMHTTPS && len(srv.Transports) > 0 && srv.Transports[0] == string(transport.WinRM) {
		return srv.Port
	}
	return 5986
}

func portParam(r *http.Request, srv model.Server) (int, error) {
	s := r.URL.Query().Get("port")
	if s == "" {
		return defaultPort(srv), nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p <= 0 || p > 65535 {
		return 0, errors.New("port must be 1-65535")
	}
	return p, nil
}

// advise turns the server report, the TLS probe and the login test into
// a short list of conclusions, most important first.
func advise(res Result) []Advice {
	var out []Advice
	add := func(level, format string, args ...any) {
		out = append(out, Advice{Level: level, Message: fmt.Sprintf(format, args...)})
	}
	rep, p, s := res.Report, res.TLS, res.Patchwright
	if n := rep.Summary.Fail; n > 0 {
		fixable := 0
		for _, f := range rep.Findings {
			if f.Status == "fail" && f.Fixable {
				fixable++
			}
		}
		add("fail", "%d check(s) failed on the server; Configure can fix %d of them. The others are owned by Group Policy or need a certificate.", n, fixable)
	}
	if p == nil {
		return out
	}
	listenerOK := false
	if f, ok := rep.Finding("listener.https"); ok && f.Status == "ok" {
		listenerOK = true
	}
	switch {
	case !p.Reachable && listenerOK:
		fw := ""
		if f, ok := rep.Finding("firewall.allow"); ok && f.Status == "ok" {
			fw = " Windows Firewall on the server allows it, so look at network firewalls, security groups or routing between Patchwright and the server."
		}
		add("fail", "The listener is configured, but Patchwright cannot connect to %s:%d: %s.%s", p.Address, p.Port, p.Error, fw)
	case !p.Reachable:
		add("info", "Patchwright cannot connect to %s:%d yet (%s).", p.Address, p.Port, p.Error)
	}
	if !p.Reachable {
		return out
	}
	for _, l := range rep.Listeners {
		if l.Transport == "HTTPS" && l.Port == p.Port && l.Thumbprint != "" && l.Thumbprint != p.Thumbprint {
			add("warn", "Patchwright receives certificate %s, but the listener is configured with %s. Something else answers on this port (a proxy, a load balancer or another http.sys binding).", p.Thumbprint, l.Thumbprint)
		}
	}
	if !p.NameMatch {
		add("fail", "The certificate does not cover %q, the address Patchwright uses (%s). Use one of its names (%s) as the server address, or issue a certificate with this name in the subject alternative name.",
			p.Address, p.NameError, strings.Join(append(append([]string{}, p.DNSNames...), p.IPAddresses...), ", "))
	}
	if p.Expired {
		add("fail", "The certificate is outside its validity period (%s to %s).", p.NotBefore.Format(time.DateOnly), p.NotAfter.Format(time.DateOnly))
	}
	switch {
	case !p.Trusted && p.SelfSigned && !s.WinRMInsecure:
		add("warn", "The certificate is self-signed, so Patchwright cannot verify it. For a lab, turn on \"Skip TLS verification\" for this server; in production, use a certificate from your CA.")
	case !p.Trusted && !p.SelfSigned:
		add("warn", "Patchwright does not trust the certificate's issuer (%s): %s. Mount your root CA certificate into the Patchwright containers and set SSL_CERT_DIR (docs/clients/winrm-https.md).", p.Issuer, p.TrustError)
	case p.OK() && s.WinRMInsecure:
		add("info", "The certificate verifies; you can turn off \"Skip TLS verification\" for this server.")
	}
	switch {
	case res.Login.OK && s.UsesHTTPS:
		add("ok", "Patchwright logs on over HTTPS and already uses it for this server.")
	case res.Login.OK:
		add("ok", "Patchwright can log on over HTTPS on port %d. Switch this server to WinRM over HTTPS.", p.Port)
	case res.Login.Tested:
		hint := ""
		switch {
		case strings.Contains(res.Login.Error, "stores no password"), strings.Contains(res.Login.Error, "cannot be used for winrm"):
			hint = " The server's account has no password (an SSH key or certificate login), which cannot log on over WinRM: give the server an account with a WinRM password, Kerberos or gMSA, then run the check again."
		case strings.Contains(res.Login.Error, "401"):
			hint = " A 401 means the listener works but the logon was refused: check the account, Negotiate/Kerberos authentication, and channel binding hardening (Strict)."
		}
		add("fail", "WinRM login over HTTPS failed: %s.%s", res.Login.Error, hint)
	}
	return out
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
