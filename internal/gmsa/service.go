package gmsa

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/model"
)

// Service ties profiles in the database to the directory. Every method
// that changes AD dials, binds as the integration account, does its work
// and closes; nothing is kept open between calls.
type Service struct {
	Store Store
	// Credential returns the integration account's username and password.
	Credential func(ctx context.Context, id int64) (username, password string, err error)
	// GetServer looks up a managed server (name/address find its computer
	// account).
	GetServer func(ctx context.Context, id int64) (model.Server, error)
	Audit     func(ctx context.Context, e model.AuditEntry) error
	Dial      Dialer // default DialLDAP
	Now       func() time.Time
	Log       *slog.Logger
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) dial(ctx context.Context, a Account) (Directory, error) {
	if s.Credential == nil {
		return nil, errors.New("gmsa: credentials unavailable")
	}
	user, pass, err := s.Credential(ctx, a.CredentialID)
	if err != nil {
		return nil, fmt.Errorf("integration account: %w", err)
	}
	dial := s.Dial
	if dial == nil {
		dial = DialLDAP
	}
	d, err := dial(ctx, a.LDAP, user, pass)
	if err != nil {
		return nil, fmt.Errorf("ad: %w", err)
	}
	return d, nil
}

func (s *Service) audit(ctx context.Context, actor, action string, a Account, details map[string]any) {
	if s.Audit == nil {
		return
	}
	if details == nil {
		details = map[string]any{}
	}
	details["name"] = a.Name
	raw, _ := json.Marshal(details)
	if err := s.Audit(context.WithoutCancel(ctx), model.AuditEntry{Actor: actor, Action: action, Target: fmt.Sprintf("gmsa:%d", a.ID), Details: raw}); err != nil && s.Log != nil {
		s.Log.Error("gmsa: audit write failed", "action", action, "err", err)
	}
}

func conflict(format string, args ...any) error {
	return &api.Error{Status: http.StatusConflict, Code: "conflict", Msg: fmt.Sprintf(format, args...)}
}

// Create saves a new profile (nothing happens in AD yet).
func (s *Service) Create(ctx context.Context, a Account, actor string) (Account, error) {
	a = editable(a)
	if err := a.Normalize(); err != nil {
		return a, api.BadRequest("%v", err)
	}
	out, err := s.Store.CreateAccount(ctx, a)
	if err == nil {
		s.audit(ctx, actor, "gmsa.create", out, nil)
	}
	return out, err
}

// editable keeps only the fields a client may set.
func editable(in Account) Account {
	return Account{
		Name: in.Name, Description: in.Description, LDAP: in.LDAP, CredentialID: in.CredentialID,
		AccountOU: in.AccountOU, GroupOU: in.GroupOU, GroupName: in.GroupName, DNSHostName: in.DNSHostName,
		PasswordIntervalDays: in.PasswordIntervalDays, EncryptionTypes: in.EncryptionTypes, AdoptExisting: in.AdoptExisting,
		AllowDomainControllers: in.AllowDomainControllers,
	}
}

// Update edits a profile. Once provisioned, the fields that name or place
// the AD objects are frozen: tear down first to change them.
func (s *Service) Update(ctx context.Context, id int64, in Account, actor string) (Account, error) {
	cur, err := s.Store.GetAccount(ctx, id)
	if err != nil {
		return cur, err
	}
	next := editable(in)
	if err := next.Normalize(); err != nil {
		return cur, api.BadRequest("%v", err)
	}
	if cur.State == StateProvisioned {
		if !strings.EqualFold(next.Name, cur.Name) || !strings.EqualFold(next.GroupName, cur.GroupName) ||
			!strings.EqualFold(next.AccountOU, cur.AccountOU) || !strings.EqualFold(next.GroupOU, cur.GroupOU) ||
			next.PasswordIntervalDays != cur.PasswordIntervalDays || next.EncryptionTypes != cur.EncryptionTypes ||
			(next.DNSHostName != "" && !strings.EqualFold(next.DNSHostName, cur.DNSHostName)) {
			return cur, conflict("the gMSA is provisioned: name, group, OUs, DNS host name, password interval and encryption types cannot change; tear it down first")
		}
		next.DNSHostName = cur.DNSHostName
	}
	// Keep what Check/Provision recorded.
	next.ID, next.State, next.Domain, next.DNSDomain, next.DomainDN = cur.ID, cur.State, cur.Domain, cur.DNSDomain, cur.DomainDN
	next.AccountDN, next.AccountSID, next.GroupDN, next.GroupSID = cur.AccountDN, cur.AccountSID, cur.GroupDN, cur.GroupSID
	next.CreatedAccount, next.CreatedGroup, next.ProvisionedAt, next.LastCheck = cur.CreatedAccount, cur.CreatedGroup, cur.ProvisionedAt, cur.LastCheck
	out, err := s.Store.SaveAccount(ctx, next)
	if err == nil {
		s.audit(ctx, actor, "gmsa.update", out, nil)
	}
	return out, err
}

// Delete removes a profile that has nothing in AD.
func (s *Service) Delete(ctx context.Context, id int64, actor string) error {
	a, err := s.Store.GetAccount(ctx, id)
	if err != nil {
		return err
	}
	if a.State == StateProvisioned {
		return conflict("the gMSA is provisioned; tear it down first")
	}
	if err := s.Store.DeleteAccount(ctx, id); err != nil {
		return err
	}
	s.audit(ctx, actor, "gmsa.delete", a, nil)
	return nil
}

// Check runs the preflight checks and stores the report.
func (s *Service) Check(ctx context.Context, id int64) (Account, error) {
	a, err := s.Store.GetAccount(ctx, id)
	if err != nil {
		return a, err
	}
	d, err := s.dial(ctx, a)
	var rep Report
	if err != nil {
		rep = Report{CheckedAt: s.now().UTC()}
		rep.add("connect", CheckFail, "%v", err)
	} else {
		defer d.Close()
		rep = Check(ctx, d, &a, s.now())
	}
	a.LastCheck = &rep
	return s.Store.SaveAccount(ctx, a)
}

// Provision creates or repairs the gMSA and its hosts group.
func (s *Service) Provision(ctx context.Context, id int64, actor string) (Account, error) {
	a, err := s.Store.GetAccount(ctx, id)
	if err != nil {
		return a, err
	}
	d, err := s.dial(ctx, a)
	if err != nil {
		return a, &api.Error{Status: http.StatusBadGateway, Code: "ad_error", Msg: err.Error()}
	}
	defer d.Close()
	next, perr := Provision(ctx, d, a, s.now())
	// Save even on failure: a group created before the gMSA failed must
	// be remembered, or teardown would not know it is ours.
	saved, err := s.Store.SaveAccount(context.WithoutCancel(ctx), next)
	if err != nil {
		return a, err
	}
	s.audit(ctx, actor, "gmsa.provision", saved, map[string]any{
		"account_dn": saved.AccountDN, "group_dn": saved.GroupDN, "created_account": saved.CreatedAccount,
		"created_group": saved.CreatedGroup, "error": errString(perr)})
	if perr != nil {
		return saved, &api.Error{Status: http.StatusBadGateway, Code: "ad_error", Msg: perr.Error()}
	}
	return saved, nil
}

// Teardown undoes Provision. With members still recorded (agents running
// as the gMSA) it refuses unless force: those services would stop being
// able to log on at their next password fetch.
func (s *Service) Teardown(ctx context.Context, id int64, force bool, actor string) (Account, error) {
	a, err := s.Store.GetAccount(ctx, id)
	if err != nil {
		return a, err
	}
	members, err := s.Store.ListMembers(ctx, id)
	if err != nil {
		return a, err
	}
	if len(members) > 0 && !force {
		return a, conflict("%d host(s) still use this gMSA; remove their agents first, or tear down with force=true", len(members))
	}
	d, err := s.dial(ctx, a)
	if err != nil {
		return a, &api.Error{Status: http.StatusBadGateway, Code: "ad_error", Msg: err.Error()}
	}
	defer d.Close()
	dns := make([]string, len(members))
	for i, m := range members {
		dns[i] = m.ComputerDN
	}
	before := a
	next, terr := Teardown(ctx, d, a, dns)
	cctx := context.WithoutCancel(ctx)
	if terr == nil {
		for _, m := range members {
			if err := s.Store.DeleteMember(cctx, id, m.ComputerDN); err != nil {
				return a, err
			}
		}
	}
	saved, err := s.Store.SaveAccount(cctx, next)
	if err != nil {
		return a, err
	}
	s.audit(ctx, actor, "gmsa.teardown", before, map[string]any{
		"account_dn": before.AccountDN, "group_dn": before.GroupDN, "deleted_account": before.CreatedAccount,
		"deleted_group": before.CreatedGroup, "members": len(members), "force": force, "error": errString(terr)})
	if terr != nil {
		return saved, &api.Error{Status: http.StatusBadGateway, Code: "ad_error", Msg: terr.Error()}
	}
	return saved, nil
}

// Enrollment is the result of AddServer.
type Enrollment struct {
	Principal  string `json:"principal"`   // DOMAIN\name$ for --gmsa
	ComputerDN string `json:"computer_dn"` // the host's computer account
	Added      bool   `json:"added"`       // false: it was already a member
}

// AddServer puts the server's computer account into the gMSA's hosts
// group, so the host may fetch the password.
func (s *Service) AddServer(ctx context.Context, id, serverID int64, actor string) (Enrollment, error) {
	a, err := s.Store.GetAccount(ctx, id)
	if err != nil {
		return Enrollment{}, fmt.Errorf("gMSA %d: %w", id, err)
	}
	if a.State != StateProvisioned {
		return Enrollment{}, conflict("gMSA %s is not provisioned yet", a.Name)
	}
	srv, err := s.GetServer(ctx, serverID)
	if err != nil {
		return Enrollment{}, err
	}
	if srv.OSFamily == "linux" {
		return Enrollment{}, api.BadRequest("server %s runs Linux; gMSAs are for Windows hosts", srv.Name)
	}
	d, err := s.dial(ctx, a)
	if err != nil {
		return Enrollment{}, err
	}
	defer d.Close()
	comp, err := FindComputer(ctx, d, a.DomainDN, srv.Name, srv.Address)
	if err != nil {
		return Enrollment{}, err
	}
	if comp.DomainController && !a.AllowDomainControllers {
		return Enrollment{}, api.BadRequest("%s is a domain controller: on a DC the agent's account becomes a domain administrator. "+
			"Use a separate gMSA profile with allow_domain_controllers for DCs (docs/gmsa.md)", comp.DN)
	}
	dn := comp.DN
	added, err := AddMember(ctx, d, a.GroupDN, dn)
	if err != nil {
		return Enrollment{}, err
	}
	if err := s.Store.PutMember(context.WithoutCancel(ctx), Member{GMSAID: id, ComputerDN: dn, ServerID: &serverID, AddedBy: actor}); err != nil {
		return Enrollment{}, err
	}
	s.audit(ctx, actor, "gmsa.add_host", a, map[string]any{"server_id": serverID, "computer_dn": dn, "added": added})
	return Enrollment{Principal: a.Principal(), ComputerDN: dn, Added: added}, nil
}

// RemoveServer takes the server out of one gMSA's hosts group. Only
// memberships Patchwright recorded are touched.
func (s *Service) RemoveServer(ctx context.Context, id, serverID int64, actor string) (int, error) {
	members, err := s.Store.MembersForServer(ctx, serverID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, m := range members {
		if m.GMSAID != id {
			continue
		}
		if err := s.removeMember(ctx, m, actor); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// ReleaseServer takes the server out of every gMSA hosts group it was put
// in (agent removal calls this).
func (s *Service) ReleaseServer(ctx context.Context, serverID int64, actor string) (int, error) {
	members, err := s.Store.MembersForServer(ctx, serverID)
	if err != nil {
		return 0, err
	}
	var errs []error
	n := 0
	for _, m := range members {
		if err := s.removeMember(ctx, m, actor); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

func (s *Service) removeMember(ctx context.Context, m Member, actor string) error {
	a, err := s.Store.GetAccount(ctx, m.GMSAID)
	if err != nil {
		return err
	}
	if a.GroupDN != "" {
		d, err := s.dial(ctx, a)
		if err != nil {
			return err
		}
		err = RemoveMember(ctx, d, a.GroupDN, m.ComputerDN)
		d.Close()
		if err != nil {
			return err
		}
	}
	if err := s.Store.DeleteMember(context.WithoutCancel(ctx), m.GMSAID, m.ComputerDN); err != nil {
		return err
	}
	s.audit(ctx, actor, "gmsa.remove_host", a, map[string]any{"server_id": m.ServerID, "computer_dn": m.ComputerDN})
	return nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
