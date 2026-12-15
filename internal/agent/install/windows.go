package install

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
)

// Windows defaults.
const (
	WindowsAccount     = "patchwright-svc"
	WindowsServiceName = "PatchwrightAgent"
	windowsDisplay     = "Patchwright Agent"
	windowsDescription = "Runs Patchwright patch jobs on this machine over an outbound tunnel."

	// Well-known SIDs, used instead of names because names are localized
	// ("Administratoren" on German Windows) but SIDs never are.
	SIDLocalSystem    = "S-1-5-18"
	SIDAdministrators = "S-1-5-32-544"
)

// Account rights (LSA "privileges" that control how an account may log
// on). Allow + deny pairs: deny always wins over allow.
const (
	// SeServiceLogonRight lets the account be the identity of a service.
	// Without it the SCM refuses to start the service (error 1069).
	RightServiceLogon = "SeServiceLogonRight"
	// The deny rights stop anyone who learns the password from using the
	// account at the console, over RDP, or over the network (SMB, WinRM).
	// Being in Administrators would otherwise grant all three.
	RightDenyInteractive       = "SeDenyInteractiveLogonRight"
	RightDenyRemoteInteractive = "SeDenyRemoteInteractiveLogonRight"
	RightDenyNetwork           = "SeDenyNetworkLogonRight"
)

// WindowsRights is the full set granted to the service account.
var WindowsRights = []string{RightServiceLogon, RightDenyInteractive, RightDenyRemoteInteractive, RightDenyNetwork}

// WindowsOptions configures a Windows install.
type WindowsOptions struct {
	Binary    string
	ConfigDir string
	Account   string // local account name; default WindowsAccount
	RunAs     string // RunAsService (default) or RunAsSystem
	// GMSA, if set, is a group managed service account "DOMAIN\name$" to run
	// as instead of a local account (implies RunAsGMSA).
	GMSA string
	// Previous is the record of an earlier install, if any, so a reinstall
	// remembers that the account is ours to delete.
	Previous *Record
}

// Validate rejects inconsistent options.
func (o WindowsOptions) Validate() error {
	switch o.RunAs {
	case "", RunAsService, RunAsSystem:
	default:
		return fmt.Errorf("--run-as must be %q or %q on Windows", RunAsService, RunAsSystem)
	}
	if o.GMSA != "" {
		if o.RunAs == RunAsSystem {
			return errors.New("--gmsa and --run-as=system are mutually exclusive")
		}
		if !strings.Contains(o.GMSA, `\`) || !strings.HasSuffix(o.GMSA, "$") {
			return fmt.Errorf(`--gmsa must look like DOMAIN\name$ (got %q)`, o.GMSA)
		}
	}
	return nil
}

// ServiceConfig is what WindowsHost.CreateService registers.
type ServiceConfig struct {
	Name, DisplayName, Description string
	Binary                         string
	Args                           []string
	// StartName is the account: "" for LocalSystem, `.\name` for a local
	// account, `DOMAIN\name$` for a gMSA.
	StartName string
	// Password is the local account's password ("" for LocalSystem and
	// gMSA, whose password Windows fetches from Active Directory).
	Password string
}

// WindowsHost is every side effect InstallWindows/UninstallWindows needs.
type WindowsHost interface {
	// IsDomainController reports ProductType == VER_NT_DOMAIN_CONTROLLER.
	IsDomainController() (bool, error)
	UserExists(name string) bool
	// CreateUser makes a local user whose password never expires and
	// cannot be changed by the user.
	CreateUser(name, password, comment string) error
	SetPassword(name, password string) error
	DeleteUser(name string) error
	LookupSID(account string) (string, error)
	AddToAdministrators(sid string) error // no error if already a member
	RemoveFromAdministrators(sid string) error
	AddRights(sid string, rights []string) error
	RemoveRights(sid string, rights []string) error
	// SetDirACL replaces dir's DACL with full control for sids only, and
	// stops inheritance from the parent.
	SetDirACL(dir string, sids []string) error
	// RemoveService stops and deletes the service if it exists.
	RemoveService(name string) error
	// CreateService registers, configures restart-on-failure and starts it.
	CreateService(c ServiceConfig) error
	// StopProcesses ends every process whose executable name starts with
	// prefix. It is no error when there is none.
	StopProcesses(prefix string) error
	Warn(msg string)
}

// GeneratePassword returns a random password for the local service account.
// Nobody ever types it: the SCM stores it (as an LSA secret) to log the
// service on. 48 characters from a 72-symbol alphabet is ~296 bits, far
// beyond guessing; the class check satisfies any "complexity" policy.
func GeneratePassword() (string, error) {
	const (
		lower  = "abcdefghijkmnopqrstuvwxyz"
		upper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		digits = "23456789"
		symbol = "!#%+-=?@^_~"
	)
	alphabet := lower + upper + digits + symbol
	for {
		b := make([]byte, 48)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		for i := range b {
			// 256 % 72 != 0, so this is very slightly biased; irrelevant at
			// this length.
			b[i] = alphabet[int(b[i])%len(alphabet)]
		}
		s := string(b)
		if strings.ContainsAny(s, lower) && strings.ContainsAny(s, upper) &&
			strings.ContainsAny(s, digits) && strings.ContainsAny(s, symbol) {
			return s, nil
		}
	}
}

// InstallWindows registers the service under the chosen identity. The
// binary must already be at o.Binary and the agent enrolled into
// o.ConfigDir. password is the generator (GeneratePassword in production,
// a constant in tests).
func InstallWindows(h WindowsHost, o WindowsOptions, password func() (string, error)) (*Record, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	if o.Account == "" {
		o.Account = WindowsAccount
	}
	runAs := o.RunAs
	if runAs == "" {
		runAs = RunAsService
	}
	if o.GMSA != "" {
		runAs = RunAsGMSA
	}
	if runAs == RunAsService {
		// Domain controllers have no local account database: every "local"
		// account would really be a domain account, replicated to every DC.
		// We will not create domain accounts silently.
		dc, err := h.IsDomainController()
		if err != nil {
			return nil, err
		}
		if dc {
			h.Warn("this is a domain controller, which has no local accounts; falling back to LocalSystem. Use --gmsa DOMAIN\\name$ to run as a group managed service account instead.")
			runAs = RunAsSystem
		}
	}

	if err := h.RemoveService(WindowsServiceName); err != nil {
		return nil, err
	}

	rec := &Record{OS: "windows", RunAs: runAs}
	svc := ServiceConfig{
		Name: WindowsServiceName, DisplayName: windowsDisplay, Description: windowsDescription,
		Binary: o.Binary, Args: []string{"run", "--config-dir", o.ConfigDir},
	}
	aclSIDs := []string{SIDLocalSystem, SIDAdministrators}

	switch runAs {
	case RunAsService:
		pw, err := password()
		if err != nil {
			return nil, err
		}
		created := o.Previous != nil && o.Previous.Created && o.Previous.Account == o.Account
		if h.UserExists(o.Account) {
			// We cannot read the old password back, so set a new one; the
			// service is about to be re-registered with it anyway.
			if err := h.SetPassword(o.Account, pw); err != nil {
				return nil, err
			}
		} else {
			if err := h.CreateUser(o.Account, pw, "Patchwright agent service account"); err != nil {
				return nil, err
			}
			created = true
		}
		sid, err := h.LookupSID(o.Account)
		if err != nil {
			return nil, err
		}
		if err := grantAdmin(h, sid); err != nil {
			return nil, err
		}
		rec.Account, rec.Created = o.Account, created
		svc.StartName, svc.Password = `.\`+o.Account, pw
		aclSIDs = append(aclSIDs, sid)
	case RunAsGMSA:
		sid, err := h.LookupSID(o.GMSA)
		if err != nil {
			return nil, fmt.Errorf("look up gMSA %s (is it installed on this host with Install-ADServiceAccount?): %w", o.GMSA, err)
		}
		if err := grantAdmin(h, sid); err != nil {
			return nil, err
		}
		rec.Account = o.GMSA
		svc.StartName = o.GMSA
		aclSIDs = append(aclSIDs, sid)
	case RunAsSystem:
		rec.Account = "LocalSystem"
	}

	if err := h.SetDirACL(o.ConfigDir, aclSIDs); err != nil {
		return nil, fmt.Errorf("secure %s: %w", o.ConfigDir, err)
	}
	if err := h.CreateService(svc); err != nil {
		return nil, err
	}
	return rec, nil
}

// grantAdmin makes sid a local administrator and sets its logon rights.
//
// Why administrator: installing Windows updates, running installers and
// controlling services all require it, and there is no narrower built-in
// group that allows them. A service is started with a full, unfiltered
// token (UAC's split token only applies to interactive logons), so there is
// no prompt and no "Run as administrator" step.
func grantAdmin(h WindowsHost, sid string) error {
	if err := h.AddToAdministrators(sid); err != nil {
		return fmt.Errorf("add to Administrators: %w", err)
	}
	if err := h.AddRights(sid, WindowsRights); err != nil {
		return fmt.Errorf("grant logon rights: %w", err)
	}
	return nil
}

// UninstallWindows removes the service and undoes what InstallWindows did
// to the account. rec may be nil (pre-record install: LocalSystem).
func UninstallWindows(h WindowsHost, rec *Record) error {
	if err := h.RemoveService(WindowsServiceName); err != nil {
		return err
	}
	if rec == nil || (rec.RunAs != RunAsService && rec.RunAs != RunAsGMSA) {
		return nil
	}
	sid, err := h.LookupSID(rec.Account)
	if err != nil {
		h.Warn(fmt.Sprintf("account %s not found; nothing to clean up (%v)", rec.Account, err))
		return nil
	}
	// Remove the rights before deleting the account: once the account is
	// gone, its entries would linger in local policy as a bare SID.
	if err := h.RemoveRights(sid, WindowsRights); err != nil {
		return err
	}
	if rec.RunAs == RunAsService && rec.Created {
		return h.DeleteUser(rec.Account) // also drops its group memberships
	}
	// A gMSA (or a pre-existing account) belongs to someone else; only take
	// back the admin membership we granted.
	return h.RemoveFromAdministrators(sid)
}
