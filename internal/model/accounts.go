package model

import (
	"fmt"
	"strings"
)

// AccountType says where an account lives. It decides how the login name is
// written for each transport (see Credential.WindowsLogin and SSHLogin), so
// an operator types one name and Patchwright derives the rest.
type AccountType string

const (
	// AccountDirectory is a directory (Active Directory) account used on
	// Windows and on Linux hosts joined to the same directory (winbind, sssd).
	// The canonical name is the UPN, user@corp.example.com.
	AccountDirectory AccountType = "directory"
	// AccountWindowsLocal is an account local to each Windows server.
	AccountWindowsLocal AccountType = "windows_local"
	// AccountLinuxLocal is an account local to each Linux server.
	AccountLinuxLocal AccountType = "linux_local"
)

// AccountTypes lists the valid account types.
var AccountTypes = []AccountType{AccountDirectory, AccountWindowsLocal, AccountLinuxLocal}

// Authentication methods a credential can use. Password is the account's
// password (Kerberos or NTLM on Windows, password sign-in over SSH); the
// others apply to SSH only.
const (
	AuthPassword = "password"
	AuthSSHKey   = "ssh_key"
	AuthSSHCert  = "ssh_cert"
)

// KindFor returns the stored credential kind for an account type and
// authentication method. A directory password is the Kerberos kind, which
// also serves SSH password sign-in, so one credential works everywhere.
func KindFor(at AccountType, auth string) (CredentialKind, error) {
	switch auth {
	case AuthSSHKey:
		return CredSSHKey, nil
	case AuthSSHCert:
		return CredSSHCert, nil
	case AuthPassword, "":
		switch at {
		case AccountDirectory:
			return CredWinRMKerberos, nil
		case AccountWindowsLocal:
			return CredWinRMPassword, nil
		case AccountLinuxLocal:
			return CredSSHPassword, nil
		}
		return "", fmt.Errorf("account_type must be directory, windows_local or linux_local")
	}
	return "", fmt.Errorf("auth must be password, ssh_key or ssh_cert")
}

// AuthFor is the authentication method a kind stands for.
func AuthFor(k CredentialKind) string {
	switch k {
	case CredSSHKey:
		return AuthSSHKey
	case CredSSHCert:
		return AuthSSHCert
	}
	return AuthPassword
}

func hasDomain(u string) bool {
	return strings.Contains(u, "@") || (strings.Contains(u, `\`) && !strings.HasPrefix(u, `.\`))
}

// InferAccountType guesses the account type of a credential stored before
// account types existed (and of API clients that still send only a kind).
// The database migration applies the same rules.
func InferAccountType(kind CredentialKind, username, sshUsername string) AccountType {
	switch kind {
	case CredWinRMKerberos:
		return AccountDirectory
	case CredWinRMPassword:
		if hasDomain(username) || sshUsername != "" {
			return AccountDirectory
		}
		return AccountWindowsLocal
	}
	if sshUsername != "" || hasDomain(username) {
		return AccountDirectory
	}
	return AccountLinuxLocal
}

// WindowsLogin is the name WinRM and SMB sign in with. A local Windows
// account is written ".\user" (this computer's user); a directory account is
// used as typed (the UPN, which Kerberos needs and NTLM accepts).
func (c Credential) WindowsLogin() string {
	if c.AccountType == AccountWindowsLocal && !hasDomain(c.Username) && !strings.HasPrefix(c.Username, `.\`) {
		return `.\` + c.Username
	}
	return c.Username
}

// SSHLogin is the name SSH signs in with: the override when one is set (a
// Linux host that wants DOMAIN\user rather than the UPN), else the canonical
// name. Windows OpenSSH refuses the ".\" prefix, so it is dropped.
func (c Credential) SSHLogin() string {
	u := c.Username
	if c.SSHUsername != "" {
		u = c.SSHUsername
	}
	return strings.TrimPrefix(u, `.\`)
}

// Derive fills the read-only fields clients show: the authentication method
// and the name each transport will use.
func (c *Credential) Derive() {
	if c.AccountType == "" {
		c.AccountType = InferAccountType(c.Kind, c.Username, c.SSHUsername)
	}
	c.Auth = AuthFor(c.Kind)
	c.WindowsName = c.WindowsLogin()
	c.SSHName = c.SSHLogin()
}
