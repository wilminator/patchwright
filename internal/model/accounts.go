package model

import "strings"

// AccountType says where an account lives. It decides how the login name is
// written, so an operator types one name per credential.
type AccountType string

const (
	// AccountDirectory is a directory account (Active Directory or Samba AD)
	// used on Windows and on Linux hosts joined to the same directory
	// (winbind, sssd). The name is the UPN, user@corp.example.com.
	AccountDirectory AccountType = "directory"
	// AccountWindowsLocal is an account local to each Windows server.
	AccountWindowsLocal AccountType = "windows_local"
	// AccountLinuxLocal is an account local to each Linux server.
	AccountLinuxLocal AccountType = "linux_local"
)

// AccountTypes lists the valid account types.
var AccountTypes = []AccountType{AccountDirectory, AccountWindowsLocal, AccountLinuxLocal}

// SSHAuth is how SSH signs in with a credential.
type SSHAuth string

const (
	SSHAuthPassword SSHAuth = "password" // the stored password
	SSHAuthKey      SSHAuth = "key"      // a stored private key (+ optional passphrase)
	SSHAuthCert     SSHAuth = "cert"     // a certificate Patchwright's CA signs per connection
)

// WindowsAuth is how WinRM and SMB sign in with the stored password.
type WindowsAuth string

const (
	WindowsKerberos WindowsAuth = "kerberos" // needs a host name, not an IP address
	WindowsNTLM     WindowsAuth = "ntlm"     // local accounts, IP addresses
)

// HasDomain reports whether a login name names a directory: user@domain, or
// DOMAIN\user (but not the local ".\user").
func HasDomain(u string) bool {
	return strings.Contains(u, "@") || (strings.Contains(u, `\`) && !strings.HasPrefix(u, `.\`))
}

// SSHLoginName is the name SSH signs in with: the override when one is set,
// else the credential's name. Windows OpenSSH refuses the ".\" prefix of a
// local account, so it is dropped.
func (c Credential) SSHLoginName() string {
	u := c.Username
	if c.SSHUsername != "" {
		u = c.SSHUsername
	}
	return strings.TrimPrefix(u, `.\`)
}

// Derive fills the read-only fields.
func (c *Credential) Derive() { c.SSHLogin = c.SSHLoginName() }

// ApplyDefaults fills what is left out: an account is a local Linux account,
// SSH signs in with the password, and a directory account uses Kerberos where
// a local one uses NTLM.
func (c *Credential) ApplyDefaults() {
	if c.AccountType == "" {
		c.AccountType = AccountLinuxLocal
	}
	if c.SSHAuth == "" {
		c.SSHAuth = SSHAuthPassword
	}
	if c.WindowsAuth == "" {
		c.WindowsAuth = WindowsNTLM
		if c.AccountType == AccountDirectory {
			c.WindowsAuth = WindowsKerberos
		}
	}
}
