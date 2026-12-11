package winrm

// Kerberos authentication for WinRM.
//
// How it works, in the order things happen on the wire:
//
//  1. Patchwright asks a domain controller (the KDC, port 88) for a
//     ticket-granting ticket (TGT), proving it knows the account's
//     password. The password itself never leaves the container.
//  2. With the TGT it asks the KDC for a service ticket for the target's
//     service principal name (SPN), "HTTP/server.corp.example.com". Only a
//     computer that is really that server can read the ticket, so this is
//     also how Patchwright knows it reached the right machine (mutual
//     authentication) - something NTLM cannot do.
//  3. The service ticket goes to WinRM in an "Authorization: Negotiate"
//     HTTP header (SPNEGO).
//
// Everything is pure Go (github.com/jcmturner/gokrb5 through the WinRM
// library), so the container needs no MIT Kerberos packages, no kinit and
// no domain join. It does need: DNS that can resolve the domain (to find
// the KDC and the server's FQDN), a clock within 5 minutes of the domain
// controllers, and the server's real hostname (an IP address has no SPN).

import (
	"github.com/wilminator/patchwright/internal/transport/krb"
)

// AuthMethod selects how WinRM authenticates.
type AuthMethod string

const (
	// AuthNTLM is the default (decision 11): works for local and domain
	// accounts with no directory configuration at all.
	AuthNTLM AuthMethod = ""
	// AuthKerberos is for domain accounts: mutual authentication, no
	// NTLM, but it needs DNS, time sync and the server's FQDN.
	AuthKerberos AuthMethod = "kerberos"
)

// ErrKerberosNeedsHostname is returned when a Kerberos server address is
// an IP address. Kerberos tickets are issued for names (SPNs), so WinRM
// must be reached by the name AD knows the computer by.
var ErrKerberosNeedsHostname = krb.ErrNeedsHostname

// The realm, krb5.conf and error-hint logic is shared with the RPC
// transport and lives in package krb; these names keep this package's
// call sites short.
func kerberosPrincipal(username, explicitRealm string) (string, string, error) {
	return krb.Principal(username, explicitRealm)
}

func krb5ConfPath(configured, realm string) (string, error) { return krb.ConfPath(configured, realm) }

func kerberosHint(err error) error { return krb.Hint(err, "HTTP") }

func checkKerberosHost(host string) error { return krb.CheckHost(host) }

// ValidateKerberosUser reports whether username names a Kerberos realm,
// so the API can reject "CORP\\alice" when the credential is saved.
func ValidateKerberosUser(username string) error {
	_, _, err := krb.Principal(username, "")
	return err
}

// spnFor returns the SPN WinRM registers implicitly: every domain
// computer has HOST/<fqdn>, and AD maps HTTP/ onto HOST/ by default, so no
// setspn is needed unless WinRM runs under a custom service account or
// the server is reached through an alias (CNAME / load balancer name).
func spnFor(host string) string { return "HTTP/" + host }
