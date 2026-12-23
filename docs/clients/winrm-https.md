# WinRM over HTTPS: setup and check tool

Patchwright reaches Windows agentlessly through WinRM on **TCP 5986 over
HTTPS** ([why](windows-server.md#agentless-winrm-over-https)). Getting that
listener right involves several independent pieces (service, listener,
certificate, authentication, firewall, renewal), and in a domain Group
Policy often owns some of them. This page describes the tool that checks
all of them, fixes the local ones, and tells you which ones only a GPO
can change.

The tool is one PowerShell script, `winrm-https.ps1`
(`internal/winrmhttps/winscripts/`). It runs on Windows PowerShell 4.0
(Server 2012 R2) through 5.1, on server and client editions. You can use
it three ways:

| Where | How | When |
|---|---|---|
| Patchwright UI | server page, **WinRM HTTPS** tab | the server is already reachable some way (WinRM over HTTP, SSH) |
| By hand | **Download script** on that tab, or `GET /api/v1/winrm-https/script`; run elevated | Patchwright cannot reach the machine yet; troubleshooting at the console |
| At scale | GPO startup script or scheduled task running `-Mode Configure` | new machines should come up ready |

## What it checks

Each check produces a finding: **ok**, **warn**, **fail** or **info**, plus
**where the value came from** (`gpo`, `local`, `default`) and how to fix
it. A finding marked *Configure can fix* is a local setting the tool may
change; anything from Group Policy is never changed locally, because the
next policy refresh (every ~90 minutes) would undo it or, for firewall
rules, the local rule may be ignored altogether.

| Area | Check | Where Group Policy shows up |
|---|---|---|
| service | WinRM service running, start type Automatic | *System Services* GPO (not detected, see [Known limitations](#known-limitations)) |
| policy | Remote shell allowed | *Windows Remote Shell > Allow Remote Shell Access* = Disabled breaks Patchwright entirely |
| listener | An enabled HTTPS listener on the port; HTTP listener (info); IPv4/IPv6 filters (empty = warn; not compared with Patchwright's address, see [Known limitations](#known-limitations)) | *Allow remote server management through WinRM* (`AllowAutoConfig`, `IPv4Filter`, `IPv6Filter`); listeners it creates show **Set by: Group Policy** |
| certificate | The listener's certificate exists, has a private key, the Server Authentication EKU, is in date, and its **subject alternative name** covers the address Patchwright uses; expiry within 30 days; a newer matching certificate exists; self-signed; chain trusted on the machine; CN-only certificates | Autoenrollment policy (`AEPolicy`) |
| listener | `http.sys` TLS binding serves the same certificate; port is listening | |
| auth | Negotiate (NTLM) on, Kerberos on, Basic off, `AllowUnencrypted` off, channel binding hardening not `Strict`, UAC remote restrictions (info) | *WinRM Service* policies `AllowNegotiate`, `AllowKerberos`, `AllowBasic`, `AllowUnencryptedTraffic`, `CbtHardeningLevel` |
| firewall | An enabled inbound allow rule for TCP port in every active profile; block rules; whether local rules count at all | Firewall GPO rules (shown with **[GPO]**) and *Apply local firewall rules: No* |
| certificate | Renewal task present when the listener is bound to a thumbprint | |
| policy | TrustedHosts (info only: a client-side setting Patchwright does not need) | `TrustedHostsList` |

How the tool knows a value is from Group Policy: policies live under
`HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` (and `\WinRS`,
`\Client`); the `WSMan:` drive also reports `SourceOfValue = GPO`. Firewall
rules come from the `ActiveStore`, where each rule carries
`PolicyStoreSourceType` (`GroupPolicy` or `Local`).

### Then Patchwright checks from its own side

The script can only see the server. The UI (and the API) then add:

1. **TLS probe** from Patchwright's network position: can it connect to
   `address:port` at all (network firewalls, security groups), which
   certificate does it receive, does **Patchwright's** trust store accept
   the issuer, and does the certificate cover the exact address
   Patchwright uses. It also compares the thumbprint it received with the
   listener's, which catches a proxy or another program on the port.
2. **A real WinRM login over HTTPS** with the server's credential, exactly
   as a job would connect after switching. Only if that works does the
   page offer **Switch this server to WinRM over HTTPS**, so the button
   can never cut Patchwright off from a server.

## Using it in the UI

![The WinRM HTTPS tab after a check: ready, with two warnings](../images/server-winrm-https.png)

1. Open the server, tab **WinRM HTTPS**, **Run check** (operator role on
   the server). It runs over whatever transport works today, as SYSTEM
   through a one-shot scheduled task (changing WinRM from inside a WinRM
   session can fail with *access denied*; as SYSTEM it always works),
   and takes 10 to 30 seconds. Nothing is changed.
2. Read the advice at the top, then the failed checks. "Set by: Group
   Policy" means: change the GPO, not the server.
3. **Configure** (admin role on the server): choose the certificate
   (automatic, a specific one, or self-signed for a lab), whether to add a
   firewall rule and from which addresses, whether to harden
   authentication, and whether to install the renewal task. Click
   **Preview changes** first; it lists what would happen, including what
   is *blocked* by Group Policy. **Apply** makes the changes and is
   written to the audit log (`server.winrm_https.configure`). Existing
   HTTP listeners are never removed, so the current connection keeps
   working.
4. When the check says **ready**, click **Switch this server to WinRM over
   HTTPS**. If the server used *Skip TLS verification* and the certificate
   now verifies, **Turn on TLS verification**.

## Running the script by hand

From an elevated PowerShell on the machine:

```powershell
# Check only (human-readable). Add -Hostname if clients use another name than the FQDN.
.\winrm-https.ps1
.\winrm-https.ps1 -Hostname srv01.corp.example.com

# Preview, then apply: start WinRM, pick a certificate, create the listener,
# allow 5986 from the Patchwright workers, keep the listener on renewed certificates.
.\winrm-https.ps1 -Mode Configure -OpenFirewall -FirewallRemoteAddress 10.0.5.0/24 -InstallRenewalTask -WhatIf
.\winrm-https.ps1 -Mode Configure -OpenFirewall -FirewallRemoteAddress 10.0.5.0/24 -InstallRenewalTask

# Lab without a CA
.\winrm-https.ps1 -Mode Configure -CreateSelfSigned -OpenFirewall

# Machine-readable
.\winrm-https.ps1 -Json | ConvertFrom-Json
```

If the download is blocked from running, `Unblock-File .\winrm-https.ps1`
or run it with `powershell -ExecutionPolicy Bypass -File .\winrm-https.ps1`.

## Recommended Group Policy setup

A domain-wide setup that this tool reports as fully healthy. Put it in one
GPO linked to the servers' OU (and a copy for workstations if you patch
them).

### 1. Certificate template and autoenrollment

On the issuing CA (*Certification Authority > Certificate Templates >
Manage*):

1. Duplicate **Computer** (or **Web Server**), name it e.g. *WinRM HTTPS*.
2. *Subject Name*: **Build from this Active Directory information**,
   subject name format *DNS name*, and tick **DNS name** under *Include
   this information in alternate subject name*. The SAN is what matters:
   Patchwright (Go), like browsers, ignores the CN, and the tool flags
   CN-only certificates.
3. *Extensions > Application Policies*: **Server Authentication** (Client
   Authentication may stay).
4. *Security*: **Domain Computers** (or a group of the patched machines):
   *Read*, *Enroll*, *Autoenroll*.
5. Issue the template (*Certificate Templates > New > Certificate Template
   to Issue*).

In the GPO: *Computer Configuration > Policies > Windows Settings >
Security Settings > Public Key Policies > Certificate Services Client -
Auto-Enrollment*: **Enabled**, tick *Renew expired certificates, update
pending certificates, and remove revoked certificates* and *Update
certificates that use certificate templates*. The tool reads this as
`AEPolicy = 7` and reports autoenrollment **ok**.

### 2. WinRM service policy

*Computer Configuration > Policies > Administrative Templates > Windows
Components > Windows Remote Management (WinRM) > WinRM Service*:

| Setting | Value | Why |
|---|---|---|
| Allow remote server management through WinRM | Enabled, IPv4 filter `*` (or your management ranges), IPv6 filter `*` | starts the service and creates the **HTTP** listener; it never creates one on 5986 |
| Allow Basic authentication | Disabled | Patchwright uses NTLM or Kerberos |
| Allow unencrypted traffic | Disabled | |
| Disallow Kerberos authentication | Not configured / Disabled | needed for credentials that sign in with Kerberos |
| Disallow Negotiate authentication | Not configured / Disabled | needed for NTLM credentials (local accounts) |
| Specify channel binding token hardening level | Not configured, or *Relaxed* | *Strict* may refuse Patchwright's NTLM over HTTPS; use Kerberos if you need Strict |

*Windows Remote Shell > Allow Remote Shell Access*: Not configured or
**Enabled**. Disabled blocks every remote command, including Patchwright's.

*System Services > Windows Remote Management (WS-Management)*: Automatic.

### 3. Firewall rule

*Computer Configuration > Policies > Windows Settings > Security Settings >
Windows Defender Firewall with Advanced Security > Inbound Rules > New
Rule*: Port, TCP **5986**, Allow, profile **Domain** (add Private if
needed), and on *Scope* set *Remote IP address* to the Patchwright
workers (e.g. `10.0.5.0/24`). Name it e.g. *WinRM HTTPS from Patchwright*.

If the firewall GPO sets *Apply local firewall rules* to **No** (under
the profile's *Customize > Rule merging*), only GPO rules count and the
tool reports a local rule as useless. That is a good hardening choice,
which is exactly why the rule must be in the GPO.

### 4. Create the HTTPS listener

No policy creates a 5986 listener, so run this tool from the GPO. Copy
`winrm-https.ps1` to `\\corp.example.com\NETLOGON\Patchwright\` (read-only
for computers), then either:

- *Computer Configuration > Policies > Windows Settings > Scripts >
  Startup*: PowerShell script `\\corp.example.com\NETLOGON\Patchwright\winrm-https.ps1`,
  parameters `-Mode Configure -InstallRenewalTask`; or
- *Computer Configuration > Preferences > Control Panel Settings >
  Scheduled Tasks > New Immediate Task (Windows 7 and above)*: run as
  `NT AUTHORITY\SYSTEM`, program
  `powershell.exe`, arguments
  `-NoProfile -ExecutionPolicy Bypass -File \\corp.example.com\NETLOGON\Patchwright\winrm-https.ps1 -Mode Configure -InstallRenewalTask`.

Both run as the computer account, which can read NETLOGON. The firewall is
left to the GPO rule from step 3, so `-OpenFirewall` is not needed. A
machine without its certificate yet logs "no usable certificate" and
succeeds at the next boot or task run, once autoenrollment has delivered
it.

### 5. Trust the CA in Patchwright

Patchwright verifies the listener against its own trust store, not the
domain's. Mount the root CA certificate (PEM) into the Patchwright
containers and set `SSL_CERT_DIR` to that directory, as described in the
[Windows Server guide](windows-server.md#2-a-certificate). The tab's
**Seen from Patchwright > Trusted by Patchwright** turns green when it
works.

## Things worth knowing

- **Renewal breaks thumbprint-bound listeners.** An autoenrolled
  certificate is renewed as a *new* certificate with a new thumbprint. A
  listener created with `CertificateThumbprint` keeps pointing at the old
  one until it expires, and then HTTPS stops working. `-InstallRenewalTask`
  registers `\Patchwright\WinRM HTTPS certificate rebind`, a daily SYSTEM
  task that runs the script with `-Mode Rebind`: when the bound
  certificate is gone, expired or within 30 days of expiry and a newer
  matching one exists, it re-points the listener. The script copy and its
  settings are in `C:\ProgramData\Patchwright\winrm-https\` (SYSTEM and
  Administrators only).
- **Address = certificate name.** Use the FQDN in Patchwright's server
  address. An IP address only verifies if the certificate lists that IP,
  which AD CS templates normally do not; the tool warns about it.
- **The listener Hostname must match the certificate CN.** WinRM refuses
  to create an HTTPS listener otherwise; Configure sets it from the
  certificate.
- **2012 R2's `New-SelfSignedCertificate`** only knows `-DnsName` and
  `-CertStoreLocation`, which is all the tool uses; the certificate is
  valid for one year.
- **Third-party firewalls** are invisible to the script; the TLS probe from
  Patchwright still shows whether the port is reachable.

## Known limitations

Two kinds of Group Policy problems are not attributed to Group Policy.
The tool still shows that something is wrong, but not which GPO setting
causes it, so check these by hand when you see the symptoms.

1. **WinRM service disabled by a GPO.** A *System Services* policy
   (*Computer Configuration > Policies > Windows Settings > Security
   Settings > System Services > Windows Remote Management (WS-Management)*
   set to *Disabled* or *Manual*) is not detected. The check reports
   `service` as **fail** with source **local** and marks it fixable;
   Configure then starts the service, and the next policy refresh sets it
   back. If the service keeps returning to Disabled or Manual, look for
   that policy: `gpresult /h report.html` on the machine, section
   *System Services*.
2. **IP filters and firewall scope are not compared with Patchwright's
   address.** When the WinRM *IPv4/IPv6 filter* policy is set, the check
   only prints an **info** reminder with the filter value. For firewall
   rules it reports **ok** if any enabled rule allows the port, and lists
   each rule's remote addresses in the message without checking them. The
   script does not know which address Patchwright connects from, so a
   filter or a GPO rule scope that leaves out Patchwright's workers is not
   flagged on the server. It shows up in **Seen from Patchwright**
   instead: the TLS probe cannot connect (timeout or connection refused)
   even though the listener and firewall checks pass. When that happens,
   compare the filter and the rules' remote addresses with the source
   address of Patchwright's workers (the outbound address of the Docker
   host, after any NAT).

## API

| Method | Path | Body / query | Returns |
|---|---|---|---|
| GET | `/servers/{id}/winrm-https` [operator on server] | `?port=` (default: the server's port when WinRM HTTPS is its first transport, else 5986) | check result |
| POST | `/servers/{id}/winrm-https/configure` [admin on server] | `{"port", "thumbprint", "create_self_signed", "open_firewall", "firewall_remote_address": [], "harden_auth", "install_renewal_task", "remove_renewal_task", "what_if"}` | the same result after the changes (or the plan with `what_if`); audited unless `what_if` |
| GET | `/winrm-https/script` [any user] | | `winrm-https.ps1` |

The result holds `report` (the script's findings, actions, certificates and
listeners, plus the raw `facts`), `tls` (the probe), `login` (the HTTPS
login test), `patchwright` (the server's current transport settings),
`advice` and `ready`. A server that cannot be reached at all returns 502
with a hint to run the script by hand.
