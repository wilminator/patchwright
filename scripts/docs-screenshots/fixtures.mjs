// Canned answers for the few screens whose data cannot come from a seeded
// database because the real thing needs live servers or the internet (the
// WinRM HTTPS check, the Microsoft Update Catalog, and the check whether a
// deployment's updates can be undone). The
// capture script serves them with Playwright's page.route, so the UI itself
// is real; only the HTTP answer is replaced.

const finding = (id, area, status, source, message, fix = "", fixable = false) => ({ id, area, status, source, message, fix, fixable });

export function undoCheck(serverId) {
  return {
    problems: [{
      server_id: serverId, packages: ["openssl"],
      reason: "1 of 3 updates cannot be undone, because the installed versions can no longer be downloaded (openssl), and no disk snapshot is available",
    }],
    unchecked: [],
  };
}

export function winrmCheck(serverId, address) {
  const thumb = "9F2B7C41D0A35E6B8C1D7F20A4E3B5C6D8E9F012";
  return {
    server_id: serverId, address, port: 5986, transport_used: "winrm",
    report: {
      tool_version: "1.0", mode: "Check", what_if: false, error: "",
      computer: { name: "DC-01", fqdn: "dc-01.lab.example", domain: "lab.example", part_of_domain: true, os: "Windows Server 2022 Datacenter", version: "10.0.20348", product_type: 2, ps_version: "5.1.20348.2762" },
      names: ["dc-01.lab.example", "dc-01", address], port: 5986,
      findings: [
        finding("service.running", "service", "ok", "default", "The WinRM service is running and starts automatically."),
        finding("listener.https", "listener", "ok", "local", "An HTTPS listener exists on port 5986 and uses the certificate below."),
        finding("cert.valid", "certificate", "ok", "local", "The certificate has a private key, allows server authentication and is valid until 2027-09-14."),
        finding("auth.basic", "auth", "warn", "gpo", "Basic authentication is allowed by Group Policy (WinRM service \\ Allow Basic authentication). Patchwright cannot change a policy setting.", "Change the GPO, or accept it because the traffic is encrypted by HTTPS."),
        finding("firewall.rule", "firewall", "warn", "local", "The firewall rule for port 5986 allows any remote address.", "Limit it to the Patchwright server's address.", true),
      ],
      actions: [], summary: { ok: 3, warn: 2, fail: 0, info: 0, healthy: true },
      certificates: [{ thumbprint: thumb, subject: "CN=dc-01.lab.example", issuer: "CN=Lab Issuing CA, DC=lab, DC=example", dns_names: ["dc-01.lab.example"], not_after: "2027-09-14T10:00:00Z", has_private_key: true, server_auth: true, self_signed: false, template: "WebServer" }],
      listeners: [{ address: "*", transport: "HTTPS", port: 5986, hostname: "dc-01.lab.example", enabled: true, thumbprint: thumb, source: "local" }],
    },
    tls: { address, port: 5986, reachable: true, error: "", subject: "CN=dc-01.lab.example", issuer: "CN=Lab Issuing CA, DC=lab, DC=example", dns_names: ["dc-01.lab.example"], ip_addresses: null, not_before: "2026-09-14T10:00:00Z", not_after: "2027-09-14T10:00:00Z", self_signed: false, thumbprint: thumb, sha256: "AB12CD34", trusted: true, trust_error: "", name_match: true, name_error: "", expired: false },
    login: { tested: true, ok: true, insecure: false, error: "" },
    patchwright: { transports: ["winrm"], port: 0, winrm_https: false, winrm_insecure: false, uses_https: false },
    advice: [{ level: "ok", message: "WinRM over HTTPS works from Patchwright: the certificate is trusted, the name matches and a login succeeded. You can switch this server to HTTPS." }],
    ready: true,
  };
}

export function catalogSearch() {
  return {
    items: [
      { id: "7b1c1c0e-1f0e-4b53-9a6a-0d2f5b6c1a01", title: "2024-11 Cumulative Update for Microsoft server operating system version 22H2 for x64-based Systems (KB5048654)", products: "Microsoft Server operating system-21H2", classification: "Security Updates", last_updated: "2024-11-12", version: "n/a", size: 1288490188, kb: "KB5048654" },
      { id: "7b1c1c0e-1f0e-4b53-9a6a-0d2f5b6c1a02", title: "2024-11 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5048654)", products: "Microsoft Server operating system-21H2", classification: "Security Updates", last_updated: "2024-11-12", version: "n/a", size: 1181116006, kb: "KB5048654" },
    ],
  };
}

export function hostState() {
  return {
    services: [
      { name: "cron", description: "Regular background program processing daemon" },
      { name: "nginx", description: "A high performance web server and a reverse proxy server" },
      { name: "postgresql", description: "PostgreSQL RDBMS" },
      { name: "rsyslog", description: "System Logging Service" },
      { name: "sshd", description: "OpenBSD Secure Shell server" },
    ],
    tcp_ports: [22, 80, 443, 5432],
    udp_ports: [123],
  };
}

export function scriptTestFailed() {
  return {
    ran: true, passed: false, error: "exit code 1",
    output: "settings in effect:\n  SERVICES = \"nginx sshd\"\n  TCP_PORTS = \"22 443 8443\"\nservice nginx.service is not active\ntcp port 8443 is not listening\n",
  };
}

// Import page: the demo stack has no domain controller to ask, so the saved
// source and its preview are canned. The mix mirrors a real domain: Windows
// servers, Linux servers joined with Samba/winbind ("Samba" or no operating
// system at all) and one machine that cannot be told apart.
export const importSources = {
  kinds: ["ad", "aws", "azure", "hyperv", "kvm", "nutanix", "truenas", "vmware"],
  items: [
    {
      id: 1, name: "corp-test.example.com servers", kind: "ad", settings: { url: "ldaps://dc1.test.example.com", base_dn: "DC=test,DC=example,DC=com", assume_os: "linux" },
      credential_id: 1, provider_id: null, defaults: { tags: ["imported", "test"], create_groups: true }, interval_minutes: 0, auto_add: false,
      last_run: { id: 7, mode: "preview", status: "ok", summary: { new: 6, update: 0 }, started_at: new Date(Date.now() - 3600e3).toISOString() },
    },
  ],
};
const cand = (name, os_family, os_name, status, extra = {}) => ({
  key: `guid-${name}`, name, address: `${name}.test.example.com`, os_family, os_name, status,
  transports: os_family === "windows" ? ["winrm"] : os_family === "linux" ? ["ssh"] : [], groups: ["Servers/" + (os_family === "windows" ? "Windows" : "Linux")], ...extra,
});
export const importPreview = {
  id: 7, source_id: 1, mode: "preview", status: "ok", summary: { new: 6, update: 1, unchanged: 1 }, started_at: new Date().toISOString(),
  items: [
    cand("tdc01", "windows", "Windows Server 2022 Standard 10.0 (20348)", "new"),
    cand("tweb01", "windows", "Windows Server 2019 Datacenter 10.0 (17763)", "new"),
    cand("tsql01", "windows", "Windows Server 2016 Standard 10.0 (14393)", "update", { changes: [{ field: "groups", to: "Servers/Windows" }] }),
    cand("tlnx01", "linux", "Samba", "new"),
    cand("tlnx02", "linux", "Samba", "new"),
    cand("tlnx03", "linux", "", "new"),
    cand("tnas01", "", "", "new", { groups: ["Servers/Other"] }),
    cand("tapp01", "windows", "Windows Server 2019 Standard 10.0 (17763)", "unchanged"),
  ],
  missing: [],
};
export const importApplied = {
  id: 8, source_id: 1, mode: "apply", status: "ok", summary: {}, started_at: new Date().toISOString(),
  items: importPreview.items.filter((i) => i.status !== "unchanged").map((i) => ({ ...i, applied: i.status === "new" ? "created" : "updated" })),
};

// What "Check" says for an account whose password an admin has just reset
// (the real answer needs a domain controller).
export function rotationCheck() {
  const retry = new Date(Date.now() + 22 * 3600 * 1000).toISOString();
  return {
    status: "waiting",
    message: "Rotation is blocked right now.",
    findings: [
      {
        level: "blocker", code: "min_age",
        message: "The minimum password age (1 days) has not passed since the password was last set (2 hours ago). Patchwright will try again after the minimum age. To rotate sooner, reset the password in Active Directory with \"User must change password at next logon\" ticked and submit it again.",
      },
      { level: "info", code: "history", message: "Password history remembers 24 passwords. Patchwright generates a new random value each time, so reuse cannot happen." },
    ],
    next_attempt_at: retry,
  };
}

// What Set up > Preview and Apply answer on Windows remote access
// (internal/winaccess): a Server 2022 host with neither WinRM nor OpenSSH,
// reached over RPC.
export function remoteAccessApplied(serverId, address) {
  return {
    server_id: serverId, address, transport_used: "rpc", transports: ["winrm"],
    winrm: { tested: false, ok: false, error: "", port: 0 },
    ssh: { tested: true, ok: true, error: "", port: 22 },
    report: {
      mode: "Configure", what_if: false, error: "",
      computer: { name: "DC-01", os: "Windows Server 2022 Datacenter", version: "10.0.20348", ps_version: "5.1.20348.2762", capability_install: true },
      findings: [
        { id: "winrm.service", area: "winrm", status: "info", message: "The WinRM service is not running.", fix: "Configure with WinRM selected enables it.", fixable: true },
        { id: "ssh.installed", area: "ssh", status: "ok", message: "OpenSSH Server is installed (C:\\Windows\\System32\\OpenSSH\\sshd.exe).", fix: "", fixable: false },
        { id: "ssh.service", area: "ssh", status: "ok", message: "sshd is running and starts automatically.", fix: "", fixable: false },
        { id: "ssh.firewall", area: "ssh", status: "ok", message: "Windows Firewall allows inbound TCP 22.", fix: "", fixable: false },
        { id: "ssh.ca", area: "ssh", status: "ok", message: "sshd trusts 1 Patchwright CA key(s).", fix: "", fixable: false },
      ],
      actions: [
        { action: "ssh.install", status: "done", detail: "Install OpenSSH Server" },
        { action: "ssh.service", status: "done", detail: "Start sshd and set it to start automatically" },
        { action: "ssh.firewall", status: "done", detail: "Allow inbound TCP 22" },
        { action: "ssh.ca", status: "done", detail: "Trust the Patchwright SSH CA (TrustedUserCAKeys)" },
      ],
      facts: { ssh: { installed: true, ca_keys: 1, port: 22 } },
      summary: { ok: 4, warn: 0, fail: 0, info: 1 },
    },
  };
}
