// Derives OS family / release choices for the Servers page filters from the
// inventory fields a scan fills in (os_family, os_id, os_version, os_name).

export interface OSInfo {
  os_family: string;
  os_id: string;
  os_version: string;
  os_name: string;
}

/** A selectable family: "linux" / "windows" (everything of that kind) or one distro id. */
export interface Choice {
  value: string;
  label: string;
}

const DISTRO_LABELS: Record<string, string> = {
  ubuntu: "Ubuntu",
  debian: "Debian",
  rhel: "RHEL",
  centos: "CentOS",
  rocky: "Rocky Linux",
  almalinux: "AlmaLinux",
  fedora: "Fedora",
  amzn: "Amazon Linux",
  ol: "Oracle Linux",
  sles: "SUSE (SLES)",
  "sles_sap": "SUSE (SLES)",
  "opensuse-leap": "openSUSE Leap",
  "opensuse-tumbleweed": "openSUSE Tumbleweed",
};

const UBUNTU: Record<string, string> = {
  "14.04": "trusty", "16.04": "xenial", "18.04": "bionic", "20.04": "focal",
  "22.04": "jammy", "24.04": "noble", "26.04": "resolute",
};
const DEBIAN: Record<string, string> = {
  "8": "jessie", "9": "stretch", "10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie",
};

/** "linux" or "windows" for a server, "" when not scanned yet. */
export function kindOf(s: OSInfo): string {
  if (s.os_family) return s.os_family;
  return /windows/i.test(s.os_name) ? "windows" : "";
}

/** Distro id for Linux servers ("ubuntu"), "windows" for Windows, "" if unknown. */
export function familyOf(s: OSInfo): string {
  const k = kindOf(s);
  if (k === "windows") return "windows";
  return k === "linux" ? (s.os_id || "linux").toLowerCase() : "";
}

export function familyLabel(id: string): string {
  if (id === "linux") return "All Linux";
  if (id === "windows") return "Windows";
  return DISTRO_LABELS[id] ?? id;
}

/** Normalised Windows release, e.g. "Windows Server 2022", "Windows 11". */
export function windowsRelease(name: string): string {
  const m = /windows\s+(server\s+)?(20\d\d(?:\s*r2)?|1[01]|8(?:\.1)?|7)/i.exec(name);
  if (!m) return "";
  const num = m[2].replace(/\s*r2/i, " R2").replace(/\s+/g, " ");
  return m[1] ? `Windows Server ${num}` : `Windows ${num}`;
}

/** Release bucket within a family: "Windows Server 2022", "24.04 (noble)", "9". "" if unknown. */
export function releaseOf(s: OSInfo): string {
  const fam = familyOf(s);
  if (fam === "windows") return windowsRelease(s.os_name);
  if (!fam || !s.os_version) return "";
  const v = s.os_version.trim();
  if (fam === "ubuntu") {
    const mm = /^(\d+\.\d+)/.exec(v)?.[1] ?? v;
    return UBUNTU[mm] ? `${mm} (${UBUNTU[mm]})` : mm;
  }
  const major = /^\d+/.exec(v)?.[0] ?? v;
  if (fam === "debian" && DEBIAN[major]) return `${major} (${DEBIAN[major]})`;
  return major;
}

/** Main dropdown: All Linux, Windows, then each distro present in the inventory. */
export function familyChoices(servers: OSInfo[]): Choice[] {
  const present = new Set(servers.map(familyOf).filter(Boolean));
  const distros = [...present].filter((f) => f !== "windows" && f !== "linux");
  distros.sort((a, b) => familyLabel(a).localeCompare(familyLabel(b)));
  return [
    { value: "linux", label: "All Linux" },
    ...distros.map((f) => ({ value: f, label: familyLabel(f) })),
    { value: "windows", label: "Windows" },
  ];
}

/** Secondary dropdown: releases present for the chosen family, newest first. */
export function releaseChoices(servers: OSInfo[], family: string): string[] {
  const rel = new Set(servers.filter((s) => matchesFamily(s, family)).map(releaseOf).filter(Boolean));
  return [...rel].sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
}

export function matchesFamily(s: OSInfo, family: string): boolean {
  if (!family) return true;
  if (family === "linux" || family === "windows") return kindOf(s) === family;
  return familyOf(s) === family;
}

export function matchesOS(s: OSInfo, family: string, release: string): boolean {
  return matchesFamily(s, family) && (!release || releaseOf(s) === release);
}
