// Per-kind form schemas for snapshot providers and server snapshot targets.
//
// Mirrors the Settings / Secret structs in internal/snapshot/<kind>/*.go and
// the Target fields each provider's Locate uses. The server rejects unknown
// settings keys, so every key here must exist in Go. To add a provider kind,
// add one entry below; the providers page and the server Snapshots tab are
// driven entirely by this object. Kinds the server reports (GET
// /snapshot-providers -> kinds) but that have no entry here still work
// through a raw-JSON fallback.

import type { SnapshotTarget } from "../api/types";

export type SettingType = "text" | "number" | "checkbox" | "select" | "server";

export interface SettingField {
  key: string;
  label: string;
  type: SettingType;
  options?: { value: string; label: string }[];
  placeholder?: string;
  hint?: string;
  required?: boolean;
}

export interface SecretField {
  key: string;
  label: string;
  password?: boolean;
  optional?: boolean;
  placeholder?: string;
}

export type TargetKey = keyof Pick<SnapshotTarget, "vm_id" | "vm_name" | "instance_uuid" | "region" | "resource_group">;

export interface KindSchema {
  label: string;
  description: string;
  settings: SettingField[];
  /** Secret JSON fields (write-only). Empty = the kind has no secret. */
  secret: SecretField[];
  /**
   * required: always needs a secret; optional: may use ambient credentials
   * (cloud instance roles) or a managed host; none: never has one.
   */
  secretMode: "required" | "optional" | "none";
  secretHint?: string;
  /** Target fields Locate uses for this kind, with kind-specific labels. */
  target: { key: TargetKey; label: string; placeholder?: string }[];
  targetHint?: string;
  /** Only one provider of this kind may exist (the "os" provider). */
  singleton?: boolean;
  /**
   * Not in this build yet (being added on another branch). Shown so the
   * form is ready; the server answers "unknown snapshot provider kind"
   * until the kind is registered.
   */
  placeholder?: boolean;
}

const userPass: SecretField[] = [
  { key: "username", label: "Username" },
  { key: "password", label: "Password", password: true },
];

export const KIND_SCHEMAS: Record<string, KindSchema> = {
  vmware: {
    label: "VMware vSphere",
    description: "vCenter or a standalone ESXi host (SOAP SDK).",
    settings: [
      { key: "endpoint", label: "SDK endpoint", type: "text", required: true, placeholder: "vcenter.example.com or https://vc/sdk" },
      { key: "datacenter", label: "Datacenter", type: "text", hint: "Optional; default: search all datacenters." },
      { key: "insecure", label: "Skip TLS certificate verification", type: "checkbox" },
      { key: "quiesce", label: "Quiesce guest file systems (VMware Tools)", type: "checkbox" },
    ],
    secret: userPass,
    secretMode: "required",
    target: [
      { key: "vm_id", label: "VM MoRef", placeholder: "vm-42" },
      { key: "instance_uuid", label: "Instance UUID" },
      { key: "vm_name", label: "Inventory name" },
    ],
    targetHint: "Leave all blank to match on the server's address / hostname.",
  },
  nutanix: {
    label: "Nutanix AHV",
    description: "Prism Central v4 API.",
    settings: [
      { key: "endpoint", label: "Prism Central URL", type: "text", required: true, placeholder: "pc.example.com or https://pc:9440" },
      { key: "insecure", label: "Skip TLS certificate verification", type: "checkbox" },
      { key: "quiesce", label: "Application-consistent recovery point", type: "checkbox" },
    ],
    secret: userPass,
    secretMode: "required",
    target: [
      { key: "vm_id", label: "VM extId" },
      { key: "vm_name", label: "VM name" },
    ],
    targetHint: "Leave blank to match on the server's IP address.",
  },
  aws: {
    label: "AWS EC2",
    description: "EBS snapshots of an EC2 instance's volumes.",
    settings: [
      { key: "region", label: "Default region", type: "text", required: true, placeholder: "us-east-1" },
      { key: "endpoint", label: "Custom endpoint", type: "text", hint: "Optional (e.g. a VPC endpoint or LocalStack)." },
      { key: "skip_data_volumes", label: "Revert the root volume only (skip data volumes)", type: "checkbox" },
      { key: "delete_replaced_volumes", label: "Delete volumes replaced by a revert", type: "checkbox" },
    ],
    secret: [
      { key: "access_key_id", label: "Access key ID" },
      { key: "secret_access_key", label: "Secret access key", password: true },
      { key: "session_token", label: "Session token", password: true, optional: true },
    ],
    secretMode: "optional",
    secretHint: "Leave empty to use the instance role / environment credentials.",
    target: [
      { key: "vm_id", label: "Instance ID", placeholder: "i-0123456789abcdef0" },
      { key: "vm_name", label: "Name tag" },
      { key: "region", label: "Region override" },
    ],
    targetHint: "Leave ID and name blank to match on the server's private IP / DNS name.",
  },
  azure: {
    label: "Azure",
    description: "Managed-disk snapshots of an Azure VM.",
    settings: [
      { key: "subscription_id", label: "Subscription ID", type: "text", required: true },
      { key: "snapshot_resource_group", label: "Resource group for snapshots", type: "text", hint: "Optional; default: the VM's resource group." },
      { key: "delete_replaced_disks", label: "Delete disks replaced by a revert", type: "checkbox" },
    ],
    secret: [
      { key: "tenant_id", label: "Tenant ID" },
      { key: "client_id", label: "Client ID" },
      { key: "client_secret", label: "Client secret", password: true },
    ],
    secretMode: "optional",
    secretHint: "Leave empty to use managed identity / environment credentials.",
    target: [
      { key: "vm_id", label: "VM resource ID", placeholder: "/subscriptions/…/virtualMachines/web1" },
      { key: "vm_name", label: "VM name" },
      { key: "resource_group", label: "Resource group" },
    ],
    targetHint: "Name + resource group, or the full resource ID. Blank: match on the private IP.",
  },
  hyperv: {
    label: "Microsoft Hyper-V",
    description:
      "Checkpoints via PowerShell on the Hyper-V host. Recommended: pick the host if Patchwright manages it (its own transport and credential are used). Otherwise give a WinRM address plus a username/password secret.",
    settings: [
      { key: "host_server_id", label: "Hyper-V host (managed server)", type: "server", hint: "Recommended. Leave empty to use a direct WinRM address below." },
      { key: "address", label: "WinRM address (unmanaged host)", type: "text", placeholder: "hv01.corp.example" },
      { key: "port", label: "WinRM port", type: "number", hint: "Default 5986 (HTTPS) / 5985 (HTTP)." },
      { key: "use_http", label: "Use plain HTTP (5985)", type: "checkbox" },
      { key: "insecure", label: "Skip TLS certificate verification", type: "checkbox" },
      {
        key: "checkpoint_type",
        label: "Checkpoint type",
        type: "select",
        options: [
          { value: "", label: "VM's own setting" },
          { value: "production", label: "Production only (application-consistent)" },
          { value: "standard", label: "Standard (includes memory state)" },
        ],
      },
      { key: "heartbeat_timeout_seconds", label: "Heartbeat wait after revert (seconds)", type: "number", hint: "Default 300." },
      { key: "skip_heartbeat", label: "Don't wait for the guest heartbeat after revert", type: "checkbox" },
    ],
    secret: [
      { key: "username", label: "Username", placeholder: "HV01\\svc-pw" },
      { key: "password", label: "Password", password: true },
    ],
    secretMode: "optional",
    secretHint: "Only for a direct WinRM address; not used with a managed host.",
    target: [
      { key: "vm_id", label: "VM ID (GUID)" },
      { key: "vm_name", label: "VM name" },
    ],
    targetHint: "Leave blank to match on the server's IP / hostname.",
  },
  os: {
    label: "OS-level (no hypervisor)",
    description:
      "Runs the OS's own snapshot / rollback tools (snapper, LVM, ZFS, dnf history, System Restore, KB uninstall) on the server itself. Used by every server without a snapshot target. Only one may exist; it has no secret.",
    settings: [
      { key: "lvm_snapshot_percent", label: "LVM snapshot size (% of root LV)", type: "number", hint: "Default 20." },
      { key: "lvm_min_size_mb", label: "Minimum usable LVM space (MB)", type: "number", hint: "Default 1024; below this LVM is not offered." },
      { key: "enable_system_protection", label: "Windows clients: turn on System Protection if off", type: "checkbox" },
      { key: "windows_vss", label: "Windows Server: also keep a VSS shadow copy (manual recovery only)", type: "checkbox" },
      { key: "disable_package_rollback", label: "Refuse package-level methods (only disk-level counts as protected)", type: "checkbox" },
      { key: "reboot_timeout_minutes", label: "Wait for host after a rebooting revert (minutes)", type: "number", hint: "Default 45." },
    ],
    secret: [],
    secretMode: "none",
    target: [],
    targetHint: "No VM ids: the snapshot runs on the server itself.",
    singleton: true,
  },
  // ---- placeholders: providers being added on other branches ----
  kvm: {
    label: "KVM / libvirt",
    description: "Runs virsh (plus zfs/LVM for zvol- or LVM-backed disks) on the KVM host, through a managed host server or direct SSH. Not for Proxmox or TrueNAS (use the TrueNAS kind).",
    settings: [
      { key: "host_server_id", label: "KVM host (managed server)", type: "server", hint: "Recommended: uses the host's own transport, including the agent." },
      { key: "address", label: "SSH address (unmanaged host)", type: "text" },
      { key: "port", label: "SSH port", type: "number" },
      { key: "host_key_fingerprint", label: "SSH host key fingerprint", type: "text", placeholder: "SHA256:...", hint: "Required with a direct SSH address." },
      { key: "sudo", label: "Use sudo on the host", type: "checkbox" },
      { key: "uri", label: "libvirt URI", type: "text", placeholder: "qemu:///system" },
      {
        key: "consistency", label: "Consistency (zvol/LVM disks)", type: "select",
        options: [
          { value: "auto", label: "auto: freeze via guest agent, else pause" },
          { value: "freeze", label: "freeze: require the guest agent" },
          { value: "suspend", label: "suspend: always pause the VM" },
          { value: "none", label: "none: crash-consistent" },
        ],
      },
      { key: "lvm_snapshot_size", label: "LVM snapshot size (thick LVs)", type: "text", placeholder: "20%ORIGIN" },
      { key: "force_rollback", label: "Allow revert to destroy newer ZFS snapshots", type: "checkbox" },
    ],
    secret: [
      { key: "username", label: "SSH username" },
      { key: "private_key", label: "SSH private key", password: true, optional: true },
      { key: "passphrase", label: "Key passphrase", password: true, optional: true },
      { key: "password", label: "SSH password", password: true, optional: true },
    ],
    secretMode: "optional",
    secretHint: "Only for a direct SSH address.",
    target: [
      { key: "vm_id", label: "Domain UUID" },
      { key: "vm_name", label: "Domain name" },
    ],
  },
  truenas: {
    label: "TrueNAS",
    description: "TrueNAS VMs (25.04.2 and later, 25.10, 26) through the TrueNAS API over HTTPS. Disks must be zvols.",
    settings: [
      { key: "address", label: "TrueNAS host", type: "text", placeholder: "truenas.lan or truenas.lan:443", hint: "Host or host:port of the web UI (HTTPS only)." },
      { key: "username", label: "API key owner", type: "text", placeholder: "truenas_admin" },
      { key: "insecure", label: "Skip TLS verification (self-signed certificate)", type: "checkbox" },
      { key: "api_version", label: "API version", type: "text", placeholder: "current" },
      { key: "suspend_vm", label: "Pause the VM while snapshotting", type: "checkbox" },
      { key: "force_rollback", label: "Allow revert to destroy newer snapshots", type: "checkbox" },
      { key: "start_timeout_seconds", label: "Start timeout after revert (seconds)", type: "number", placeholder: "300" },
    ],
    secret: [{ key: "api_key", label: "API key", password: true }],
    secretMode: "required",
    target: [
      { key: "vm_id", label: "VM id, UUID or NIC MAC" },
      { key: "vm_name", label: "VM name" },
    ],
  },
};

/** Fallback for kinds the server knows but this UI does not: edit raw JSON. */
export function schemaFor(kind: string): KindSchema | null {
  return KIND_SCHEMAS[kind] ?? null;
}

export const ALL_TARGET_FIELDS: { key: TargetKey; label: string }[] = [
  { key: "vm_id", label: "VM ID" },
  { key: "vm_name", label: "VM name" },
  { key: "instance_uuid", label: "Instance UUID" },
  { key: "region", label: "Region" },
  { key: "resource_group", label: "Resource group" },
];
