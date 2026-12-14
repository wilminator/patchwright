// Settings: defaults that new deployment plans start from.

import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import type { PlanDefaults, RebootMode, Settings, PlanSnapshotMode } from "../api/types";
import { useAuth } from "../auth";
import { ErrorBox, PageHeader, QueryState } from "../components/ui";

export function useSettings() {
  return useQuery({ queryKey: ["settings"], queryFn: () => api.get<Settings>("/settings") });
}

export const SNAPSHOT_MODES: { value: PlanSnapshotMode; label: string }[] = [
  { value: "default", label: "Use defaults (each server's or group's snapshot policy)" },
  { value: "all", label: "Snapshot all servers (even those set to no snapshot)" },
  { value: "skip", label: "Skip snapshots" },
];

export default function SettingsPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const settings = useSettings();
  const [d, setD] = useState<PlanDefaults | null>(null);
  const [cb, setCb] = useState(false);
  const [eb, setEb] = useState({ enabled: true, retention_days: 30 });
  useEffect(() => {
    if (settings.data) {
      setD(settings.data.plan_defaults);
      setCb(settings.data.reboot_callback?.enabled ?? false);
      if (settings.data.error_bundles) setEb(settings.data.error_bundles);
    }
  }, [settings.data]);
  const save = useMutation({
    mutationFn: (v: PlanDefaults) => api.put<Settings>("/settings", { plan_defaults: v, reboot_callback: { enabled: cb }, error_bundles: eb }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["settings"] }),
  });
  const edit = can("admin");
  const set = <K extends keyof PlanDefaults>(k: K, v: PlanDefaults[K]) => setD((p) => (p ? { ...p, [k]: v } : p));

  return (
    <>
      <PageHeader title="Settings" />
      <QueryState query={settings}>
        {d && (
          <form
            className="form"
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate(d);
            }}
          >
            <fieldset disabled={!edit}>
              <legend>Deployment plan defaults</legend>
              <span className="hint">New plans start with these values. Existing plans are not changed.</span>
              <div className="row">
                <label>
                  Max servers in parallel (0 = unlimited)
                  <input type="number" min={0} value={d.max_parallel} onChange={(e) => set("max_parallel", Number(e.target.value))} />
                </label>
                <label>
                  Stop after N failures (0 = never)
                  <input type="number" min={0} value={d.max_failures} onChange={(e) => set("max_failures", Number(e.target.value))} />
                </label>
                <label>
                  Post-reboot health timeout (s, 0 = 600)
                  <input
                    type="number"
                    min={0}
                    value={d.health_check_timeout_sec}
                    onChange={(e) => set("health_check_timeout_sec", Number(e.target.value))}
                  />
                </label>
              </div>
              <label>
                Snapshots
                <select value={d.snapshot_mode} onChange={(e) => set("snapshot_mode", e.target.value as PlanSnapshotMode)}>
                  {SNAPSHOT_MODES.map((m) => (
                    <option key={m.value} value={m.value}>
                      {m.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="check">
                <input type="checkbox" checked={d.snapshot_required} onChange={(e) => set("snapshot_required", e.target.checked)} />
                Snapshot required (skip a server that cannot be snapshotted instead of patching it unprotected)
              </label>
              <label>
                Reboot
                <select value={d.reboot} onChange={(e) => set("reboot", e.target.value as RebootMode)}>
                  <option value="if_required">Only servers that report "reboot required"</option>
                  <option value="always">Always</option>
                  <option value="never">Never (install only)</option>
                </select>
              </label>
              <label className="check">
                <input type="checkbox" checked={d.security_only} onChange={(e) => set("security_only", e.target.checked)} />
                Security updates only
              </label>
            </fieldset>
            <fieldset disabled={!edit}>
              <legend>Reboot callback</legend>
              <label className="check">
                <input type="checkbox" checked={cb} onChange={(e) => setCb(e.target.checked)} />
                Use the reboot callback on all servers
              </label>
              <span className="hint">
                Off by default. When on, a reboot job leaves a one-time script on the server that reports back after the restart and then removes
                itself, so agentless servers need no polling. A server can override this on its Reboot callback tab.
              </span>
            </fieldset>
            <fieldset disabled={!edit}>
              <legend>Error bundles</legend>
              <label className="check">
                <input type="checkbox" checked={eb.enabled} onChange={(e) => setEb({ ...eb, enabled: e.target.checked })} />
                Read the server's event logs when a job fails
              </label>
              <span className="hint">
                On by default. When a job fails, Patchwright connects to the server once more and keeps its recent warnings and errors with the
                job, so a post-mortem has them. Turn it off if servers should never be contacted after a failure. The job log and error are
                kept either way.
              </span>
              <label>
                Keep error bundles for (days, 0 = forever)
                <input
                  type="number"
                  min={0}
                  max={3650}
                  value={eb.retention_days}
                  onChange={(e) => setEb({ ...eb, retention_days: Number(e.target.value) })}
                />
              </label>
              <span className="hint">
                Older bundles are no longer listed or downloadable, and their captured logs are deleted. A change applies at once.
              </span>
            </fieldset>
            <ErrorBox error={save.error} />
            {edit ? (
              <div className="row-right">
                <button className="btn btn-primary" disabled={save.isPending}>
                  Save settings
                </button>
                {save.isSuccess && <span className="muted small">Saved.</span>}
              </div>
            ) : (
              <span className="muted small">Only administrators can change settings.</span>
            )}
          </form>
        )}
      </QueryState>
    </>
  );
}
