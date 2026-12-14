// The settings form of a validation, capture, drain or resume script: one
// field per setting the script declares. A blank field leaves the script's
// own value in place. "Pick from host" fills a service or port list from
// what a chosen server is running now, and "Test on host" runs the script
// there with the values shown (drain and resume scripts are never run).

import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { api } from "../api/client";
import { useServers } from "../api/queries";
import { ErrorBox } from "./ui";

export interface ParamDef {
  name: string;
  type: "services" | "ports" | "number" | "text" | "bool";
  label: string;
  default: string;
}

export interface ScriptWithParams {
  id: number;
  name: string;
  role: string;
  os_family?: string;
  params?: ParamDef[];
}

export interface HostState {
  services: { name: string; description: string }[];
  tcp_ports: number[];
  udp_ports: number[];
}

type Values = Record<string, string>;

/** Splits a list value on spaces and commas. */
export function listItems(v: string): string[] {
  return v.split(/[\s,]+/).filter(Boolean);
}

/** Adds or removes one entry of a list value, keeping the rest. */
export function toggleItem(v: string, item: string, on: boolean): string {
  const rest = listItems(v).filter((x) => x !== item);
  return (on ? [...rest, item] : rest).join(" ");
}

export function ScriptSettings({
  script,
  values,
  onChange,
  serverId,
}: {
  script: ScriptWithParams;
  values: Values;
  onChange: (v: Values) => void;
  /** A server to start from (the server whose page this is). */
  serverId?: number;
}) {
  const servers = useServers();
  const [host, setHost] = useState<number | "">(serverId ?? "");
  const [picking, setPicking] = useState<string | null>(null);
  const defs = script.params ?? [];
  const set = (name: string, v: string | null) => {
    const next = { ...values };
    if (v === null) delete next[name];
    else next[name] = v;
    onChange(next);
  };
  const state = useMutation({
    mutationFn: (id: number) => api.post<HostState>(`/servers/${id}/host-state`, {}),
  });
  const test = useMutation({
    mutationFn: (id: number) =>
      api.post<{ ran: boolean; passed: boolean; output: string; error?: string }>(`/validation-scripts/${script.id}/test`, {
        server_id: id,
        params: values,
      }),
  });
  if (defs.length === 0) return null;
  const hostId = host === "" ? null : host;
  const dryRun = script.role === "drain" || script.role === "resume";

  const discover = (name: string) => {
    if (hostId === null) return;
    setPicking(name);
    state.mutate(hostId);
  };
  const choices = (d: ParamDef): { value: string; hint: string }[] => {
    const hs = state.data;
    if (!hs) return [];
    if (d.type === "services") return hs.services.map((s) => ({ value: s.name, hint: s.description }));
    const udp = /udp/i.test(d.name);
    return (udp ? hs.udp_ports : hs.tcp_ports).map((p) => ({ value: String(p), hint: "" }));
  };

  return (
    <div className="script-settings">
      {defs.map((d) => {
        const v = values[d.name];
        const isList = d.type === "services" || d.type === "ports";
        return (
          <div key={d.name} className="field">
            <span className="field-label">{d.label}</span>
            {d.type === "bool" ? (
              <label className="check">
                <input
                  type="checkbox"
                  checked={v === "true" || (v === undefined && d.default === "true")}
                  onChange={(e) => set(d.name, e.target.checked ? "true" : "false")}
                />
                {v === undefined ? "script default" : v === "true" ? "yes" : "no"}
              </label>
            ) : (
              <div className="row">
                <input
                  aria-label={d.label}
                  type={d.type === "number" ? "number" : "text"}
                  min={d.type === "number" ? 0 : undefined}
                  value={v ?? ""}
                  placeholder={d.default ? `script default: ${d.default}` : isList ? "none (script default)" : "script default"}
                  onChange={(e) => set(d.name, e.target.value === "" ? null : e.target.value)}
                />
                {isList && (
                  <button
                    type="button"
                    className="btn"
                    disabled={hostId === null || state.isPending}
                    title={hostId === null ? "Choose a host below first" : "List what the host is running"}
                    onClick={() => discover(d.name)}
                  >
                    Pick from host
                  </button>
                )}
                {v !== undefined && (
                  <button type="button" className="btn" onClick={() => set(d.name, null)}>
                    Use script value
                  </button>
                )}
              </div>
            )}
            {picking === d.name && isList && (
              <div className="pick-list">
                <ErrorBox error={state.error} />
                {state.isPending && <span className="muted small">Asking the host...</span>}
                {state.data && choices(d).length === 0 && <span className="muted small">Nothing found.</span>}
                {choices(d).map((c) => (
                  <label key={c.value} className="check">
                    <input
                      type="checkbox"
                      checked={listItems(v ?? "").includes(c.value)}
                      onChange={(e) => set(d.name, toggleItem(v ?? "", c.value, e.target.checked))}
                    />
                    {c.value}
                    {c.hint && <span className="muted small"> {c.hint}</span>}
                  </label>
                ))}
                <button type="button" className="btn" onClick={() => setPicking(null)}>
                  Done
                </button>
              </div>
            )}
          </div>
        );
      })}
      <div className="row">
        <select value={host} onChange={(e) => setHost(e.target.value ? Number(e.target.value) : "")} aria-label="Host to ask or test on">
          <option value="">Choose a host...</option>
          {(servers.data ?? []).map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </select>
        <button type="button" className="btn" disabled={hostId === null || test.isPending} onClick={() => hostId !== null && test.mutate(hostId)}>
          {dryRun ? "Show values" : "Test on host"}
        </button>
      </div>
      <ErrorBox error={test.error} />
      {test.data && (
        <>
          <div>
            {dryRun ? "Not run: this script changes the server." : test.data.passed ? "Passed on this host." : `Failed: ${test.data.error ?? ""}`}
          </div>
          <pre className="output">{test.data.output}</pre>
        </>
      )}
    </div>
  );
}

/** The scripts of a list that have settings. */
export function withSettings<T extends ScriptWithParams>(scripts: T[] | undefined): T[] {
  return (scripts ?? []).filter((s) => (s.params ?? []).length > 0);
}
