// Starts a deployment plan in one or two steps: the usual "are you sure?",
// and, only if updates could not be undone on some server, a second step
// with a checkbox to go ahead there without a snapshot.

import { useState } from "react";
import { api } from "../api/client";
import type { Deployment, DeploymentPlan, UndoCheck } from "../api/types";
import { ErrorBox, Modal } from "./ui";

export default function StartPlanButton({
  plan,
  message,
  serverName,
  onStarted,
}: {
  plan: DeploymentPlan;
  message: string;
  serverName: (id: number) => string;
  onStarted: (d: Deployment) => void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [check, setCheck] = useState<UndoCheck | null>(null); // set = second step
  const [accepted, setAccepted] = useState(false);

  const close = () => {
    if (busy) return;
    setOpen(false);
    setErr(null);
    setCheck(null);
    setAccepted(false);
  };
  const run = async () => {
    setBusy(true);
    setErr(null);
    try {
      let accept = check?.problems.map((p) => p.server_id) ?? [];
      if (!check) {
        const c = await api.post<UndoCheck>(`/deployment-plans/${plan.id}/undo-check`);
        if (c.problems.length > 0) {
          setCheck(c);
          return;
        }
        accept = [];
      }
      onStarted(await api.post<Deployment>("/deployments", { plan_id: plan.id, accept_no_snapshot: accept }));
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <button type="button" className="btn btn-small btn-primary" onClick={() => setOpen(true)}>
        Start
      </button>
      {open && (
        <Modal title={check ? "These updates cannot be undone" : `Start "${plan.name}"?`} onClose={close}>
          <div className="stack">
            {check ? (
              <>
                <div>If something goes wrong, Patchwright cannot put these servers back as they were:</div>
                <ul>
                  {check.problems.map((p) => (
                    <li key={p.server_id}>
                      <strong>{serverName(p.server_id)}</strong>: {p.reason}
                    </li>
                  ))}
                </ul>
                <label className="check">
                  <input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} />
                  Proceed without a snapshot on {check.problems.length === 1 ? "this server" : "these servers"}
                </label>
              </>
            ) : (
              <div>{message}</div>
            )}
            <ErrorBox error={err} />
            <div className="row-right">
              <button className="btn" onClick={close} disabled={busy}>
                Cancel
              </button>
              <button className="btn btn-primary" disabled={busy || (!!check && !accepted)} onClick={run}>
                {busy ? (check ? "Starting…" : "Checking the servers…") : "Start deployment"}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}
