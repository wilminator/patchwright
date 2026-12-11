// Live progress for install, scan and reboot jobs: what the job is doing,
// which update it is on, how far along it is, and how long it has been at
// it. Used by the job page, the jobs tables, the server page and each row
// of a deployment.

import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, qs } from "../api/client";
import type { Job, JobProgress, List } from "../api/types";

const PHASE_LABEL: Record<string, string> = {
  preparing: "connecting",
  scanning: "checking for updates",
  downloading: "downloading",
  installing: "installing",
  verifying: "re-scanning",
  rebooting: "rebooting",
  waiting_for_boot: "waiting for the server to come back",
};

export const ACTIVE_JOB = new Set(["queued", "running"]);

/** Re-renders every second while `on`, so elapsed times keep counting. */
export function useNow(on: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!on) return;
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [on]);
  return now;
}

/** 75 -> "1m 15s", 3700 -> "1h 1m". */
export function fmtDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${String(m % 60).padStart(2, "0")}m`;
}

/** Seconds between an ISO time and `now` (or `end`, for a finished span). */
export function secondsSince(iso: string | null | undefined, now: number, end?: string | null): number {
  if (!iso) return 0;
  const to = end ? new Date(end).getTime() : now;
  return (to - new Date(iso).getTime()) / 1000;
}

/** "installing update 3 of 12 · 40%" */
export function progressText(p: JobProgress): string {
  const parts = [PHASE_LABEL[p.phase] ?? p.phase];
  if (p.total && p.current) parts.push(`update ${p.current} of ${p.total}`);
  else if (p.total) parts.push(`${p.total} updates`);
  if (p.percent != null) parts.push(`${p.percent}%`);
  return parts.join(" · ");
}

/** The progress line, a bar when a percentage is known, and the update's name. */
export function ProgressSummary({ progress, now }: { progress?: JobProgress | null; now: number }) {
  if (!progress) return null;
  return (
    <div className="job-progress">
      <div>
        {progressText(progress)}{" "}
        <span className="muted small" title="Time in this phase">
          ({fmtDuration(secondsSince(progress.phase_since, now))})
        </span>
      </div>
      {progress.percent != null && <progress max={100} value={progress.percent} aria-label="Step progress" />}
      {progress.item && (
        <div className="muted small truncate" title={progress.item}>
          {progress.item}
        </div>
      )}
    </div>
  );
}

/** Total run time of a job: queued jobs show their wait instead. */
export function jobElapsed(j: Pick<Job, "status" | "created_at" | "started_at" | "finished_at">, now: number): string {
  if (j.status === "queued") return `queued ${fmtDuration(secondsSince(j.created_at, now))}`;
  return fmtDuration(secondsSince(j.started_at, now, j.finished_at));
}

/** What a server is busy with right now, on the server page. */
export function ActiveJobBanner({ serverId }: { serverId: number }) {
  const jobs = useQuery({
    queryKey: ["jobs", { serverId, active: true }],
    queryFn: () => api.get<List<Job>>(`/jobs${qs({ server_id: serverId, limit: 5 })}`),
    refetchInterval: 3000,
  });
  const job = (jobs.data?.items ?? []).find((j) => ACTIVE_JOB.has(j.status));
  const now = useNow(!!job);
  if (!job) return null;
  return (
    <div className="alert alert-info active-job" role="status">
      <div>
        <Link to={`/jobs/${job.id}`}>
          Job #{job.id} ({job.kind})
        </Link>{" "}
        {job.status === "queued" ? "is queued" : "is running"} · {jobElapsed(job, now)} total
      </div>
      <ProgressSummary progress={job.progress} now={now} />
    </div>
  );
}
