// Weekly time window editor shared by plan reboot windows and schedule
// maintenance windows.
import type { TimeWindow } from "../api/types";

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/** The browser's IANA time zone, e.g. "America/Los_Angeles". */
export const localTimeZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";

export const newWindow = (): TimeWindow => ({ weekdays: [], start: "22:00", end: "04:00", tz: "" });

export function WindowEditor({ value, onChange }: { value: TimeWindow; onChange: (w: TimeWindow) => void }) {
  const local = localTimeZone();
  const perServer = value.tz === "server";
  const usingLocal = value.tz === local;
  const days = value.weekdays ?? [];
  return (
    <>
      <div className="row">
        {WEEKDAYS.map((d, i) => (
          <label key={d} className="check">
            <input
              type="checkbox"
              checked={days.includes(i)}
              onChange={(e) => onChange({ ...value, weekdays: e.target.checked ? [...days, i] : days.filter((x) => x !== i) })}
            />
            {d}
          </label>
        ))}
        <input type="time" aria-label="Window start" value={value.start} onChange={(e) => onChange({ ...value, start: e.target.value })} />
        –
        <input type="time" aria-label="Window end" value={value.end} onChange={(e) => onChange({ ...value, end: e.target.value })} />
        <input
          aria-label="Time zone"
          disabled={perServer}
          value={perServer ? "" : value.tz}
          placeholder="Time zone (UTC)"
          onChange={(e) => onChange({ ...value, tz: e.target.value })}
        />
      </div>
      <label className="check">
        <input type="checkbox" checked={perServer} onChange={(e) => onChange({ ...value, tz: e.target.checked ? "server" : "" })} />
        Use each server's local time zone (from its last scan; UTC until scanned)
      </label>
      <label className="check">
        <input type="checkbox" disabled={perServer} checked={usingLocal} onChange={(e) => onChange({ ...value, tz: e.target.checked ? local : "" })} />
        Use my local time zone ({local})
      </label>
      <span className="hint">No weekday ticked = every day. An end earlier than the start runs past midnight.</span>
    </>
  );
}
