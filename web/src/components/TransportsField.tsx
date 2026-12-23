// The ordered transport list editor shared by the server form and the bulk edit dialog.

import { TRANSPORTS, type Transport } from "../api/types";

export function TransportsField({ value, onChange }: { value: Transport[]; onChange: (v: Transport[]) => void }) {
  const unused = TRANSPORTS.filter((t) => !value.includes(t));
  // Order matters: the first one that works is used.
  const move = (i: number, delta: number) => {
    const t = [...value];
    const j = i + delta;
    if (j < 0 || j >= t.length) return;
    [t[i], t[j]] = [t[j], t[i]];
    onChange(t);
  };
  return (
    <div className="field">
      <span className="field-label">Transports (tried in order)</span>
      <ol className="ordered-list">
        {value.map((t, i) => (
          <li key={t}>
            <span className="mono">{t}</span>
            <span className="spacer" />
            <button type="button" className="btn btn-small" disabled={i === 0} onClick={() => move(i, -1)} aria-label={`Move ${t} up`}>
              ↑
            </button>
            <button
              type="button"
              className="btn btn-small"
              disabled={i === value.length - 1}
              onClick={() => move(i, 1)}
              aria-label={`Move ${t} down`}
            >
              ↓
            </button>
            <button type="button" className="btn btn-small" onClick={() => onChange(value.filter((x) => x !== t))}>
              Remove
            </button>
          </li>
        ))}
      </ol>
      <span className="hint">
        rpc reaches Windows over SMB (TCP 445) when WinRM is off or blocked; it uses the same Windows credential as WinRM.
      </span>
      {unused.length > 0 && (
        <div className="row">
          {unused.map((t) => (
            <button type="button" key={t} className="btn btn-small" onClick={() => onChange([...value, t])}>
              + {t}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
