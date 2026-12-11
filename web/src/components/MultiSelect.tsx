// A native multi-select listbox (Ctrl/Cmd-click, Shift-click). Deliberately
// the browser's own control so keyboard and OS behaviour come for free.

export function MultiSelect({
  label,
  options,
  value,
  onChange,
  size = 6,
  hint,
}: {
  label: string;
  options: { id: number; label: string }[];
  value: number[];
  onChange: (ids: number[]) => void;
  size?: number;
  hint?: string;
}) {
  return (
    <label>
      {label}
      <select
        multiple
        size={Math.min(size, Math.max(3, options.length))}
        value={value.map(String)}
        onChange={(e) => onChange(Array.from(e.target.selectedOptions, (o) => Number(o.value)))}
      >
        {options.map((o) => (
          <option key={o.id} value={o.id}>
            {o.label}
          </option>
        ))}
      </select>
      <span className="hint">
        {value.length} selected. {hint ?? "Ctrl/Cmd-click to pick several, Shift-click for a range."}
      </span>
    </label>
  );
}
