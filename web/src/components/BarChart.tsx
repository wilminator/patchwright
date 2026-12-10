// Tiny dependency-free SVG bar charts for the reports pages.
//
// Colors come from the CSS variables in styles.css (which already have
// separate light and dark values), so charts follow the theme. Identity is
// never color-alone: stacked charts always render a text legend, every bar
// has a hover tooltip (<title>), and each report also shows the data as a
// table.

export interface Segment {
  key: string;
  label: string;
  color: string; // a CSS color, usually var(--ok) etc.
}

export interface StackedDatum {
  label: string; // x-axis category, e.g. a day
  values: Record<string, number>; // segment key -> value
}

const AXIS = "var(--muted)";
const GRID = "var(--border)";

/** Rounds a max value up to a "nice" axis maximum (1, 2, 5 x 10^n). */
function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

/** A rect with the top (data end) corners rounded and the baseline square. */
function topRoundedBar(x: number, y: number, w: number, h: number, r: number): string {
  r = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

export function Legend({ segments }: { segments: Segment[] }) {
  return (
    <div className="chart-legend">
      {segments.map((s) => (
        <span key={s.key} className="chart-legend-item">
          <span className="chart-swatch" style={{ background: s.color }} aria-hidden="true" />
          {s.label}
        </span>
      ))}
    </div>
  );
}

/** Vertical stacked bars: one bar per category, one segment per series. */
export function StackedBarChart({
  title,
  data,
  segments,
  height = 180,
}: {
  title: string;
  data: StackedDatum[];
  segments: Segment[];
  height?: number;
}) {
  if (data.length === 0) return <div className="chart-empty muted">No data for this chart.</div>;
  const padL = 36;
  const padB = 22;
  const padT = 8;
  const slot = Math.max(10, Math.min(36, 640 / data.length));
  const barW = Math.max(4, slot - 4);
  const width = padL + slot * data.length + 8;
  const plotH = height - padB - padT;
  const totals = data.map((d) => segments.reduce((s, seg) => s + (d.values[seg.key] ?? 0), 0));
  const max = niceMax(Math.max(...totals));
  const ticks = [0, max / 2, max];
  const scale = (v: number) => (v / max) * plotH;
  // Label every Nth category so labels never collide.
  const every = Math.ceil(data.length / Math.max(1, Math.floor((width - padL) / 56)));

  return (
    <figure className="chart">
      <figcaption className="chart-title">{title}</figcaption>
      <Legend segments={segments} />
      <div className="chart-scroll">
        <svg width={width} height={height} role="img" aria-label={title}>
          {ticks.map((t) => {
            const y = padT + plotH - scale(t);
            return (
              <g key={t}>
                <line x1={padL} x2={width} y1={y} y2={y} stroke={GRID} strokeWidth={1} />
                <text x={padL - 6} y={y + 4} textAnchor="end" fontSize={10} fill={AXIS}>
                  {Number.isInteger(t) ? t : t.toFixed(1)}
                </text>
              </g>
            );
          })}
          {data.map((d, i) => {
            const x = padL + i * slot + (slot - barW) / 2;
            let y = padT + plotH;
            const present = segments.filter((s) => (d.values[s.key] ?? 0) > 0);
            return (
              <g key={d.label} className="chart-bar">
                {present.map((s, j) => {
                  const v = d.values[s.key] ?? 0;
                  const h = scale(v);
                  y -= h;
                  const top = j === present.length - 1;
                  // 1px surface gap between stacked segments.
                  const gap = j > 0 ? 1 : 0;
                  const segH = Math.max(0, h - gap);
                  return (
                    <path
                      key={s.key}
                      d={top ? topRoundedBar(x, y, barW, segH, 3) : `M${x},${y}h${barW}v${segH}h${-barW}Z`}
                      fill={s.color}
                    >
                      <title>{`${d.label} · ${s.label}: ${v}`}</title>
                    </path>
                  );
                })}
                {/* Invisible full-height hit target with the whole breakdown. */}
                <rect x={padL + i * slot} y={padT} width={slot} height={plotH} fill="transparent">
                  <title>
                    {`${d.label} — total ${totals[i]}\n` +
                      segments.map((s) => `${s.label}: ${d.values[s.key] ?? 0}`).join("\n")}
                  </title>
                </rect>
                {i % every === 0 && (
                  <text x={x + barW / 2} y={height - 6} textAnchor="middle" fontSize={10} fill={AXIS}>
                    {d.label}
                  </text>
                )}
              </g>
            );
          })}
          <line x1={padL} x2={width} y1={padT + plotH} y2={padT + plotH} stroke={AXIS} strokeWidth={1} />
        </svg>
      </div>
    </figure>
  );
}

/** Horizontal single-series bars with direct value labels. */
export function HBarChart({
  title,
  data,
  color = "var(--accent)",
}: {
  title: string;
  data: { label: string; value: number; color?: string }[];
  color?: string;
}) {
  const labelW = 150;
  const barMax = 300;
  const rowH = 22;
  const width = labelW + barMax + 50;
  const height = data.length * rowH + 4;
  const max = Math.max(1, ...data.map((d) => d.value));
  return (
    <figure className="chart">
      <figcaption className="chart-title">{title}</figcaption>
      <div className="chart-scroll">
        <svg width={width} height={height} role="img" aria-label={title}>
          {data.map((d, i) => {
            const y = i * rowH + 3;
            const w = (d.value / max) * barMax;
            const barH = rowH - 8;
            return (
              <g key={d.label} className="chart-bar">
                <text x={labelW - 8} y={y + barH / 2 + 4} textAnchor="end" fontSize={11} fill="var(--text)">
                  {d.label}
                </text>
                {w > 0 && (
                  <path
                    // rounded right (data) end, square at the baseline
                    d={`M${labelW},${y}H${labelW + w - Math.min(3, w)}Q${labelW + w},${y} ${labelW + w},${y + Math.min(3, w)}V${y + barH - Math.min(3, w)}Q${labelW + w},${y + barH} ${labelW + w - Math.min(3, w)},${y + barH}H${labelW}Z`}
                    fill={d.color ?? color}
                  />
                )}
                <text x={labelW + w + 6} y={y + barH / 2 + 4} fontSize={11} fill="var(--muted)">
                  {d.value}
                </text>
                <rect x={0} y={y - 3} width={width} height={rowH} fill="transparent">
                  <title>{`${d.label}: ${d.value}`}</title>
                </rect>
              </g>
            );
          })}
          <line x1={labelW} x2={labelW} y1={0} y2={height} stroke={AXIS} strokeWidth={1} />
        </svg>
      </div>
    </figure>
  );
}
