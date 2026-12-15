import { useState } from "react";

/* Gráficos SVG ligeros (sin dependencias). Un solo eje, marcas finas, tooltip al pasar el ratón,
   leyenda cuando hay 2+ series. Los colores de estado se usan sólo para estados de trabajo. */

export interface StackSeries { key: string; label: string; color: string }

export function StackedBars({ data, series, height = 180 }: {
  data: ({ date: string } & Record<string, number | string>)[]; series: StackSeries[]; height?: number;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const totals = data.map((d) => series.reduce((s, x) => s + Number(d[x.key] ?? 0), 0));
  const max = Math.max(1, ...totals);
  const niceMax = max <= 5 ? 5 : Math.ceil(max / 5) * 5;
  const W = 600, padL = 28, padB = 20, padT = 8;
  const plotH = height - padB - padT, plotW = W - padL;
  const step = plotW / Math.max(1, data.length);
  const barW = Math.max(4, Math.min(22, step - 6));
  const y = (v: number) => padT + plotH - (v / niceMax) * plotH;
  const ticks = [0, niceMax / 2, niceMax];
  const empty = totals.every((t) => t === 0);

  return (
    <div className="relative">
      <div className="mb-2 flex flex-wrap gap-3 text-xs text-muted" role="list" aria-label="Leyenda">
        {series.map((s) => (
          <span key={s.key} role="listitem" className="flex items-center gap-1.5">
            <span className="inline-block size-2.5 rounded-sm" style={{ background: s.color }} />{s.label}
          </span>
        ))}
      </div>
      <svg viewBox={`0 0 ${W} ${height}`} className="w-full" role="img"
        aria-label={`Trabajos por día durante ${data.length} días`} onMouseLeave={() => setHover(null)}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={padL} x2={W} y1={y(t)} y2={y(t)} stroke="var(--color-line)" strokeWidth={1} />
            <text x={padL - 6} y={y(t) + 3} textAnchor="end" fontSize={10} fill="var(--color-muted)">{t}</text>
          </g>
        ))}
        {data.map((d, i) => {
          const cx = padL + step * i + step / 2;
          let acc = 0;
          const segs = series.map((s) => {
            const v = Number(d[s.key] ?? 0);
            const y1 = y(acc + v), y0 = y(acc);
            acc += v;
            return v > 0 ? { s, y: y1, h: Math.max(1, y0 - y1 - (acc < totals[i] ? 2 : 0)) } : null;
          }).filter(Boolean) as { s: StackSeries; y: number; h: number }[];
          const topIdx = segs.length - 1;
          return (
            <g key={d.date} onMouseEnter={() => setHover(i)}>
              <rect x={padL + step * i} y={padT} width={step} height={plotH} fill={hover === i ? "var(--color-panel-2)" : "transparent"} />
              {segs.map((g, k) => (
                <rect key={g.s.key} x={cx - barW / 2} y={g.y} width={barW} height={g.h} fill={g.s.color}
                  rx={k === topIdx ? 3 : 0} />
              ))}
              {(i % Math.ceil(data.length / 7) === 0 || i === data.length - 1) && (
                <text x={cx} y={height - 5} textAnchor="middle" fontSize={10} fill="var(--color-muted)">{d.date.slice(5)}</text>
              )}
            </g>
          );
        })}
      </svg>
      {empty && <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-sm text-muted">Sin trabajos en el periodo.</div>}
      {hover !== null && !empty && (
        <div className="pointer-events-none absolute top-6 z-10 whitespace-nowrap rounded border border-line bg-panel px-3 py-2 text-xs shadow-lg"
          style={hover > data.length / 2
            ? { right: `${100 - ((padL + step * hover) / W) * 100}%` }
            : { left: `${((padL + step * (hover + 1)) / W) * 100}%` }}>
          <div className="mb-1 font-mono text-text">{data[hover].date}</div>
          {series.map((s) => (
            <div key={s.key} className="flex items-center justify-between gap-4 text-muted">
              <span className="flex items-center gap-1.5"><span className="inline-block size-2 rounded-sm" style={{ background: s.color }} />{s.label}</span>
              <span className="font-mono text-text">{Number(data[hover][s.key] ?? 0)}</span>
            </div>
          ))}
          <div className="mt-1 flex justify-between border-t border-line pt-1 text-muted">Total <span className="font-mono text-text">{totals[hover]}</span></div>
        </div>
      )}
    </div>
  );
}

export function HBars({ data, color = "var(--color-accent)", max: maxItems = 8, label = "Trabajos por herramienta" }: {
  data: { label: string; value: number }[]; color?: string; max?: number; label?: string;
}) {
  const rows = data.slice(0, maxItems);
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (rows.length === 0) return <p className="text-sm text-muted">Sin datos.</p>;
  return (
    <ul className="space-y-2" aria-label={label}>
      {rows.map((r) => (
        <li key={r.label} className="group grid grid-cols-[7rem_1fr_2.5rem] items-center gap-2 text-sm" title={`${r.label}: ${r.value}`}>
          <span className="truncate text-muted group-hover:text-text">{r.label}</span>
          <span className="h-2 rounded-r-sm bg-panel-2">
            <span className="block h-2 rounded-r-sm" style={{ width: `${(r.value / max) * 100}%`, background: color }} />
          </span>
          <span className="text-right font-mono">{r.value}</span>
        </li>
      ))}
    </ul>
  );
}
