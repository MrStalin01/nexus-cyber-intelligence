import { useMemo, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import countries from "world-atlas/countries-110m.json";

/* Mapa mundial sin conexión (Natural Earth 1:110m vía world-atlas, ISC) en proyección equirectangular.
   Los puntos son ubicaciones aproximadas: se dibujan con un halo, nunca como posición exacta.
   Capa opcional de países (coropleta de un solo tono, claro → oscuro) con los ids numéricos ISO 3166 de world-atlas. */

export type PointTone = "accent" | "warn" | "bad";
export interface MapPoint { lat: number; lon: number; label: string; detail?: string; tone?: PointTone }
export interface CountryValue { value: number; label: string; detail?: string }

const W = 720, H = 360;
const px = (lon: number, lat: number) => [((lon + 180) / 360) * W, ((90 - lat) / 180) * H] as const;
const TONE: Record<PointTone, string> = { accent: "var(--color-accent)", warn: "var(--color-warn)", bad: "var(--color-bad)" };

function ringPath(ring: number[][]) {
  return ring.map(([lon, lat], i) => { const [x, y] = px(lon, lat); return `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`; }).join("") + "Z";
}

/** Escala secuencial: el mismo tono que el acento mezclado con el panel según el valor (5 escalones). */
function stepColor(v: number, max: number): string {
  if (v <= 0 || max <= 0) return "var(--color-panel-2)";
  const steps = [22, 38, 54, 70, 86];
  const i = Math.min(steps.length - 1, Math.floor(((v - 1) / Math.max(1, max)) * steps.length));
  return `color-mix(in oklab, var(--color-accent) ${steps[i]}%, var(--color-panel-2))`;
}

type Hover = { kind: "point"; i: number } | { kind: "country"; id: string } | null;

export default function WorldMap({ points, height = 300, countryValues }: {
  points: MapPoint[]; height?: number; countryValues?: Record<string, CountryValue>;
}) {
  const [hover, setHover] = useState<Hover>(null);
  const shapes = useMemo(() => {
    const topo = countries as unknown as Topology<{ countries: GeometryCollection }>;
    const fc = feature(topo, topo.objects.countries);
    return fc.features.map((f) => {
      const g = f.geometry;
      const polys = !g ? [] : g.type === "Polygon" ? [g.coordinates] : g.type === "MultiPolygon" ? g.coordinates : [];
      return { id: String(f.id ?? ""), d: polys.map((p) => p.map(ringPath).join("")).join("") };
    });
  }, []);
  const max = Math.max(0, ...Object.values(countryValues ?? {}).map((c) => c.value));
  const hc = hover?.kind === "country" ? countryValues?.[hover.id] : undefined;
  const hp = hover?.kind === "point" ? points[hover.i] : undefined;
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} style={{ maxHeight: height }} className="w-full" role="img" aria-label={`Mapa con ${points.length} ubicaciones aproximadas`}>
        <rect width={W} height={H} fill="var(--color-bg)" />
        {shapes.map((s, i) => {
          const cv = countryValues?.[s.id];
          return (
            <path key={i} d={s.d} fill={cv ? stepColor(cv.value, max) : "var(--color-panel-2)"}
                  stroke={hover?.kind === "country" && hover.id === s.id ? "var(--color-text)" : "var(--color-line)"} strokeWidth={0.5}
                  onMouseEnter={cv ? () => setHover({ kind: "country", id: s.id }) : undefined} onMouseLeave={cv ? () => setHover(null) : undefined} />
          );
        })}
        {points.map((p, i) => {
          const [x, y] = px(p.lon, p.lat);
          const c = TONE[p.tone ?? "accent"];
          return (
            <g key={i} onMouseEnter={() => setHover({ kind: "point", i })} onMouseLeave={() => setHover(null)}>
              <circle cx={x} cy={y} r={14} fill={c} opacity={0.12} stroke={c} strokeDasharray="2 2" strokeWidth={0.8} />
              <circle cx={x} cy={y} r={4} fill={c} stroke="var(--color-bg)" strokeWidth={2} />
            </g>
          );
        })}
      </svg>
      {(hp || hc) && (
        <div className="pointer-events-none absolute left-2 top-2 rounded border border-line bg-panel px-3 py-2 text-xs shadow-lg">
          {hp && <>
            <div className="font-mono text-text">{hp.label}</div>
            {hp.detail && <div className="text-muted">{hp.detail}</div>}
            <div className="text-muted">{hp.lat.toFixed(3)}, {hp.lon.toFixed(3)} · aproximada</div>
          </>}
          {hc && <>
            <div className="text-text">{hc.label}</div>
            {hc.detail && <div className="text-muted">{hc.detail}</div>}
          </>}
        </div>
      )}
    </div>
  );
}
