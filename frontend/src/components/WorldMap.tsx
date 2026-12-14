import { useMemo, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import countries from "world-atlas/countries-110m.json";

/* Mapa mundial sin conexión (Natural Earth 1:110m vía world-atlas, ISC) en proyección equirectangular.
   Los puntos son ubicaciones aproximadas: se dibujan con un halo, nunca como posición exacta. */

export interface MapPoint { lat: number; lon: number; label: string; detail?: string }

const W = 720, H = 360;
const px = (lon: number, lat: number) => [((lon + 180) / 360) * W, ((90 - lat) / 180) * H] as const;

function ringPath(ring: number[][]) {
  return ring.map(([lon, lat], i) => { const [x, y] = px(lon, lat); return `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`; }).join("") + "Z";
}

export default function WorldMap({ points, height = 300 }: { points: MapPoint[]; height?: number }) {
  const [hover, setHover] = useState<number | null>(null);
  const paths = useMemo(() => {
    const topo = countries as unknown as Topology<{ countries: GeometryCollection }>;
    const fc = feature(topo, topo.objects.countries);
    return fc.features.map((f) => {
      const g = f.geometry;
      if (!g) return "";
      const polys = g.type === "Polygon" ? [g.coordinates] : g.type === "MultiPolygon" ? g.coordinates : [];
      return polys.map((p) => p.map(ringPath).join("")).join("");
    });
  }, []);
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} style={{ maxHeight: height }} className="w-full" role="img" aria-label={`Mapa con ${points.length} ubicaciones aproximadas`}>
        <rect width={W} height={H} fill="var(--color-bg)" />
        {paths.map((d, i) => <path key={i} d={d} fill="var(--color-panel-2)" stroke="var(--color-line)" strokeWidth={0.5} />)}
        {points.map((p, i) => {
          const [x, y] = px(p.lon, p.lat);
          return (
            <g key={i} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
              <circle cx={x} cy={y} r={14} fill="var(--color-accent)" opacity={0.12} stroke="var(--color-accent)" strokeDasharray="2 2" strokeWidth={0.8} />
              <circle cx={x} cy={y} r={3.5} fill="var(--color-accent)" stroke="var(--color-bg)" strokeWidth={1.5} />
            </g>
          );
        })}
      </svg>
      {hover !== null && (
        <div className="pointer-events-none absolute left-2 top-2 rounded border border-line bg-panel px-3 py-2 text-xs shadow-lg">
          <div className="font-mono text-text">{points[hover].label}</div>
          {points[hover].detail && <div className="text-muted">{points[hover].detail}</div>}
          <div className="text-muted">{points[hover].lat.toFixed(3)}, {points[hover].lon.toFixed(3)} · aproximada</div>
        </div>
      )}
    </div>
  );
}
