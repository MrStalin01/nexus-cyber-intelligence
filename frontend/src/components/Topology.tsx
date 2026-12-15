import { useState } from "react";
import type { NmapHost } from "@/api/types";
import { hostLabel, openPorts } from "@/lib/nmap";

/* Vista lógica: el equipo que escanea en el centro y los hosts que respondieron alrededor.
   El anillo indica la distancia en saltos cuando Nmap la reporta (si no, anillo exterior). No es un mapa físico. */
export default function Topology({ hosts, onSelect, selected }: { hosts: NmapHost[]; onSelect?: (ip: string) => void; selected?: string | null }) {
  const [hover, setHover] = useState<string | null>(null);
  const S = 420, c = S / 2;
  const shown = hosts.slice(0, 128);
  const maxDist = Math.max(1, ...shown.map((h) => h.distance ?? 0));
  const rings = Math.min(3, maxDist);
  const ringR = (d?: number) => (d && d > 0 ? 70 + ((Math.min(d, rings) - 1) / Math.max(1, rings - 1 || 1)) * 110 : 180);
  const byRing = new Map<number, NmapHost[]>();
  shown.forEach((h) => { const r = ringR(h.distance); byRing.set(r, [...(byRing.get(r) ?? []), h]); });
  const nodes = [...byRing.entries()].flatMap(([r, hs]) => hs.map((h, i) => {
    const a = (i / hs.length) * Math.PI * 2 - Math.PI / 2 + (r % 7) * 0.1;
    const n = openPorts(h).length;
    return { h, x: c + r * Math.cos(a), y: c + r * Math.sin(a), size: 5 + Math.min(8, Math.sqrt(n) * 2), n };
  }));
  return (
    <div>
      <svg viewBox={`0 0 ${S} ${S}`} className="mx-auto w-full max-w-md" role="img" aria-label={`Topología lógica: ${shown.length} hosts`}>
        {[...new Set(nodes.map((n) => Math.hypot(n.x - c, n.y - c)))].map((r) => (
          <circle key={r} cx={c} cy={c} r={r} fill="none" stroke="var(--color-line)" strokeDasharray="2 4" />
        ))}
        {nodes.map(({ h, x, y }) => (
          <line key={`l${hostLabel(h)}`} x1={c} y1={c} x2={x} y2={y} stroke="var(--color-line)" strokeWidth={1} />
        ))}
        <circle cx={c} cy={c} r={9} fill="var(--color-panel-2)" stroke="var(--color-accent)" strokeWidth={2} />
        <text x={c} y={c + 24} textAnchor="middle" fontSize={10} fill="var(--color-muted)">este equipo</text>
        {nodes.map(({ h, x, y, size, n }) => {
          const ip = hostLabel(h); const active = hover === ip || selected === ip;
          return (
            <g key={ip} className="cursor-pointer" onMouseEnter={() => setHover(ip)} onMouseLeave={() => setHover(null)} onClick={() => onSelect?.(ip)}>
              <circle cx={x} cy={y} r={size + 6} fill="transparent" />
              <circle cx={x} cy={y} r={size} fill={n ? "var(--color-accent)" : "var(--color-muted)"} stroke="var(--color-panel)" strokeWidth={2}
                opacity={active || !selected ? 1 : 0.5} />
              {(active || shown.length <= 12) && (
                <text x={x} y={y - size - 5} textAnchor="middle" fontSize={10} fill="var(--color-text)">{ip}{active ? ` · ${n} abiertos` : ""}</text>
              )}
            </g>
          );
        })}
      </svg>
      <p className="mt-2 text-center text-xs text-muted">
        Vista lógica, no física. Tamaño = puertos abiertos; gris = sin puertos abiertos{maxDist > 1 ? "; anillos = saltos de red" : ""}.
        {hosts.length > shown.length && ` Se muestran ${shown.length} de ${hosts.length}.`}
      </p>
    </div>
  );
}
