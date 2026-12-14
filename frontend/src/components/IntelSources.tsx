import { AlertTriangle, CheckCircle2, ExternalLink } from "lucide-react";
import type { IntelSourceResult, IpSignal } from "@/api/types";
import { fmtDate } from "@/lib/format";

export const STATUS: Record<IntelSourceResult["status"], [string, string]> = {
  ok: ["Con datos", "text-ok"], no_data: ["Sin datos", "text-muted"], error: ["Error", "text-bad"],
  not_configured: ["Sin clave API", "text-warn"], skipped: ["No consultada", "text-muted"],
};

export function fmtVal(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (Array.isArray(v)) return v.length ? v.map((x) => (typeof x === "object" ? (x as { name?: string }).name ?? JSON.stringify(x) : String(x))).join(", ") : "—";
  if (typeof v === "object") return Object.entries(v as Record<string, unknown>).map(([a, b]) => `${a}: ${b}`).join(" · ");
  if (typeof v === "boolean") return v ? "sí" : "no";
  return String(v);
}

export function SourceCard({ x, omit = [] }: { x: IntelSourceResult; omit?: string[] }) {
  const [label, cls] = STATUS[x.status];
  return (
    <div className="rounded-md border border-line bg-panel-2 p-3 text-sm">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="font-medium">{x.name}</div>
          <div className="text-[11px] text-muted">{x.what}</div>
        </div>
        {x.link && <a href={x.link} target="_blank" rel="noreferrer noopener" className="text-muted hover:text-accent" title="Ver en la fuente"><ExternalLink className="size-3.5" /></a>}
      </div>
      <div className={`mt-2 text-xs ${cls}`}>{label}{x.cached && x.status === "ok" ? " · caché" : ""}{x.fetched_at ? ` · ${fmtDate(x.fetched_at)}` : ""}</div>
      {x.error && <div className="mt-1 text-xs text-muted">{x.error}</div>}
      {x.data && (
        <dl className="mt-2 space-y-1">
          {Object.entries(x.data).filter(([k]) => !omit.includes(k)).map(([k, v]) => (
            <div key={k} className="grid grid-cols-[8rem_1fr] gap-2 text-xs">
              <dt className="truncate text-muted" title={k}>{k}</dt><dd className="break-words font-mono text-[11px]">{fmtVal(v)}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}


/** Señales de reputación: icono + texto (nunca sólo color), valor y fuente. */
export function SignalList({ signals }: { signals: IpSignal[] }) {
  return (
    <ul className="space-y-2 text-sm">
      {signals.map((g) => (
        <li key={g.source + g.label} className="flex items-start gap-2">
          {g.level === "ok" ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" /> : <AlertTriangle className={`mt-0.5 size-4 shrink-0 ${g.level === "bad" ? "text-bad" : "text-warn"}`} />}
          <div className="min-w-0 flex-1">
            <div className="flex justify-between gap-2"><span>{g.label}</span><span className="font-mono">{g.value}</span></div>
            <div className="text-xs text-muted">{g.detail}{g.detail ? " · " : ""}{g.source}</div>
          </div>
        </li>
      ))}
    </ul>
  );
}
