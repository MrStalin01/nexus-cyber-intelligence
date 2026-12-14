import clsx from "clsx";
import type { ReactNode } from "react";
import { AlertTriangle, Loader2 } from "lucide-react";
import type { ToolState } from "@/api/types";

export function PageHeader({ title, subtitle, icon, actions }: { title: string; subtitle?: string; icon?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="flex items-center gap-3">
        {icon && <div className="rounded-md border border-line bg-panel-2 p-2 text-accent">{icon}</div>}
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
          {subtitle && <p className="mt-0.5 text-sm text-muted">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Card({ title, children, className, actions }: { title?: ReactNode; children: ReactNode; className?: string; actions?: ReactNode }) {
  return (
    <section className={clsx("panel p-4", className)}>
      {(title || actions) && (
        <header className="mb-3 flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-muted">{title}</h2>
          {actions}
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, hint, tone = "default" }: { label: string; value: ReactNode; hint?: ReactNode; tone?: "default" | "ok" | "warn" | "bad" | "accent" }) {
  const color = { default: "text-text", ok: "text-ok", warn: "text-warn", bad: "text-bad", accent: "text-accent" }[tone];
  return (
    <div className="panel p-4">
      <div className="text-xs uppercase tracking-wider text-muted">{label}</div>
      <div className={clsx("mt-2 font-mono text-2xl font-semibold", color)}>{value}</div>
      {hint && <div className="mt-1 text-xs text-muted">{hint}</div>}
    </div>
  );
}

const STATE_STYLE: Record<string, [string, string]> = {
  available: ["Disponible", "border-ok/40 bg-ok/10 text-ok"],
  running: ["En marcha", "border-ok/40 bg-ok/10 text-ok"],
  stopped: ["Detenido", "border-info/40 bg-info/10 text-info"],
  needs_config: ["Requiere configuración", "border-warn/40 bg-warn/10 text-warn"],
  not_installed: ["No instalado", "border-line bg-panel-2 text-muted"],
  unsupported_platform: ["No compatible", "border-line bg-panel-2 text-muted"],
  error: ["Error", "border-bad/40 bg-bad/10 text-bad"],
};

export function StateBadge({ state }: { state: ToolState | string }) {
  const [label, cls] = STATE_STYLE[state] ?? [state, "border-line text-muted"];
  return <span className={clsx("inline-flex items-center whitespace-nowrap rounded border px-2 py-0.5 text-xs font-medium", cls)}>{label}</span>;
}

const INTEGRATION: Record<string, [string, string]> = {
  implemented: ["Integrada", "text-ok"],
  detection: ["Sólo detección", "text-info"],
  planned: ["Integración pendiente", "text-muted"],
  unavailable: ["No disponible", "text-bad"],
};

export function IntegrationBadge({ status }: { status: string }) {
  const [label, cls] = INTEGRATION[status] ?? [status, "text-muted"];
  return <span className={clsx("whitespace-nowrap text-xs font-medium", cls)}>{label}</span>;
}

const JOB_STYLE: Record<string, string> = {
  queued: "text-muted", running: "text-accent", done: "text-ok", error: "text-bad", cancelled: "text-warn", interrupted: "text-warn",
};
const JOB_LABEL: Record<string, string> = {
  queued: "En cola", running: "En curso", done: "Completado", error: "Error", cancelled: "Cancelado", interrupted: "Interrumpido",
};
export function JobStatus({ status }: { status: string }) {
  return <span className={clsx("font-mono text-xs", JOB_STYLE[status])}>{JOB_LABEL[status] ?? status}</span>;
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-sm text-muted">
      <Loader2 className="size-4 animate-spin" /> {label ?? "Cargando…"}
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <div className="flex items-start gap-2 rounded-md border border-bad/40 bg-bad/10 p-3 text-sm text-bad">
      <AlertTriangle className="mt-0.5 size-4 shrink-0" />
      <span>{error instanceof Error ? error.message : String(error)}</span>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="rounded-md border border-dashed border-line p-6 text-center text-sm text-muted">{children}</div>;
}

/* `usage`: medidor de consumo (CPU, memoria…) que pasa a aviso/crítico con valores altos.
   Sin `usage` es una barra de progreso y respeta el tono indicado. */
export function Meter({ value, tone = "accent", usage = false }: { value: number; tone?: "accent" | "warn" | "bad" | "ok"; usage?: boolean }) {
  const t = usage && value >= 90 ? "bad" : usage && value >= 75 ? "warn" : tone;
  const bg = { accent: "bg-accent", warn: "bg-warn", bad: "bg-bad", ok: "bg-ok" }[t];
  return (
    <div className="h-1.5 w-full overflow-hidden rounded bg-panel-2">
      <div className={clsx("h-full rounded transition-all", bg)} style={{ width: `${Math.min(100, Math.max(0, value))}%` }} />
    </div>
  );
}
