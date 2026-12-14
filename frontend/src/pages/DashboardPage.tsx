import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Activity, Container, Cpu, ShieldAlert } from "lucide-react";
import { api } from "@/api/client";
import type { SystemStatus } from "@/api/types";
import { Card, Empty, ErrorBox, JobStatus, Meter, PageHeader, Spinner, StateBadge, Stat } from "@/components/ui";
import { fmtBytes, fmtDate, fmtUptime } from "@/lib/format";

export default function DashboardPage() {
  const q = useQuery({ queryKey: ["system"], queryFn: () => api<SystemStatus>("/api/system/status"), refetchInterval: 10_000 });
  const s = q.data;
  return (
    <>
      <PageHeader title="Dashboard" subtitle="Estado general de la plataforma y actividad reciente" icon={<Activity className="size-5" />} />
      <ErrorBox error={q.error} />
      {q.isLoading && <Spinner />}
      {s && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat label="Herramientas disponibles" tone="ok"
              value={`${(s.tools.by_state.available ?? 0) + (s.tools.by_state.running ?? 0)} / ${s.tools.total}`}
              hint={`${s.tools.by_state.not_installed ?? 0} no instaladas · ${s.tools.by_state.needs_config ?? 0} requieren configuración`} />
            <Stat label="Análisis (7 días)" tone="accent" value={s.jobs.last_7d}
              hint={`${s.jobs.by_status.running ?? 0} en curso · ${s.jobs.by_status.error ?? 0} con error en total`} />
            <Stat label="Proyectos" value={s.projects} hint="Investigaciones con alcance autorizado" />
            <Stat label="Acciones denegadas (7 días)" tone={s.security.denied_actions_7d ? "warn" : "default"}
              value={s.security.denied_actions_7d} hint="Intentos fuera de alcance, login fallido…" />
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Card title={<span className="flex items-center gap-2"><Cpu className="size-3.5" /> Sistema</span>}>
              <dl className="space-y-3 text-sm">
                <div className="flex justify-between"><dt className="text-muted">Plataforma</dt><dd className="font-mono">{s.platform}{s.distro ? ` · ${s.distro}` : ""}</dd></div>
                <div className="flex justify-between"><dt className="text-muted">NEXUS / Python</dt><dd className="font-mono">{s.version} / {s.python}</dd></div>
                <div className="flex justify-between"><dt className="text-muted">Tiempo activo</dt><dd className="font-mono">{fmtUptime(s.uptime_s)}</dd></div>
                <div>
                  <div className="mb-1 flex justify-between"><dt className="text-muted">CPU ({s.host.cpu_count} núcleos)</dt><dd className="font-mono">{s.host.cpu_percent.toFixed(0)}%</dd></div>
                  <Meter value={s.host.cpu_percent} />
                </div>
                <div>
                  <div className="mb-1 flex justify-between"><dt className="text-muted">Memoria ({fmtBytes(s.host.mem_total)})</dt><dd className="font-mono">{s.host.mem_used_percent.toFixed(0)}%</dd></div>
                  <Meter value={s.host.mem_used_percent} />
                </div>
                <div>
                  <div className="mb-1 flex justify-between"><dt className="text-muted">Disco de datos ({fmtBytes(s.host.disk_total)})</dt><dd className="font-mono">{s.host.disk_used_percent.toFixed(0)}%</dd></div>
                  <Meter value={s.host.disk_used_percent} />
                </div>
              </dl>
            </Card>

            <Card title={<span className="flex items-center gap-2"><Container className="size-3.5" /> Docker</span>}>
              {!s.docker.installed ? (
                <Empty>Docker no está instalado. Sólo es necesario para ZAP, Shannon y los servicios opcionales.</Empty>
              ) : !s.docker.running ? (
                <ErrorBox error={s.docker.message} />
              ) : (
                <>
                  <div className="mb-3 text-sm text-muted">Motor <span className="font-mono text-text">{s.docker.version}</span> · {s.docker.containers.length} contenedores</div>
                  {s.docker.containers.length === 0 ? <Empty>Sin contenedores.</Empty> : (
                    <ul className="space-y-2 text-sm">
                      {s.docker.containers.slice(0, 8).map((c) => (
                        <li key={c.name} className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono">{c.name}</span>
                          <span className={c.state === "running" ? "text-ok" : "text-muted"}>{c.status}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              )}
            </Card>

            <Card title="Herramientas por estado" actions={<Link to="/tools" className="text-xs text-accent hover:underline">Tool Manager →</Link>}>
              <ul className="space-y-2">
                {Object.entries(s.tools.by_state).sort((a, b) => b[1] - a[1]).map(([state, n]) => (
                  <li key={state} className="flex items-center justify-between"><StateBadge state={state} /><span className="font-mono">{n}</span></li>
                ))}
              </ul>
              <p className="mt-4 text-xs text-muted">Integraciones completas: {s.tools.implemented.join(", ") || "ninguna"}.</p>
            </Card>
          </div>

          <Card title={<span className="flex items-center gap-2"><ShieldAlert className="size-3.5" /> Últimos análisis</span>}>
            {s.jobs.recent.length === 0 ? <Empty>Todavía no se ha ejecutado ningún análisis.</Empty> : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="text-left text-xs uppercase tracking-wider text-muted">
                    <tr><th className="py-2 pr-4">Fecha</th><th className="pr-4">Herramienta</th><th className="pr-4">Acción</th><th className="pr-4">Objetivo</th><th className="pr-4">Usuario</th><th>Estado</th></tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {s.jobs.recent.map((j) => (
                      <tr key={j.id}>
                        <td className="py-2 pr-4 font-mono text-xs">{fmtDate(j.created_at)}</td>
                        <td className="pr-4">{j.tool_id}</td><td className="pr-4">{j.action_id}</td>
                        <td className="pr-4 font-mono text-xs">{j.target ?? "—"}</td><td className="pr-4">{j.created_by}</td>
                        <td><JobStatus status={j.status} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
          <p className="text-xs text-muted">Los paneles de IP investigadas, dominios, IOC y alertas se añaden con sus módulos (Fases 3 y 4).</p>
        </div>
      )}
    </>
  );
}
