import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Activity as ActivityIcon, Container, Cpu, ListChecks, ShieldAlert } from "lucide-react";
import { api } from "@/api/client";
import type { Activity, Job, SystemStatus } from "@/api/types";
import { HBars, StackedBars, type StackSeries } from "@/components/Charts";
import { DataTable, type Column, type Filter } from "@/components/DataTable";
import JobViewer from "@/components/JobViewer";
import Modal from "@/components/Modal";
import { useAuth } from "@/lib/auth";
import { Card, Empty, ErrorBox, JobStatus, Meter, PageHeader, Spinner, StateBadge, Stat } from "@/components/ui";
import { fmtBytes, fmtDate, fmtUptime } from "@/lib/format";

const JOB_SERIES: StackSeries[] = [
  { key: "done", label: "Completados", color: "var(--color-ok)" },
  { key: "error", label: "Con error", color: "var(--color-bad)" },
  { key: "cancelled", label: "Cancelados / interrumpidos", color: "var(--color-muted)" },
  { key: "running", label: "En cola / en curso", color: "var(--color-info)" },
];
const OUTCOME: Record<string, string> = { ok: "correcto", denied: "denegado", error: "error" };
const STATUS_LABEL: Record<string, string> = {
  queued: "En cola", running: "En curso", done: "Completado", error: "Error", cancelled: "Cancelado", interrupted: "Interrumpido",
};

function JobTable({ jobs, onOpen }: { jobs: Job[]; onOpen: (id: string) => void }) {
  const columns: Column<Job>[] = [
    { key: "created_at", header: "Fecha", className: "font-mono text-xs whitespace-nowrap", render: (j) => fmtDate(j.created_at) },
    { key: "tool_id", header: "Herramienta" },
    { key: "action_id", header: "Acción" },
    { key: "target", header: "Objetivo", className: "font-mono text-xs", value: (j) => (j.params?.target as string) ?? null },
    { key: "created_by", header: "Usuario" },
    { key: "status", header: "Estado", render: (j) => <JobStatus status={j.status} /> },
  ];
  const tools = [...new Set(jobs.map((j) => j.tool_id))].sort();
  const filters: Filter<Job>[] = [
    { key: "status", label: "Estado", options: Object.entries(STATUS_LABEL).map(([value, label]) => ({ value, label })), match: (j, v) => j.status === v },
    { key: "tool", label: "Herramienta", options: tools.map((t) => ({ value: t, label: t })), match: (j, v) => j.tool_id === v },
  ];
  return <DataTable rows={jobs} columns={columns} filters={filters} rowKey={(j) => j.id} onRowClick={(j) => onOpen(j.id)}
    pageSize={10} empty="Todavía no se ha ejecutado ningún trabajo." />;
}

export default function DashboardPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const [days, setDays] = useState(14);
  const [openJob, setOpenJob] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["system"], queryFn: () => api<SystemStatus>("/api/system/status"), refetchInterval: 10_000 });
  const act = useQuery({ queryKey: ["activity", days], queryFn: () => api<Activity>(`/api/system/activity?days=${days}`), refetchInterval: 15_000 });
  const jobs = useQuery({ queryKey: ["jobs", "all"], queryFn: () => api<Job[]>("/api/jobs?limit=500"), refetchInterval: 10_000 });
  const s = q.data;
  return (
    <>
      {openJob && <Modal wide title="Detalle del trabajo" onClose={() => setOpenJob(null)}><JobViewer jobId={openJob} /></Modal>}
      <PageHeader title="Dashboard" subtitle="Estado general de la plataforma y actividad reciente" icon={<ActivityIcon className="size-5" />} />
      <ErrorBox error={q.error} />
      {q.isLoading && <Spinner />}
      {s && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat label="Herramientas disponibles" tone="ok"
              value={`${(s.tools.by_state.available ?? 0) + (s.tools.by_state.running ?? 0)} / ${s.tools.total}`}
              hint={`${s.tools.by_state.not_installed ?? 0} no instaladas · ${s.tools.by_state.needs_config ?? 0} requieren configuración`} />
            <Stat label="Trabajos (7 días)" tone="accent" value={s.jobs.last_7d}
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
                  <Meter usage value={s.host.cpu_percent} />
                </div>
                <div>
                  <div className="mb-1 flex justify-between"><dt className="text-muted">Memoria ({fmtBytes(s.host.mem_total)})</dt><dd className="font-mono">{s.host.mem_used_percent.toFixed(0)}%</dd></div>
                  <Meter usage value={s.host.mem_used_percent} />
                </div>
                <div>
                  <div className="mb-1 flex justify-between"><dt className="text-muted">Disco de datos ({fmtBytes(s.host.disk_total)})</dt><dd className="font-mono">{s.host.disk_used_percent.toFixed(0)}%</dd></div>
                  <Meter usage value={s.host.disk_used_percent} />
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

          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2" title={`Trabajos por día (${days} días)`}
              actions={<select className="input w-auto py-1 text-xs" aria-label="Periodo" value={days} onChange={(e) => setDays(Number(e.target.value))}>
                {[7, 14, 30, 90].map((d) => <option key={d} value={d}>{d} días</option>)}
              </select>}>
              {act.data ? <StackedBars data={act.data.days} series={JOB_SERIES} /> : <Spinner />}
              <p className="mt-2 text-xs text-muted">Fuente: registro de trabajos de NEXUS · actualizado {act.dataUpdatedAt ? fmtDate(new Date(act.dataUpdatedAt).toISOString()) : "—"}</p>
            </Card>
            <Card title="Trabajos por herramienta">
              {act.data ? <HBars data={act.data.by_tool.map((t) => ({ label: t.tool_id, value: t.count }))} /> : <Spinner />}
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Card className={isAdmin ? "lg:col-span-2" : "lg:col-span-3"} title={<span className="flex items-center gap-2"><ShieldAlert className="size-3.5" /> Historial de trabajos</span>}>
              <JobTable jobs={jobs.data ?? []} onOpen={setOpenJob} />
            </Card>
            {isAdmin && (
              <Card title={<span className="flex items-center gap-2"><ListChecks className="size-3.5" /> Actividad reciente</span>}
                actions={<Link to="/settings" className="text-xs text-accent hover:underline">Auditoría →</Link>}>
                {!act.data ? <Spinner /> : act.data.events.length === 0 ? <Empty>Sin eventos.</Empty> : (
                  <ol className="space-y-2.5 text-sm">
                    {act.data.events.map((e, i) => (
                      <li key={i} className="flex gap-2">
                        <span className={`mt-1.5 inline-block size-1.5 shrink-0 rounded-full ${e.outcome === "ok" ? "bg-ok" : e.outcome === "denied" ? "bg-warn" : "bg-bad"}`} />
                        <div className="min-w-0">
                          <div className="truncate"><span className="font-mono text-xs">{e.action}</span>{e.target && <span className="text-muted"> · {e.target}</span>}</div>
                          <div className="text-xs text-muted">{fmtDate(e.ts)} · {e.username ?? "anónimo"} · {OUTCOME[e.outcome] ?? e.outcome}</div>
                        </div>
                      </li>
                    ))}
                  </ol>
                )}
              </Card>
            )}
          </div>
        </div>
      )}
    </>
  );
}
