import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { GitCompare, Network, Play, Upload } from "lucide-react";
import { api } from "@/api/client";
import type { Job, NmapHost, NmapResult, Project, Tool } from "@/api/types";
import { DataTable, type Column, type Filter } from "@/components/DataTable";
import JobViewer from "@/components/JobViewer";
import Topology from "@/components/Topology";
import { Card, Empty, ErrorBox, JobStatus, PageHeader, Spinner, StateBadge, Stat } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";
import { diffScans, hostLabel, openPorts, svcText } from "@/lib/nmap";

const PROFILE_LABEL: Record<string, string> = { discovery: "Descubrimiento", ports: "Puertos", services: "Servicios", os: "Servicios + SO", scan: "Mapa de red", import: "Importado" };
const TOOL_LABEL: Record<string, string> = { nmap: "Nmap", rustscan: "RustScan", l0p4map: "L0p4Map" };
const TIMING = [{ v: 2, l: "T2 · Lento (discreto)" }, { v: 3, l: "T3 · Normal" }, { v: 4, l: "T4 · Rápido (redes propias)" }];

const SCANNERS = [
  { id: "nmap", label: "Nmap", hint: "Hosts, puertos, servicios y SO" },
  { id: "rustscan", label: "RustScan", hint: "Puertos abiertos muy rápido" },
  { id: "l0p4map", label: "L0p4Map", hint: "Mapa de red local: ARP, fabricante, rol" },
] as const;
type ScannerId = (typeof SCANNERS)[number]["id"];

export default function NetworkPage() {
  const { user } = useAuth();
  const canRun = user?.role === "admin" || user?.role === "analyst";
  const qc = useQueryClient();
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/api/tools") });
  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api<Project[]>("/api/projects") });
  const history = useQuery({
    queryKey: ["jobs", "network"],
    queryFn: async () => (await Promise.all(SCANNERS.map((x) => api<Job[]>(`/api/jobs?tool_id=${x.id}&limit=200`)))).flat()
      .sort((a, b) => b.created_at.localeCompare(a.created_at)),
    refetchInterval: 10_000,
  });
  const [scanner, setScanner] = useState<ScannerId>("nmap");
  const [running, setRunning] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const tool = tools.data?.find((t) => t.id === scanner);
  const started = (id: string) => { setRunning(id); void qc.invalidateQueries({ queryKey: ["jobs"] }); };

  return (
    <>
      <PageHeader title="Network Scanner" subtitle="Escaneo de redes y hosts autorizados" icon={<Network className="size-5" />} />
      <ErrorBox error={tools.error ?? projects.error} />
      {(tools.isLoading || projects.isLoading) && <Spinner />}
      {tools.data && (
        <div className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-3" role="tablist" aria-label="Escáner">
            {SCANNERS.map((x) => {
              const t = tools.data.find((tt) => tt.id === x.id);
              return (
                <button key={x.id} role="tab" aria-selected={scanner === x.id} onClick={() => setScanner(x.id)}
                  className={`panel flex items-center justify-between gap-3 px-4 py-3 text-left ${scanner === x.id ? "border-accent/70 bg-accent/5" : "hover:border-accent/40"}`}>
                  <span>
                    <span className="block font-medium">{x.label}</span>
                    <span className="block text-xs text-muted">{x.hint}</span>
                  </span>
                  {t && <StateBadge state={t.status.state} />}
                </button>
              );
            })}
          </div>

          {tool && (
            <div className="panel flex flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3 text-sm">
              <span className="font-medium">{tool.name}</span>
              {tool.status.version && <span className="font-mono text-xs text-muted">v{tool.status.version} · {tool.status.path}</span>}
              {tool.status.installed && tool.requires_privileges && (
                <span className={`text-xs ${tool.status.privileged ? "text-ok" : "text-warn"}`}>
                  {tool.status.privileged ? "Con privilegios de red" : scanner === "nmap" ? "Sin privilegios: escaneo connect (-sT); detección de SO no disponible" : "Sin privilegios"}
                </span>
              )}
              <span className="text-xs text-muted">Licencia: {tool.license}</span>
              <Link to="/tools" className="ml-auto text-xs text-accent hover:underline">Tool Manager →</Link>
            </div>
          )}

          {tool && (
            <div className="grid gap-4 xl:grid-cols-5">
              <Card className="xl:col-span-2" title="Nuevo escaneo">
                {tool.status.state !== "available" ? (
                  <div className="space-y-3 text-sm">
                    <ErrorBox error={tool.status.message ?? `${tool.name} no está disponible en este equipo.`} />
                    {tool.status.state === "not_installed" && (
                      <p className="text-muted">Instálalo desde el <Link className="text-accent hover:underline" to="/tools">Tool Manager</Link>.</p>
                    )}
                    <p className="text-xs text-muted">Si lo ejecutas por tu cuenta, puedes importar su resultado más abajo.</p>
                  </div>
                ) : scanner === "nmap" ? (
                  <ScanForm tool={tool} projects={projects.data ?? []} canRun={canRun} onStarted={started} />
                ) : (
                  <SimpleForm tool={tool} projects={projects.data ?? []} canRun={canRun} onStarted={started} />
                )}
              </Card>
              <Card className="xl:col-span-3" title="Ejecución">
                {running ? (
                  <JobViewer key={running} jobId={running} onFinished={(j) => {
                    void qc.invalidateQueries({ queryKey: ["jobs"] });
                    if (j.status === "done") setSelected(j.id);
                  }} />
                ) : <Empty>Lanza un escaneo para ver aquí el progreso y la salida en vivo.</Empty>}
              </Card>
            </div>
          )}

          {selected && <ScanResult key={selected} jobId={selected} history={history.data ?? []} />}

          <div className="grid gap-4 xl:grid-cols-5">
            <Card className="xl:col-span-3" title="Historial de escaneos">
              <History jobs={history.data ?? []} projects={projects.data ?? []} selected={selected} onSelect={setSelected} />
            </Card>
            <Card className="xl:col-span-2" title={<span className="flex items-center gap-2"><Upload className="size-3.5" /> Importar resultado</span>}>
              <ImportForm projects={projects.data ?? []} canRun={canRun} onImported={(id) => { setSelected(id); void qc.invalidateQueries({ queryKey: ["jobs"] }); }} />
            </Card>
          </div>
        </div>
      )}
    </>
  );
}

function ProjectTarget({ projects, projectId, setProjectId, target, setTarget }: {
  projects: Project[]; projectId: number | ""; setProjectId: (n: number) => void; target: string; setTarget: (s: string) => void;
}) {
  const project = projects.find((p) => p.id === projectId);
  return (
    <>
      <label className="block">
        <span className="mb-1 block text-xs text-muted">Proyecto</span>
        <select className="input" value={projectId} onChange={(e) => { setProjectId(Number(e.target.value)); setTarget(""); }}>
          {projects.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.targets.length} objetivos)</option>)}
        </select>
      </label>
      <div>
        <label className="block">
          <span className="mb-1 block text-xs text-muted">Objetivo (debe estar dentro del alcance autorizado)</span>
          <input className="input font-mono" list="nx-targets" value={target} onChange={(e) => setTarget(e.target.value)}
            placeholder="p. ej. 192.168.1.0/24 o 192.168.1.10" required />
        </label>
        <datalist id="nx-targets">{project?.targets.map((t) => <option key={t.id} value={t.value} />)}</datalist>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {project?.targets.map((t) => (
            <button type="button" key={t.id} onClick={() => setTarget(t.value)}
              className={`rounded border px-2 py-0.5 font-mono text-[11px] ${target === t.value ? "border-accent text-accent" : "border-line text-muted hover:text-text"}`}>
              {t.value}{t.is_production ? " · prod" : ""}
            </button>
          ))}
        </div>
      </div>
    </>
  );
}

const NoProjects = () => (
  <Empty>No hay proyectos con objetivos autorizados. Crea uno y autoriza tu red o host en <Link className="text-accent hover:underline" to="/reports">Reports → Proyectos</Link>.</Empty>
);

function SimpleForm({ tool, projects, canRun, onStarted }: { tool: Tool; projects: Project[]; canRun: boolean; onStarted: (id: string) => void }) {
  const usable = projects.filter((p) => !p.archived && p.targets.length > 0);
  const [projectId, setProjectId] = useState<number | "">(usable[0]?.id ?? "");
  const [target, setTarget] = useState("");
  const [ports, setPorts] = useState<"top1000" | "all" | "custom">("top1000");
  const [customPorts, setCustomPorts] = useState("");
  const [batch, setBatch] = useState(500);
  const [timeoutMs, setTimeoutMs] = useState(1500);
  const action = tool.actions[0];
  const start = useMutation({
    mutationFn: () => {
      const params: Record<string, unknown> = { target: target.trim() };
      if (tool.id === "rustscan") {
        Object.assign(params, { ports, batch_size: batch, timeout_ms: timeoutMs });
        if (ports === "custom") params.custom_ports = customPorts.trim();
      }
      return api<Job>("/api/jobs", { method: "POST", json: { tool_id: tool.id, action_id: action.id, project_id: projectId, params } });
    },
    onSuccess: (j) => onStarted(j.id),
  });
  if (usable.length === 0) return <NoProjects />;
  return (
    <form className="space-y-4 text-sm" onSubmit={(e) => { e.preventDefault(); start.mutate(); }}>
      <ProjectTarget projects={usable} projectId={projectId} setProjectId={setProjectId} target={target} setTarget={setTarget} />
      <p className="text-xs text-muted">{action.description}</p>
      {tool.id === "rustscan" && (
        <>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="mb-1 block text-xs text-muted">Puertos</span>
              <select className="input" value={ports} onChange={(e) => setPorts(e.target.value as typeof ports)}>
                <option value="top1000">1000 más comunes</option><option value="all">Todos (1-65535)</option><option value="custom">Personalizados</option>
              </select>
            </label>
            {ports === "custom" ? (
              <label className="block">
                <span className="mb-1 block text-xs text-muted">Lista o rango</span>
                <input className="input font-mono" value={customPorts} onChange={(e) => setCustomPorts(e.target.value)} placeholder="22,80,443 o 1-1024" required />
              </label>
            ) : <div />}
          </div>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="mb-1 block text-xs text-muted">Conexiones simultáneas (50–1000)</span>
              <input className="input font-mono" type="number" min={50} max={1000} value={batch} onChange={(e) => setBatch(Number(e.target.value))} />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs text-muted">Espera por puerto, ms (300–5000)</span>
              <input className="input font-mono" type="number" min={300} max={5000} value={timeoutMs} onChange={(e) => setTimeoutMs(Number(e.target.value))} />
            </label>
          </div>
          <p className="rounded border border-warn/40 bg-warn/10 p-2 text-xs text-warn">RustScan abre muchas conexiones a la vez. Úsalo sólo en redes propias y baja las conexiones en equipos frágiles.</p>
        </>
      )}
      {tool.id === "l0p4map" && (
        <p className="rounded border border-warn/40 bg-warn/10 p-2 text-xs text-warn">L0p4Map sondea siempre tu puerta de enlace por defecto, aunque no esté en el objetivo. NEXUS sólo lo lanza si la puerta de enlace también está autorizada en el proyecto.</p>
      )}
      <ErrorBox error={start.error} />
      <div className="flex items-center justify-between gap-3">
        <p className="text-[11px] text-muted">El backend vuelve a validar el alcance y los límites. Se registra en la auditoría.</p>
        <button className="btn-primary shrink-0" disabled={!canRun || start.isPending || !target.trim()}
          title={canRun ? undefined : "Tu rol (lector) no puede lanzar escaneos"}>
          <Play className="size-4" /> Escanear
        </button>
      </div>
    </form>
  );
}

const IMPORT_KINDS = [
  { id: "nmap", label: "Nmap (XML, -oX)", accept: ".xml" },
  { id: "l0p4map", label: "L0p4Map (JSON, scan -o json)", accept: ".json" },
  { id: "rustscan", label: "RustScan (salida -g)", accept: ".txt,.log" },
];

function ImportForm({ projects, canRun, onImported }: { projects: Project[]; canRun: boolean; onImported: (id: string) => void }) {
  const [kind, setKind] = useState("nmap");
  const [projectId, setProjectId] = useState<number | "">(projects[0]?.id ?? "");
  const [file, setFile] = useState<File | null>(null);
  const imp = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error("Elige un fichero.");
      if (file.size > 10_000_000) throw new Error("El fichero supera 10 MB.");
      const content = await file.text();
      return api<Job>("/api/jobs/import", { method: "POST", json: { tool_id: kind, project_id: projectId, filename: file.name, content } });
    },
    onSuccess: (j) => { setFile(null); onImported(j.id); },
  });
  if (projects.length === 0) return <NoProjects />;
  return (
    <form className="space-y-3 text-sm" onSubmit={(e) => { e.preventDefault(); imp.mutate(); }}>
      <p className="text-xs text-muted">Para resultados de herramientas ejecutadas fuera de NEXUS (por ejemplo L0p4Map, que exige root). Sólo se lee el fichero: no se envía tráfico.</p>
      <div className="grid grid-cols-2 gap-3">
        <select className="input" aria-label="Formato" value={kind} onChange={(e) => setKind(e.target.value)}>
          {IMPORT_KINDS.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}
        </select>
        <select className="input" aria-label="Proyecto de destino" value={projectId} onChange={(e) => setProjectId(Number(e.target.value))}>
          {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      </div>
      <input type="file" aria-label="Fichero" accept={IMPORT_KINDS.find((k) => k.id === kind)?.accept}
        className="block w-full text-xs text-muted file:mr-3 file:rounded file:border file:border-line file:bg-panel-2 file:px-3 file:py-1.5 file:text-text"
        onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
      <ErrorBox error={imp.error} />
      <div className="flex justify-end">
        <button className="btn-ghost" disabled={!canRun || !file || imp.isPending}><Upload className="size-4" /> Importar</button>
      </div>
    </form>
  );
}

function ScanForm({ tool, projects, canRun, onStarted }: { tool: Tool; projects: Project[]; canRun: boolean; onStarted: (id: string) => void }) {
  const usable = projects.filter((p) => !p.archived && p.targets.length > 0);
  const [projectId, setProjectId] = useState<number | "">(usable[0]?.id ?? "");
  const project = usable.find((p) => p.id === projectId);
  const [target, setTarget] = useState("");
  const [action, setAction] = useState("ports");
  const [ports, setPorts] = useState<"top100" | "top1000" | "custom">("top100");
  const [customPorts, setCustomPorts] = useState("");
  const [timing, setTiming] = useState(3);
  const [maxRate, setMaxRate] = useState(300);
  const [skipDiscovery, setSkipDiscovery] = useState(false);
  const usableAction = (a: Tool["actions"][number]) => !a.requires_privileges || tool.status.privileged;
  const act = tool.actions.find((a) => a.id === action);
  const isProd = project?.targets.some((t) => t.is_production && target && (t.value === target || target.startsWith(t.value.split("/")[0])));

  const start = useMutation({
    mutationFn: () => {
      const params: Record<string, unknown> = { target: target.trim(), timing, max_rate: maxRate };
      if (action !== "discovery") {
        params.ports = ports;
        if (ports === "custom") params.custom_ports = customPorts.trim();
        params.skip_host_discovery = skipDiscovery;
      }
      return api<Job>("/api/jobs", { method: "POST", json: { tool_id: "nmap", action_id: action, project_id: projectId, params } });
    },
    onSuccess: (j) => onStarted(j.id),
  });

  if (usable.length === 0) return <NoProjects />;
  return (
    <form className="space-y-4 text-sm" onSubmit={(e) => { e.preventDefault(); start.mutate(); }}>
      <ProjectTarget projects={usable} projectId={projectId} setProjectId={setProjectId} target={target} setTarget={setTarget} />

      <fieldset>
        <legend className="mb-1 text-xs text-muted">Perfil</legend>
        <div className="grid grid-cols-2 gap-2">
          {tool.actions.map((a) => (
            <label key={a.id} title={a.description}
              className={`rounded-md border p-2 ${action === a.id ? "border-accent bg-accent/5" : "border-line"} ${usableAction(a) ? "cursor-pointer" : "cursor-not-allowed opacity-50"}`}>
              <input type="radio" className="sr-only" name="profile" value={a.id} checked={action === a.id} disabled={!usableAction(a)} onChange={() => setAction(a.id)} />
              <div className="font-medium">{PROFILE_LABEL[a.id] ?? a.name}</div>
              <div className="mt-0.5 text-[11px] leading-snug text-muted">{usableAction(a) ? a.description : "Requiere privilegios de red: sudo setcap cap_net_raw,cap_net_admin+eip $(which nmap)"}</div>
            </label>
          ))}
        </div>
      </fieldset>

      {action !== "discovery" && (
        <div className="grid grid-cols-2 gap-3">
          <label className="block">
            <span className="mb-1 block text-xs text-muted">Puertos</span>
            <select className="input" value={ports} onChange={(e) => setPorts(e.target.value as typeof ports)}>
              <option value="top100">100 más comunes</option><option value="top1000">1000 más comunes</option><option value="custom">Personalizados</option>
            </select>
          </label>
          {ports === "custom" ? (
            <label className="block">
              <span className="mb-1 block text-xs text-muted">Lista o rango</span>
              <input className="input font-mono" value={customPorts} onChange={(e) => setCustomPorts(e.target.value)} placeholder="22,80,443 o 1-1024" required />
            </label>
          ) : <div />}
        </div>
      )}
      <div className="grid grid-cols-2 gap-3">
        <label className="block">
          <span className="mb-1 block text-xs text-muted">Velocidad</span>
          <select className="input" value={timing} onChange={(e) => setTiming(Number(e.target.value))}>
            {TIMING.map((t) => <option key={t.v} value={t.v}>{t.l}</option>)}
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-xs text-muted">Máx. paquetes/s (10–2000)</span>
          <input className="input font-mono" type="number" min={10} max={2000} value={maxRate} onChange={(e) => setMaxRate(Number(e.target.value))} />
        </label>
      </div>
      {action !== "discovery" && (
        <label className="flex items-center gap-2 text-xs text-muted">
          <input type="checkbox" checked={skipDiscovery} onChange={(e) => setSkipDiscovery(e.target.checked)} />
          Tratar todos los hosts como activos (-Pn). Útil si el host bloquea ping; más lento en rangos.
        </label>
      )}
      {isProd && <p className="rounded border border-warn/40 bg-warn/10 p-2 text-xs text-warn">Objetivo marcado como producción: usa velocidad baja.</p>}
      <ErrorBox error={start.error} />
      <div className="flex items-center justify-between gap-3">
        <p className="text-[11px] text-muted">El backend vuelve a validar el alcance, los límites y los privilegios. Se registra en la auditoría.</p>
        <button className="btn-primary shrink-0" disabled={!canRun || start.isPending || !act || !usableAction(act) || !target.trim()}
          title={canRun ? undefined : "Tu rol (lector) no puede lanzar escaneos"}>
          <Play className="size-4" /> Escanear
        </button>
      </div>
    </form>
  );
}

function ScanResult({ jobId, history }: { jobId: string; history: Job[] }) {
  const q = useQuery({ queryKey: ["job", jobId, "full"], queryFn: () => api<Job>(`/api/jobs/${jobId}`) });
  const [host, setHost] = useState<string | null>(null);
  const [compareId, setCompareId] = useState<string>("");
  const j = q.data;
  const r = j?.result as NmapResult | undefined;
  const hosts = r?.hosts ?? [];
  const current = hosts.find((h) => hostLabel(h) === host) ?? null;
  const target = String(j?.params?.target ?? "");
  const candidates = history.filter((h) => h.id !== jobId && h.status === "done" && h.action_id !== "discovery" && String(h.params?.target) === target);
  const hasRole = hosts.some((h) => h.role || h.os_hint);

  if (q.isLoading) return <Card><Spinner /></Card>;
  if (!j) return <ErrorBox error={q.error} />;
  if (!r || !r.scanner) return <Card title="Resultado"><Empty>Este trabajo no tiene resultado ({j.status}).</Empty>{j.error && <ErrorBox error={j.error} />}</Card>;
  const totalOpen = hosts.reduce((s, h) => s + openPorts(h).length, 0);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Hosts activos" tone="accent" value={r.hosts_up ?? hosts.length} hint={`${r.hosts_down ?? 0} sin respuesta`} />
        <Stat label="Puertos abiertos" value={totalOpen} hint={PROFILE_LABEL[j.action_id] ?? j.action_id} />
        <Stat label="Duración" value={r.elapsed_s != null ? `${r.elapsed_s.toFixed(1)} s` : durationOf(j)} hint={`${TOOL_LABEL[j.tool_id] ?? j.tool_id} ${r.version ?? j.tool_version ?? ""}`} />
        <Stat label="Objetivo" value={<span className="text-base">{target}</span>} hint={fmtDate(j.finished_at)} />
      </div>
      <p className="text-xs text-muted">
        Fuente: {TOOL_LABEL[j.tool_id] ?? j.tool_id} {r.version ?? j.tool_version ?? ""}{" "}
        {r.imported ? <>· importado por {j.created_by} el {fmtDate(j.created_at)} desde <span className="font-mono">{r.imported_from}</span> (ejecutado fuera de NEXUS)</>
          : <>· ejecutado por {j.created_by} el {fmtDate(j.finished_at)}</>}
        {(r.args || j.command?.length > 0) && <> · <span className="font-mono">{r.args ?? (j.command as string[]).join(" ")}</span></>}
      </p>
      {r.note && <p className="text-xs text-muted">{r.note}</p>}
      {r.warnings?.map((w) => <p key={w} className="text-xs text-warn">{w}</p>)}

      <div className="grid gap-4 xl:grid-cols-5">
        <Card className="xl:col-span-2" title="Topología">
          {hosts.length ? <Topology hosts={hosts} selected={host} onSelect={setHost} /> : <Empty>Ningún host respondió.</Empty>}
        </Card>
        <Card className="xl:col-span-3" title={`Hosts (${hosts.length})`}>
          <HostTable hosts={hosts} onSelect={setHost} withRole={hasRole} />
        </Card>
      </div>

      {j.action_id !== "discovery" && (
        <Card title={current ? `Puertos de ${hostLabel(current)}` : "Puertos (todos los hosts)"}
          actions={current && <button className="text-xs text-accent hover:underline" onClick={() => setHost(null)}>Ver todos</button>}>
          {current && <HostDetail h={current} />}
          <PortTable hosts={current ? [current] : hosts} />
        </Card>
      )}

      {j.action_id !== "discovery" && (
        <Card title={<span className="flex items-center gap-2"><GitCompare className="size-3.5" /> Comparar con un escaneo anterior</span>}>
          {candidates.length === 0 ? <Empty>No hay otros escaneos completados del mismo objetivo ({target}).</Empty> : (
            <>
              <select className="input mb-3 w-auto" value={compareId} onChange={(e) => setCompareId(e.target.value)} aria-label="Escaneo a comparar">
                <option value="">Elige un escaneo…</option>
                {candidates.map((c) => <option key={c.id} value={c.id}>{fmtDate(c.created_at)} · {TOOL_LABEL[c.tool_id] ?? c.tool_id} · {PROFILE_LABEL[c.action_id] ?? c.action_id}</option>)}
              </select>
              {compareId && <Compare baseId={compareId} current={r} currentJob={j} />}
            </>
          )}
        </Card>
      )}
    </div>
  );
}

function durationOf(j: Job) {
  if (!j.started_at || !j.finished_at) return "—";
  const s = (new Date(j.finished_at).getTime() - new Date(j.started_at).getTime()) / 1000;
  return s > 0 ? `${s.toFixed(1)} s` : "—";
}

function HostDetail({ h }: { h: NmapHost }) {
  return (
    <dl className="mb-4 grid grid-cols-2 gap-x-6 gap-y-1 text-sm md:grid-cols-4">
      <div><dt className="text-xs text-muted">Nombres</dt><dd className="font-mono text-xs">{h.hostnames.map((n) => n.name).join(", ") || "—"}</dd></div>
      <div><dt className="text-xs text-muted">MAC / fabricante</dt><dd className="font-mono text-xs">{h.mac ? `${h.mac} ${h.vendor ?? ""}` : "—"}</dd></div>
      <div><dt className="text-xs text-muted">Sistema operativo (estimación)</dt><dd className="text-xs">{h.os[0] ? `${h.os[0].name} (${h.os[0].accuracy}%)` : h.os_hint ?? "—"}</dd></div>
      <div><dt className="text-xs text-muted">Motivo / saltos</dt><dd className="font-mono text-xs">{h.reason ?? "—"}{h.distance != null ? ` · ${h.distance}` : ""}</dd></div>
    </dl>
  );
}

function HostTable({ hosts, onSelect, withRole }: { hosts: NmapHost[]; onSelect: (ip: string) => void; withRole?: boolean }) {
  const roleCols: Column<NmapHost>[] = withRole ? [
    { key: "role", header: "Rol (heurística)", className: "text-xs", value: (h) => h.role ?? null },
    { key: "os_hint", header: "Pista de SO", className: "text-xs", value: (h) => h.os_hint ?? null },
  ] : [];
  const cols: Column<NmapHost>[] = [
    { key: "ip", header: "IP", className: "font-mono text-xs", value: hostLabel },
    { key: "name", header: "Nombre", className: "text-xs", value: (h) => h.hostnames[0]?.name ?? null },
    { key: "mac", header: "MAC / fabricante", className: "font-mono text-xs", value: (h) => (h.mac ? `${h.mac}${h.vendor ? ` · ${h.vendor}` : ""}` : null) },
    { key: "os", header: "SO (estimado)", className: "text-xs", value: (h) => (h.os[0] ? `${h.os[0].name} (${h.os[0].accuracy}%)` : null) },
    ...roleCols,
    { key: "open", header: "Abiertos", className: "font-mono text-right", value: (h) => openPorts(h).length },
  ];
  return <DataTable rows={hosts} columns={cols} rowKey={hostLabel} onRowClick={(h) => onSelect(hostLabel(h))} pageSize={10} empty="Ningún host activo." />;
}

interface PortRow { host: string; port: number; protocol: string; state: string; service: string; cpe: string }
function PortTable({ hosts }: { hosts: NmapHost[] }) {
  const rows: PortRow[] = useMemo(() => hosts.flatMap((h) => h.ports.map((p) => ({
    host: hostLabel(h), port: p.port, protocol: p.protocol, state: p.state ?? "?", service: svcText(p.service), cpe: (p.service?.cpe ?? []).join(" "),
  }))), [hosts]);
  const cols: Column<PortRow>[] = [
    { key: "host", header: "Host", className: "font-mono text-xs" },
    { key: "port", header: "Puerto", className: "font-mono", render: (r) => `${r.port}/${r.protocol}` },
    { key: "state", header: "Estado", render: (r) => <span className={r.state === "open" ? "text-ok" : "text-muted"}>{r.state}</span> },
    { key: "service", header: "Servicio / versión", className: "text-xs" },
    { key: "cpe", header: "CPE", className: "font-mono text-[11px] text-muted" },
  ];
  const states = [...new Set(rows.map((r) => r.state))];
  const filters: Filter<PortRow>[] = [{ key: "state", label: "Estado", options: states.map((s) => ({ value: s, label: s })), match: (r, v) => r.state === v }];
  return <DataTable rows={rows} columns={cols} filters={filters} rowKey={(r) => `${r.host}:${r.port}/${r.protocol}`} pageSize={20} empty="Sin puertos abiertos en los puertos analizados." />;
}

function Compare({ baseId, current, currentJob }: { baseId: string; current: NmapResult; currentJob: Job }) {
  const q = useQuery({ queryKey: ["job", baseId, "full"], queryFn: () => api<Job>(`/api/jobs/${baseId}`) });
  if (q.isLoading) return <Spinner />;
  const base = q.data?.result as NmapResult | undefined;
  if (!base) return <ErrorBox error={q.error ?? "El escaneo elegido no tiene resultado."} />;
  const older = new Date(q.data!.created_at) < new Date(currentJob.created_at);
  const d = older ? diffScans(base, current) : diffScans(current, base);
  const empty = !d.newHosts.length && !d.goneHosts.length && !d.opened.length && !d.closed.length && !d.changedService.length;
  return (
    <div className="space-y-2 text-sm">
      <p className="text-xs text-muted">De {fmtDate(older ? q.data!.created_at : currentJob.created_at)} a {fmtDate(older ? currentJob.created_at : q.data!.created_at)}. Sólo puertos abiertos; perfiles o puertos distintos pueden explicar diferencias.</p>
      {empty && <Empty>Sin cambios entre ambos escaneos.</Empty>}
      {d.newHosts.length > 0 && <p><span className="text-warn">Hosts nuevos:</span> <span className="font-mono text-xs">{d.newHosts.join(", ")}</span></p>}
      {d.goneHosts.length > 0 && <p><span className="text-muted">Hosts que ya no responden:</span> <span className="font-mono text-xs">{d.goneHosts.join(", ")}</span></p>}
      {d.opened.length > 0 && <p><span className="text-warn">Puertos abiertos nuevos:</span> <span className="font-mono text-xs">{d.opened.map((x) => `${x.host}:${x.port}`).join(", ")}</span></p>}
      {d.closed.length > 0 && <p><span className="text-muted">Puertos que se cerraron:</span> <span className="font-mono text-xs">{d.closed.map((x) => `${x.host}:${x.port}`).join(", ")}</span></p>}
      {d.changedService.map((c) => <p key={c.host + c.port} className="text-xs"><span className="text-info">Servicio cambiado</span> <span className="font-mono">{c.host}:{c.port}</span>: {c.before} → {c.after}</p>)}
    </div>
  );
}

function History({ jobs, projects, selected, onSelect }: { jobs: Job[]; projects: Project[]; selected: string | null; onSelect: (id: string) => void }) {
  const pname = (id: number | null) => projects.find((p) => p.id === id)?.name ?? "—";
  const cols: Column<Job>[] = [
    { key: "created_at", header: "Fecha", className: "font-mono text-xs whitespace-nowrap", render: (j) => <span className={j.id === selected ? "text-accent" : ""}>{fmtDate(j.created_at)}</span> },
    { key: "tool_id", header: "Escáner", value: (j) => TOOL_LABEL[j.tool_id] ?? j.tool_id },
    { key: "action_id", header: "Perfil", value: (j) => PROFILE_LABEL[j.action_id] ?? j.action_id },
    { key: "target", header: "Objetivo", className: "font-mono text-xs", value: (j) => String(j.params?.target ?? "") },
    { key: "project", header: "Proyecto", value: (j) => pname(j.project_id) },
    { key: "created_by", header: "Usuario" },
    { key: "status", header: "Estado", render: (j) => <JobStatus status={j.status} /> },
  ];
  const filters: Filter<Job>[] = [
    { key: "tool", label: "Escáner", options: Object.entries(TOOL_LABEL).map(([value, label]) => ({ value, label })), match: (j, v) => j.tool_id === v },
    { key: "action", label: "Perfil", options: Object.entries(PROFILE_LABEL).map(([value, label]) => ({ value, label })), match: (j, v) => j.action_id === v },
    { key: "project", label: "Proyecto", options: projects.map((p) => ({ value: String(p.id), label: p.name })), match: (j, v) => String(j.project_id) === v },
  ];
  return <DataTable rows={jobs} columns={cols} filters={filters} rowKey={(j) => j.id} onRowClick={(j) => onSelect(j.id)} pageSize={10} empty="Todavía no hay escaneos." />;
}
