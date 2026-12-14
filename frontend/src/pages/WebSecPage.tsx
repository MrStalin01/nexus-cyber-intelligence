import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { AlertTriangle, ChevronDown, ChevronRight, Play, RefreshCw, ShieldAlert } from "lucide-react";
import { api } from "@/api/client";
import type { Job, Project, Tool } from "@/api/types";
import { DataTable, type Column, type Filter } from "@/components/DataTable";
import JobViewer from "@/components/JobViewer";
import ProjectUrl from "@/components/ProjectUrl";
import ServiceSection from "@/components/ServiceSection";
import { Card, Empty, ErrorBox, JobStatus, PageHeader, Spinner, StateBadge } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";

/* Tipos de resultado (backend: tools/adapters/{nikto,nuclei,shannon}, tools/zap_runner.py) */
interface NiktoFinding { id: string; method: string; url: string; msg: string; references: string | null; host: string; port: number }
interface NiktoResult { tool: "nikto"; profile: string; total: number; findings: NiktoFinding[]; hosts: { host: string; port: number; banner: string | null }[]; note: string }
interface NucleiFinding { template: string; name: string; severity: string; matcher: string | null; matched_at: string; cve: string[]; cwe: string[]; cvss: number | null; description: string; reference: string[]; remediation: string | null; tags: string[]; extracted: string[] }
interface NucleiResult { tool: "nuclei"; profile: string; total: number; findings: NucleiFinding[]; by_severity: Record<string, number>; excluded: { tags: string[]; types: string[] }; templates_updated?: boolean }
interface ZapAlert { plugin_id: string; name: string; risk: string; confidence: string; cwe: string; description: string; solution: string; reference: string; count: number; instances: { url?: string; method?: string; param?: string; evidence?: string }[] }
interface ZapResult { tool: "zap"; url: string; mode: string; zap_version: string; urls_found: number; complete: boolean; alerts: ZapAlert[]; total: number; by_risk: Record<string, number> }
interface ShannonFinding { rule: string; level: string; title: string; detail: string; file: string | null; line: number | null; request: { method: string; target: string } | null; status: string | null }
interface ShannonResult { tool: "shannon"; mode: string; workspace: string; files: string[]; findings: ShannonFinding[]; total: number; report_md: string | null; note: string }

const TABS = [
  { id: "nuclei", label: "Nuclei", hint: "Plantillas no intrusivas" },
  { id: "nikto", label: "Nikto", hint: "Comprobaciones del servidor web" },
  { id: "zap", label: "OWASP ZAP", hint: "Spider, pasivo y activo" },
  { id: "shannon", label: "Shannon", hint: "Pentest con IA (código + app)" },
] as const;
type TabId = (typeof TABS)[number]["id"];
const TOOL_LABEL: Record<string, string> = { nuclei: "Nuclei", nikto: "Nikto", zap: "OWASP ZAP", shannon: "Shannon" };
const ACTION_LABEL: Record<string, string> = { scan: "Escaneo", update_templates: "Actualizar plantillas", spider: "Spider + pasivo", active: "Activo", analysis: "Análisis", exploit: "Con explotación" };
const SEV_CLS: Record<string, string> = { critical: "border-bad/60 bg-bad/15 text-bad", high: "border-bad/40 bg-bad/10 text-bad", medium: "border-warn/40 bg-warn/10 text-warn", low: "border-info/40 bg-info/10 text-info", info: "border-line text-muted", unknown: "border-line text-muted" };
const SEV_LABEL: Record<string, string> = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", info: "Info", unknown: "?" };
const ZAP_SEV: Record<string, string> = { High: "high", Medium: "medium", Low: "low", Informational: "info" };
const SevBadge = ({ s }: { s: string }) => <span className={`inline-flex rounded border px-1.5 py-0.5 text-[11px] font-medium ${SEV_CLS[s] ?? SEV_CLS.unknown}`}>{SEV_LABEL[s] ?? s}</span>;

export default function WebSecPage() {
  const { user } = useAuth();
  const canRun = user?.role === "admin" || user?.role === "analyst";
  const qc = useQueryClient();
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/api/tools"), refetchInterval: 15_000 });
  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api<Project[]>("/api/projects") });
  const history = useQuery({
    queryKey: ["jobs", "websec"],
    queryFn: async () => (await Promise.all(TABS.map((t) => api<Job[]>(`/api/jobs?tool_id=${t.id}&limit=200`)))).flat()
      .sort((a, b) => b.created_at.localeCompare(a.created_at)),
    refetchInterval: 10_000,
  });
  const [tab, setTab] = useState<TabId>("nuclei");
  const [running, setRunning] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const started = (id: string) => { setRunning(id); setSelected(null); void qc.invalidateQueries({ queryKey: ["jobs"] }); };
  const tool = tools.data?.find((t) => t.id === tab);
  const usable = (projects.data ?? []).filter((p) => !p.archived && p.targets.length > 0);

  return (
    <>
      <PageHeader title="Web Security" subtitle="Auditoría de aplicaciones web autorizadas" icon={<ShieldAlert className="size-5" />} />
      <ErrorBox error={tools.error ?? projects.error} />
      {(tools.isLoading || projects.isLoading) && <Spinner />}
      {tools.data && (
        <div className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4" role="tablist" aria-label="Herramienta">
            {TABS.map((x) => {
              const t = tools.data.find((tt) => tt.id === x.id);
              return (
                <button key={x.id} role="tab" aria-selected={tab === x.id} onClick={() => setTab(x.id)}
                  className={`panel flex items-center justify-between gap-3 px-4 py-3 text-left ${tab === x.id ? "border-accent/70 bg-accent/5" : "hover:border-accent/40"}`}>
                  <span><span className="block font-medium">{x.label}</span><span className="block text-xs text-muted">{x.hint}</span></span>
                  {t && <StateBadge state={t.status.state} />}
                </button>
              );
            })}
          </div>
          <p className="flex items-start gap-2 text-xs text-muted">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warn" />
            Todas estas acciones envían tráfico al objetivo: sólo se permiten URL autorizadas en un proyecto (Scope Guard). Las pruebas intrusivas
            (ZAP activo, Shannon) piden confirmación expresa y nunca se lanzan contra objetivos marcados como producción.
          </p>
          {!tool ? <Empty>Herramienta no registrada.</Empty> : tab === "zap" ? (
            <ZapPanel tool={tool} projects={usable} canRun={canRun} onStarted={started} />
          ) : tool.status.state !== "available" ? <Unavailable tool={tool} /> : usable.length === 0 ? <NoProjects /> : (
            <>
              {tab === "nuclei" && <NucleiForm projects={usable} canRun={canRun} onStarted={started} />}
              {tab === "nikto" && <NiktoForm projects={usable} canRun={canRun} onStarted={started} />}
              {tab === "shannon" && <ShannonForm projects={usable} canRun={canRun} onStarted={started} />}
            </>
          )}
          {tab === "shannon" && tool && tool.status.state !== "available" && <ShannonRequirements tool={tool} />}

          {running && <JobViewer key={running} jobId={running} onFinished={(j) => { void qc.invalidateQueries({ queryKey: ["jobs"] }); if (j.status === "done") setSelected(j.id); }} />}
          {selected && <JobResult jobId={selected} />}
          <Card title="Historial de auditorías web">
            {history.data ? <History jobs={history.data} projects={projects.data ?? []} selected={selected} onSelect={(id) => { setSelected(id); setRunning(null); }} /> : <Spinner />}
          </Card>
        </div>
      )}
    </>
  );
}

const NoProjects = () => <Empty>No hay proyectos con objetivos autorizados. Autoriza el dominio o IP de la aplicación en <Link className="text-accent hover:underline" to="/reports">Reports → Proyectos</Link>.</Empty>;

function Unavailable({ tool }: { tool: Tool }) {
  return (
    <Card>
      <div className="flex items-start gap-3 text-sm">
        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
        <div>
          <p><b>{tool.name}</b> no está disponible: {tool.status.message ?? "no instalado."}</p>
          <p className="mt-1 text-xs text-muted">Instálalo o configúralo en el <Link className="text-accent hover:underline" to="/tools">Tool Manager</Link>. NEXUS no simula resultados.</p>
        </div>
      </div>
    </Card>
  );
}

function useStart(onStarted: (id: string) => void) {
  return useMutation({ mutationFn: (body: Record<string, unknown>) => api<Job>("/api/jobs", { method: "POST", json: body }), onSuccess: (j) => onStarted(j.id) });
}

function Num({ label, value, set, min, max, step = 1, w = "w-36" }: { label: string; value: number; set: (n: number) => void; min: number; max: number; step?: number; w?: string }) {
  return <label className={w}><span className="mb-1 block text-xs text-muted">{label}</span><input className="input" type="number" min={min} max={max} step={step} value={value} onChange={(e) => set(Number(e.target.value))} /></label>;
}

function NucleiForm({ projects, canRun, onStarted }: { projects: Project[]; canRun: boolean; onStarted: (id: string) => void }) {
  const [projectId, setProjectId] = useState<number | "">(projects[0]?.id ?? "");
  const [url, setUrl] = useState("");
  const [profile, setProfile] = useState("misconfig");
  const [sev, setSev] = useState<string[]>(["info", "low", "medium", "high", "critical"]);
  const [rate, setRate] = useState(30);
  const start = useStart(onStarted);
  const upd = useStart(onStarted);
  const PROF: [string, string][] = [["misconfig", "Configuración y exposición"], ["tech", "Tecnologías (rápido)"], ["cves", "CVE conocidas"], ["safe", "Todas las no intrusivas (lento)"]];
  return (
    <Card title="Escanear con plantillas de Nuclei" actions={<button className="btn-ghost py-1 text-xs" disabled={!canRun || upd.isPending} onClick={() => upd.mutate({ tool_id: "nuclei", action_id: "update_templates", params: {} })}><RefreshCw className="size-3" /> Actualizar plantillas</button>}>
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); start.mutate({ tool_id: "nuclei", action_id: "scan", project_id: projectId, params: { url: url.trim(), profile, severity: sev, rate_limit: rate } }); }}>
        <ProjectUrl projects={projects} projectId={projectId} setProjectId={setProjectId} url={url} setUrl={setUrl} label="URL (su host debe estar en el alcance)" />
        <div className="flex flex-wrap items-end gap-3">
          <label className="w-64"><span className="mb-1 block text-xs text-muted">Perfil</span>
            <select className="input" value={profile} onChange={(e) => setProfile(e.target.value)}>{PROF.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
          <Num label="Peticiones/s" value={rate} set={setRate} min={1} max={150} />
          <fieldset className="flex flex-wrap items-center gap-2 pb-2 text-xs"><legend className="mb-1 text-xs text-muted">Gravedad</legend>
            {["info", "low", "medium", "high", "critical"].map((s) => <label key={s} className="flex items-center gap-1"><input type="checkbox" checked={sev.includes(s)} onChange={() => setSev((x) => x.includes(s) ? x.filter((y) => y !== s) : [...x, s])} />{SEV_LABEL[s]}</label>)}
          </fieldset>
          <button className="btn-primary" disabled={!canRun || start.isPending || !url.trim() || sev.length === 0}><Play className="size-4" /> Escanear</button>
        </div>
      </form>
      <p className="mt-3 text-xs text-muted">Siempre se excluyen plantillas intrusivas, de denegación de servicio, fuerza bruta, credenciales por defecto, fuzzing, code, headless y OAST (sin interactsh).</p>
      <ErrorBox error={start.error ?? upd.error} />
    </Card>
  );
}

function NiktoForm({ projects, canRun, onStarted }: { projects: Project[]; canRun: boolean; onStarted: (id: string) => void }) {
  const [projectId, setProjectId] = useState<number | "">(projects[0]?.id ?? "");
  const [url, setUrl] = useState("");
  const [profile, setProfile] = useState("safe");
  const [maxtime, setMaxtime] = useState(20);
  const [pause, setPause] = useState(0);
  const start = useStart(onStarted);
  return (
    <Card title="Escanear servidor web con Nikto">
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); start.mutate({ tool_id: "nikto", action_id: "scan", project_id: projectId, params: { url: url.trim(), profile, maxtime_min: maxtime, pause_s: pause } }); }}>
        <ProjectUrl projects={projects} projectId={projectId} setProjectId={setProjectId} url={url} setUrl={setUrl} label="URL (su host debe estar en el alcance)" />
        <div className="flex flex-wrap items-end gap-3">
          <label className="w-72"><span className="mb-1 block text-xs text-muted">Perfil</span>
            <select className="input" value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option value="safe">Seguro: ficheros, configuración, información, software</option>
              <option value="full">Completo (sin DoS ni subida de ficheros)</option>
            </select></label>
          <Num label="Tiempo máx. (min)" value={maxtime} set={setMaxtime} min={1} max={240} />
          <Num label="Pausa entre pruebas (s)" value={pause} set={setPause} min={0} max={10} w="w-44" />
          <button className="btn-primary" disabled={!canRun || start.isPending || !url.trim()}><Play className="size-4" /> Escanear</button>
        </div>
      </form>
      <p className="mt-3 text-xs text-muted">Nikto hace miles de peticiones a rutas conocidas; aparecerá en los logs del servidor. Sin evasión, mutaciones ni envíos a cirt.net.</p>
      <ErrorBox error={start.error} />
    </Card>
  );
}

function ZapPanel({ tool, projects, canRun, onStarted }: { tool: Tool; projects: Project[]; canRun: boolean; onStarted: (id: string) => void }) {
  const [projectId, setProjectId] = useState<number | "">(projects[0]?.id ?? "");
  const [url, setUrl] = useState("");
  const [mode, setMode] = useState<"spider" | "active">("spider");
  const [minutes, setMinutes] = useState(15);
  const [depth, setDepth] = useState(5);
  const [confirm, setConfirm] = useState(false);
  const start = useStart(onStarted);
  const running = tool.status.state === "running";
  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_20rem]">
      <Card title="Escanear con OWASP ZAP">
        {!running ? <p className="text-sm text-muted">Inicia el servicio ZAP (a la derecha) para poder escanear. {tool.status.installed ? "" : "Antes instálalo desde el Tool Manager."}</p>
          : projects.length === 0 ? <NoProjects /> : (
          <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); start.mutate({ tool_id: "zap", action_id: mode, project_id: projectId, params: { url: url.trim(), max_minutes: minutes, max_depth: depth, confirm_active: mode === "active" && confirm } }); }}>
            <ProjectUrl projects={projects} projectId={projectId} setProjectId={setProjectId} url={url} setUrl={setUrl} />
            <div className="flex flex-wrap items-end gap-3">
              <label className="w-64"><span className="mb-1 block text-xs text-muted">Modo</span>
                <select className="input" value={mode} onChange={(e) => { setMode(e.target.value as "spider" | "active"); setConfirm(false); }}>
                  <option value="spider">Spider + escaneo pasivo (sin ataques)</option>
                  <option value="active">Escaneo activo (intrusivo)</option>
                </select></label>
              <Num label="Tiempo máx. (min)" value={minutes} set={setMinutes} min={1} max={240} />
              <Num label="Profundidad" value={depth} set={setDepth} min={1} max={10} w="w-28" />
            </div>
            {mode === "active" && (
              <label className="flex items-start gap-2 rounded border border-warn/40 bg-warn/5 p-3 text-xs">
                <input type="checkbox" className="mt-0.5" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />
                <span>Confirmo que tengo <b>autorización expresa</b> para pruebas intrusivas en esta aplicación. El escaneo activo envía cargas de inyección y XSS que pueden crear o modificar datos. NEXUS lo rechaza si el objetivo está marcado como producción.</span>
              </label>
            )}
            <button className="btn-primary" disabled={!canRun || start.isPending || !url.trim() || (mode === "active" && !confirm)}><Play className="size-4" /> Escanear</button>
          </form>
        )}
        <ErrorBox error={start.error} />
      </Card>
      <Card title="Servicio ZAP" actions={<StateBadge state={tool.status.state} />}>
        {tool.status.installed || running ? <ServiceSection tool={tool} /> : <p className="text-xs text-muted">No instalado. Instálalo desde el <Link className="text-accent hover:underline" to="/tools">Tool Manager</Link> (Kali: apt zaproxy).</p>}
        <p className="text-[11px] text-muted">{tool.integration.notes}</p>
      </Card>
    </div>
  );
}

function ShannonRequirements({ tool }: { tool: Tool }) {
  return (
    <Card title="Requisitos de Shannon (según su documentación)">
      <ul className="list-disc space-y-1 pl-5 text-sm text-muted">
        <li>Node.js 22 o superior (npx) y Docker en marcha con permiso para el usuario de NEXUS.</li>
        <li>Un proveedor de IA configurado: ejecuta <code className="font-mono text-text">npx @keygraph/shannon setup</code> en una terminal con el mismo usuario.</li>
        <li>El código fuente de la aplicación en este equipo y la aplicación en marcha en un entorno de pruebas (nunca producción).</li>
      </ul>
      <p className="mt-2 text-xs text-muted">Estado actual: {tool.status.message}</p>
    </Card>
  );
}

function ShannonForm({ projects, canRun, onStarted }: { projects: Project[]; canRun: boolean; onStarted: (id: string) => void }) {
  const [projectId, setProjectId] = useState<number | "">(projects[0]?.id ?? "");
  const [url, setUrl] = useState("");
  const [repo, setRepo] = useState("");
  const [mode, setMode] = useState<"analysis" | "exploit">("analysis");
  const [desc, setDesc] = useState("");
  const [auth, setAuth] = useState(false);
  const [typed, setTyped] = useState("");
  const start = useStart(onStarted);
  let host = "";
  try { host = new URL(url).hostname; } catch { /* URL incompleta */ }
  const word = `EXPLOTAR ${host}`;
  return (
    <Card title="Pentest con Shannon (Keygraph)">
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); start.mutate({ tool_id: "shannon", action_id: mode, project_id: projectId, params: { url: url.trim(), repo: repo.trim(), description: desc, confirm_authorization: auth, confirm_text: mode === "exploit" ? typed : "" } }); }}>
        <ProjectUrl projects={projects} projectId={projectId} setProjectId={setProjectId} url={url} setUrl={setUrl} label="URL de la aplicación en pruebas" />
        <div className="grid gap-3 md:grid-cols-2">
          <label><span className="mb-1 block text-xs text-muted">Ruta absoluta del código fuente (en este equipo)</span>
            <input className="input font-mono" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="/home/usuario/proyectos/mi-app" required /></label>
          <label><span className="mb-1 block text-xs text-muted">Modo</span>
            <select className="input" value={mode} onChange={(e) => { setMode(e.target.value as "analysis" | "exploit"); setTyped(""); }}>
              <option value="analysis">Análisis sin explotación (exploit: false)</option>
              <option value="exploit">Pentest completo con explotación</option>
            </select></label>
        </div>
        <label className="block"><span className="mb-1 block text-xs text-muted">Descripción del entorno (opcional, la lee Shannon)</span>
          <input className="input" value={desc} onChange={(e) => setDesc(e.target.value)} maxLength={1000} placeholder="p. ej. App Django en staging local con datos de prueba" /></label>
        <label className="flex items-start gap-2 rounded border border-warn/40 bg-warn/5 p-3 text-xs">
          <input type="checkbox" className="mt-0.5" checked={auth} onChange={(e) => setAuth(e.target.checked)} />
          <span>Confirmo que tengo <b>autorización por escrito</b> del propietario y que es un entorno de pruebas con datos desechables. Shannon puede crear usuarios, enviar formularios y modificar datos. Coste: la IA consume créditos de tu proveedor (1–1,5 h por ejecución).</span>
        </label>
        {mode === "exploit" && (
          <label className="block rounded border border-bad/40 bg-bad/5 p-3 text-xs">
            <span className="mb-1 block">Shannon ejecutará <b>exploits reales</b>. Para continuar escribe <code className="font-mono text-bad">{host ? word : "EXPLOTAR <host>"}</code>:</span>
            <input className="input font-mono" value={typed} onChange={(e) => setTyped(e.target.value)} />
          </label>
        )}
        <button className="btn-primary" disabled={!canRun || start.isPending || !url.trim() || !repo.trim() || !auth || (mode === "exploit" && typed.trim() !== word)}><Play className="size-4" /> Lanzar Shannon</button>
      </form>
      <p className="mt-3 text-xs text-muted">Se ejecuta sin modificar: <code className="font-mono">npx @keygraph/shannon@latest start -u … -r … -c … -w nexus-… -o … -f</code>. Al cancelar, NEXUS ejecuta <code className="font-mono">shannon stop</code>.</p>
      <ErrorBox error={start.error} />
    </Card>
  );
}

/* ------------------------------------------------------------ resultados ---- */
function JobResult({ jobId }: { jobId: string }) {
  const q = useQuery({ queryKey: ["job", jobId, "full"], queryFn: () => api<Job>(`/api/jobs/${jobId}`) });
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const j = q.data!;
  const source = <p className="text-[11px] text-muted">Fuente: {TOOL_LABEL[j.tool_id]}{j.tool_version ? ` ${j.tool_version}` : ""} · {ACTION_LABEL[j.action_id] ?? j.action_id} · ejecutado por {j.created_by} · {fmtDate(j.finished_at ?? j.created_at)}</p>;
  if (j.status !== "done" || !j.result) return <Card title="Resultado"><p className="whitespace-pre-wrap text-sm text-muted">Trabajo {j.status}: {j.error ?? "sin resultado."}</p>{source}</Card>;
  const r = j.result as unknown as NiktoResult | NucleiResult | ZapResult | ShannonResult;
  return (
    <div className="space-y-4">
      {r.tool === "nikto" && <NiktoView r={r} />}
      {r.tool === "nuclei" && (r.templates_updated !== undefined ? <Card><p className="text-sm">Plantillas de Nuclei {r.templates_updated ? "actualizadas." : "no actualizadas (revisa la salida)."}</p></Card> : <NucleiView r={r} />)}
      {r.tool === "zap" && <ZapView r={r} />}
      {r.tool === "shannon" && <ShannonView r={r} />}
      {source}
    </div>
  );
}

function SevTiles({ items }: { items: { key: string; label: string; n: number }[] }) {
  return (
    <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
      {items.map((x) => (
        <div key={x.key} className="panel flex items-center justify-between p-3">
          <SevBadge s={x.key} /><span className="font-mono text-xl font-semibold">{x.n}</span>
        </div>
      ))}
    </div>
  );
}

function NucleiView({ r }: { r: NucleiResult }) {
  const cols: Column<NucleiFinding>[] = [
    { key: "severity", header: "Gravedad", render: (f) => <SevBadge s={f.severity} />, value: (f) => ["critical", "high", "medium", "low", "info"].indexOf(f.severity) },
    { key: "name", header: "Hallazgo", render: (f) => <span>{f.name}{f.matcher ? <span className="text-muted"> · {f.matcher}</span> : null}</span>, value: (f) => f.name },
    { key: "template", header: "Plantilla", className: "font-mono text-xs" },
    { key: "matched_at", header: "Dónde", className: "max-w-xs truncate font-mono text-xs" },
    { key: "cve", header: "CVE / CWE", className: "font-mono text-xs", value: (f) => [...f.cve, ...f.cwe].join(", ") },
  ];
  const filters: Filter<NucleiFinding>[] = [{ key: "sev", label: "Gravedad", options: Object.entries(SEV_LABEL).slice(0, 5).map(([value, label]) => ({ value, label })), match: (f, v) => f.severity === v }];
  return (
    <>
      <SevTiles items={["critical", "high", "medium", "low", "info"].map((k) => ({ key: k, label: SEV_LABEL[k], n: r.by_severity[k] ?? 0 }))} />
      <Card title={`Hallazgos de Nuclei (${r.total})`}>
        <DataTable rows={r.findings} columns={cols} filters={filters} rowKey={(f) => `${f.template}|${f.matcher}|${f.matched_at}`} pageSize={15} empty="Ninguna plantilla coincidió." />
        <p className="mt-2 text-[11px] text-muted">Excluidas: etiquetas {r.excluded.tags.join(", ")}; tipos {r.excluded.types.join(", ")}.</p>
      </Card>
    </>
  );
}

function NiktoView({ r }: { r: NiktoResult }) {
  const cols: Column<NiktoFinding>[] = [
    { key: "id", header: "ID", className: "font-mono text-xs" },
    { key: "url", header: "Ruta", className: "font-mono text-xs" },
    { key: "msg", header: "Hallazgo", className: "text-sm" },
    { key: "references", header: "Ref.", render: (f) => f.references ? <a className="text-accent hover:underline" href={f.references.split(" ")[0]} target="_blank" rel="noreferrer noopener">enlace</a> : "—" },
  ];
  return (
    <Card title={`Hallazgos de Nikto (${r.total}) · perfil ${r.profile === "safe" ? "seguro" : "completo"}`}>
      {r.hosts.map((h) => <p key={`${h.host}:${h.port}`} className="mb-2 text-xs text-muted">{h.host}:{h.port}{h.banner ? ` · ${h.banner}` : ""}</p>)}
      <DataTable rows={r.findings} columns={cols} rowKey={(f) => `${f.id}|${f.url}|${f.msg}`} pageSize={15} empty="Nikto no reportó nada." />
      <p className="mt-2 text-[11px] text-muted">{r.note}</p>
    </Card>
  );
}

function ZapView({ r }: { r: ZapResult }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <>
      <SevTiles items={["High", "Medium", "Low", "Informational"].map((k) => ({ key: ZAP_SEV[k], label: k, n: r.by_risk[k] ?? 0 }))} />
      <Card title={`Alertas de ZAP (${r.total}) · ${r.mode === "active" ? "escaneo activo" : "spider + pasivo"} · ${r.urls_found} URL`}>
        {!r.complete && <p className="mb-2 text-xs text-warn">Se alcanzó el tiempo máximo: el resultado es parcial.</p>}
        {r.alerts.length === 0 ? <Empty>ZAP no generó alertas.</Empty> : (
          <ul className="divide-y divide-line">
            {r.alerts.map((a) => {
              const k = `${a.plugin_id}|${a.risk}`;
              return (
                <li key={k} className="py-2">
                  <button className="flex w-full items-center gap-2 text-left text-sm" onClick={() => setOpen(open === k ? null : k)}>
                    {open === k ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                    <SevBadge s={ZAP_SEV[a.risk] ?? "unknown"} /><span className="flex-1">{a.name}</span>
                    <span className="text-xs text-muted">{a.count} {a.count === 1 ? "instancia" : "instancias"} · confianza {a.confidence}</span>
                  </button>
                  {open === k && (
                    <div className="mt-2 space-y-2 pl-6 text-xs">
                      <p className="text-muted">{a.description}</p>
                      {a.solution && <p><b>Solución:</b> {a.solution}</p>}
                      <ul className="max-h-48 overflow-auto font-mono text-[11px]">{a.instances.map((i, n) => <li key={n} className="break-all">{i.method} {i.url}{i.param ? ` · ${i.param}` : ""}{i.evidence ? ` · «${i.evidence.slice(0, 80)}»` : ""}</li>)}</ul>
                      <p className="text-muted">CWE {a.cwe} · plugin {a.plugin_id}</p>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Card>
    </>
  );
}

function ShannonView({ r }: { r: ShannonResult }) {
  const cols: Column<ShannonFinding>[] = [
    { key: "level", header: "Nivel", render: (f) => <SevBadge s={f.level === "error" ? "high" : f.level === "warning" ? "medium" : "low"} />, value: (f) => f.level },
    { key: "title", header: "Hallazgo", className: "text-sm" },
    { key: "status", header: "Estado", className: "text-xs" },
    { key: "file", header: "Código", className: "font-mono text-xs", value: (f) => f.file ? `${f.file}${f.line ? `:${f.line}` : ""}` : "" },
  ];
  return (
    <>
      <Card title={`Hallazgos de Shannon (${r.total}) · ${r.mode === "exploit" ? "con explotación" : "análisis"} · ${r.workspace}`}>
        <DataTable rows={r.findings} columns={cols} rowKey={(f) => f.title + f.file} pageSize={15} empty="No hay hallazgos en SARIF (en modo análisis Shannon sólo genera el informe)." />
        <p className="mt-2 text-[11px] text-muted">{r.note}</p>
      </Card>
      {r.report_md && <Card title="Informe de Shannon (Markdown)"><pre className="max-h-[32rem] overflow-auto whitespace-pre-wrap font-mono text-xs">{r.report_md}</pre></Card>}
      <Card title="Ficheros generados"><ul className="font-mono text-xs">{r.files.map((f) => <li key={f}>{f}</li>)}</ul></Card>
    </>
  );
}

function History({ jobs, projects, selected, onSelect }: { jobs: Job[]; projects: Project[]; selected: string | null; onSelect: (id: string) => void }): ReactNode {
  const pname = (id: number | null) => projects.find((p) => p.id === id)?.name ?? "—";
  const cols: Column<Job>[] = [
    { key: "created_at", header: "Fecha", className: "font-mono text-xs whitespace-nowrap", render: (j) => <span className={j.id === selected ? "text-accent" : ""}>{fmtDate(j.created_at)}</span> },
    { key: "tool_id", header: "Herramienta", value: (j) => TOOL_LABEL[j.tool_id] ?? j.tool_id },
    { key: "action_id", header: "Acción", value: (j) => ACTION_LABEL[j.action_id] ?? j.action_id },
    { key: "target", header: "URL", className: "max-w-xs truncate font-mono text-xs", value: (j) => String(j.params?.url ?? "") },
    { key: "project", header: "Proyecto", value: (j) => pname(j.project_id) },
    { key: "created_by", header: "Usuario" },
    { key: "status", header: "Estado", render: (j) => <JobStatus status={j.status} /> },
  ];
  const filters: Filter<Job>[] = [{ key: "tool", label: "Herramienta", options: Object.entries(TOOL_LABEL).map(([value, label]) => ({ value, label })), match: (j, v) => j.tool_id === v }];
  return <DataTable rows={jobs} columns={cols} filters={filters} rowKey={(j) => j.id} onRowClick={(j) => onSelect(j.id)} pageSize={10} empty="Todavía no hay auditorías web." />;
}
