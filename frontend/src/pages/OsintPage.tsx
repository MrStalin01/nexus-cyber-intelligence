import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { AlertTriangle, ExternalLink, Play, Search } from "lucide-react";
import { api } from "@/api/client";
import type { Job, Project, Tool } from "@/api/types";
import { DataTable, type Column, type Filter } from "@/components/DataTable";
import JobViewer from "@/components/JobViewer";
import ServiceSection from "@/components/ServiceSection";
import { Card, Empty, ErrorBox, IntegrationBadge, JobStatus, PageHeader, Spinner, StateBadge, Stat } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";

/* Tipos de resultado (backend: tools/adapters/{sherlock,theharvester,photon}/adapter.py) */
interface SherlockResult {
  tool: "sherlock"; username: string; checked: number; by_status: Record<string, number>; note: string;
  found: { site: string; url: string; http_status: string; response_time_s: number | null }[];
}
interface HarvesterResult {
  tool: "theharvester"; domain: string; emails: string[]; hosts: { host: string; ip: string | null }[]; ips: string[];
  urls: string[]; asns: string[]; people: string[];
}
type PhotonKey = "internal" | "external" | "files" | "intel" | "scripts" | "endpoints" | "fuzzable" | "robots" | "custom" | "failed" | "keys";
type PhotonResult = { tool: "photon"; url: string } & Record<PhotonKey, string[]> & Record<`${PhotonKey}_total`, number>;

const TABS = [
  { id: "sherlock", label: "Usuario", hint: "Sherlock · perfiles públicos" },
  { id: "theharvester", label: "Dominio y correos", hint: "theHarvester · fuentes públicas" },
  { id: "photon", label: "Rastreo web", hint: "Photon · sólo sitios autorizados" },
  { id: "external", label: "Herramientas", hint: "SpiderFoot, OSINT Framework…" },
] as const;
type TabId = (typeof TABS)[number]["id"];
const JOB_TOOLS = ["sherlock", "theharvester", "photon"] as const;
const TOOL_LABEL: Record<string, string> = { sherlock: "Sherlock", theharvester: "theHarvester", photon: "Photon" };
const HARVESTER_SOURCES = [
  { id: "crtsh", label: "crt.sh" }, { id: "certspotter", label: "CertSpotter" }, { id: "hackertarget", label: "HackerTarget" },
  { id: "rapiddns", label: "RapidDNS" }, { id: "otx", label: "AlienVault OTX" }, { id: "urlscan", label: "urlscan.io" },
];

export default function OsintPage() {
  const { user } = useAuth();
  const canRun = user?.role === "admin" || user?.role === "analyst";
  const qc = useQueryClient();
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/api/tools") });
  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api<Project[]>("/api/projects") });
  const history = useQuery({
    queryKey: ["jobs", "osint"],
    queryFn: async () => (await Promise.all(JOB_TOOLS.map((t) => api<Job[]>(`/api/jobs?tool_id=${t}&limit=200`)))).flat()
      .sort((a, b) => b.created_at.localeCompare(a.created_at)),
    refetchInterval: 10_000,
  });
  const [tab, setTab] = useState<TabId>("sherlock");
  const [running, setRunning] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const started = (id: string) => { setRunning(id); setSelected(null); void qc.invalidateQueries({ queryKey: ["jobs"] }); };
  const tool = (id: string) => tools.data?.find((t) => t.id === id);

  return (
    <>
      <PageHeader title="OSINT" subtitle="Inteligencia de fuentes abiertas: usuarios, dominios, sitios web y herramientas externas" icon={<Search className="size-5" />} />
      <ErrorBox error={tools.error ?? projects.error} />
      {(tools.isLoading || projects.isLoading) && <Spinner />}
      {tools.data && (
        <div className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4" role="tablist" aria-label="Herramienta OSINT">
            {TABS.map((x) => {
              const t = tool(x.id);
              return (
                <button key={x.id} role="tab" aria-selected={tab === x.id} onClick={() => setTab(x.id)}
                  className={`panel flex items-center justify-between gap-3 px-4 py-3 text-left ${tab === x.id ? "border-accent/70 bg-accent/5" : "hover:border-accent/40"}`}>
                  <span>
                    <span className="block font-medium">{x.label}</span>
                    <span className="block text-xs text-muted">{x.hint}</span>
                  </span>
                  {t && <StateBadge state={t.status.state} />}
                </button>
              );
            })}
          </div>

          {tab === "external" ? <ExternalTools tools={tools.data} /> : (
            <ToolGate tool={tool(tab)}>
              {tab === "sherlock" && <SherlockForm canRun={canRun} onStarted={started} />}
              {tab === "theharvester" && <HarvesterForm canRun={canRun} onStarted={started} />}
              {tab === "photon" && <PhotonForm projects={projects.data ?? []} canRun={canRun} onStarted={started} />}
            </ToolGate>
          )}

          {running && (
            <JobViewer key={running} jobId={running} onFinished={(j) => {
              void qc.invalidateQueries({ queryKey: ["jobs"] });
              if (j.status === "done") setSelected(j.id);
            }} />
          )}
          {selected && <JobResult jobId={selected} />}

          <Card title="Historial OSINT">
            {history.data ? <History jobs={history.data} projects={projects.data ?? []} selected={selected} onSelect={(id) => { setSelected(id); setRunning(null); }} /> : <Spinner />}
          </Card>
        </div>
      )}
    </>
  );
}

function ToolGate({ tool, children }: { tool?: Tool; children: ReactNode }) {
  if (!tool) return <Empty>Herramienta no registrada.</Empty>;
  if (tool.status.state === "available") return <>{children}</>;
  return (
    <Card>
      <div className="flex items-start gap-3 text-sm">
        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
        <div>
          <p><b>{tool.name}</b> no está disponible: {tool.status.message ?? "no instalado."}</p>
          <p className="mt-1 text-xs text-muted">Instálalo o indica su ruta en el <Link className="text-accent hover:underline" to="/tools">Tool Manager</Link>. NEXUS no simula resultados.</p>
        </div>
      </div>
    </Card>
  );
}

function useStart(onStarted: (id: string) => void) {
  return useMutation({
    mutationFn: (body: Record<string, unknown>) => api<Job>("/api/jobs", { method: "POST", json: body }),
    onSuccess: (j) => onStarted(j.id),
  });
}

function SherlockForm({ canRun, onStarted }: { canRun: boolean; onStarted: (id: string) => void }) {
  const [username, setUsername] = useState("");
  const [timeout, setTimeout_] = useState(10);
  const start = useStart(onStarted);
  return (
    <Card title="Buscar un nombre de usuario">
      <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); start.mutate({ tool_id: "sherlock", action_id: "username", params: { username: username.trim(), timeout } }); }}>
        <label className="min-w-64 flex-1">
          <span className="mb-1 block text-xs text-muted">Nombre de usuario</span>
          <input className="input font-mono" value={username} onChange={(e) => setUsername(e.target.value)} pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,63}" placeholder="p. ej. jdoe" required />
        </label>
        <label className="w-36">
          <span className="mb-1 block text-xs text-muted">Espera por sitio (s)</span>
          <input className="input" type="number" min={3} max={60} value={timeout} onChange={(e) => setTimeout_(Number(e.target.value))} />
        </label>
        <button className="btn-primary" disabled={!canRun || start.isPending || !username.trim()}><Play className="size-4" /> Buscar</button>
      </form>
      <p className="mt-3 text-xs text-muted">
        Sherlock consulta las páginas públicas de perfil de cientos de sitios desde este equipo. Que un perfil exista no confirma que
        pertenezca a la misma persona. Úsalo sólo con fines legítimos (investigación propia, autorizada o de tu organización).
      </p>
      <ErrorBox error={start.error} />
    </Card>
  );
}

function HarvesterForm({ canRun, onStarted }: { canRun: boolean; onStarted: (id: string) => void }) {
  const [domain, setDomain] = useState("");
  const [sources, setSources] = useState<string[]>(HARVESTER_SOURCES.map((s) => s.id));
  const [limit, setLimit] = useState(300);
  const start = useStart(onStarted);
  const toggle = (id: string) => setSources((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  return (
    <Card title="Correos, hosts y URL de un dominio (pasivo)">
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); start.mutate({ tool_id: "theharvester", action_id: "passive", params: { domain: domain.trim(), sources, limit } }); }}>
        <div className="flex flex-wrap items-end gap-3">
          <label className="min-w-64 flex-1">
            <span className="mb-1 block text-xs text-muted">Dominio</span>
            <input className="input font-mono" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="p. ej. ejemplo.com" required />
          </label>
          <label className="w-36">
            <span className="mb-1 block text-xs text-muted">Límite por fuente</span>
            <input className="input" type="number" min={50} max={2000} step={50} value={limit} onChange={(e) => setLimit(Number(e.target.value))} />
          </label>
          <button className="btn-primary" disabled={!canRun || start.isPending || !domain.trim() || sources.length === 0}><Play className="size-4" /> Recopilar</button>
        </div>
        <fieldset className="flex flex-wrap gap-3 text-xs">
          <legend className="mb-1 text-xs text-muted">Fuentes (gratuitas, sin clave)</legend>
          {HARVESTER_SOURCES.map((s) => (
            <label key={s.id} className="flex items-center gap-1.5"><input type="checkbox" checked={sources.includes(s.id)} onChange={() => toggle(s.id)} /> {s.label}</label>
          ))}
        </fieldset>
      </form>
      <p className="mt-3 text-xs text-muted">
        Sólo fuentes públicas: no se contacta con el dominio ni se usan las opciones activas de theHarvester (fuerza bruta DNS, takeover, capturas).
        Los servicios consultados reciben el nombre del dominio.
      </p>
      <ErrorBox error={start.error} />
    </Card>
  );
}

function PhotonForm({ projects, canRun, onStarted }: { projects: Project[]; canRun: boolean; onStarted: (id: string) => void }) {
  const usable = projects.filter((p) => !p.archived && p.targets.length > 0);
  const [projectId, setProjectId] = useState<number | "">(usable[0]?.id ?? "");
  const [url, setUrl] = useState("");
  const [level, setLevel] = useState(2);
  const [threads, setThreads] = useState(2);
  const [delay, setDelay] = useState(1);
  const start = useStart(onStarted);
  const project = usable.find((p) => p.id === projectId);
  if (usable.length === 0) {
    return <Empty>El rastreo web es una acción activa. Crea un proyecto y autoriza el dominio o IP del sitio en <Link className="text-accent hover:underline" to="/reports">Reports → Proyectos</Link>.</Empty>;
  }
  return (
    <Card title="Rastrear un sitio web autorizado">
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); start.mutate({ tool_id: "photon", action_id: "crawl", project_id: projectId, params: { url: url.trim(), level, threads, delay } }); }}>
        <div className="grid gap-3 md:grid-cols-2">
          <label className="block">
            <span className="mb-1 block text-xs text-muted">Proyecto</span>
            <select className="input" value={projectId} onChange={(e) => { setProjectId(Number(e.target.value)); setUrl(""); }}>
              {usable.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.targets.length} objetivos)</option>)}
            </select>
          </label>
          <div>
            <label className="block">
              <span className="mb-1 block text-xs text-muted">URL inicial (su host debe estar en el alcance)</span>
              <input className="input font-mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://app.ejemplo.com/" required />
            </label>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {project?.targets.filter((t) => t.kind !== "cidr").map((t) => (
                <button type="button" key={t.id} onClick={() => setUrl(t.value.startsWith("http") ? t.value : `https://${t.value}/`)}
                  className="rounded border border-line px-2 py-0.5 font-mono text-[11px] text-muted hover:text-text">{t.value}</button>
              ))}
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-end gap-3">
          <label className="w-32"><span className="mb-1 block text-xs text-muted">Profundidad</span>
            <input className="input" type="number" min={1} max={3} value={level} onChange={(e) => setLevel(Number(e.target.value))} /></label>
          <label className="w-32"><span className="mb-1 block text-xs text-muted">Hilos</span>
            <input className="input" type="number" min={1} max={10} value={threads} onChange={(e) => setThreads(Number(e.target.value))} /></label>
          <label className="w-40"><span className="mb-1 block text-xs text-muted">Pausa entre peticiones (s)</span>
            <input className="input" type="number" min={0} max={5} value={delay} onChange={(e) => setDelay(Number(e.target.value))} /></label>
          <button className="btn-primary" disabled={!canRun || start.isPending || !url.trim() || projectId === ""}><Play className="size-4" /> Rastrear</button>
        </div>
      </form>
      <p className="mt-3 text-xs text-muted">
        Photon sólo sigue enlaces que empiezan por la URL indicada. No se usan sus opciones que consultan terceros (DNSdumpster, archive.org)
        ni la clonación del sitio. Mantén pocos hilos y una pausa si el servidor es de producción.
      </p>
      <ErrorBox error={start.error} />
    </Card>
  );
}

function ExternalTools({ tools }: { tools: Tool[] }) {
  const services = ["spiderfoot", "osint-framework"].map((id) => tools.find((t) => t.id === id)).filter(Boolean) as Tool[];
  const others = ["recon-ng", "maltego", "amass"].map((id) => tools.find((t) => t.id === id)).filter(Boolean) as Tool[];
  const HOWTO: Record<string, string> = {
    "recon-ng": "Consola interactiva: ejecútala en una terminal (recon-ng). La integración con scripts de recursos está pendiente.",
    maltego: "Aplicación de escritorio: ábrela desde el menú de tu sistema. La edición gratuita no ofrece API, así que NEXUS no ejecuta transforms.",
    amass: "Integración pendiente: Amass 4.x guarda los resultados en su propia base de datos y cambió su formato de salida.",
  };
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {services.map((t) => (
        <Card key={t.id} title={t.name} actions={<StateBadge state={t.status.state} />}>
          <p className="mb-3 text-sm text-muted">{t.description}</p>
          {t.status.installed || t.status.state === "running" ? <ServiceSection tool={t} /> : (
            <p className="text-xs text-muted">No instalado. Instálalo desde el <Link className="text-accent hover:underline" to="/tools">Tool Manager</Link>.</p>
          )}
          {t.integration.notes && <p className="text-[11px] text-muted">{t.integration.notes}</p>}
        </Card>
      ))}
      {others.map((t) => (
        <Card key={t.id} title={t.name} actions={<span className="flex items-center gap-2"><IntegrationBadge status={t.integration.status} /><StateBadge state={t.status.state} /></span>}>
          <p className="text-sm text-muted">{t.description}</p>
          <p className="mt-2 text-xs text-muted">{HOWTO[t.id]}</p>
          {t.status.path && <p className="mt-1 font-mono text-[11px] text-muted">{t.status.path}{t.status.version ? ` · ${t.status.version}` : ""}</p>}
          <a className="mt-2 inline-flex items-center gap-1 text-xs text-accent hover:underline" href={t.homepage} target="_blank" rel="noreferrer noopener"><ExternalLink className="size-3" /> Proyecto</a>
        </Card>
      ))}
    </div>
  );
}

function JobResult({ jobId }: { jobId: string }) {
  const q = useQuery({ queryKey: ["job", jobId, "full"], queryFn: () => api<Job>(`/api/jobs/${jobId}`) });
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const j = q.data!;
  const source = <p className="mt-3 text-[11px] text-muted">Fuente: {TOOL_LABEL[j.tool_id] ?? j.tool_id}{j.tool_version ? ` ${j.tool_version}` : ""} · ejecutado por {j.created_by} · {fmtDate(j.finished_at ?? j.created_at)}</p>;
  if (j.status !== "done" || !j.result) {
    return <Card title="Resultado"><p className="text-sm text-muted">Trabajo {j.status}: {j.error ?? "sin resultado."}</p>{source}</Card>;
  }
  const r = j.result as unknown as SherlockResult | HarvesterResult | PhotonResult;
  return (
    <div className="space-y-4">
      {r.tool === "sherlock" && <SherlockView r={r} />}
      {r.tool === "theharvester" && <HarvesterView r={r} />}
      {r.tool === "photon" && <PhotonView r={r} />}
      {source}
    </div>
  );
}

function SherlockView({ r }: { r: SherlockResult }) {
  const cols: Column<SherlockResult["found"][number]>[] = [
    { key: "site", header: "Sitio" },
    { key: "url", header: "Perfil", className: "font-mono text-xs", render: (x) => <a className="text-accent hover:underline" href={x.url} target="_blank" rel="noreferrer noopener">{x.url}</a> },
    { key: "http_status", header: "HTTP", className: "font-mono text-xs" },
    { key: "response_time_s", header: "Tiempo (s)", className: "font-mono text-xs" },
  ];
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-4">
        <Stat label="Usuario" value={<span className="text-lg">{r.username}</span>} />
        <Stat label="Perfiles encontrados" value={r.found.length} tone="accent" />
        <Stat label="Sitios comprobados" value={r.checked} />
        <Stat label="Sin respuesta clara" value={(r.by_status.Unknown ?? 0) + (r.by_status.WAF ?? 0)} hint="Unknown o bloqueado por WAF" />
      </div>
      <Card title={`Perfiles (${r.found.length})`}>
        <DataTable rows={r.found} columns={cols} rowKey={(x) => x.site} pageSize={20} empty="No se encontró ningún perfil con ese nombre." />
        <p className="mt-2 text-[11px] text-muted">{r.note}</p>
      </Card>
    </>
  );
}

function HarvesterView({ r }: { r: HarvesterResult }) {
  const hostCols: Column<HarvesterResult["hosts"][number]>[] = [
    { key: "host", header: "Host", className: "font-mono text-xs" },
    { key: "ip", header: "IP", className: "font-mono text-xs", render: (x) => (x.ip ? <Link className="text-accent hover:underline" to={`/ip?q=${encodeURIComponent(x.ip)}`}>{x.ip}</Link> : "—") },
  ];
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-4">
        <Stat label="Dominio" value={<span className="text-lg">{r.domain}</span>} />
        <Stat label="Correos" value={r.emails.length} tone="accent" />
        <Stat label="Hosts" value={r.hosts.length} />
        <Stat label="URL" value={r.urls.length} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={`Correos (${r.emails.length})`}><List items={r.emails} empty="Sin correos." /></Card>
        <Card title={`Hosts (${r.hosts.length})`}><DataTable rows={r.hosts} columns={hostCols} rowKey={(x) => `${x.host}|${x.ip}`} pageSize={10} empty="Sin hosts." /></Card>
        <Card title={`URL (${r.urls.length})`}><List items={r.urls} empty="Sin URL." link /></Card>
        <Card title="IP, ASN y personas">
          <List items={[...r.ips, ...r.asns, ...r.people]} empty="Sin datos." />
        </Card>
      </div>
      <p className="text-[11px] text-muted">Datos recopilados de fuentes públicas por theHarvester; pueden estar desactualizados. Verifica antes de usarlos.</p>
    </>
  );
}

const PHOTON_SECTIONS: { key: PhotonKey; label: string; link?: boolean }[] = [
  { key: "internal", label: "URL internas", link: true }, { key: "fuzzable", label: "URL con parámetros", link: true },
  { key: "endpoints", label: "Endpoints en JavaScript" }, { key: "files", label: "Ficheros" }, { key: "scripts", label: "Scripts", link: true },
  { key: "intel", label: "Correos, redes y otros datos" }, { key: "keys", label: "Posibles claves expuestas" },
  { key: "external", label: "Enlaces externos", link: true }, { key: "robots", label: "robots.txt / sitemap" }, { key: "failed", label: "Fallidas" },
];

function PhotonView({ r }: { r: PhotonResult }) {
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-4">
        <Stat label="Sitio" value={<span className="break-all text-sm">{r.url}</span>} />
        <Stat label="URL internas" value={r.internal_total} tone="accent" />
        <Stat label="Con parámetros" value={r.fuzzable_total} />
        <Stat label="Posibles claves" value={r.keys_total} tone={r.keys_total ? "warn" : "default"} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        {PHOTON_SECTIONS.filter((s) => r[`${s.key}_total`] > 0).map((s) => (
          <Card key={s.key} title={`${s.label} (${r[`${s.key}_total`]})`}><List items={r[s.key]} link={s.link} /></Card>
        ))}
      </div>
      {PHOTON_SECTIONS.every((s) => r[`${s.key}_total`] === 0) && <Empty>Photon no encontró enlaces. Revisa la salida: puede que el sitio redirija a otro origen.</Empty>}
    </>
  );
}

function List({ items, empty = "Sin elementos.", link }: { items: string[]; empty?: string; link?: boolean }) {
  if (items.length === 0) return <p className="text-xs text-muted">{empty}</p>;
  return (
    <ul className="max-h-72 space-y-0.5 overflow-auto font-mono text-xs">
      {items.map((x) => (
        <li key={x} className="break-all">
          {link && /^https?:\/\//.test(x) ? <a className="text-accent hover:underline" href={x} target="_blank" rel="noreferrer noopener">{x}</a> : x}
        </li>
      ))}
    </ul>
  );
}

function History({ jobs, projects, selected, onSelect }: { jobs: Job[]; projects: Project[]; selected: string | null; onSelect: (id: string) => void }) {
  const pname = (id: number | null) => projects.find((p) => p.id === id)?.name ?? "—";
  const target = (j: Job) => String(j.params?.username ?? j.params?.domain ?? j.params?.url ?? "");
  const cols: Column<Job>[] = [
    { key: "created_at", header: "Fecha", className: "font-mono text-xs whitespace-nowrap", render: (j) => <span className={j.id === selected ? "text-accent" : ""}>{fmtDate(j.created_at)}</span> },
    { key: "tool_id", header: "Herramienta", value: (j) => TOOL_LABEL[j.tool_id] ?? j.tool_id },
    { key: "target", header: "Consulta", className: "font-mono text-xs", value: target },
    { key: "project", header: "Proyecto", value: (j) => pname(j.project_id) },
    { key: "created_by", header: "Usuario" },
    { key: "status", header: "Estado", render: (j) => <JobStatus status={j.status} /> },
  ];
  const filters: Filter<Job>[] = [
    { key: "tool", label: "Herramienta", options: Object.entries(TOOL_LABEL).map(([value, label]) => ({ value, label })), match: (j, v) => j.tool_id === v },
  ];
  return <DataTable rows={jobs} columns={cols} filters={filters} rowKey={(j) => j.id} onRowClick={(j) => onSelect(j.id)} pageSize={10} empty="Todavía no hay búsquedas OSINT." />;
}
