import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { AlertTriangle, CheckCircle2, Download, ExternalLink, HelpCircle, Radar, Search, ShieldAlert, ShieldX } from "lucide-react";
import { api } from "@/api/client";
import type {
  AttackGroupRow, AttackMatrix, AttackStatus, AttackTechnique, ThreatHistoryRow, ThreatLookup, ThreatSourceInfo, Tool,
} from "@/api/types";
import { HBars } from "@/components/Charts";
import { DataTable, type Column, type Filter } from "@/components/DataTable";
import { SignalList, SourceCard } from "@/components/IntelSources";
import Modal from "@/components/Modal";
import { Card, Empty, ErrorBox, IntegrationBadge, PageHeader, Spinner } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";

const TYPE_LABEL: Record<string, string> = { ip: "IP", domain: "Dominio", url: "URL", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256" };
const VERDICT: Record<ThreatLookup["summary"]["verdict"], { label: string; cls: string; icon: typeof ShieldX }> = {
  malicious: { label: "Malicioso según alguna fuente", cls: "border-bad/50 bg-bad/10 text-bad", icon: ShieldX },
  suspicious: { label: "Con indicios: revisar", cls: "border-warn/50 bg-warn/10 text-warn", icon: AlertTriangle },
  clean: { label: "Sin indicios en las fuentes consultadas", cls: "border-ok/40 bg-ok/10 text-ok", icon: CheckCircle2 },
  unknown: { label: "Sin respuesta de ninguna fuente", cls: "border-line bg-panel-2 text-muted", icon: HelpCircle },
};

export default function ThreatPage() {
  const [tab, setTab] = useState<"ioc" | "attack">("ioc");
  const [highlight, setHighlight] = useState<string[]>([]);
  return (
    <>
      <PageHeader title="Threat Intelligence" subtitle="Indicadores de compromiso en fuentes CTI y base de conocimiento MITRE ATT&CK" icon={<Radar className="size-5" />} />
      <div className="mb-4 flex gap-2" role="tablist">
        {([["ioc", "Indicadores (IOC)"], ["attack", "MITRE ATT&CK"]] as const).map(([id, label]) => (
          <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}
            className={`rounded-md border px-4 py-2 text-sm ${tab === id ? "border-accent/70 bg-accent/5 text-accent" : "border-line text-muted hover:text-text"}`}>{label}</button>
        ))}
      </div>
      {tab === "ioc" ? <IocTab onAttack={(ids) => { setHighlight(ids); setTab("attack"); }} /> : <AttackTab highlight={highlight} />}
    </>
  );
}

/* ------------------------------------------------------------------ IOC ---- */
function IocTab({ onAttack }: { onAttack: (ids: string[]) => void }) {
  const { user } = useAuth();
  const canQuery = user?.role === "admin" || user?.role === "analyst";
  const qc = useQueryClient();
  const [params] = useSearchParams();
  const [value, setValue] = useState(params.get("q") ?? "");
  const [refresh, setRefresh] = useState(false);
  const [result, setResult] = useState<ThreatLookup | null>(null);
  const sources = useQuery({ queryKey: ["intel", "threat", "sources"], queryFn: () => api<ThreatSourceInfo[]>("/api/intel/threat/sources") });
  const history = useQuery({ queryKey: ["intel", "threat", "history"], queryFn: () => api<ThreatHistoryRow[]>("/api/intel/threat/history") });
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/api/tools") });
  const cti360 = tools.data?.find((t) => t.id === "cti360");
  const lookup = useMutation({
    mutationFn: () => api<ThreatLookup>("/api/intel/threat", { method: "POST", json: { indicator: value.trim(), refresh } }),
    onSuccess: (r) => { setResult(r); setValue(r.indicator); void qc.invalidateQueries({ queryKey: ["intel", "threat", "history"] }); },
  });
  const openCached = useMutation({
    mutationFn: (v: string) => api<ThreatLookup>(`/api/intel/threat/lookup?indicator=${encodeURIComponent(v)}`),
    onSuccess: (r) => { setResult(r); setValue(r.indicator); },
  });
  const missing = sources.data?.filter((s) => s.configured === false) ?? [];

  return (
    <div className="space-y-4">
      <Card>
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); lookup.mutate(); }}>
          <label className="min-w-72 flex-1">
            <span className="mb-1 block text-xs text-muted">Indicador: IP, dominio, URL o hash (MD5, SHA-1, SHA-256)</span>
            <input className="input font-mono" value={value} onChange={(e) => setValue(e.target.value)} placeholder="p. ej. 185.220.101.1 o un SHA-256" required />
          </label>
          <label className="flex items-center gap-2 pb-2 text-xs text-muted"><input type="checkbox" checked={refresh} onChange={(e) => setRefresh(e.target.checked)} /> Ignorar caché (24 h)</label>
          <button className="btn-primary" disabled={!canQuery || lookup.isPending || !value.trim()}><Search className="size-4" /> {lookup.isPending ? "Consultando…" : "Consultar"}</button>
        </form>
        <p className="mt-3 text-xs text-muted">
          El indicador se envía a cada fuente configurada. Las IP privadas y los dominios internos sólo se consultan en tus instancias propias de MISP y OpenCTI.
        </p>
        {sources.data && (
          <div className="mt-3 flex flex-wrap gap-1.5 text-[11px]">
            {sources.data.map((s) => (
              <span key={s.id} title={s.what} className={`rounded border px-2 py-0.5 ${s.configured ? "border-ok/40 text-ok" : "border-line text-muted"}`}>
                {s.configured ? "✓" : "○"} {s.name}
              </span>
            ))}
          </div>
        )}
        {missing.length > 0 && (
          <p className="mt-2 text-xs text-muted">Sin clave: {missing.map((s) => s.name).join(", ")}. Configúralas en <Link className="text-accent hover:underline" to="/settings">Settings → Claves API</Link> (abuse.ch, OTX y VirusTotal son gratuitas).</p>
        )}
        <ErrorBox error={lookup.error ?? openCached.error} />
      </Card>

      {(lookup.isPending || openCached.isPending) && <Spinner label="Consultando fuentes…" />}
      {result && <ThreatResult r={result} onAttack={onAttack} />}

      {history.data && history.data.length > 0 && <HistoryCharts rows={history.data} />}
      <Card title="Indicadores consultados">
        {history.data ? <History rows={history.data} onOpen={(v) => openCached.mutate(v)} /> : <Spinner />}
      </Card>
      {cti360 && (
        <Card title="Radar de amenazas CTI 360" actions={<IntegrationBadge status={cti360.integration.status} />}>
          <p className="text-sm text-muted">{cti360.integration.notes ?? cti360.status.message}</p>
          <p className="mt-1 text-xs text-muted">Detalle en <Link className="text-accent hover:underline" to="/tools">Tool Manager</Link> y en docs/PROGRESS.md (Fase 1, anexo A).</p>
        </Card>
      )}
    </div>
  );
}

function ThreatResult({ r, onAttack }: { r: ThreatLookup; onAttack: (ids: string[]) => void }) {
  const s = r.summary;
  const nothingQueried = r.sources.every((x) => x.status === "not_configured" || x.status === "skipped");
  const v = nothingQueried ? { ...VERDICT.unknown, label: "No se consultó ninguna fuente (faltan claves o el indicador es interno)" } : VERDICT[s.verdict];
  const Icon = v.icon;
  const newest = r.sources.map((x) => x.fetched_at).filter(Boolean).sort().at(-1);
  return (
    <div className="space-y-4">
      <div className={`panel flex flex-wrap items-center gap-4 border p-4 ${v.cls}`}>
        <Icon className="size-6 shrink-0" />
        <div className="min-w-0 flex-1">
          <div className="font-semibold">{v.label}</div>
          <div className="mt-0.5 break-all font-mono text-xs text-text">{TYPE_LABEL[r.type]} · {r.indicator}</div>
        </div>
        <div className="text-right text-xs text-muted">{s.answered} fuentes respondieron{newest ? ` · datos de ${fmtDate(newest)}` : ""}</div>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={<span className="flex items-center gap-2"><ShieldAlert className="size-3.5" /> Señales</span>}>
          {s.signals.length ? <SignalList signals={s.signals} /> : <Empty>Ninguna fuente aporta señales (sin datos o sin claves).</Empty>}
          <p className="mt-3 text-[11px] text-muted">{s.note}</p>
        </Card>
        <Card title="Contexto">
          <dl className="space-y-3 text-sm">
            <div><dt className="text-xs text-muted">Familias de malware</dt><dd className="mt-1 flex flex-wrap gap-1.5">{s.malware.length ? s.malware.map((m) => <Chip key={m}>{m}</Chip>) : "—"}</dd></div>
            <div>
              <dt className="flex items-center justify-between text-xs text-muted">Técnicas MITRE ATT&CK {s.attack.length > 0 && <button className="text-accent hover:underline" onClick={() => onAttack(s.attack.map((a) => a.id))}>Ver en la matriz</button>}</dt>
              <dd className="mt-1 flex flex-wrap gap-1.5">{s.attack.length ? s.attack.map((a) => <Chip key={a.id} title={a.name}>{a.id}</Chip>) : "—"}</dd>
            </div>
            <div><dt className="text-xs text-muted">Etiquetas</dt><dd className="mt-1 flex flex-wrap gap-1.5">{s.tags.length ? s.tags.map((t) => <Chip key={t}>{t}</Chip>) : "—"}</dd></div>
          </dl>
        </Card>
      </div>
      <Card title="Detalle por fuente">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">{r.sources.map((x) => <SourceCard key={x.id} x={x} />)}</div>
      </Card>
    </div>
  );
}

function HistoryCharts({ rows }: { rows: ThreatHistoryRow[] }) {
  const count = (keys: string[]) => {
    const m = new Map<string, number>();
    keys.forEach((k) => m.set(k, (m.get(k) ?? 0) + 1));
    return [...m.entries()].map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value);
  };
  const verdicts = count(rows.map((r) => VERDICT[r.verdict].label.split(":")[0]));
  const malware = count(rows.flatMap((r) => r.malware));
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title={`Resultado de tus consultas (${rows.length} indicadores)`}><HBars data={verdicts} label="Indicadores por resultado" /></Card>
      <Card title="Familias de malware más vistas"><HBars data={malware} label="Familias de malware" /></Card>
    </div>
  );
}

const Chip = ({ children, title }: { children: React.ReactNode; title?: string }) => (
  <span title={title} className="rounded border border-line bg-panel-2 px-2 py-0.5 font-mono text-[11px]">{children}</span>
);

function History({ rows, onOpen }: { rows: ThreatHistoryRow[]; onOpen: (v: string) => void }) {
  const cols: Column<ThreatHistoryRow>[] = [
    { key: "indicator", header: "Indicador", className: "max-w-md truncate font-mono text-xs" },
    { key: "type", header: "Tipo", value: (r) => TYPE_LABEL[r.type] },
    { key: "verdict", header: "Resultado", render: (r) => <span className={VERDICT[r.verdict].cls.split(" ").at(-1)}>{VERDICT[r.verdict].label}</span>, value: (r) => r.verdict },
    { key: "malware", header: "Malware", className: "text-xs", value: (r) => r.malware.join(", ") },
    { key: "last", header: "Última consulta", className: "font-mono text-xs", render: (r) => fmtDate(r.last) },
  ];
  const filters: Filter<ThreatHistoryRow>[] = [
    { key: "type", label: "Tipo", options: Object.entries(TYPE_LABEL).map(([value, label]) => ({ value, label })), match: (r, v) => r.type === v },
    { key: "verdict", label: "Resultado", options: Object.entries(VERDICT).map(([value, x]) => ({ value, label: x.label })), match: (r, v) => r.verdict === v },
  ];
  return <DataTable rows={rows} columns={cols} filters={filters} rowKey={(r) => r.indicator} onRowClick={(r) => onOpen(r.indicator)} pageSize={10} empty="Todavía no has consultado ningún indicador." />;
}

/* --------------------------------------------------------------- ATT&CK ---- */
function AttackTab({ highlight }: { highlight: string[] }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ["attack", "status"], queryFn: () => api<AttackStatus>("/api/intel/attack") });
  const [confirm, setConfirm] = useState(false);
  const download = useMutation({
    mutationFn: () => api<AttackStatus>("/api/intel/attack/download", { method: "POST", json: { confirm: true } }),
    onSuccess: () => { setConfirm(false); void qc.invalidateQueries({ queryKey: ["attack"] }); },
  });
  if (status.isLoading) return <Spinner />;
  if (status.error) return <ErrorBox error={status.error} />;
  const st = status.data!;
  const dl = (
    <Modal title="Descargar MITRE ATT&CK (Enterprise)" onClose={() => setConfirm(false)}>
      <dl className="space-y-2 text-sm">
        <div><dt className="text-xs text-muted">Qué</dt><dd>Bundle STIX 2.1 oficial de ATT&CK Enterprise ({st.size}). Sólo datos: no se ejecuta nada.</dd></div>
        <div><dt className="text-xs text-muted">Origen</dt><dd className="break-all font-mono text-xs">{st.url}</dd></div>
        <div><dt className="text-xs text-muted">Destino</dt><dd className="font-mono text-xs">{st.location}</dd></div>
        <div><dt className="text-xs text-muted">Licencia</dt><dd className="text-xs">{st.license}</dd></div>
      </dl>
      <ErrorBox error={download.error} />
      <div className="mt-4 flex justify-end gap-2">
        <button className="btn-ghost" onClick={() => setConfirm(false)}>Cancelar</button>
        <button className="btn-primary" disabled={download.isPending} onClick={() => download.mutate()}><Download className="size-4" /> {download.isPending ? "Descargando…" : st.installed ? "Actualizar" : "Descargar"}</button>
      </div>
    </Modal>
  );
  if (!st.installed) {
    return (
      <Card>
        <p className="text-sm">ATT&CK no está descargado. NEXUS lo guarda en local para consultarlo sin conexión.</p>
        {user?.role === "admin" ? <button className="btn-primary mt-3" onClick={() => setConfirm(true)}><Download className="size-4" /> Ver qué se descarga</button>
          : <p className="mt-2 text-xs text-muted">Pide a un administrador que lo descargue.</p>}
        {confirm && dl}
      </Card>
    );
  }
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
        <span>{st.name} v{st.version} · publicado {fmtDate(st.modified)} · descargado {fmtDate(st.downloaded_at)} · {st.counts?.techniques} técnicas, {st.counts?.groups} grupos · fuente <a className="text-accent hover:underline" href={st.source} target="_blank" rel="noreferrer noopener">MITRE</a></span>
        {user?.role === "admin" && <button className="btn-ghost py-1 text-xs" onClick={() => setConfirm(true)}><Download className="size-3" /> Actualizar</button>}
      </div>
      {confirm && dl}
      <AttackBrowser highlight={highlight} />
      <p className="text-[11px] text-muted">{st.license}</p>
    </div>
  );
}

function AttackBrowser({ highlight }: { highlight: string[] }) {
  const matrix = useQuery({ queryKey: ["attack", "matrix"], queryFn: () => api<AttackMatrix>("/api/intel/attack/matrix") });
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<string | null>(highlight[0] ?? null);
  const [view, setView] = useState<"matrix" | "groups">("matrix");
  const hi = useMemo(() => new Set(highlight.flatMap((h) => [h, h.split(".")[0]])), [highlight]);
  const ql = q.trim().toLowerCase();
  if (matrix.isLoading) return <Spinner />;
  if (matrix.error) return <ErrorBox error={matrix.error} />;
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex gap-1">
          {([["matrix", "Matriz"], ["groups", "Grupos"]] as const).map(([id, label]) => (
            <button key={id} onClick={() => setView(id)} className={`rounded border px-3 py-1 text-xs ${view === id ? "border-accent text-accent" : "border-line text-muted"}`}>{label}</button>
          ))}
        </div>
        {view === "matrix" && <input className="input max-w-xs py-1 text-xs" placeholder="Filtrar técnicas (ID o nombre)" value={q} onChange={(e) => setQ(e.target.value)} />}
        {highlight.length > 0 && <span className="text-xs text-warn">Resaltadas: técnicas vistas en el último indicador ({highlight.join(", ")})</span>}
      </div>
      {view === "groups" ? <Groups onTechnique={setSelected} /> : (
        <div className="overflow-x-auto pb-2">
          <div className="flex min-w-max gap-2">
            {matrix.data!.tactics.map((ta) => {
              const techs = ta.techniques.filter((t) => !ql || t.id.toLowerCase().includes(ql) || t.name.toLowerCase().includes(ql));
              return (
                <div key={ta.id} className="w-44 shrink-0">
                  <div className="mb-1 rounded bg-panel-2 px-2 py-1.5 text-xs font-semibold" title={ta.id}>{ta.name}<span className="ml-1 font-normal text-muted">{techs.length}</span></div>
                  <div className="space-y-1">
                    {techs.map((t) => (
                      <button key={t.id} onClick={() => setSelected(t.id)}
                        className={`block w-full rounded border px-2 py-1 text-left text-[11px] leading-tight ${hi.has(t.id) ? "border-warn/70 bg-warn/10" : selected === t.id ? "border-accent" : "border-line hover:border-accent/50"}`}>
                        <span className="font-mono text-muted">{t.id}</span> {t.name}{t.subs ? <span className="text-muted"> ({t.subs})</span> : null}
                      </button>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
      {selected && <TechniqueModal id={selected} onClose={() => setSelected(null)} onOpen={setSelected} />}
    </>
  );
}

function TechniqueModal({ id, onClose, onOpen }: { id: string; onClose: () => void; onOpen: (id: string) => void }) {
  const t = useQuery({ queryKey: ["attack", "technique", id], queryFn: () => api<AttackTechnique>(`/api/intel/attack/techniques/${id}`) });
  return (
    <Modal wide title={t.data ? `${t.data.id} · ${t.data.name}` : id} onClose={onClose}>
      {t.isLoading && <Spinner />}
      <ErrorBox error={t.error} />
      {t.data && (
        <div className="space-y-3 text-sm">
          {t.data.parent && <p className="text-xs">Subtécnica de <button className="text-accent hover:underline" onClick={() => onOpen(t.data!.parent!)}>{t.data.parent} {t.data.parent_name}</button></p>}
          <p className="text-muted">{t.data.description}</p>
          <p className="text-xs text-muted">Tácticas: {t.data.tactics.join(", ")} · Plataformas: {t.data.platforms.join(", ") || "—"}</p>
          {t.data.subtechniques.length > 0 && <RefList title="Subtécnicas" items={t.data.subtechniques} onClick={onOpen} />}
          <RefList title={`Grupos que la usan (${t.data.groups.length})`} items={t.data.groups} />
          <RefList title={`Software (${t.data.software.length})`} items={t.data.software} />
          <RefList title="Mitigaciones" items={t.data.mitigations} />
          <a className="inline-flex items-center gap-1 text-xs text-accent hover:underline" href={t.data.url} target="_blank" rel="noreferrer noopener"><ExternalLink className="size-3" /> attack.mitre.org</a>
        </div>
      )}
    </Modal>
  );
}

function RefList({ title, items, onClick }: { title: string; items: { id: string; name: string; url?: string }[]; onClick?: (id: string) => void }) {
  return (
    <div>
      <div className="mb-1 text-xs font-semibold uppercase tracking-wider text-muted">{title}</div>
      {items.length === 0 ? <span className="text-xs text-muted">—</span> : (
        <div className="flex max-h-40 flex-wrap gap-1.5 overflow-auto">
          {items.map((x) => onClick
            ? <button key={x.id} onClick={() => onClick(x.id)} className="rounded border border-line px-2 py-0.5 text-[11px] hover:border-accent"><span className="font-mono text-muted">{x.id}</span> {x.name}</button>
            : <a key={x.id} href={x.url} target="_blank" rel="noreferrer noopener" className="rounded border border-line px-2 py-0.5 text-[11px] hover:border-accent"><span className="font-mono text-muted">{x.id}</span> {x.name}</a>)}
        </div>
      )}
    </div>
  );
}

function Groups({ onTechnique }: { onTechnique: (id: string) => void }) {
  const groups = useQuery({ queryKey: ["attack", "groups"], queryFn: () => api<AttackGroupRow[]>("/api/intel/attack/groups") });
  const [open, setOpen] = useState<string | null>(null);
  const detail = useQuery({ queryKey: ["attack", "group", open], enabled: !!open,
    queryFn: () => api<{ id: string; name: string; description: string; aliases: string[]; url: string; techniques: { id: string; name: string; tactics: string[] }[] }>(`/api/intel/attack/groups/${open}`) });
  const cols: Column<AttackGroupRow>[] = [
    { key: "id", header: "ID", className: "font-mono text-xs" },
    { key: "name", header: "Grupo" },
    { key: "aliases", header: "Alias", className: "text-xs text-muted", value: (g) => g.aliases.join(", ") },
    { key: "techniques", header: "Técnicas", className: "font-mono" },
  ];
  return (
    <>
      {groups.data ? <DataTable rows={groups.data} columns={cols} rowKey={(g) => g.id} onRowClick={(g) => setOpen(g.id)} pageSize={15} /> : <Spinner />}
      {open && detail.data && (
        <Modal wide title={`${detail.data.id} · ${detail.data.name}`} onClose={() => setOpen(null)}>
          <p className="text-sm text-muted">{detail.data.description}</p>
          {detail.data.aliases.length > 0 && <p className="mt-2 text-xs text-muted">Alias: {detail.data.aliases.join(", ")}</p>}
          <div className="mt-3"><RefList title={`Técnicas (${detail.data.techniques.length})`} items={detail.data.techniques} onClick={(id) => { setOpen(null); onTechnique(id); }} /></div>
          <a className="mt-3 inline-flex items-center gap-1 text-xs text-accent hover:underline" href={detail.data.url} target="_blank" rel="noreferrer noopener"><ExternalLink className="size-3" /> attack.mitre.org</a>
        </Modal>
      )}
    </>
  );
}
