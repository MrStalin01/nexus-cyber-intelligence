import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { AlertTriangle, CheckCircle2, Globe, Play, Search } from "lucide-react";
import { api } from "@/api/client";
import type { DomainHistoryRow, DomainLookup, Job, Tool } from "@/api/types";
import { DataTable, type Column } from "@/components/DataTable";
import { SourceCard } from "@/components/IntelSources";
import JobViewer from "@/components/JobViewer";
import { Card, Empty, ErrorBox, PageHeader, Spinner, StateBadge } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";

const daysUntil = (iso?: string) => (iso ? Math.round((new Date(iso).getTime() - Date.now()) / 86_400_000) : null);

export default function DnsPage() {
  const { user } = useAuth();
  const canQuery = user?.role === "admin" || user?.role === "analyst";
  const qc = useQueryClient();
  const [params] = useSearchParams();
  const [domain, setDomain] = useState(params.get("q") ?? "");
  const [refresh, setRefresh] = useState(false);
  const [result, setResult] = useState<DomainLookup | null>(null);
  const history = useQuery({ queryKey: ["intel", "domain", "history"], queryFn: () => api<DomainHistoryRow[]>("/api/intel/domain/history") });
  const lookup = useMutation({
    mutationFn: () => api<DomainLookup>("/api/intel/domain", { method: "POST", json: { domain: domain.trim(), refresh } }),
    onSuccess: (r) => { setResult(r); setDomain(r.domain); void qc.invalidateQueries({ queryKey: ["intel", "domain", "history"] }); },
  });
  const openCached = useMutation({
    mutationFn: (v: string) => api<DomainLookup>(`/api/intel/domain/${encodeURIComponent(v)}`),
    onSuccess: (r) => { setResult(r); setDomain(r.domain); },
  });

  return (
    <>
      <PageHeader title="DNS & Domains" subtitle="Registros DNS, correo, registro del dominio, certificados y subdominios" icon={<Globe className="size-5" />} />
      <Card>
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); lookup.mutate(); }}>
          <label className="min-w-64 flex-1">
            <span className="mb-1 block text-xs text-muted">Dominio</span>
            <input className="input font-mono" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="p. ej. ejemplo.com" required />
          </label>
          <label className="flex items-center gap-2 pb-2 text-xs text-muted">
            <input type="checkbox" checked={refresh} onChange={(e) => setRefresh(e.target.checked)} /> Ignorar caché (24 h)
          </label>
          <button className="btn-primary" disabled={!canQuery || lookup.isPending || !domain.trim()}>
            <Search className="size-4" /> {lookup.isPending ? "Consultando…" : "Consultar"}
          </button>
        </form>
        <p className="mt-3 text-xs text-muted">
          DNS usa el resolutor de este equipo. RDAP y crt.sh son servicios públicos (reciben el nombre del dominio). La comprobación TLS abre
          una conexión al puerto 443 del dominio, como un navegador. Los dominios internos (.local, .lan…) no se envían a terceros.
        </p>
        <ErrorBox error={lookup.error ?? openCached.error} />
      </Card>
      {(lookup.isPending || openCached.isPending) && <div className="mt-4"><Spinner label="Consultando…" /></div>}
      {result && <DomainResult r={result} />}
      <Card className="mt-4" title="Dominios consultados">
        {history.data ? <History rows={history.data} onOpen={(v) => openCached.mutate(v)} /> : <Spinner />}
      </Card>
    </>
  );
}

function Finding({ ok, children }: { ok: boolean; children: React.ReactNode }) {
  return (
    <li className="flex items-start gap-2 text-sm">
      {ok ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" /> : <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />}
      <span>{children}</span>
    </li>
  );
}

function DomainResult({ r }: { r: DomainLookup }) {
  const s = r.summary;
  const src = Object.fromEntries(r.sources.map((x) => [x.id, x]));
  const dnsData = src.dns?.status === "ok" ? (src.dns.data as { records: Record<string, string[]>; ttl: Record<string, number>; resolver?: string }) : null;
  const crt = src.crtsh?.status === "ok" ? (src.crtsh.data as { names: string[]; certificates: number; names_total: number }) : null;
  const exp = daysUntil(s.registration?.expires);
  return (
    <div className="mt-4 space-y-4">
      <div className="panel flex flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3 text-sm">
        <span className="font-mono text-lg">{r.domain}</span>
        {s.resolves_to?.slice(0, 6).map((ip) => <Link key={ip} to={`/ip?q=${encodeURIComponent(ip)}`} className="font-mono text-xs text-accent hover:underline">{ip}</Link>)}
        <span className="ml-auto text-xs text-muted">{fmtDate(r.queried_at)}</span>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Registro">
          {s.registration ? (
            <dl className="space-y-2 text-sm">
              <div className="flex justify-between gap-3"><dt className="text-muted">Registrador</dt><dd className="text-right">{s.registration.registrar ?? "—"}</dd></div>
              <div className="flex justify-between gap-3"><dt className="text-muted">Alta</dt><dd>{fmtDate(s.registration.registered)}</dd></div>
              <div className="flex justify-between gap-3"><dt className="text-muted">Caduca</dt>
                <dd className={exp !== null && exp < 30 ? "text-warn" : ""}>{fmtDate(s.registration.expires)}{exp !== null ? ` (${exp} días)` : ""}</dd></div>
              <p className="text-[11px] text-muted">Fuente: RDAP</p>
            </dl>
          ) : <Empty>Sin datos de RDAP.</Empty>}
        </Card>
        <Card title="Certificado TLS">
          {s.tls ? (
            <ul className="space-y-2">
              <Finding ok={s.tls.valid}>{s.tls.valid ? "Válido y de confianza" : `No válido: ${s.tls.verify_error}`}</Finding>
              <Finding ok={s.tls.days_left > 14}>Caduca en {s.tls.days_left} días</Finding>
              <Finding ok={s.tls.protocol === "TLSv1.3" || s.tls.protocol === "TLSv1.2"}>Protocolo negociado: {s.tls.protocol}</Finding>
              <li className="text-xs text-muted">Emisor: {s.tls.issuer} · Fuente: conexión directa a :443</li>
            </ul>
          ) : <Empty>{src.tls?.error ?? "Sin datos TLS."}</Empty>}
        </Card>
        <Card title="Seguridad del correo y DNS">
          {s.email ? (
            <ul className="space-y-2">
              <Finding ok={!!s.email.spf}>SPF: <span className="font-mono text-xs">{s.email.spf ?? "no publicado"}</span></Finding>
              <Finding ok={!!s.email.dmarc && s.email.dmarc_policy !== "none"}>DMARC: <span className="font-mono text-xs">{s.email.dmarc ?? "no publicado"}</span></Finding>
              <Finding ok={!!s.dnssec}>DNSSEC {s.dnssec ? "activo (hay DNSKEY)" : "no detectado"}</Finding>
              {s.email.notes.map((n) => <li key={n} className="text-xs text-warn">{n}</li>)}
            </ul>
          ) : <Empty>Sin datos DNS.</Empty>}
        </Card>
      </div>

      <Card title={`Registros DNS${dnsData?.resolver ? ` · resolutor ${dnsData.resolver}` : ""}`}>
        {dnsData ? (
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wider text-muted"><tr><th className="py-2 pr-4">Tipo</th><th className="pr-4">TTL</th><th>Valores</th></tr></thead>
            <tbody className="divide-y divide-line">
              {Object.entries(dnsData.records).map(([t, vals]) => (
                <tr key={t}><td className="py-2 pr-4 font-mono">{t}</td><td className="pr-4 font-mono text-xs text-muted">{dnsData.ttl[t] ?? "—"}</td>
                  <td className="break-all font-mono text-xs">{vals.length ? vals.join("\n").split("\n").map((v, i) => <div key={i}>{v}</div>) : <span className="text-muted">—</span>}</td></tr>
              ))}
            </tbody>
          </table>
        ) : <Empty>{src.dns?.error ?? "Sin datos DNS."}</Empty>}
      </Card>

      <Subdomains domain={r.domain} crt={crt} />

      <Card title="Detalle por fuente">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          {r.sources.map((x) => <SourceCard key={x.id} x={x} omit={["records", "ttl", "names", "email", "san"]} />)}
        </div>
      </Card>
    </div>
  );
}

interface SubRow { host: string; sources: string[] }
function Subdomains({ domain, crt }: { domain: string; crt: { names: string[]; certificates: number; names_total: number } | null }) {
  const { user } = useAuth();
  const canRun = user?.role === "admin" || user?.role === "analyst";
  const qc = useQueryClient();
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/api/tools") });
  const sf = tools.data?.find((t) => t.id === "subfinder");
  const [jobId, setJobId] = useState<string | null>(null);
  const [sfResult, setSfResult] = useState<{ subdomains: SubRow[] } | null>(null);
  const run = useMutation({
    mutationFn: () => api<Job>("/api/jobs", { method: "POST", json: { tool_id: "subfinder", action_id: "passive", params: { domain } } }),
    onSuccess: (j) => { setJobId(j.id); setSfResult(null); },
  });
  const rows = useMemo(() => {
    const m = new Map<string, Set<string>>();
    crt?.names.forEach((n) => m.set(n, new Set(["crt.sh"])));
    sfResult?.subdomains.forEach((s) => { const set = m.get(s.host) ?? new Set<string>(); set.add("subfinder"); s.sources.forEach((x) => set.add(`subfinder:${x}`)); m.set(s.host, set); });
    return [...m.entries()].map(([host, s]) => ({ host, sources: [...s] })).sort((a, b) => a.host.localeCompare(b.host));
  }, [crt, sfResult]);
  const cols: Column<SubRow>[] = [
    { key: "host", header: "Subdominio", className: "font-mono text-xs" },
    { key: "sources", header: "Visto en", className: "text-xs text-muted", value: (r) => r.sources.join(", ") },
  ];
  return (
    <Card title={`Subdominios (${rows.length})`}
      actions={sf && <span className="flex items-center gap-2 text-xs">Subfinder <StateBadge state={sf.status.state} /></span>}>
      <div className="mb-3 flex flex-wrap items-center gap-3 text-xs text-muted">
        <span>{crt ? `crt.sh: ${crt.names_total} nombres en ${crt.certificates} certificados.` : "crt.sh sin datos."}</span>
        {sf?.status.state === "available" ? (
          <button className="btn-ghost py-1 text-xs" disabled={!canRun || run.isPending} onClick={() => run.mutate()}><Play className="size-3" /> Ampliar con Subfinder (pasivo)</button>
        ) : <span>Instala Subfinder en el <Link to="/tools" className="text-accent hover:underline">Tool Manager</Link> para ampliar la búsqueda.</span>}
      </div>
      <ErrorBox error={run.error} />
      {jobId && (
        <div className="mb-3">
          <JobViewer key={jobId} jobId={jobId} onFinished={(j) => {
            void qc.invalidateQueries({ queryKey: ["jobs"] });
            if (j.status === "done") void api<Job>(`/api/jobs/${j.id}`).then((full) => setSfResult(full.result as { subdomains: SubRow[] }));
          }} />
        </div>
      )}
      <DataTable rows={rows} columns={cols} rowKey={(r) => r.host} pageSize={15} empty="Sin subdominios conocidos." />
      <p className="mt-2 text-[11px] text-muted">Que un nombre aparezca en un certificado no significa que siga existiendo ni que resuelva.</p>
    </Card>
  );
}

function History({ rows, onOpen }: { rows: DomainHistoryRow[]; onOpen: (d: string) => void }) {
  const cols: Column<DomainHistoryRow>[] = [
    { key: "domain", header: "Dominio", className: "font-mono text-xs" },
    { key: "registrar", header: "Registrador", className: "text-xs" },
    { key: "expires", header: "Caduca", className: "font-mono text-xs", render: (r) => fmtDate(r.expires) },
    { key: "tls_days_left", header: "TLS (días)", className: "font-mono" },
    { key: "last", header: "Última consulta", className: "font-mono text-xs", render: (r) => fmtDate(r.last) },
  ];
  return <DataTable rows={rows} columns={cols} rowKey={(r) => r.domain} onRowClick={(r) => onOpen(r.domain)} pageSize={10} empty="Todavía no has consultado ningún dominio." />;
}
