import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { AlertTriangle, CheckCircle2, ExternalLink, MapPin, Search, ShieldAlert } from "lucide-react";
import { api } from "@/api/client";
import type { IntelSourceResult, IpHistoryRow, IpLookup } from "@/api/types";
import { DataTable, type Column } from "@/components/DataTable";
import WorldMap from "@/components/WorldMap";
import { Card, Empty, ErrorBox, PageHeader, Spinner } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";

const KIND: Record<string, string> = {
  public: "Pública", private: "Privada (RFC 1918 / ULA)", loopback: "Loopback", link_local: "Enlace local",
  multicast: "Multicast", reserved: "Reservada", special: "Uso especial",
};
const STATUS: Record<IntelSourceResult["status"], [string, string]> = {
  ok: ["Con datos", "text-ok"], no_data: ["Sin datos sobre esta IP", "text-muted"], error: ["Error", "text-bad"],
  not_configured: ["Sin clave API", "text-warn"], skipped: ["No consultada", "text-muted"],
};

export default function IpPage() {
  const { user } = useAuth();
  const canQuery = user?.role === "admin" || user?.role === "analyst";
  const qc = useQueryClient();
  const [ip, setIp] = useState("");
  const [refresh, setRefresh] = useState(false);
  const [result, setResult] = useState<IpLookup | null>(null);
  const history = useQuery({ queryKey: ["intel", "ip", "history"], queryFn: () => api<IpHistoryRow[]>("/api/intel/ip/history") });
  const lookup = useMutation({
    mutationFn: () => api<IpLookup>("/api/intel/ip", { method: "POST", json: { ip: ip.trim(), refresh } }),
    onSuccess: (r) => { setResult(r); void qc.invalidateQueries({ queryKey: ["intel", "ip", "history"] }); },
  });
  const openCached = useMutation({
    mutationFn: (v: string) => api<IpLookup>(`/api/intel/ip/${encodeURIComponent(v)}`),
    onSuccess: (r) => { setResult(r); setIp(r.ip); },
  });

  return (
    <>
      <PageHeader title="IP Intelligence" subtitle="Consulta pasiva de una IP en fuentes públicas y con clave" icon={<MapPin className="size-5" />} />
      <Card>
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); lookup.mutate(); }}>
          <label className="min-w-64 flex-1">
            <span className="mb-1 block text-xs text-muted">Dirección IPv4 o IPv6</span>
            <input className="input font-mono" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="p. ej. 8.8.8.8" required />
          </label>
          <label className="flex items-center gap-2 pb-2 text-xs text-muted">
            <input type="checkbox" checked={refresh} onChange={(e) => setRefresh(e.target.checked)} /> Ignorar caché (24 h)
          </label>
          <button className="btn-primary" disabled={!canQuery || lookup.isPending || !ip.trim()} title={canQuery ? undefined : "El rol lector sólo puede ver consultas guardadas"}>
            <Search className="size-4" /> {lookup.isPending ? "Consultando…" : "Consultar"}
          </button>
        </form>
        <p className="mt-3 text-xs text-muted">
          La IP se envía a cada fuente externa consultada. Las IP privadas o reservadas nunca salen de este equipo.
          Las fuentes con clave se configuran en <Link to="/settings" className="text-accent hover:underline">Settings → Claves API</Link>.
        </p>
        <ErrorBox error={lookup.error ?? openCached.error} />
      </Card>

      {(lookup.isPending || openCached.isPending) && <div className="mt-4"><Spinner label="Consultando fuentes…" /></div>}
      {result && <IpResult r={result} />}

      <Card className="mt-4" title="Consultas anteriores">
        {history.data ? <History rows={history.data} onOpen={(v) => openCached.mutate(v)} /> : <Spinner />}
      </Card>
    </>
  );
}

function IpResult({ r }: { r: IpLookup }) {
  const s = r.summary;
  const ok = r.sources.filter((x) => x.status === "ok").length;
  return (
    <div className="mt-4 space-y-4">
      <div className="panel flex flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3 text-sm">
        <span className="font-mono text-lg">{r.ip}</span>
        <span className="rounded border border-line px-2 py-0.5 text-xs">{KIND[r.classification.kind] ?? r.classification.kind} · IPv{r.classification.version}</span>
        {r.reverse_dns && <span className="text-xs text-muted">DNS inverso: <span className="font-mono text-text">{r.reverse_dns}</span></span>}
        <span className="ml-auto text-xs text-muted">{ok} de {r.sources.length} fuentes con datos · {fmtDate(r.queried_at)}</span>
      </div>

      {!r.classification.is_public ? (
        <Card><Empty>Es una IP {KIND[r.classification.kind]?.toLowerCase() ?? "no pública"}: no tiene geolocalización ni reputación públicas y no se ha enviado a ninguna fuente externa. Para ver qué hay en ella, usa el Network Scanner sobre un objetivo autorizado.</Empty></Card>
      ) : (
        <div className="grid gap-4 xl:grid-cols-5">
          <Card className="xl:col-span-3" title="Ubicación aproximada">
            {s.geo ? (
              <>
                <WorldMap points={[{ lat: s.geo.lat, lon: s.geo.lon, label: r.ip, detail: [s.geo.city, s.geo.region, s.geo.country].filter(Boolean).join(", ") }]} />
                <p className="mt-2 text-sm">{[s.geo.city, s.geo.region, s.geo.country].filter(Boolean).join(", ")}</p>
                <p className="mt-1 text-xs text-warn">{s.geo.accuracy}</p>
                <p className="text-xs text-muted">Fuente: {s.geo.source} · {fmtDate(s.geo.fetched_at)}</p>
              </>
            ) : <Empty>Ninguna fuente devolvió coordenadas.</Empty>}
          </Card>
          <div className="space-y-4 xl:col-span-2">
            <Card title="Red y propietario">
              <dl className="space-y-2 text-sm">
                <Row k="ASN" v={s.asn && `${s.asn.asn}${s.asn.name ? ` · ${s.asn.name}` : ""}`} src={s.asn?.source} />
                <Row k="Organización (RDAP)" v={s.network?.organization} src={s.network && "rdap"} />
                <Row k="Red" v={s.network && [s.network.name, s.network.cidr?.join(", ")].filter(Boolean).join(" · ")} src={s.network && "rdap"} />
                <Row k="País de registro" v={s.network?.country} src={s.network && "rdap"} />
                <Row k="Contacto de abuso" v={s.network?.abuse_email} src={s.network && "rdap"} />
                <Row k="Hostname" v={s.hostname?.value} src={s.hostname?.source} />
              </dl>
            </Card>
            <Card title={<span className="flex items-center gap-2"><ShieldAlert className="size-3.5" /> Reputación</span>}>
              {s.signals.length === 0 ? <Empty>Ninguna fuente de reputación respondió (¿faltan claves?).</Empty> : (
                <ul className="space-y-2 text-sm">
                  {s.signals.map((g) => (
                    <li key={g.source} className="flex items-start gap-2">
                      {g.level === "ok" ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" /> : <AlertTriangle className={`mt-0.5 size-4 shrink-0 ${g.level === "bad" ? "text-bad" : "text-warn"}`} />}
                      <div className="min-w-0 flex-1">
                        <div className="flex justify-between gap-2"><span>{g.label}</span><span className="font-mono">{g.value}</span></div>
                        <div className="text-xs text-muted">{g.detail}{g.detail ? " · " : ""}{g.source}</div>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>
        </div>
      )}

      <Card title="Detalle por fuente">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {r.sources.map((x) => <SourceCard key={x.id} x={x} />)}
        </div>
      </Card>
    </div>
  );
}

function Row({ k, v, src }: { k: string; v?: string | null | false; src?: string | null | false }) {
  return (
    <div className="flex justify-between gap-4">
      <dt className="text-muted">{k}</dt>
      <dd className="text-right">{v ? <>{v}{src && <span className="ml-1 text-[10px] text-muted">({src})</span>}</> : <span className="text-muted">—</span>}</dd>
    </div>
  );
}

function fmtVal(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (Array.isArray(v)) return v.length ? v.map((x) => (typeof x === "object" ? (x as { name?: string }).name ?? JSON.stringify(x) : String(x))).join(", ") : "—";
  if (typeof v === "object") return Object.entries(v as Record<string, unknown>).map(([a, b]) => `${a}: ${b}`).join(" · ");
  if (typeof v === "boolean") return v ? "sí" : "no";
  return String(v);
}

function SourceCard({ x }: { x: IntelSourceResult }) {
  const [label, cls] = STATUS[x.status];
  return (
    <div className="rounded-md border border-line bg-panel-2 p-3 text-sm">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="font-medium">{x.name}</div>
          <div className="text-[11px] text-muted">{x.what}</div>
        </div>
        <a href={x.link} target="_blank" rel="noreferrer noopener" className="text-muted hover:text-accent" title="Ver en la fuente"><ExternalLink className="size-3.5" /></a>
      </div>
      <div className={`mt-2 text-xs ${cls}`}>{label}{x.cached && x.status === "ok" ? " · caché" : ""}{x.fetched_at ? ` · ${fmtDate(x.fetched_at)}` : ""}</div>
      {x.error && <div className="mt-1 text-xs text-muted">{x.error}</div>}
      {x.data && (
        <dl className="mt-2 space-y-1">
          {Object.entries(x.data).map(([k, v]) => (
            <div key={k} className="grid grid-cols-[8rem_1fr] gap-2 text-xs">
              <dt className="truncate text-muted" title={k}>{k}</dt><dd className="break-words font-mono text-[11px]">{fmtVal(v)}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

function History({ rows, onOpen }: { rows: IpHistoryRow[]; onOpen: (ip: string) => void }) {
  const cols: Column<IpHistoryRow>[] = [
    { key: "ip", header: "IP", className: "font-mono text-xs" },
    { key: "country", header: "País" },
    { key: "org", header: "Organización", className: "text-xs" },
    { key: "abuse_score", header: "Abuso %", className: "font-mono" },
    { key: "sources", header: "Fuentes", className: "font-mono" },
    { key: "last", header: "Última consulta", className: "font-mono text-xs", render: (r) => fmtDate(r.last) },
  ];
  return <DataTable rows={rows} columns={cols} rowKey={(r) => r.ip} onRowClick={(r) => onOpen(r.ip)} pageSize={10} empty="Todavía no has consultado ninguna IP." />;
}
