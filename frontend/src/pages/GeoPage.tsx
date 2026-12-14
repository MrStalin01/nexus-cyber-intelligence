import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import countriesLib from "i18n-iso-countries";
import es from "i18n-iso-countries/langs/es.json";
import { AlertTriangle, ExternalLink, Globe2, MapPin } from "lucide-react";
import { api } from "@/api/client";
import type { GeoLayer, GeoPoint, Tool, Verdict } from "@/api/types";
import { DataTable, type Column } from "@/components/DataTable";
import ServiceSection from "@/components/ServiceSection";
import WorldMap, { type CountryValue, type MapPoint } from "@/components/WorldMap";
import { Card, Empty, ErrorBox, IntegrationBadge, PageHeader, Spinner, Stat, StateBadge } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";

countriesLib.registerLocale(es);
const countryName = (cc?: string | null) => (cc ? countriesLib.getName(cc, "es") ?? cc : "—");

const VERDICT: Record<Verdict, { label: string; cls: string }> = {
  malicious: { label: "Malicioso", cls: "text-bad" },
  suspicious: { label: "Con indicios", cls: "text-warn" },
  clean: { label: "Sin indicios", cls: "text-ok" },
  unknown: { label: "Sin respuesta", cls: "text-muted" },
};

type Tab = "map" | "gev";
type PointLayer = "all" | "flagged";
type CountryLayer = "ips" | "flagged" | "none";

export default function GeoPage() {
  const [tab, setTab] = useState<Tab>("map");
  return (
    <>
      <PageHeader title="Geo Intelligence" icon={<Globe2 className="size-5" />}
                  subtitle="Mapa propio con lo que ya has investigado, y God's Eye View como servicio local" />
      <div className="mb-4 flex gap-1 border-b border-line">
        {([["map", "Mapa de investigaciones"], ["gev", "God's Eye View"]] as const).map(([id, label]) => (
          <button key={id} onClick={() => setTab(id)}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === id ? "border-accent text-text" : "border-transparent text-muted hover:text-text"}`}>{label}</button>
        ))}
      </div>
      {tab === "map" ? <OwnMap /> : <GodsEyeView />}
    </>
  );
}

function OwnMap() {
  const q = useQuery({ queryKey: ["geo"], queryFn: () => api<GeoLayer>("/api/intel/geo") });
  const [pl, setPl] = useState<PointLayer>("all");
  const [cl, setCl] = useState<CountryLayer>("ips");
  const g = q.data;

  const points: MapPoint[] = useMemo(() => (g?.points ?? [])
    .filter((p) => pl === "all" || (p.ioc && ["malicious", "suspicious"].includes(p.ioc.verdict)))
    .map((p) => ({
      lat: p.lat, lon: p.lon, label: p.ip,
      tone: p.ioc?.verdict === "malicious" ? "bad" : p.ioc?.verdict === "suspicious" ? "warn" : "accent",
      detail: [[p.city, p.region, countryName(p.country)].filter(Boolean).join(", "), p.org, p.ioc ? `IOC: ${VERDICT[p.ioc.verdict].label}` : null]
        .filter(Boolean).join(" · "),
    })), [g, pl]);

  const countryValues = useMemo(() => {
    if (!g || cl === "none") return undefined;
    const out: Record<string, CountryValue> = {};
    for (const [cc, c] of Object.entries(g.countries)) {
      const num = countriesLib.alpha2ToNumeric(cc);
      const value = cl === "ips" ? c.ips : c.malicious + c.suspicious;
      if (!num || !value) continue;
      out[num] = { value, label: countryName(cc), detail: `${c.ips} IP investigadas · ${c.malicious} maliciosas · ${c.suspicious} con indicios` };
    }
    return out;
  }, [g, cl]);

  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  if (!g) return null;
  const flagged = g.points.filter((p) => p.ioc && ["malicious", "suspicious"].includes(p.ioc.verdict)).length;
  const countryRows = Object.entries(g.countries).map(([cc, c]) => ({ cc, ...c }));

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-2 rounded-md border border-warn/30 bg-warn/5 p-3 text-xs text-warn">
        <AlertTriangle className="mt-0.5 size-4 shrink-0" /> {g.accuracy}
      </div>
      <div className="grid gap-3 sm:grid-cols-4">
        <Stat label="IP geolocalizadas" value={g.points.length} />
        <Stat label="Países" value={Object.keys(g.countries).length} />
        <Stat label="IOC con indicios en el mapa" value={flagged} tone={flagged ? "warn" : "default"} />
        <Stat label="IOC IP sin geolocalizar" value={g.unlocated_iocs.length} />
      </div>
      <Card title="Mapa" actions={
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <label className="flex items-center gap-1 text-muted">Puntos
            <select className="input w-auto py-0.5 text-xs" value={pl} onChange={(e) => setPl(e.target.value as PointLayer)}>
              <option value="all">Todas las IP investigadas</option><option value="flagged">Sólo IOC con indicios</option>
            </select>
          </label>
          <label className="flex items-center gap-1 text-muted">Países
            <select className="input w-auto py-0.5 text-xs" value={cl} onChange={(e) => setCl(e.target.value as CountryLayer)}>
              <option value="ips">IP investigadas</option><option value="flagged">IOC con indicios</option><option value="none">Sin capa</option>
            </select>
          </label>
        </div>
      }>
        {g.points.length === 0 && !g.unlocated_iocs.length ? (
          <Empty>
            Aún no hay datos. El mapa se construye con tus consultas en <Link className="text-accent hover:underline" to="/ip">IP Intelligence</Link> (IPinfo)
            y <Link className="text-accent hover:underline" to="/cti">Threat Intelligence</Link>; aquí no se consulta nada nuevo.
          </Empty>
        ) : <>
          <WorldMap points={points} countryValues={countryValues} height={420} />
          <Legend countries={cl} />
        </>}
        <p className="mt-2 text-[11px] text-muted">
          Fuente: <a className="text-accent hover:underline" href={g.source.link} target="_blank" rel="noreferrer noopener">{g.source.name}</a>
          {g.source.newest ? ` · datos obtenidos entre ${fmtDate(g.source.oldest)} y ${fmtDate(g.source.newest)}` : ""} · veredictos IOC de tus consultas de Threat Intelligence
          · mapa base Natural Earth (world-atlas, ISC)
        </p>
      </Card>
      <PointsTable points={g.points} />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Por país">
          <DataTable rows={countryRows} rowKey={(r) => r.cc} pageSize={10} empty="Sin países todavía." columns={[
            { key: "cc", header: "País", render: (r) => countryName(r.cc), value: (r) => countryName(r.cc) },
            { key: "ips", header: "IP", value: (r) => r.ips },
            { key: "iocs", header: "IOC consultados", value: (r) => r.iocs },
            { key: "malicious", header: "Maliciosos", value: (r) => r.malicious, render: (r) => <span className={r.malicious ? "text-bad" : ""}>{r.malicious}</span> },
            { key: "suspicious", header: "Con indicios", value: (r) => r.suspicious, render: (r) => <span className={r.suspicious ? "text-warn" : ""}>{r.suspicious}</span> },
          ]} />
        </Card>
        <Unlocated rows={g.unlocated_iocs} />
      </div>
    </div>
  );
}

function Legend({ countries }: { countries: CountryLayer }) {
  const dot = (c: string, label: string) => (
    <span className="flex items-center gap-1"><span className="inline-block size-2.5 rounded-full" style={{ background: c }} />{label}</span>
  );
  return (
    <div className="mt-2 flex flex-wrap items-center gap-4 text-[11px] text-muted">
      {dot("var(--color-bad)", "IOC malicioso")}
      {dot("var(--color-warn)", "IOC con indicios")}
      {dot("var(--color-accent)", "IP investigada")}
      <span className="flex items-center gap-1"><span className="inline-block size-3 rounded-full border border-dashed border-accent/60" />halo = zona aproximada</span>
      {countries !== "none" && (
        <span className="flex items-center gap-1">
          {countries === "ips" ? "IP por país" : "IOC con indicios por país"}: menos
          {[22, 38, 54, 70, 86].map((s) => <span key={s} className="inline-block h-2.5 w-4" style={{ background: `color-mix(in oklab, var(--color-accent) ${s}%, var(--color-panel-2))` }} />)}
          más
        </span>
      )}
    </div>
  );
}

function PointsTable({ points }: { points: GeoPoint[] }) {
  const cols: Column<GeoPoint>[] = [
    { key: "ip", header: "IP", value: (p) => p.ip, render: (p) => <span className="font-mono">{p.ip}</span> },
    { key: "place", header: "Ubicación aproximada", value: (p) => [p.city, p.region].filter(Boolean).join(", ") || "—" },
    { key: "country", header: "País", value: (p) => countryName(p.country) },
    { key: "org", header: "Organización / ASN", value: (p) => p.org ?? "—", className: "max-w-xs truncate" },
    { key: "ioc", header: "IOC", value: (p) => p.ioc?.verdict ?? "",
      render: (p) => p.ioc ? <span className={VERDICT[p.ioc.verdict].cls}>{VERDICT[p.ioc.verdict].label}{p.ioc.malware.length ? ` · ${p.ioc.malware.join(", ")}` : ""}</span> : <span className="text-muted">No consultado</span> },
    { key: "fetched_at", header: "Fuente · fecha", value: (p) => p.fetched_at, render: (p) => <span className="text-muted">{p.source} · {fmtDate(p.fetched_at)}</span> },
  ];
  return (
    <Card title={`IP geolocalizadas (${points.length})`}>
      <DataTable rows={points} rowKey={(p) => p.ip} columns={cols} pageSize={10} empty="Ninguna IP con coordenadas todavía."
                 filters={[{ key: "ioc", label: "IOC", options: [{ value: "flagged", label: "Con indicios o malicioso" }, { value: "none", label: "No consultado" }],
                             match: (p, v) => v === "none" ? !p.ioc : !!p.ioc && ["malicious", "suspicious"].includes(p.ioc.verdict) }]} />
    </Card>
  );
}

function Unlocated({ rows }: { rows: GeoLayer["unlocated_iocs"] }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const locate = useMutation({
    mutationFn: (ip: string) => api("/api/intel/ip", { method: "POST", json: { ip, sources: ["ipinfo"] } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["geo"] }),
  });
  return (
    <Card title="IOC de tipo IP sin geolocalizar">
      <p className="mb-2 text-xs text-muted">No se les asigna ninguna ubicación hasta consultar IPinfo para esa IP (1 consulta por IP, queda en caché 24 h).</p>
      {rows.length === 0 ? <Empty>Ninguno.</Empty> : (
        <ul className="divide-y divide-line text-sm">
          {rows.map((r) => (
            <li key={r.ip} className="flex items-center gap-3 py-1.5">
              <span className="font-mono">{r.ip}</span>
              <span className={`text-xs ${VERDICT[r.verdict].cls}`}>{VERDICT[r.verdict].label}</span>
              <span className="text-xs text-muted">{fmtDate(r.checked_at)}</span>
              {user?.role !== "viewer" && (
                <button className="btn-ghost ml-auto py-0.5 text-xs" disabled={locate.isPending} onClick={() => locate.mutate(r.ip)}>
                  <MapPin className="size-3" /> Geolocalizar (IPinfo)
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      <div className="mt-2"><ErrorBox error={locate.error} /></div>
    </Card>
  );
}

function GodsEyeView() {
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/api/tools"), refetchInterval: 10_000 });
  if (tools.isLoading) return <Spinner />;
  if (tools.error) return <ErrorBox error={tools.error} />;
  const t = tools.data?.find((x) => x.id === "gods-eye-view");
  if (!t) return <Empty>God's Eye View no está en el catálogo.</Empty>;
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card className="xl:col-span-2" title={t.name} actions={<span className="flex items-center gap-2"><IntegrationBadge status={t.integration.status} /><StateBadge state={t.status.state} /></span>}>
        <p className="mb-3 text-sm text-muted">{t.description}</p>
        {t.status.message && t.status.state !== "running" && <p className="mb-3 text-xs text-muted">{t.status.message}</p>}
        {t.status.installed || t.status.state === "running" ? <ServiceSection tool={t} /> : (
          <p className="mb-3 text-sm text-muted">No instalado. Instálalo desde el <Link className="text-accent hover:underline" to="/tools">Tool Manager</Link>: verás el plan (git clone + npm ci) antes de confirmar.</p>
        )}
        <p className="text-xs text-muted">
          Se abre en una ventana propia: el proyecto prohíbe mostrarse dentro de otra página (X-Frame-Options: DENY) y NEXUS no lo modifica.
          Escucha sólo en 127.0.0.1.
        </p>
      </Card>
      <Card title="Requisitos y claves">
        <ul className="space-y-2 text-xs text-muted">
          <li>Node.js 24.14+ o 26.x (lo exige su package.json). Los paquetes de Node de Kali/Debian suelen ser más antiguos: usa nodejs.org o nvm.</li>
          <li>Funciona sin claves (imágenes Esri y terreno sin clave). Las claves de <Link className="text-accent hover:underline" to="/settings">Ajustes</Link> de
            AISStream (barcos) y Cesium ion se le pasan al arrancarlo como variables de entorno.</li>
          <li>El resto de claves (Google Maps, OpenSky, voz…) se configuran en su propio panel «POWER UP», que las guarda en su carpeta.</li>
          <li>Licencia MIT; cada fuente de datos tiene sus propias condiciones (DATA_SOURCES.md del proyecto).</li>
        </ul>
        <a className="mt-3 inline-flex items-center gap-1 text-xs text-accent hover:underline" href={t.homepage} target="_blank" rel="noreferrer noopener"><ExternalLink className="size-3" /> Proyecto</a>
      </Card>
    </div>
  );
}
