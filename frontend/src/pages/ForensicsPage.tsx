import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Copy, FileSearch, Info, ShieldAlert, Trash2, Upload } from "lucide-react";
import { api } from "@/api/client";
import type { FxAnalysis, FxElf, FxIndicator, FxPe, FxResult, FxSection, FxSummary, ThreatLookup, Tool } from "@/api/types";
import { DataTable, type Column } from "@/components/DataTable";
import { SourceCard } from "@/components/IntelSources";
import { Card, Empty, ErrorBox, PageHeader, Spinner, StateBadge } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtBytes, fmtDate } from "@/lib/format";

const LEVEL: Record<FxIndicator["level"], { cls: string; icon: typeof AlertTriangle; label: string }> = {
  bad: { cls: "text-bad", icon: ShieldAlert, label: "Alto" },
  warn: { cls: "text-warn", icon: AlertTriangle, label: "Medio" },
  info: { cls: "text-info", icon: Info, label: "Info" },
};
const VERDICT: Record<ThreatLookup["summary"]["verdict"], [string, string]> = {
  malicious: ["Malicioso según alguna fuente", "text-bad"], suspicious: ["Con indicios: revisar", "text-warn"],
  clean: ["Sin indicios en las fuentes consultadas", "text-ok"], unknown: ["Sin respuesta de ninguna fuente", "text-muted"],
};

export default function ForensicsPage() {
  const [current, setCurrent] = useState<string | null>(null);
  const history = useQuery({ queryKey: ["forensics"], queryFn: () => api<FxSummary[]>("/api/forensics") });
  return (
    <>
      <PageHeader title="File Forensics" icon={<FileSearch className="size-5" />}
                  subtitle="Análisis estático: tipo real, hashes, metadatos, PE/ELF e indicadores. El fichero nunca se ejecuta" />
      <div className="space-y-4">
        <UploadCard onDone={setCurrent} />
        {current && <AnalysisView id={current} />}
        <Card title="Análisis anteriores">
          {history.isLoading ? <Spinner /> : <HistoryTable rows={history.data ?? []} onOpen={setCurrent} current={current} />}
          <ErrorBox error={history.error} />
        </Card>
      </div>
    </>
  );
}

function UploadCard({ onDone }: { onDone: (id: string) => void }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [drag, setDrag] = useState(false);
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/api/tools") });
  const exif = tools.data?.find((t) => t.id === "exiftool");
  const run = useMutation({
    mutationFn: (f: File) => { const fd = new FormData(); fd.append("file", f); return api<FxAnalysis>("/api/forensics/analyze", { method: "POST", body: fd }); },
    onSuccess: (a) => { onDone(a.id); setFile(null); void qc.invalidateQueries({ queryKey: ["forensics"] }); qc.setQueryData(["forensics", a.id], a); },
  });
  if (user?.role === "viewer") return <Card title="Analizar un fichero"><p className="text-sm text-muted">Tu rol (lectura) no permite subir ficheros.</p></Card>;
  return (
    <Card title="Analizar un fichero" actions={exif && <span className="flex items-center gap-2 text-xs text-muted">ExifTool <StateBadge state={exif.status.state} /></span>}>
      <div
        onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)}
        onDrop={(e) => { e.preventDefault(); setDrag(false); if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]); }}
        className={`flex flex-col items-center justify-center gap-2 rounded-md border border-dashed p-6 text-sm ${drag ? "border-accent bg-accent/5" : "border-line"}`}>
        <Upload className="size-6 text-muted" />
        {file ? <span><span className="font-mono">{file.name}</span> · {fmtBytes(file.size)}</span> : <span className="text-muted">Arrastra un fichero aquí o</span>}
        <input ref={input} type="file" className="hidden" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        <div className="flex gap-2">
          <button className="btn-ghost text-xs" onClick={() => input.current?.click()}>Elegir fichero</button>
          <button className="btn-primary text-xs" disabled={!file || run.isPending} onClick={() => file && run.mutate(file)}>
            {run.isPending ? "Analizando…" : "Analizar"}
          </button>
        </div>
      </div>
      <p className="mt-2 text-xs text-muted">
        Se guarda en una carpeta de cuarentena sin permiso de ejecución, se analiza sin abrirlo con ninguna aplicación y se borra al terminar:
        sólo queda el resultado. No se sube a ningún servicio externo; si quieres, después puedes buscar su hash.
        {exif && exif.status.state !== "available" && <> ExifTool no está disponible: los metadatos aparecerán como no disponibles (<Link className="text-accent hover:underline" to="/tools">Tool Manager</Link>).</>}
      </p>
      <div className="mt-2"><ErrorBox error={run.error} /></div>
    </Card>
  );
}

function HistoryTable({ rows, onOpen, current }: { rows: FxSummary[]; onOpen: (id: string) => void; current: string | null }) {
  const cols: Column<FxSummary>[] = [
    { key: "filename", header: "Fichero", value: (r) => r.filename, render: (r) => <span className={`font-mono ${r.id === current ? "text-accent" : ""}`}>{r.filename}</span> },
    { key: "file_type", header: "Tipo real", value: (r) => r.file_type ?? "—" },
    { key: "size", header: "Tamaño", value: (r) => r.size, render: (r) => fmtBytes(r.size) },
    { key: "sha256", header: "SHA-256", value: (r) => r.sha256, render: (r) => <span className="font-mono text-[11px]">{r.sha256.slice(0, 16)}…</span> },
    { key: "ind", header: "Indicadores", value: (r) => r.levels.bad * 100 + r.levels.warn * 10 + r.levels.info,
      render: (r) => <span className="text-xs"><span className="text-bad">{r.levels.bad} altos</span> · <span className="text-warn">{r.levels.warn} medios</span> · <span className="text-muted">{r.levels.info} info</span></span> },
    { key: "created_at", header: "Fecha", value: (r) => r.created_at, render: (r) => <span className="text-muted">{fmtDate(r.created_at)} · {r.created_by}</span> },
  ];
  return <DataTable rows={rows} columns={cols} rowKey={(r) => r.id} onRowClick={(r) => onOpen(r.id)} pageSize={10} empty="Todavía no has analizado ningún fichero." />;
}

function AnalysisView({ id }: { id: string }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["forensics", id], queryFn: () => api<FxAnalysis>(`/api/forensics/${id}`) });
  const del = useMutation({
    mutationFn: () => api(`/api/forensics/${id}`, { method: "DELETE" }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["forensics"] }); },
  });
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const a = q.data!;
  const r = a.result;
  return (
    <div className="space-y-4">
      <Card title={<span className="font-mono normal-case">{r.filename}</span>} actions={user?.role !== "viewer" && !del.isSuccess && (
        <button className="btn-danger py-1 text-xs" disabled={del.isPending} onClick={() => del.mutate()}><Trash2 className="size-3" /> Borrar análisis</button>
      )}>
        {del.isSuccess && <p className="mb-2 text-xs text-warn">Análisis borrado del historial.</p>}
        <div className="grid gap-4 lg:grid-cols-2">
          <dl className="space-y-1 text-sm">
            <Row k="Tipo real (firma)">{r.type.signature?.description ?? "Desconocido por firma"}</Row>
            <Row k="libmagic">{r.type.libmagic ?? "—"}</Row>
            <Row k="Extensión">{r.type.extension ? `.${r.type.extension}` : "—"}</Row>
            <Row k="Tamaño">{fmtBytes(r.size)} ({r.size.toLocaleString("es")} bytes)</Row>
            <Row k="Entropía">{r.entropy} bits/byte <span className="text-xs text-muted">(≥ 7,2 suele indicar cifrado o compresión)</span></Row>
            <Row k="Analizado">{fmtDate(a.created_at)} por {a.created_by}</Row>
          </dl>
          <dl className="space-y-1 text-sm">
            {(["md5", "sha1", "sha256"] as const).map((h) => <Row key={h} k={h.toUpperCase()}><Hash v={r.hashes[h]} /></Row>)}
          </dl>
        </div>
      </Card>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title={`Indicadores (${r.indicators.length})`}>
          {r.indicators.length === 0 ? <Empty>Ningún indicador. Eso no garantiza que el fichero sea inofensivo.</Empty> : (
            <ul className="space-y-2 text-sm">
              {r.indicators.map((i, n) => {
                const L = LEVEL[i.level];
                return (
                  <li key={n} className="flex items-start gap-2">
                    <L.icon className={`mt-0.5 size-4 shrink-0 ${L.cls}`} />
                    <div className="min-w-0"><div><span className={`mr-2 text-xs ${L.cls}`}>{L.label}</span>{i.label}</div>{i.detail && <div className="break-words text-xs text-muted">{i.detail}</div>}</div>
                  </li>
                );
              })}
            </ul>
          )}
          <p className="mt-3 text-[11px] text-muted">Pistas del análisis estático, no un veredicto.</p>
        </Card>
        <HashReputation sha256={r.hashes.sha256} />
      </div>
      {r.pe && <PeView pe={r.pe} />}
      {r.elf && <ElfView elf={r.elf} />}
      {(r.office || r.pdf) && <DocView r={r} />}
      <StringsView s={r.strings} />
      <MetadataView m={r.metadata} />
    </div>
  );
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return <div className="grid grid-cols-[9rem_1fr] gap-2"><dt className="text-muted">{k}</dt><dd className="min-w-0 break-words">{children}</dd></div>;
}

function Hash({ v }: { v: string }) {
  const [ok, setOk] = useState(false);
  return (
    <span className="flex items-center gap-2">
      <span className="break-all font-mono text-xs">{v}</span>
      <button className="text-muted hover:text-accent" title="Copiar" onClick={() => { void navigator.clipboard?.writeText(v); setOk(true); setTimeout(() => setOk(false), 1200); }}>
        <Copy className="size-3.5" />
      </button>
      {ok && <span className="text-[10px] text-ok">copiado</span>}
    </span>
  );
}

function HashReputation({ sha256 }: { sha256: string }) {
  const { user } = useAuth();
  // Las consultas usan la caché de 24 h de Threat Intelligence: repetirla no gasta cuota.
  const run = useMutation({ mutationFn: () => api<ThreatLookup>("/api/intel/threat", { method: "POST", json: { indicator: sha256 } }) });
  const d = run.data;
  return (
    <Card title="Reputación del hash">
      <p className="mb-2 text-xs text-muted">Sólo se envía el SHA-256 (nunca el fichero) a MalwareBazaar, ThreatFox, OTX, VirusTotal y tus MISP/OpenCTI si tienen clave.</p>
      {user?.role !== "viewer" && <button className="btn-ghost mb-3 text-xs" disabled={run.isPending} onClick={() => run.mutate()}>{run.isPending ? "Consultando…" : d ? "Actualizar" : "Buscar el hash"}</button>}
      <ErrorBox error={run.error} />
      {d && (
        <>
          <p className={`mb-2 text-sm ${VERDICT[d.summary.verdict][1]}`}>{VERDICT[d.summary.verdict][0]}{d.summary.malware.length ? ` · ${d.summary.malware.join(", ")}` : ""}</p>
          <div className="grid gap-2 sm:grid-cols-2">{d.sources.map((s) => <SourceCard key={s.id} x={s} />)}</div>
        </>
      )}
    </Card>
  );
}

function SectionsTable({ rows, pe }: { rows: FxSection[]; pe: boolean }) {
  return (
    <table className="w-full text-xs">
      <thead className="text-left text-muted"><tr><th className="py-1">Sección</th><th>Tamaño</th><th>Entropía</th><th>Permisos</th></tr></thead>
      <tbody>
        {rows.map((s) => (
          <tr key={s.name} className="border-t border-line">
            <td className="py-1 font-mono">{s.name}</td>
            <td>{fmtBytes(pe ? s.raw_size ?? 0 : s.size ?? 0)}</td>
            <td className={s.entropy >= 7 ? "text-warn" : ""}>{s.entropy}</td>
            <td className={s.exec && s.write ? "text-warn" : "text-muted"}>{["r", s.write ? "w" : "-", s.exec ? "x" : "-"].join("")}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function PeView({ pe }: { pe: FxPe }) {
  if (pe.error) return <Card title="Ejecutable PE"><p className="text-sm text-warn">{pe.error}</p></Card>;
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Ejecutable PE">
        <dl className="space-y-1 text-sm">
          <Row k="Arquitectura">{pe.machine.replace("IMAGE_FILE_MACHINE_", "")} · {pe.is_64 ? "64 bits" : "32 bits"}</Row>
          <Row k="Clase">{pe.is_driver ? "Driver" : pe.is_dll ? "DLL" : "Ejecutable"}{pe.dotnet ? " · .NET" : ""} · {pe.subsystem.replace("IMAGE_SUBSYSTEM_", "")}</Row>
          <Row k="Compilación">{pe.compile_time ? new Date(pe.compile_time * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC" : "—"} <span className="text-xs text-muted">(editable por el autor)</span></Row>
          <Row k="Entry point">{pe.entry_point} · base {pe.image_base}</Row>
          <Row k="Imphash">{pe.imphash ? <Hash v={pe.imphash} /> : "—"}</Row>
          <Row k="Firma">{pe.signed ? "Tiene directorio de certificados (no verificado)" : "Sin firma"}</Row>
          <Row k="Empaquetador">{pe.packers.length ? pe.packers.join(", ") : "No detectado por nombre de sección"}</Row>
        </dl>
        <div className="mt-3"><SectionsTable rows={pe.sections} pe /></div>
      </Card>
      <Card title={`Importaciones (${pe.import_count})`}>
        <div className="max-h-96 space-y-2 overflow-auto text-xs">
          {Object.entries(pe.imports).map(([dll, fns]) => (
            <details key={dll}>
              <summary className="cursor-pointer font-mono">{dll} <span className="text-muted">({fns.length})</span></summary>
              <p className="mt-1 break-words pl-4 font-mono text-[11px] text-muted">{fns.join(", ")}</p>
            </details>
          ))}
          {pe.exports.length > 0 && <p className="pt-2"><span className="text-muted">Exportaciones:</span> <span className="font-mono">{pe.exports.slice(0, 50).join(", ")}</span></p>}
        </div>
      </Card>
    </div>
  );
}

function ElfView({ elf }: { elf: FxElf }) {
  if (elf.error) return <Card title="Ejecutable ELF"><p className="text-sm text-warn">{elf.error}</p></Card>;
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Ejecutable ELF">
        <dl className="space-y-1 text-sm">
          <Row k="Arquitectura">{elf.machine} · {elf.class} bits · {elf.type}</Row>
          <Row k="Enlazado">{elf.static ? "Estático" : `Dinámico (${elf.interpreter ?? "sin intérprete"})`}</Row>
          <Row k="Protecciones">{elf.pie ? "PIE" : "Sin PIE"} · {elf.nx_stack ? "pila no ejecutable" : "pila ejecutable"} · {elf.stripped ? "sin símbolos" : "con símbolos"}</Row>
          <Row k="Entry point">{elf.entry_point}</Row>
          <Row k="Empaquetador">{elf.packers.length ? elf.packers.join(", ") : "No detectado"}</Row>
        </dl>
        <div className="mt-3"><SectionsTable rows={elf.sections} pe={false} /></div>
      </Card>
      <Card title={`Bibliotecas y símbolos importados (${elf.imported_symbols.length})`}>
        <p className="text-xs"><span className="text-muted">Bibliotecas:</span> <span className="font-mono">{elf.needed.join(", ") || "—"}</span></p>
        <p className="mt-2 max-h-80 overflow-auto break-words font-mono text-[11px] text-muted">{elf.imported_symbols.join(", ") || "—"}</p>
      </Card>
    </div>
  );
}

function DocView({ r }: { r: FxResult }) {
  return (
    <Card title={r.pdf ? "Estructura del PDF" : "Contenido del archivo"}>
      {r.office && (
        <dl className="space-y-1 text-sm">
          <Row k="Entradas">{r.office.entries}{r.office.ooxml ? " · documento Office (OOXML)" : ""}</Row>
          <Row k="Macros VBA">{r.office.macros.join(", ") || "No"}</Row>
          <Row k="Vínculos externos">{r.office.external_targets.join(", ") || "No"}</Row>
          <Row k="Ejecutables dentro">{r.office.executables_inside.join(", ") || "No"}</Row>
        </dl>
      )}
      {r.pdf && (Object.keys(r.pdf).length ? (
        <ul className="flex flex-wrap gap-2 text-xs">{Object.entries(r.pdf).map(([k, n]) => <li key={k} className="rounded border border-line px-2 py-0.5 font-mono">{k} × {n}</li>)}</ul>
      ) : <Empty>Sin palabras clave de riesgo (/JavaScript, /OpenAction, /Launch…).</Empty>)}
    </Card>
  );
}

function StringsView({ s }: { s: FxResult["strings"] }) {
  const groups: [string, string[], ((v: string) => React.ReactNode)?][] = [
    ["URL", s.urls], ["IP públicas", s.ips, (v) => <Link className="text-accent hover:underline" to={`/ip?q=${v}`}>{v}</Link>],
    ["Correos", s.emails], ["Claves de registro", s.registry], ["Rutas de Windows", s.paths],
  ];
  return (
    <Card title={`Cadenas e IOC (${s.total.toLocaleString("es")} cadenas legibles)`}>
      <div className="grid gap-4 lg:grid-cols-2">
        {groups.map(([label, vals, render]) => (
          <div key={label}>
            <h4 className="mb-1 text-xs font-semibold uppercase tracking-wider text-muted">{label} ({vals.length})</h4>
            {vals.length ? <ul className="max-h-48 space-y-0.5 overflow-auto break-all font-mono text-[11px]">{vals.map((v) => <li key={v}>{render ? render(v) : v}</li>)}</ul>
              : <p className="text-xs text-muted">—</p>}
          </div>
        ))}
      </div>
      <p className="mt-3 text-[11px] text-muted">Extraídas de los primeros 32 MB en ASCII y UTF-16. No se ha visitado ninguna URL. Algunas «IP» pueden ser números de versión (p. ej. 1.1.0.14): compruébalas antes de usarlas como IOC.</p>
    </Card>
  );
}

function MetadataView({ m }: { m: FxResult["metadata"] }) {
  return (
    <Card title={`Metadatos (ExifTool)${m.count ? ` · ${m.count} campos` : ""}`}>
      {m.status !== "ok" ? <p className="text-sm text-muted">{m.status === "not_installed" ? "No disponible: " : "Error: "}{m.error}</p> : (
        <div className="grid gap-4 lg:grid-cols-2">
          {Object.entries(m.groups ?? {}).map(([g, tags]) => (
            <div key={g}>
              <h4 className="mb-1 text-xs font-semibold uppercase tracking-wider text-muted">{g}</h4>
              <dl className="space-y-0.5 text-xs">
                {Object.entries(tags).map(([k, v]) => (
                  <div key={k} className="grid grid-cols-[11rem_1fr] gap-2"><dt className="truncate text-muted" title={k}>{k}</dt><dd className="break-words font-mono text-[11px]">{String(v)}</dd></div>
                ))}
              </dl>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}
