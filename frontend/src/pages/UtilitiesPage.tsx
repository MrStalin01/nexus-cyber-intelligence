import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import SparkMD5 from "spark-md5";
import { AlertTriangle, CheckCircle2, Copy, Info, RefreshCw, Wrench } from "lucide-react";
import { api } from "@/api/client";
import type { Project } from "@/api/types";
import { Card, ErrorBox, PageHeader } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtBytes, fmtDate } from "@/lib/format";
import {
  analyzeUrl, base64ToBytes, bytesToHex, bytesToText, CHARSETS, type CharsetKey, decodeJwt, generatePassword, hexToBytes,
  parseTimestamp, passwordEntropy, subnet, utf8ToBase64,
} from "@/lib/tools";

const TABS = [
  ["hash", "Hashes"], ["encode", "Base64 / Hex / URL"], ["subnet", "Subredes"], ["dns", "DNS"], ["http", "HTTP y TLS"],
  ["jwt", "JWT"], ["regex", "Regex"], ["password", "Contraseñas"], ["time", "Timestamps"], ["url", "Analizar URL"],
] as const;
type Tab = (typeof TABS)[number][0];

export default function UtilitiesPage() {
  const [tab, setTab] = useState<Tab>("hash");
  return (
    <>
      <PageHeader title="Utilities" icon={<Wrench className="size-5" />}
                  subtitle="Herramientas rápidas. Todas se calculan en tu navegador salvo DNS, HTTP y TLS, que consulta el servidor" />
      <div className="mb-4 flex flex-wrap gap-1 border-b border-line" role="tablist">
        {TABS.map(([id, label]) => (
          <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === id ? "border-accent text-text" : "border-transparent text-muted hover:text-text"}`}>{label}</button>
        ))}
      </div>
      {tab === "hash" && <Hashes />}
      {tab === "encode" && <Encode />}
      {tab === "subnet" && <SubnetCalc />}
      {tab === "dns" && <DnsTool />}
      {tab === "http" && <HttpTls />}
      {tab === "jwt" && <Jwt />}
      {tab === "regex" && <Regex />}
      {tab === "password" && <Passwords />}
      {tab === "time" && <Timestamps />}
      {tab === "url" && <UrlTool />}
    </>
  );
}

const Local = () => <p className="mt-3 text-[11px] text-muted">Se calcula en tu navegador; no se envía nada.</p>;

function CopyVal({ v, mono = true }: { v: string; mono?: boolean }) {
  const [ok, setOk] = useState(false);
  return (
    <span className="flex min-w-0 items-start gap-2">
      <span className={`min-w-0 break-all ${mono ? "font-mono text-xs" : ""}`}>{v}</span>
      <button className="shrink-0 text-muted hover:text-accent" title="Copiar" onClick={() => { void navigator.clipboard?.writeText(v); setOk(true); setTimeout(() => setOk(false), 1200); }}>
        <Copy className="size-3.5" />
      </button>
      {ok && <span className="text-[10px] text-ok">copiado</span>}
    </span>
  );
}

function Kv({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <dl className="space-y-1 text-sm">
      {rows.map(([k, v]) => <div key={k} className="grid grid-cols-[10rem_1fr] gap-2"><dt className="text-muted">{k}</dt><dd className="min-w-0">{v}</dd></div>)}
    </dl>
  );
}

function Flags({ items }: { items: { level: "warn" | "info" | "bad" | "ok"; text: string }[] }) {
  if (!items.length) return null;
  return (
    <ul className="mt-3 space-y-1 text-sm">
      {items.map((f, i) => (
        <li key={i} className="flex items-start gap-2">
          {f.level === "ok" ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" /> : f.level === "info" ? <Info className="mt-0.5 size-4 shrink-0 text-info" />
            : <AlertTriangle className={`mt-0.5 size-4 shrink-0 ${f.level === "bad" ? "text-bad" : "text-warn"}`} />}
          <span>{f.text}</span>
        </li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------- hashes
async function digests(data: Uint8Array): Promise<[string, string][]> {
  const buf = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
  const out: [string, string][] = [["MD5", SparkMD5.ArrayBuffer.hash(buf)]];
  for (const alg of ["SHA-1", "SHA-256", "SHA-512"]) out.push([alg, bytesToHex(new Uint8Array(await crypto.subtle.digest(alg, buf)))]);
  return out;
}

function Hashes() {
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [res, setRes] = useState<[string, string][]>([]);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const data = file ? new Uint8Array(await file.arrayBuffer()) : new TextEncoder().encode(text);
        const r = await digests(data);
        if (alive) { setRes(r); setErr(null); }
      } catch (e) { if (alive) setErr(String(e)); }
    })();
    return () => { alive = false; };
  }, [text, file]);
  return (
    <Card title="Hashes">
      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <textarea className="input h-32 font-mono text-xs" placeholder="Texto (UTF-8)…" value={text} disabled={!!file} onChange={(e) => setText(e.target.value)} />
          <div className="mt-2 flex items-center gap-2 text-xs">
            <label className="btn-ghost cursor-pointer text-xs">O elige un fichero<input type="file" className="hidden" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></label>
            {file && <><span className="font-mono">{file.name} · {fmtBytes(file.size)}</span><button className="text-muted hover:text-text" onClick={() => setFile(null)}>quitar</button></>}
          </div>
          {file && file.size > 500 << 20 && <p className="mt-1 text-xs text-warn">Fichero grande: puede tardar y usar mucha memoria del navegador.</p>}
        </div>
        <Kv rows={res.map(([k, v]) => [k, <CopyVal key={k} v={v} />])} />
      </div>
      {err && <p className="mt-2 text-xs text-bad">{err}</p>}
      <p className="mt-3 text-[11px] text-muted">Se calcula en tu navegador; no se envía nada. Para analizar un fichero sospechoso usa <Link className="text-accent hover:underline" to="/forensics">File Forensics</Link>.</p>
    </Card>
  );
}

// ---------------------------------------------------------------- codificación
type Codec = "b64" | "b64url" | "hex" | "url";
function Encode() {
  const [input, setInput] = useState("");
  const [codec, setCodec] = useState<Codec>("b64");
  const [dir, setDir] = useState<"enc" | "dec">("enc");
  const out = useMemo(() => {
    if (!input) return { text: "", note: "" };
    try {
      if (dir === "enc") {
        if (codec === "b64" || codec === "b64url") return { text: utf8ToBase64(input, codec === "b64url"), note: "" };
        if (codec === "hex") return { text: bytesToHex(new TextEncoder().encode(input), " "), note: "" };
        return { text: encodeURIComponent(input), note: "" };
      }
      if (codec === "url") return { text: decodeURIComponent(input), note: "" };
      const r = bytesToText(codec === "hex" ? hexToBytes(input) : base64ToBytes(input));
      return { text: r.text, note: r.binary ? "No es texto UTF-8: los bytes no imprimibles se muestran como «.»." : "" };
    } catch (e) {
      return { text: "", note: e instanceof Error ? e.message : String(e), error: true };
    }
  }, [input, codec, dir]);
  return (
    <Card title="Codificar / decodificar">
      <div className="mb-3 flex flex-wrap gap-3 text-xs">
        <select className="input w-auto py-1 text-xs" value={codec} onChange={(e) => setCodec(e.target.value as Codec)}>
          <option value="b64">Base64</option><option value="b64url">Base64URL</option><option value="hex">Hexadecimal</option><option value="url">Codificación URL (%)</option>
        </select>
        <select className="input w-auto py-1 text-xs" value={dir} onChange={(e) => setDir(e.target.value as "enc" | "dec")}>
          <option value="enc">Codificar</option><option value="dec">Decodificar</option>
        </select>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <textarea className="input h-40 font-mono text-xs" placeholder="Entrada…" value={input} onChange={(e) => setInput(e.target.value)} />
        <div>
          <textarea className="input h-40 font-mono text-xs" readOnly value={out.text} aria-label="Resultado" />
          {out.note && <p className={`mt-1 text-xs ${"error" in out ? "text-bad" : "text-warn"}`}>{out.note}</p>}
        </div>
      </div>
      <Local />
    </Card>
  );
}

// ---------------------------------------------------------------- subredes
function SubnetCalc() {
  const [v, setV] = useState("192.168.1.10/24");
  let s: ReturnType<typeof subnet> | null = null, err = "";
  try { s = subnet(v); } catch (e) { err = e instanceof Error ? e.message : String(e); }
  return (
    <Card title="Calculadora de subredes IPv4 / IPv6">
      <input className="input mb-3 max-w-md font-mono" value={v} onChange={(e) => setV(e.target.value)} placeholder="10.0.0.5/20 o 2001:db8::1/64" />
      {err ? <p className="text-sm text-bad">{err}</p> : s && (
        <Kv rows={[
          ["Red", <CopyVal key="n" v={s.network} />], ["Tipo", s.kind],
          ...(s.version === 4 ? [["Máscara", `${s.mask}  ·  comodín ${s.wildcard}`], ["Broadcast", s.broadcast]] as [string, React.ReactNode][] : []),
          ["Primera", <span key="f" className="font-mono text-xs">{s.first}</span>], ["Última", <span key="l" className="font-mono text-xs">{s.last}</span>],
          ["Direcciones", s.total.toLocaleString("es")], ...(s.version === 4 ? [["Hosts útiles", s.usable.toLocaleString("es")]] as [string, React.ReactNode][] : []),
        ]} />
      )}
      <Local />
    </Card>
  );
}

// ---------------------------------------------------------------- DNS
interface DnsRes { name: string; type: string; status: string; ttl?: number | null; records: string[]; resolver?: string | null }
function DnsTool() {
  const { user } = useAuth();
  const [name, setName] = useState("");
  const [rtype, setRtype] = useState("A");
  const q = useMutation({ mutationFn: () => api<DnsRes>("/api/utils/dns", { method: "POST", json: { name, rtype } }) });
  const STATUS: Record<string, string> = { ok: "Respuesta", nxdomain: "El nombre no existe (NXDOMAIN)", no_answer: "Sin registros de ese tipo", timeout: "Tiempo agotado" };
  return (
    <Card title="Consulta DNS">
      <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); q.mutate(); }}>
        <input className="input max-w-sm font-mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="ejemplo.com o una IP (PTR)" required />
        <select className="input w-auto" value={rtype} onChange={(e) => setRtype(e.target.value)}>
          {["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV", "PTR", "DS", "DNSKEY"].map((t) => <option key={t}>{t}</option>)}
        </select>
        <button className="btn-primary" disabled={user?.role === "viewer" || q.isPending}>Consultar</button>
      </form>
      <div className="mt-2"><ErrorBox error={q.error} /></div>
      {q.data && (
        <div className="mt-3 text-sm">
          <p className={q.data.status === "ok" ? "text-ok" : "text-warn"}>{STATUS[q.data.status] ?? q.data.status} · {q.data.type} {q.data.name}{q.data.ttl != null ? ` · TTL ${q.data.ttl} s` : ""}</p>
          <ul className="mt-2 space-y-0.5 font-mono text-xs">{q.data.records.map((r) => <li key={r}>{r}</li>)}</ul>
          {q.data.resolver && <p className="mt-2 text-[11px] text-muted">Resolvedor del sistema: {q.data.resolver} · {fmtDate(new Date().toISOString())}</p>}
        </div>
      )}
      <p className="mt-3 text-[11px] text-muted">
        La consulta la hace el servidor con su resolvedor. Para WHOIS (RDAP), SPF/DMARC, crt.sh y el informe completo usa <Link className="text-accent hover:underline" to="/dns">DNS & Domains</Link>; para una IP, <Link className="text-accent hover:underline" to="/ip">IP Intelligence</Link>.
      </p>
    </Card>
  );
}

// ---------------------------------------------------------------- HTTP y TLS
interface HttpHop { url: string; status: number; reason: string; http_version: string; headers: [string, string][];
  analysis: { present: Record<string, string>; missing: { header: string; why: string }[]; disclosure: Record<string, string>; cookies: { name: string; secure: boolean; httponly: boolean; samesite: string | null }[] } }
interface TlsRes { host: string; port: number; subject: string | null; issuer: string | null; san: string[]; not_before: string; not_after: string; days_left: number;
  protocol: string; cipher: string | null; valid: boolean; verify_error: string | null; signature: string | null }

function HttpTls() {
  const { user } = useAuth();
  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api<Project[]>("/api/projects") });
  const [pid, setPid] = useState<number | "">("");
  const [url, setUrl] = useState("");
  const [host, setHost] = useState("");
  const [port, setPort] = useState(443);
  const http = useMutation({ mutationFn: () => api<{ hops: HttpHop[]; final: HttpHop }>("/api/utils/http", { method: "POST", json: { url, project_id: pid || null } }) });
  const tls = useMutation({ mutationFn: () => api<TlsRes>("/api/utils/tls", { method: "POST", json: { host, port, project_id: pid || null } }) });
  const ro = user?.role === "viewer";
  return (
    <div className="space-y-4">
      <Card title="Destino">
        <label className="block max-w-md text-xs text-muted">Proyecto (sólo necesario para destinos internos: localhost, redes privadas…)
          <select className="input mt-1" value={pid} onChange={(e) => setPid(e.target.value ? Number(e.target.value) : "")}>
            <option value="">— Ninguno (sólo destinos públicos) —</option>
            {projects.data?.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.targets.length} objetivos)</option>)}
          </select>
        </label>
        <p className="mt-2 text-[11px] text-muted">Una petición GET por salto, sin credenciales; las redirecciones se siguen a mano (máx. 5) y cada salto se comprueba. Queda en la auditoría.</p>
      </Card>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Cabeceras HTTP">
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); http.mutate(); }}>
            <input className="input font-mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://ejemplo.com/" required />
            <button className="btn-primary" disabled={ro || http.isPending}>{http.isPending ? "…" : "Obtener"}</button>
          </form>
          <div className="mt-2"><ErrorBox error={http.error} /></div>
          {http.data && <HttpResult hops={http.data.hops} />}
        </Card>
        <Card title="Certificado TLS">
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); tls.mutate(); }}>
            <input className="input font-mono" value={host} onChange={(e) => setHost(e.target.value)} placeholder="ejemplo.com" required />
            <input className="input w-24 font-mono" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value))} />
            <button className="btn-primary" disabled={ro || tls.isPending}>{tls.isPending ? "…" : "Ver"}</button>
          </form>
          <div className="mt-2"><ErrorBox error={tls.error} /></div>
          {tls.data && (
            <div className="mt-3">
              <p className={`mb-2 text-sm ${tls.data.valid ? "text-ok" : "text-bad"}`}>{tls.data.valid ? "Cadena de confianza válida" : `No válido: ${tls.data.verify_error}`}</p>
              <Kv rows={[
                ["Sujeto", tls.data.subject ?? "—"], ["Emisor", tls.data.issuer ?? "—"],
                ["Válido", `${fmtDate(tls.data.not_before)} → ${fmtDate(tls.data.not_after)}`],
                ["Caduca en", <span key="d" className={tls.data.days_left < 15 ? "text-warn" : ""}>{tls.data.days_left} días</span>],
                ["Protocolo", `${tls.data.protocol} · ${tls.data.cipher ?? "—"}`], ["Firma", tls.data.signature ?? "—"],
                ["SAN", <span key="s" className="break-words font-mono text-xs">{tls.data.san.join(", ") || "—"}</span>],
              ]} />
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

function HttpResult({ hops }: { hops: HttpHop[] }) {
  const f = hops[hops.length - 1];
  const a = f.analysis;
  const flags = [
    ...Object.keys(a.present).map((h) => ({ level: "ok" as const, text: `${h}: ${a.present[h]}` })),
    ...a.missing.map((m) => ({ level: "warn" as const, text: `Falta ${m.header} (${m.why})` })),
    ...Object.entries(a.disclosure).map(([k, v]) => ({ level: "info" as const, text: `Revela software: ${k}: ${v}` })),
    ...a.cookies.filter((c) => !c.secure || !c.httponly || !c.samesite).map((c) => ({ level: "warn" as const,
      text: `Cookie «${c.name}» sin ${[!c.secure && "Secure", !c.httponly && "HttpOnly", !c.samesite && "SameSite"].filter(Boolean).join(", ")}` })),
  ];
  return (
    <div className="mt-3 text-sm">
      <ol className="space-y-0.5 text-xs">
        {hops.map((h, i) => <li key={i} className="font-mono"><span className={h.status < 300 ? "text-ok" : h.status < 400 ? "text-info" : "text-bad"}>{h.status}</span> {h.url}</li>)}
      </ol>
      <Flags items={flags} />
      <details className="mt-3">
        <summary className="cursor-pointer text-xs text-muted">Todas las cabeceras ({f.headers.length})</summary>
        <dl className="mt-2 space-y-0.5 text-xs">
          {f.headers.map(([k, v], i) => <div key={i} className="grid grid-cols-[12rem_1fr] gap-2"><dt className="truncate font-mono text-muted">{k}</dt><dd className="break-all font-mono">{v}</dd></div>)}
        </dl>
      </details>
    </div>
  );
}

// ---------------------------------------------------------------- JWT
function Jwt() {
  const [tok, setTok] = useState("");
  let info: ReturnType<typeof decodeJwt> | null = null, err = "";
  if (tok.trim()) { try { info = decodeJwt(tok); } catch (e) { err = e instanceof Error ? e.message : String(e); } }
  return (
    <Card title="Decodificar JWT">
      <textarea className="input h-24 font-mono text-xs" placeholder="eyJhbGciOi…" value={tok} onChange={(e) => setTok(e.target.value)} />
      {err && <p className="mt-2 text-sm text-bad">{err}</p>}
      {info && (
        <>
          <Flags items={info.warnings.map((w) => ({ level: "warn" as const, text: w }))} />
          <div className="mt-3 grid gap-4 lg:grid-cols-2">
            <div><h4 className="mb-1 text-xs uppercase tracking-wider text-muted">Cabecera</h4><pre className="overflow-auto rounded bg-bg p-2 font-mono text-xs">{JSON.stringify(info.header, null, 2)}</pre></div>
            <div><h4 className="mb-1 text-xs uppercase tracking-wider text-muted">Carga</h4><pre className="overflow-auto rounded bg-bg p-2 font-mono text-xs">{JSON.stringify(info.payload, null, 2)}</pre></div>
          </div>
          {info.dates.length > 0 && <Kv rows={info.dates.map((d) => [d.claim, `${d.date.toISOString()} (${d.date.toLocaleString("es")})`])} />}
          <p className="mt-2 text-xs text-muted">La firma no se verifica (haría falta la clave). No pegues aquí tokens de producción que sigan vigentes si compartes la pantalla.</p>
        </>
      )}
      <Local />
    </Card>
  );
}

// ---------------------------------------------------------------- regex
function Regex() {
  const [pattern, setPattern] = useState("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
  const [flags, setFlags] = useState("g");
  const [text, setText] = useState("Conexión desde 192.168.1.20 hacia 8.8.8.8 a las 10:42");
  let matches: RegExpMatchArray[] = [], err = "";
  try {
    const re = new RegExp(pattern, flags.includes("g") ? flags : flags + "g");
    matches = [...text.matchAll(re)].slice(0, 500);
  } catch (e) { err = e instanceof Error ? e.message : String(e); }
  return (
    <Card title="Probar expresiones regulares (sintaxis JavaScript)">
      <div className="flex gap-2">
        <input className="input font-mono" value={pattern} onChange={(e) => setPattern(e.target.value)} aria-label="Patrón" />
        <input className="input w-24 font-mono" value={flags} onChange={(e) => setFlags(e.target.value.replace(/[^dgimsuy]/g, ""))} aria-label="Flags" />
      </div>
      <textarea className="input mt-2 h-32 font-mono text-xs" value={text} onChange={(e) => setText(e.target.value)} />
      {err ? <p className="mt-2 text-sm text-bad">{err}</p> : (
        <div className="mt-2 text-sm">
          <p className="text-muted">{matches.length} coincidencias{matches.length === 500 ? " (se muestran 500)" : ""}</p>
          <ol className="mt-1 space-y-0.5 font-mono text-xs">
            {matches.map((m, i) => <li key={i}><span className="text-accent">{m[0]}</span> <span className="text-muted">@{m.index}{m.length > 1 ? ` · grupos: ${m.slice(1).map((g) => g ?? "∅").join(", ")}` : ""}</span></li>)}
          </ol>
        </div>
      )}
      <Local />
    </Card>
  );
}

// ---------------------------------------------------------------- contraseñas
function Passwords() {
  const [len, setLen] = useState(20);
  const [sets, setSets] = useState<CharsetKey[]>(["lower", "upper", "digits", "symbols"]);
  const [avoid, setAvoid] = useState(true);
  const [pw, setPw] = useState("");
  const [check, setCheck] = useState("");
  const [err, setErr] = useState("");
  const gen = () => { try { setPw(generatePassword(len, sets, avoid)); setErr(""); } catch (e) { setErr(e instanceof Error ? e.message : String(e)); } };
  useEffect(gen, [len, sets, avoid]); // eslint-disable-line react-hooks/exhaustive-deps
  const LABEL: Record<CharsetKey, string> = { lower: "minúsculas", upper: "mayúsculas", digits: "números", symbols: "símbolos" };
  const ent = passwordEntropy(pw), ent2 = passwordEntropy(check);
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Generar contraseña segura">
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <label className="flex items-center gap-2">Longitud <input type="range" min={8} max={64} value={len} onChange={(e) => setLen(Number(e.target.value))} /> <span className="w-6 font-mono">{len}</span></label>
          {(Object.keys(CHARSETS) as CharsetKey[]).map((k) => (
            <label key={k} className="flex items-center gap-1 text-xs">
              <input type="checkbox" checked={sets.includes(k)} onChange={(e) => setSets(e.target.checked ? [...sets, k] : sets.filter((x) => x !== k))} />{LABEL[k]}
            </label>
          ))}
          <label className="flex items-center gap-1 text-xs"><input type="checkbox" checked={avoid} onChange={(e) => setAvoid(e.target.checked)} />evitar O/0/I/l/1</label>
        </div>
        <div className="mt-3 flex items-center gap-2 rounded border border-line bg-bg p-3"><CopyVal v={pw} /><button className="ml-auto text-muted hover:text-accent" title="Otra" onClick={gen}><RefreshCw className="size-4" /></button></div>
        {err ? <p className="mt-2 text-xs text-bad">{err}</p> : <p className="mt-2 text-xs text-muted">≈ {ent.bits} bits de entropía · {ent.label}. Generada con crypto.getRandomValues (sin sesgo).</p>}
        <Local />
      </Card>
      <Card title="Comprobar una contraseña">
        <input className="input font-mono" type="password" autoComplete="off" value={check} onChange={(e) => setCheck(e.target.value)} placeholder="Se evalúa aquí, no se envía" />
        {check && <p className="mt-2 text-sm">≈ {ent2.bits} bits · <span className={ent2.bits < 60 ? "text-warn" : "text-ok"}>{ent2.label}</span></p>}
        <p className="mt-2 text-[11px] text-muted">Estimación por longitud y tipos de carácter: no detecta palabras de diccionario ni contraseñas filtradas, así que es optimista.</p>
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------- timestamps
function Timestamps() {
  const [v, setV] = useState(String(Math.floor(Date.now() / 1000)));
  let d: Date | null = null, err = "";
  try { d = parseTimestamp(v); } catch (e) { err = e instanceof Error ? e.message : String(e); }
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return (
    <Card title="Conversor de timestamps">
      <div className="flex gap-2">
        <input className="input max-w-md font-mono" value={v} onChange={(e) => setV(e.target.value)} placeholder="1700000000, 1700000000000 o 2026-12-14T10:00:00Z" />
        <button className="btn-ghost text-xs" onClick={() => setV(String(Math.floor(Date.now() / 1000)))}>Ahora</button>
      </div>
      {err ? <p className="mt-2 text-sm text-bad">{err}</p> : d && (
        <div className="mt-3"><Kv rows={[
          ["UTC (ISO 8601)", <CopyVal key="i" v={d.toISOString()} />], [`Local (${tz})`, d.toLocaleString("es", { dateStyle: "full", timeStyle: "long" })],
          ["Epoch (s)", <CopyVal key="s" v={String(Math.floor(d.getTime() / 1000))} />], ["Epoch (ms)", <CopyVal key="m" v={String(d.getTime())} />],
          ["Relativo", relative(d)],
        ]} /></div>
      )}
      <p className="mt-3 text-[11px] text-muted">Los números se interpretan como segundos, milisegundos, microsegundos o nanosegundos según su tamaño. Se calcula en tu navegador.</p>
    </Card>
  );
}

function relative(d: Date): string {
  const s = Math.round((d.getTime() - Date.now()) / 1000);
  const rtf = new Intl.RelativeTimeFormat("es", { numeric: "auto" });
  const abs = Math.abs(s);
  if (abs < 60) return rtf.format(s, "second");
  if (abs < 3600) return rtf.format(Math.round(s / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(s / 3600), "hour");
  if (abs < 86400 * 365) return rtf.format(Math.round(s / 86400), "day");
  return rtf.format(Math.round(s / (86400 * 365)), "year");
}

// ---------------------------------------------------------------- URL
function UrlTool() {
  const [v, setV] = useState("");
  let info: ReturnType<typeof analyzeUrl> | null = null, err = "";
  if (v.trim()) { try { info = analyzeUrl(v); } catch (e) { err = e instanceof Error ? e.message : String(e); } }
  return (
    <Card title="Analizar una URL (sin visitarla)">
      <input className="input font-mono" value={v} onChange={(e) => setV(e.target.value)} placeholder="https://login.ejemplo.com.otro.site/ruta?next=…" />
      {err && <p className="mt-2 text-sm text-bad">{err}</p>}
      {info && (
        <>
          <div className="mt-3"><Kv rows={[
            ["Esquema", info.url.protocol.replace(":", "")], ["Host real", <span key="h" className="font-mono text-xs">{info.url.hostname}</span>],
            ["Puerto", info.url.port || "(por defecto)"], ["Ruta", <span key="p" className="break-all font-mono text-xs">{decodeURIComponent(info.url.pathname)}</span>],
            ["Fragmento", info.url.hash || "—"], ["Usuario", info.url.username || "—"],
          ]} /></div>
          {info.params.length > 0 && (
            <table className="mt-3 w-full text-xs"><thead className="text-left text-muted"><tr><th>Parámetro</th><th>Valor (decodificado)</th></tr></thead>
              <tbody>{info.params.map(([k, val], i) => <tr key={i} className="border-t border-line"><td className="py-1 font-mono">{k}</td><td className="break-all font-mono">{val}</td></tr>)}</tbody>
            </table>
          )}
          <Flags items={info.flags} />
          <p className="mt-3 text-xs text-muted">
            Para su reputación usa <Link className="text-accent hover:underline" to={`/cti?q=${encodeURIComponent(v.trim())}`}>Threat Intelligence</Link> o, para el dominio, <Link className="text-accent hover:underline" to={`/dns?q=${encodeURIComponent(info.url.hostname)}`}>DNS & Domains</Link>.
          </p>
        </>
      )}
      <Local />
    </Card>
  );
}
