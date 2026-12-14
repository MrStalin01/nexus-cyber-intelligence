/* Utilidades que se calculan en el navegador: nada de lo que se escribe aquí sale del equipo. */

// ---------------------------------------------------------------- codificación
export function utf8ToBase64(s: string, urlSafe = false): string {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  bytes.forEach((b) => { bin += String.fromCharCode(b); });
  const out = btoa(bin);
  return urlSafe ? out.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : out;
}

export function base64ToBytes(s: string): Uint8Array {
  let t = s.trim().replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t)) throw new Error("No es Base64 válido.");
  t += "=".repeat((4 - (t.length % 4)) % 4);
  const bin = atob(t);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export const bytesToHex = (b: Uint8Array, sep = "") => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(sep);

export function hexToBytes(s: string): Uint8Array {
  const t = s.replace(/0x/gi, "").replace(/[\s:,-]/g, "");
  if (t.length % 2 || /[^0-9a-f]/i.test(t)) throw new Error("No es hexadecimal válido (pares de 0-9, a-f).");
  return Uint8Array.from(t.match(/../g) ?? [], (h) => parseInt(h, 16));
}

export function bytesToText(b: Uint8Array): { text: string; binary: boolean } {
  try {
    return { text: new TextDecoder("utf-8", { fatal: true }).decode(b), binary: false };
  } catch {
    return { text: Array.from(b, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : ".")).join(""), binary: true };
  }
}

// ---------------------------------------------------------------- subredes
export interface Subnet {
  version: 4 | 6; input: string; prefix: number; network: string; broadcast?: string; first: string; last: string;
  mask?: string; wildcard?: string; total: bigint; usable: bigint; kind: string;
}

function parseV4(s: string): bigint {
  const p = s.split(".");
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) throw new Error("IPv4 no válida.");
  return p.reduce((a, x) => (a << 8n) + BigInt(Number(x)), 0n);
}
const fmtV4 = (n: bigint) => [24n, 16n, 8n, 0n].map((s) => ((n >> s) & 255n).toString()).join(".");

function parseV6(s: string): bigint {
  let t = s.toLowerCase();
  if (t.includes(".")) { // sufijo IPv4 (::ffff:1.2.3.4)
    const i = t.lastIndexOf(":");
    const v4 = parseV4(t.slice(i + 1));
    t = `${t.slice(0, i)}:${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = t.split("::");
  if (halves.length > 2) throw new Error("IPv6 no válida.");
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  const groups = [...head, ...Array(fill).fill("0"), ...tail];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) throw new Error("IPv6 no válida.");
  return groups.reduce((a, g) => (a << 16n) + BigInt(parseInt(g, 16)), 0n);
}

export function fmtV6(n: bigint): string {
  const g = Array.from({ length: 8 }, (_, i) => Number((n >> BigInt((7 - i) * 16)) & 0xffffn).toString(16));
  let best = -1, len = 0;
  for (let i = 0; i < 8; i++) {
    let j = i;
    while (j < 8 && g[j] === "0") j++;
    if (j - i > len && j - i > 1) { best = i; len = j - i; }
  }
  if (best < 0) return g.join(":");
  return `${g.slice(0, best).join(":")}::${g.slice(best + len).join(":")}`;
}

function kindV4(n: bigint): string {
  const in4 = (net: string, p: number) => (n >> BigInt(32 - p)) === (parseV4(net) >> BigInt(32 - p));
  if (in4("10.0.0.0", 8) || in4("172.16.0.0", 12) || in4("192.168.0.0", 16)) return "Privada (RFC 1918)";
  if (in4("127.0.0.0", 8)) return "Loopback";
  if (in4("169.254.0.0", 16)) return "Enlace local";
  if (in4("100.64.0.0", 10)) return "CGNAT (RFC 6598)";
  if (in4("224.0.0.0", 4)) return "Multicast";
  if (in4("192.0.2.0", 24) || in4("198.51.100.0", 24) || in4("203.0.113.0", 24)) return "Documentación (TEST-NET)";
  if (in4("240.0.0.0", 4) || in4("0.0.0.0", 8)) return "Reservada";
  return "Pública";
}

function kindV6(n: bigint): string {
  const top = (bits: number) => n >> BigInt(128 - bits);
  if (n === 1n) return "Loopback";
  if (n === 0n) return "No especificada";
  if (top(7) === 0x7en) return "Única local (ULA, fc00::/7)";
  if (top(10) === 0x3fan) return "Enlace local (fe80::/10)";
  if (top(8) === 0xffn) return "Multicast";
  if (top(32) === 0x20010db8n) return "Documentación (2001:db8::/32)";
  if (n >> 32n === 0xffffn) return "IPv4 mapeada";
  if (top(3) === 1n) return "Unicast global";
  return "Reservada / especial";
}

export function subnet(input: string): Subnet {
  const [addr, pre] = input.trim().split("/");
  const v6 = addr.includes(":");
  const bits = v6 ? 128 : 32;
  const prefix = pre === undefined || pre === "" ? bits : Number(pre);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) throw new Error(`Prefijo inválido (0-${bits}).`);
  const n = v6 ? parseV6(addr) : parseV4(addr);
  const hostBits = BigInt(bits - prefix);
  const all = (1n << BigInt(bits)) - 1n;
  const maskN = (all >> hostBits) << hostBits;
  const net = n & maskN;
  const bcast = net | (~maskN & all);
  const total = 1n << hostBits;
  if (v6) {
    return { version: 6, input, prefix, network: `${fmtV6(net)}/${prefix}`, first: fmtV6(net), last: fmtV6(bcast), total, usable: total, kind: kindV6(n) };
  }
  const usable = prefix >= 31 ? total : total - 2n;
  return {
    version: 4, input, prefix, network: `${fmtV4(net)}/${prefix}`, broadcast: fmtV4(bcast), mask: fmtV4(maskN), wildcard: fmtV4(~maskN & all),
    first: fmtV4(prefix >= 31 ? net : net + 1n), last: fmtV4(prefix >= 31 ? bcast : bcast - 1n), total, usable, kind: kindV4(n),
  };
}

// ---------------------------------------------------------------- JWT
export interface JwtInfo { header: Record<string, unknown>; payload: Record<string, unknown>; signature: string; warnings: string[]; dates: { claim: string; date: Date }[] }

export function decodeJwt(token: string, now = Date.now()): JwtInfo {
  const parts = token.trim().split(".");
  if (parts.length !== 3) throw new Error("Un JWT tiene tres partes separadas por puntos (cabecera.carga.firma).");
  const dec = (s: string) => JSON.parse(new TextDecoder().decode(base64ToBytes(s)));
  let header: Record<string, unknown>, payload: Record<string, unknown>;
  try { header = dec(parts[0]); payload = dec(parts[1]); } catch { throw new Error("La cabecera o la carga no son JSON en Base64URL."); }
  const warnings: string[] = [];
  const alg = String(header.alg ?? "");
  if (!alg || alg.toLowerCase() === "none") warnings.push("alg «none»: el token no está firmado.");
  if (!parts[2]) warnings.push("Sin firma.");
  const dates = (["iat", "nbf", "exp"] as const).filter((k) => typeof payload[k] === "number").map((k) => ({ claim: k, date: new Date((payload[k] as number) * 1000) }));
  const exp = payload.exp as number | undefined;
  if (typeof exp === "number" && exp * 1000 < now) warnings.push("Caducado (exp en el pasado).");
  if (exp === undefined) warnings.push("Sin caducidad (exp).");
  if (typeof payload.nbf === "number" && (payload.nbf as number) * 1000 > now) warnings.push("Todavía no es válido (nbf en el futuro).");
  return { header, payload, signature: parts[2], warnings, dates };
}

// ---------------------------------------------------------------- contraseñas
export const CHARSETS = {
  lower: "abcdefghijklmnopqrstuvwxyz", upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", digits: "0123456789", symbols: "!#$%&()*+,-./:;<=>?@[]^_{|}~",
};
export type CharsetKey = keyof typeof CHARSETS;
const AMBIGUOUS = /[O0Il1|]/g;

function randomIndex(n: number): number { // sin sesgo de módulo
  const lim = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < lim) return buf[0] % n;
  }
}

export function generatePassword(length: number, sets: CharsetKey[], avoidAmbiguous = false): string {
  const pools = sets.map((k) => (avoidAmbiguous ? CHARSETS[k].replace(AMBIGUOUS, "") : CHARSETS[k]));
  if (!pools.length) throw new Error("Elige al menos un tipo de carácter.");
  if (length < pools.length) throw new Error("Longitud demasiado corta.");
  const all = pools.join("");
  const chars = pools.map((p) => p[randomIndex(p.length)]); // al menos uno de cada tipo
  while (chars.length < length) chars.push(all[randomIndex(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) { const j = randomIndex(i + 1); [chars[i], chars[j]] = [chars[j], chars[i]]; }
  return chars.join("");
}

export function passwordEntropy(pw: string): { bits: number; label: string } {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  const bits = pw ? Math.round(pw.length * Math.log2(pool || 1)) : 0;
  const label = bits < 40 ? "Muy débil" : bits < 60 ? "Débil" : bits < 80 ? "Aceptable" : bits < 110 ? "Fuerte" : "Muy fuerte";
  return { bits, label };
}

// ---------------------------------------------------------------- URL
export interface UrlInfo { url: URL; params: [string, string][]; flags: { level: "warn" | "info"; text: string }[] }

export function analyzeUrl(raw: string): UrlInfo {
  let url: URL;
  try { url = new URL(raw.trim()); } catch { throw new Error("URL no válida (incluye el esquema, p. ej. https://)."); }
  const flags: UrlInfo["flags"] = [];
  const host = url.hostname;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith("[")) flags.push({ level: "warn", text: "El host es una IP, no un nombre de dominio." });
  if (url.username || url.password || raw.includes("@") && raw.indexOf("@") < raw.indexOf(host)) flags.push({ level: "warn", text: "Contiene «usuario@» antes del host: el destino real es lo que va tras la @." });
  if (host.includes("xn--")) flags.push({ level: "warn", text: "Dominio internacionalizado (punycode): comprueba que no imite a otro." });
  if (host.split(".").length > 4) flags.push({ level: "info", text: `Muchos subdominios (${host.split(".").length - 2}).` });
  if (url.port) flags.push({ level: "info", text: `Puerto no estándar: ${url.port}.` });
  if (url.protocol === "http:") flags.push({ level: "info", text: "Sin cifrar (http)." });
  if (/%[0-9a-f]{2}/i.test(url.pathname + url.search) && /%2f|%40|%3a|%00/i.test(raw)) flags.push({ level: "warn", text: "Caracteres codificados sensibles (%2F, %40, %3A, %00)." });
  if (raw.length > 200) flags.push({ level: "info", text: `URL muy larga (${raw.length} caracteres).` });
  const redirect = [...url.searchParams.entries()].find(([, v]) => /^https?:\/\//i.test(v));
  if (redirect) flags.push({ level: "warn", text: `Parámetro «${redirect[0]}» contiene otra URL (posible redirección abierta).` });
  return { url, params: [...url.searchParams.entries()], flags };
}

// ---------------------------------------------------------------- timestamps
export function parseTimestamp(s: string): Date {
  const t = s.trim();
  if (/^-?\d+(\.\d+)?$/.test(t)) {
    const n = Number(t);
    // segundos, milisegundos, microsegundos o nanosegundos según la magnitud
    const ms = Math.abs(n) < 1e11 ? n * 1000 : Math.abs(n) < 1e14 ? n : Math.abs(n) < 1e17 ? n / 1000 : n / 1e6;
    return new Date(ms);
  }
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) throw new Error("Fecha no reconocida (usa epoch o ISO 8601).");
  return d;
}
