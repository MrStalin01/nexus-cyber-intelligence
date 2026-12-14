import type { NmapHost, NmapResult } from "@/api/types";

export const hostLabel = (h: NmapHost) => h.ip ?? h.addresses[0]?.addr ?? "?";
export const openPorts = (h: NmapHost) => h.ports.filter((p) => p.state === "open");
export const svcText = (s?: { name?: string; product?: string; version?: string; extrainfo?: string }) =>
  s ? [s.name, s.product, s.version, s.extrainfo && `(${s.extrainfo})`].filter(Boolean).join(" ") : "";

export interface ScanDiff {
  newHosts: string[]; goneHosts: string[];
  opened: { host: string; port: string }[]; closed: { host: string; port: string }[];
  changedService: { host: string; port: string; before: string; after: string }[];
}

/** Compara dos resultados reales de Nmap (A = anterior, B = posterior). Sólo puertos abiertos. */
export function diffScans(a: NmapResult, b: NmapResult): ScanDiff {
  const index = (r: NmapResult) => {
    const m = new Map<string, Map<string, string>>();
    for (const h of r.hosts) {
      const ports = new Map<string, string>();
      for (const p of openPorts(h)) ports.set(`${p.port}/${p.protocol}`, svcText(p.service));
      m.set(hostLabel(h), ports);
    }
    return m;
  };
  const A = index(a), B = index(b);
  const d: ScanDiff = { newHosts: [], goneHosts: [], opened: [], closed: [], changedService: [] };
  for (const host of B.keys()) if (!A.has(host)) d.newHosts.push(host);
  for (const host of A.keys()) if (!B.has(host)) d.goneHosts.push(host);
  for (const [host, bp] of B) {
    const ap = A.get(host) ?? new Map<string, string>();
    for (const [port, svc] of bp) {
      if (!ap.has(port)) d.opened.push({ host, port });
      else if (ap.get(port) && svc && ap.get(port) !== svc) d.changedService.push({ host, port, before: ap.get(port)!, after: svc });
    }
    for (const port of ap.keys()) if (!bp.has(port)) d.closed.push({ host, port });
  }
  for (const [host, ap] of A) if (!B.has(host)) for (const port of ap.keys()) d.closed.push({ host, port });
  return d;
}
