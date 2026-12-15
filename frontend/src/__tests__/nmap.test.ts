import { describe, expect, it } from "vitest";
import type { NmapHost, NmapResult } from "@/api/types";
import { diffScans, openPorts, svcText } from "@/lib/nmap";

const host = (ip: string, ports: [number, string, string?][]): NmapHost => ({
  state: "up", reason: "syn-ack", ip, addresses: [{ addr: ip, type: "ipv4" }], hostnames: [], os: [],
  ports: ports.map(([port, state, name]) => ({ port, protocol: "tcp", state, reason: null, service: name ? { name } : undefined })),
});
const res = (hosts: NmapHost[]): NmapResult => ({ scanner: "nmap", version: "7.94", args: "", start: 0, finished: 0, elapsed_s: 1, exit: "success", summary: "", hosts_up: hosts.length, hosts_down: 0, hosts });

describe("comparación de escaneos", () => {
  it("detecta hosts y puertos nuevos, cerrados y servicios cambiados", () => {
    const a = res([host("10.0.0.1", [[22, "open", "ssh"], [80, "open", "http"]]), host("10.0.0.2", [[443, "open", "https"]])]);
    const b = res([host("10.0.0.1", [[22, "open", "ssh"], [80, "open", "nginx"], [3306, "open", "mysql"]]), host("10.0.0.3", [[21, "open"]])]);
    const d = diffScans(a, b);
    expect(d.newHosts).toEqual(["10.0.0.3"]);
    expect(d.goneHosts).toEqual(["10.0.0.2"]);
    expect(d.opened).toEqual([{ host: "10.0.0.1", port: "3306/tcp" }, { host: "10.0.0.3", port: "21/tcp" }]);
    expect(d.closed).toEqual([{ host: "10.0.0.2", port: "443/tcp" }]);
    expect(d.changedService).toEqual([{ host: "10.0.0.1", port: "80/tcp", before: "http", after: "nginx" }]);
  });
  it("ignora puertos filtrados y no inventa servicio", () => {
    const h = host("10.0.0.1", [[22, "filtered"], [80, "open"]]);
    expect(openPorts(h).map((p) => p.port)).toEqual([80]);
    expect(svcText(undefined)).toBe("");
    expect(diffScans(res([h]), res([h]))).toEqual({ newHosts: [], goneHosts: [], opened: [], closed: [], changedService: [] });
  });
});
