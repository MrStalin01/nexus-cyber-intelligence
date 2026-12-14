"""Adaptador de L0p4Map (HaxL0p4): CLI `l0p4map scan -t <red> -o json -f <fichero> -q`.

La CLI original comprueba `os.getuid() == 0` y sale si no es root. NEXUS no se ejecuta como root ni concede sudo a
código instalado en carpetas escribibles por el usuario, así que sólo se puede lanzar desde NEXUS cuando el propio
NEXUS corre como root (no recomendado). En otro caso aparece como «Requiere configuración» y se explica la alternativa:
ejecutar L0p4Map por su cuenta (`sudo l0p4map gui` o `sudo l0p4map scan -o json -f hosts.json`) e importar el JSON.
Además, L0p4Map sondea siempre la puerta de enlace por defecto aunque no esté en el objetivo: NEXUS exige que también
esté autorizada en el proyecto (`implicit_targets`). No se modifica el código original.
"""

from __future__ import annotations

import json
import os
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from nexus.tools.base import ActionSpec, JobContext, ToolAdapter, ToolStatus

ROOT_MSG = ("L0p4Map exige ejecutarse como root (lo comprueba su CLI). NEXUS no corre como root, así que no lo lanza. "
            "Úsalo por su cuenta con «sudo l0p4map gui» o «sudo l0p4map scan -t <red> -o json -f hosts.json» "
            "e importa el JSON en Network Scanner.")


class L0p4Params(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str = Field(..., description="Red o IP autorizada (p. ej. 192.168.1.0/24)")


PROFILES = {
    "scan": ActionSpec(id="scan", name="Mapa de red (L0p4Map)",
                       description="ARP, nombres, fabricante, rol del dispositivo, pista de SO y puertos comunes.",
                       params_model=L0p4Params, timeout_s=1800, requires_privileges=True),
}


def default_gateway_ipv4(route_file: str = "/proc/net/route") -> str | None:
    """Puerta de enlace IPv4 por defecto, leída de /proc/net/route (la misma que usa L0p4Map)."""
    import socket
    import struct
    try:
        with open(route_file, encoding="ascii") as fh:
            next(fh, None)
            for line in fh:
                f = line.split()
                if len(f) >= 4 and f[1] == "00000000" and int(f[3], 16) & 2:
                    return socket.inet_ntoa(struct.pack("<L", int(f[2], 16)))
    except (OSError, ValueError):
        return None
    return None


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


class Adapter(ToolAdapter):
    actions = PROFILES

    async def status(self, custom_path: str | None = None) -> ToolStatus:
        st = await super().status(custom_path)
        if not st.installed:
            return st
        if not _is_root():
            return st.model_copy(update={"state": "needs_config", "privileged": False, "message": ROOT_MSG})
        return st.model_copy(update={"privileged": True})

    async def is_privileged(self, exe: str) -> bool:  # la CLI no admite capabilities: sólo root real
        return _is_root()

    def implicit_targets(self, action: ActionSpec, params: BaseModel) -> list[tuple[str, str]]:
        # L0p4Map añade siempre la puerta de enlace por defecto y la sondea (TTL, puertos, SNMP) aunque no esté en -t.
        gw = default_gateway_ipv4()
        return [(gw, "L0p4Map siempre sondea la puerta de enlace por defecto")] if gw else []

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        return [ctx.executable, "scan", "-t", p.target, "-o", "json", "-f", str(ctx.path("l0p4map.json")), "-q"]

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        path = ctx.path("l0p4map.json")
        if exit_code != 0 or not path.is_file():
            raise RuntimeError("L0p4Map no generó el fichero JSON.")
        return parse_l0p4map_json(path.read_text(encoding="utf-8", errors="replace"))


def parse_l0p4map_json(text: str) -> dict[str, Any]:
    """Convierte la salida JSON de L0p4Map al formato de hosts común (sólo los campos presentes)."""
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("El JSON de L0p4Map debe ser una lista de hosts.")
    hosts = []
    for h in data[:4096]:
        if not isinstance(h, dict) or not h.get("ip"):
            continue
        ip = str(h["ip"])[:64]
        ports = [int(p) for p in (h.get("open_ports") or []) if str(p).isdigit()][:1000]
        host: dict[str, Any] = {
            "state": "up", "reason": "l0p4map", "ip": ip, "addresses": [{"addr": ip, "type": "ipv6" if ":" in ip else "ipv4"}],
            "hostnames": [{"name": str(h["hostname"])[:255], "type": "l0p4map"}] if h.get("hostname") else [],
            "ports": [{"protocol": "tcp", "port": p, "state": "open", "reason": "l0p4map"} for p in sorted(set(ports))],
            "os": [], "role": str(h.get("role") or "")[:64] or None, "os_hint": str(h.get("os_hint") or "")[:128] or None,
            "ttl": h.get("ttl") if isinstance(h.get("ttl"), int) else None,
        }
        if h.get("mac"):
            host["mac"] = str(h["mac"])[:32]
            host["addresses"].append({"addr": host["mac"], "type": "mac"})
            host["vendor"] = str(h.get("vendor") or "")[:128] or None
        hosts.append(host)
    return {"scanner": "l0p4map", "version": None, "args": None, "start": None, "finished": None, "elapsed_s": None,
            "exit": "success", "summary": None, "hosts_up": len(hosts), "hosts_down": None, "hosts": hosts,
            "note": "Rol y SO son heurísticas de L0p4Map (TTL, puertos, banners), no una identificación exacta."}
