"""Adaptador de Nmap: perfiles cerrados, límites de velocidad y parser de la salida XML."""

from __future__ import annotations

import re
from typing import Any, Literal

from defusedxml import ElementTree as ET
from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.tools.base import ActionSpec, JobContext, ToolAdapter

# Lista de puertos: "22,80,443" o "1-1024" o combinaciones; sin espacios ni otros caracteres.
_PORTS_RE = re.compile(r"^(?:\d{1,5}(?:-\d{1,5})?)(?:,\d{1,5}(?:-\d{1,5})?){0,99}$")
_PROGRESS_RE = re.compile(r"About (\d+(?:\.\d+)?)% done")


class NmapParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(..., description="IP, CIDR o dominio autorizado")
    ports: Literal["top100", "top1000", "custom"] = "top100"
    custom_ports: str | None = Field(None, description="Ej.: 22,80,443 o 1-1024")
    timing: Literal[2, 3, 4] = 3
    max_rate: int = Field(300, ge=10, le=2000, description="Paquetes por segundo como máximo")
    skip_host_discovery: bool = False

    @field_validator("custom_ports")
    @classmethod
    def _ports(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not _PORTS_RE.match(v):
            raise ValueError("Formato de puertos inválido (use 22,80,443 o 1-1024).")
        for part in v.split(","):
            nums = [int(x) for x in part.split("-")]
            if any(n < 1 or n > 65535 for n in nums) or (len(nums) == 2 and nums[0] > nums[1]):
                raise ValueError(f"Rango de puertos inválido: {part}")
        return v


class DiscoveryParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str
    timing: Literal[2, 3, 4] = 3
    max_rate: int = Field(300, ge=10, le=2000)


PROFILES: dict[str, ActionSpec] = {
    "discovery": ActionSpec(
        id="discovery", name="Descubrimiento de hosts",
        description="Ping sweep (-sn): qué hosts responden, sin escanear puertos.",
        params_model=DiscoveryParams, timeout_s=1800,
    ),
    "ports": ActionSpec(
        id="ports", name="Puertos abiertos",
        description="Puertos TCP abiertos (SYN si hay privilegios, connect si no).",
        params_model=NmapParams, timeout_s=3600,
    ),
    "services": ActionSpec(
        id="services", name="Servicios y versiones",
        description="Puertos abiertos con identificación de servicio y versión (-sV).",
        params_model=NmapParams, timeout_s=5400,
    ),
    "os": ActionSpec(
        id="os", name="Servicios, versiones y SO",
        description="Como «servicios» y además detección de sistema operativo (-O). Requiere privilegios.",
        params_model=NmapParams, timeout_s=5400, requires_privileges=True,
    ),
}


class Adapter(ToolAdapter):
    actions = PROFILES

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        argv = [ctx.executable, "-oX", str(ctx.path("nmap.xml")), "--stats-every", "5s",
                f"-T{p.timing}", "--max-rate", str(p.max_rate), "--max-retries", "2"]
        argv.append("--privileged" if ctx.privileged else "--unprivileged")
        if action.id == "discovery":
            argv.append("-sn")
        else:
            argv.append("-sS" if ctx.privileged else "-sT")
            if p.ports == "custom":
                if not p.custom_ports:
                    raise ValueError("Indique los puertos personalizados.")
                argv += ["-p", p.custom_ports]
            else:
                argv += ["--top-ports", "100" if p.ports == "top100" else "1000"]
            if p.skip_host_discovery:
                argv.append("-Pn")
            if action.id in ("services", "os"):
                argv += ["-sV", "--version-intensity", "5"]
            if action.id == "os":
                argv += ["-O", "--osscan-limit"]
        argv += ["--", p.target]  # "--" impide que el objetivo se interprete como opción
        return argv

    def parse_progress(self, line: str) -> int | None:
        m = _PROGRESS_RE.search(line)
        return min(99, int(float(m.group(1)))) if m else None

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        xml_path = ctx.path("nmap.xml")
        if not xml_path.is_file() or xml_path.stat().st_size == 0:
            raise RuntimeError("Nmap no generó salida XML.")
        return parse_nmap_xml(xml_path.read_text(encoding="utf-8", errors="replace"))


def parse_nmap_xml(xml_text: str) -> dict[str, Any]:
    """Convierte la salida XML de Nmap en un diccionario. Sólo incluye datos presentes en el XML."""
    root = ET.fromstring(xml_text)
    if root.tag != "nmaprun":
        raise RuntimeError("El XML no es una salida de Nmap.")
    hosts: list[dict[str, Any]] = []
    for h in root.findall("host"):
        status = h.find("status")
        host: dict[str, Any] = {
            "state": status.get("state") if status is not None else None,
            "reason": status.get("reason") if status is not None else None,
            "addresses": [], "hostnames": [], "ports": [], "os": [],
        }
        for a in h.findall("address"):
            entry = {"addr": a.get("addr"), "type": a.get("addrtype")}
            if a.get("vendor"):
                entry["vendor"] = a.get("vendor")
            host["addresses"].append(entry)
            if a.get("addrtype") in ("ipv4", "ipv6") and "ip" not in host:
                host["ip"] = a.get("addr")
            if a.get("addrtype") == "mac":
                host["mac"] = a.get("addr")
                host["vendor"] = a.get("vendor")
        for hn in h.findall("hostnames/hostname"):
            host["hostnames"].append({"name": hn.get("name"), "type": hn.get("type")})
        for port in h.findall("ports/port"):
            st = port.find("state")
            svc = port.find("service")
            entry = {
                "protocol": port.get("protocol"),
                "port": int(port.get("portid", "0")),
                "state": st.get("state") if st is not None else None,
                "reason": st.get("reason") if st is not None else None,
            }
            if svc is not None:
                entry["service"] = {k: svc.get(k) for k in ("name", "product", "version", "extrainfo", "ostype", "method", "conf") if svc.get(k)}
                cpes = [c.text for c in svc.findall("cpe") if c.text]
                if cpes:
                    entry["service"]["cpe"] = cpes
            host["ports"].append(entry)
        for om in h.findall("os/osmatch"):
            host["os"].append({"name": om.get("name"), "accuracy": int(om.get("accuracy", "0"))})
        dist = h.find("distance")
        if dist is not None:
            host["distance"] = int(dist.get("value", "0"))
        hosts.append(host)

    finished = root.find("runstats/finished")
    hstats = root.find("runstats/hosts")
    return {
        "scanner": "nmap",
        "version": root.get("version"),
        "args": root.get("args"),
        "start": int(root.get("start", "0")) or None,
        "finished": int(finished.get("time", "0")) if finished is not None else None,
        "elapsed_s": float(finished.get("elapsed", "0")) if finished is not None else None,
        "exit": finished.get("exit") if finished is not None else None,
        "summary": finished.get("summary") if finished is not None else None,
        "hosts_up": int(hstats.get("up", "0")) if hstats is not None else None,
        "hosts_down": int(hstats.get("down", "0")) if hstats is not None else None,
        "hosts": [h for h in hosts if h["state"] == "up"],
    }
