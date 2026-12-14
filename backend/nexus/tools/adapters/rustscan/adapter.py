"""Adaptador de RustScan: descubrimiento rápido de puertos TCP en modo «greppable» (sin lanzar Nmap).

Comprobado con RustScan 2.4.1 (`--version` informa 2.3.0). Se usan sólo opciones estables en 2.x:
`--addresses=`, `-p`/`-r`/`--top`, `-n` (ignorar config del usuario), `-g`, `-b`, `-t`, `--tries`.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.tools.adapters.nmap.adapter import _PORTS_RE
from nexus.tools.base import ActionSpec, JobContext, ToolAdapter

_LINE_RE = re.compile(r"^(\S+) -> \[([0-9,]*)\]\s*$")


class RustScanParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(..., description="IP, CIDR o dominio autorizado")
    ports: Literal["top1000", "all", "custom"] = "top1000"
    custom_ports: str | None = Field(None, description="Ej.: 22,80,443 o 1-1024")
    batch_size: int = Field(500, ge=50, le=1000, description="Conexiones simultáneas (más alto = más agresivo)")
    timeout_ms: int = Field(1500, ge=300, le=5000, description="Espera por puerto en milisegundos")
    tries: int = Field(1, ge=1, le=3)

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


PROFILES: dict[str, ActionSpec] = {
    "ports": ActionSpec(
        id="ports", name="Puertos abiertos (rápido)",
        description="Conexiones TCP completas en paralelo. Sólo indica puertos abiertos, sin servicios.",
        params_model=RustScanParams, timeout_s=3600,
    ),
}


class Adapter(ToolAdapter):
    actions = PROFILES

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        # `--addresses=valor`: el objetivo nunca puede interpretarse como opción (RustScan reserva `--` para Nmap).
        argv = [ctx.executable, f"--addresses={p.target}", "-n", "-g", "-b", str(p.batch_size),
                "-t", str(p.timeout_ms), "--tries", str(p.tries)]
        if p.ports == "top1000":
            argv.append("--top")
        elif p.ports == "all":
            argv += ["-r", "1-65535"]
        else:
            if not p.custom_ports:
                raise ValueError("Indique los puertos personalizados.")
            # Lista simple → -p; si hay rangos → -r (RustScan no admite mezclarlos en -p).
            if "-" in p.custom_ports:
                parts = p.custom_ports.split(",")
                argv += ["-r", ",".join(x if "-" in x else f"{x}-{x}" for x in parts)]
            else:
                argv += ["-p", p.custom_ports]
        return argv

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        log = ctx.path("output.log")
        text = log.read_text(encoding="utf-8", errors="replace") if log.is_file() else ""
        if exit_code != 0:
            raise RuntimeError(f"RustScan terminó con código {exit_code}.")
        return parse_greppable(text)


def parse_greppable(text: str) -> dict[str, Any]:
    """Convierte la salida `-g` («IP -> [p1,p2]») en el mismo formato de hosts que Nmap (sólo puertos abiertos)."""
    hosts: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        m = _LINE_RE.match(line)
        if m:
            ip, ports = m.group(1), [int(x) for x in m.group(2).split(",") if x]
            h = hosts.setdefault(ip, {"state": "up", "reason": "open-port", "ip": ip, "addresses": [{"addr": ip, "type": "ipv6" if ":" in ip else "ipv4"}],
                                      "hostnames": [], "ports": [], "os": []})
            known = {pp["port"] for pp in h["ports"]}
            h["ports"] += [{"protocol": "tcp", "port": n, "state": "open", "reason": "connect"} for n in ports if n not in known]
        elif line and ("[!]" in line or "error" in line.lower() or "warning" in line.lower()):
            warnings.append(line[:300])
    for h in hosts.values():
        h["ports"].sort(key=lambda x: x["port"])
    return {"scanner": "rustscan", "version": None, "args": None, "start": None, "finished": None, "elapsed_s": None,
            "exit": "success", "summary": None, "hosts_up": len(hosts), "hosts_down": None,
            "hosts": list(hosts.values()), "warnings": warnings[:20],
            "note": "RustScan sólo informa de hosts con algún puerto abierto; no detecta servicios."}
