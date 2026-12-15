"""Adaptador de Nikto: comprobaciones conocidas de servidores web. Acción ACTIVA: exige alcance del proyecto.

Perfiles (`-Tuning`):
- safe (por defecto): 1 2 3 b e — ficheros interesantes, configuración por defecto, revelación de información,
  identificación de software y consolas de administración. Son peticiones GET/HEAD a rutas conocidas.
- full: todo salvo 6 (denegación de servicio) y 0 (subida de ficheros).
Nunca se usan -evasion, -mutate, -Save ni -useproxy. `-ask no -nointeractive -nocheck`: sin preguntas ni envíos a cirt.net.
Salida `-Format json -output`: Nikto 2.6 escribe una lista de hosts; 2.5 un objeto. Se aceptan ambos.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.tools.base import ActionSpec, JobContext, ToolAdapter

TUNING = {"safe": "123be", "full": "x60"}
_PCT = re.compile(r"~(\d{1,3})% complete")


class NiktoParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., max_length=2000)
    profile: str = Field("safe", pattern="^(safe|full)$")
    maxtime_min: int = Field(20, ge=1, le=240, description="Tiempo máximo (minutos)")
    pause_s: int = Field(0, ge=0, le=10, description="Pausa entre pruebas (s)")
    timeout_s: int = Field(10, ge=2, le=60)

    @field_validator("url")
    @classmethod
    def _u(cls, v: str) -> str:
        v = v.strip()
        u = urlparse(v)
        if u.scheme not in ("http", "https") or not u.hostname or any(c in v for c in " \t\n\"'<>`$;|&"):
            raise ValueError("Indica una URL http(s) completa, p. ej. https://app.ejemplo.com/")
        return v


PROFILES = {
    "scan": ActionSpec(id="scan", name="Escanear servidor web", description="Comprobaciones conocidas de Nikto (perfil seguro por defecto).",
                       params_model=NiktoParams, active=True, target_field="url", timeout_s=4 * 3600 + 600),
}


class Adapter(ToolAdapter):
    actions = PROFILES

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        cmd = [ctx.executable, "-h", p.url, "-Format", "json", "-output", str(ctx.path("nikto.json")), "-Tuning", TUNING[p.profile],
               "-maxtime", f"{p.maxtime_min * 60}s", "-timeout", str(p.timeout_s), "-ask", "no", "-nointeractive", "-nocheck", "-Display", "P"]
        if p.pause_s:
            cmd += ["-Pause", str(p.pause_s)]
        return cmd

    def parse_progress(self, line: str) -> int | None:
        m = _PCT.search(line)
        return min(int(m.group(1)), 99) if m else None

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        f = ctx.path("nikto.json")
        if not f.is_file() or f.stat().st_size == 0:
            raise RuntimeError("Nikto no generó el informe JSON (¿el servidor no respondió?).")
        r = parse_nikto_json(f.read_text(encoding="utf-8", errors="replace"))
        r["profile"] = getattr(params, "profile")
        return r


def parse_nikto_json(text: str) -> dict[str, Any]:
    d = json.loads(text)
    hosts = d if isinstance(d, list) else [d]
    out_hosts, findings = [], []
    for h in hosts:
        if not isinstance(h, dict):
            continue
        out_hosts.append({"host": h.get("host"), "ip": h.get("ip"), "port": h.get("port"),
                          "banner": h.get("server_banner") or h.get("banner") or None,
                          "start": h.get("start_time"), "end": h.get("end_time")})
        for v in h.get("vulnerabilities") or []:
            if isinstance(v, dict):
                findings.append({"id": str(v.get("id") or ""), "method": v.get("method"), "url": v.get("url"), "msg": v.get("msg"),
                                 "references": v.get("references") or None, "host": h.get("host"), "port": h.get("port")})
    return {"tool": "nikto", "hosts": out_hosts, "findings": findings, "total": len(findings),
            "note": "Nikto no asigna gravedad: cada hallazgo es una comprobación que conviene revisar manualmente."}
