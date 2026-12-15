"""Adaptador de Photon: rastreo de un sitio web AUTORIZADO (acción activa: exige alcance del proyecto).

Photon sólo sigue enlaces que empiezan por la URL indicada (mismo origen). No se usan --dns (DNSdumpster),
--wayback (archive.org), --clone ni --keys. `-e json` escribe exported.json en la carpeta de salida.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.tools.base import ActionSpec, JobContext, ToolAdapter


class PhotonParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., max_length=2000)
    level: int = Field(2, ge=1, le=3, description="Profundidad de rastreo")
    threads: int = Field(2, ge=1, le=10)
    delay: int = Field(1, ge=0, le=5, description="Segundos entre peticiones")
    timeout: int = Field(6, ge=2, le=20)

    @field_validator("url")
    @classmethod
    def _u(cls, v: str) -> str:
        v = v.strip()
        u = urlparse(v)
        if u.scheme not in ("http", "https") or not u.hostname or any(c in v for c in " \t\n\"'<>`$;|&"):
            raise ValueError("Indica una URL http(s) completa, p. ej. https://app.ejemplo.com/")
        return v


PROFILES = {
    "crawl": ActionSpec(id="crawl", name="Rastrear sitio", description="URLs internas, ficheros, endpoints, correos y scripts del sitio.",
                        params_model=PhotonParams, active=True, target_field="url", timeout_s=3600),
}


class Adapter(ToolAdapter):
    actions = PROFILES

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        return [ctx.executable, "-u", p.url, "-o", str(ctx.path("photon")), "-l", str(p.level), "-t", str(p.threads),
                "-d", str(p.delay), "--timeout", str(p.timeout), "-e", "json"]

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        f = ctx.path("photon") / "exported.json"
        if not f.is_file():
            raise RuntimeError("Photon no generó exported.json.")
        return parse_photon_json(f.read_text(encoding="utf-8", errors="replace"), getattr(params, "url"))


def parse_photon_json(text: str, url: str) -> dict[str, Any]:
    d = json.loads(text)
    keys = ["internal", "external", "files", "intel", "scripts", "endpoints", "fuzzable", "robots", "custom", "failed", "keys"]
    out: dict[str, Any] = {"tool": "photon", "url": url}
    for k in keys:
        vals = sorted(set(map(str, d.get(k) or [])))
        out[k] = vals[:3000]
        out[f"{k}_total"] = len(vals)
    return out
