"""OWASP ZAP: servicio local (daemon en 127.0.0.1:8090 con clave API) + trabajos que lo manejan por su API.

Los trabajos ejecutan `python -m nexus.tools.zap_runner` (ver ese módulo). Ambas acciones son ACTIVAS (tráfico al
objetivo) y exigen alcance. El escaneo activo, además, exige confirmar la autorización y se niega contra objetivos
marcados como producción.
"""

from __future__ import annotations

import sys
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.tools.base import ActionSpec, JobContext, ToolStatus
from nexus.tools.service import ServiceAdapter


class ZapParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., max_length=2000)
    max_minutes: int = Field(15, ge=1, le=240)
    max_depth: int = Field(5, ge=1, le=10)
    confirm_active: bool = Field(False, description="Sólo escaneo activo: confirmo que tengo autorización para pruebas intrusivas")

    @field_validator("url")
    @classmethod
    def _u(cls, v: str) -> str:
        v = v.strip()
        u = urlparse(v)
        if u.scheme not in ("http", "https") or not u.hostname or any(c in v for c in " \t\n\"'<>`$;|&"):
            raise ValueError("Indica una URL http(s) completa, p. ej. https://app.ejemplo.com/")
        return v


PROFILES = {
    "spider": ActionSpec(id="spider", name="Spider + escaneo pasivo", description="Rastrea el sitio y analiza las respuestas sin enviar ataques.",
                         params_model=ZapParams, active=True, target_field="url", timeout_s=4 * 3600 + 300),
    "active": ActionSpec(id="active", name="Escaneo activo", description="Además envía cargas de prueba (inyección, XSS…). Sólo con autorización y fuera de producción.",
                         params_model=ZapParams, active=True, target_field="url", timeout_s=4 * 3600 + 300),
}


class Adapter(ServiceAdapter):
    actions = PROFILES
    marker = "zap.sh"

    async def status(self, custom_path: str | None = None) -> ToolStatus:
        st = await super().status(custom_path)
        if st.state == "stopped":
            st.message = "Instalado. Inicia el servicio ZAP (Tool Manager o Web Security) para poder escanear."
        return st

    def authorize(self, action: ActionSpec, params: BaseModel, decision: Any) -> str | None:
        if action.id == "active":
            if not getattr(params, "confirm_active"):
                return "El escaneo activo de ZAP envía cargas de prueba: confirma expresamente que tienes autorización."
            if getattr(decision, "is_production", False):
                return "El objetivo está marcado como producción: NEXUS no lanza escaneos activos contra producción."
        return None

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        return [sys.executable, "-m", "nexus.tools.zap_runner", "--key-file", str(ctx.settings.data_dir / "zap.key"),
                "--url", p.url, "--mode", action.id, "--max-minutes", str(p.max_minutes), "--max-depth", str(p.max_depth),
                "--out", str(ctx.path("zap.json"))]

    def parse_progress(self, line: str) -> int | None:
        if line.startswith("PROGRESS "):
            try:
                return min(int(line.split()[1]), 99)
            except (ValueError, IndexError):
                return None
        return None

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        import json

        f = ctx.path("zap.json")
        if not f.is_file():
            raise RuntimeError("El cliente de ZAP no generó resultados (revisa la salida).")
        return json.loads(f.read_text(encoding="utf-8"))
