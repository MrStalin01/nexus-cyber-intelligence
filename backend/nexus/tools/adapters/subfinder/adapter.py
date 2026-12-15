"""Adaptador de Subfinder (ProjectDiscovery): enumeración PASIVA de subdominios.

Subfinder sólo consulta fuentes públicas (CT, archivos, APIs); no envía tráfico al dominio, así que no exige alcance
autorizado. Comprobado con Subfinder v2.17.0: `-d`, `-silent`, `-oJ` (JSONL), `-o`, `-duc`, `-nc`, `-timeout`, `-max-time`.
Las claves de proveedores las gestiona el propio Subfinder en ~/.config/subfinder/provider-config.yaml.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.intel.domain import normalize_domain
from nexus.tools.base import ActionSpec, JobContext, ToolAdapter


class SubfinderParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(..., description="Dominio raíz, p. ej. ejemplo.com")
    max_minutes: int = Field(5, ge=1, le=30)

    @field_validator("domain")
    @classmethod
    def _dom(cls, v: str) -> str:
        return normalize_domain(v)


PROFILES = {
    "passive": ActionSpec(id="passive", name="Subdominios (pasivo)",
                          description="Consulta fuentes públicas; no contacta con el dominio.",
                          params_model=SubfinderParams, active=False, target_field="domain", timeout_s=1900),
}


class Adapter(ToolAdapter):
    actions = PROFILES

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        return [ctx.executable, "-d", p.domain, "-silent", "-oJ", "-o", str(ctx.path("subfinder.jsonl")),
                "-duc", "-nc", "-timeout", "30", "-max-time", str(p.max_minutes)]

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        if exit_code != 0:
            raise RuntimeError(f"Subfinder terminó con código {exit_code}.")
        f = ctx.path("subfinder.jsonl")
        return parse_subfinder_jsonl(f.read_text(encoding="utf-8", errors="replace") if f.is_file() else "", getattr(params, "domain"))


def parse_subfinder_jsonl(text: str, domain: str) -> dict[str, Any]:
    hosts: dict[str, set[str]] = {}
    for line in text.splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        h = str(d.get("host", "")).strip().lower().rstrip(".")
        if h and (h == domain or h.endswith("." + domain)):
            hosts.setdefault(h, set()).update([str(d["source"])] if d.get("source") else [])
    return {"tool": "subfinder", "domain": domain, "total": len(hosts),
            "subdomains": [{"host": h, "sources": sorted(s)} for h, s in sorted(hosts.items())]}
