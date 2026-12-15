"""Adaptador de theHarvester: correos, hosts, IP y URL de un dominio desde fuentes PÚBLICAS (pasivo).

Nunca se usan las opciones activas (-c fuerza bruta DNS, -t takeover, --screenshot, -r resolución, -s Shodan).
`-f NOMBRE` escribe NOMBRE.json (comprobado en el código actual y en 4.x). El formato de claves cambió entre versiones
(urls/interesting_urls, people/linkedin_people): se aceptan ambos.
"""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.intel.domain import normalize_domain
from nexus.tools.base import ActionSpec, JobContext, ToolAdapter

DEFAULT_SOURCES = ["crtsh", "hackertarget", "rapiddns", "otx", "urlscan", "certspotter"]
_SRC = re.compile(r"^[a-z0-9]{2,32}$")


class HarvesterParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str
    sources: list[str] = Field(default_factory=lambda: sorted(DEFAULT_SOURCES), min_length=1, max_length=20)
    limit: int = Field(300, ge=50, le=2000)

    @field_validator("domain")
    @classmethod
    def _d(cls, v: str) -> str:
        return normalize_domain(v)

    @field_validator("sources")
    @classmethod
    def _s(cls, v: list[str]) -> list[str]:
        out = []
        for s in v:
            s = s.strip().lower()
            if not _SRC.match(s):
                raise ValueError(f"Fuente no válida: {s!r}")
            out.append(s)
        return sorted(set(out))


PROFILES = {
    "passive": ActionSpec(id="passive", name="Recopilación pasiva", description="Fuentes públicas; no contacta con el dominio.",
                          params_model=HarvesterParams, active=False, target_field="domain", timeout_s=1800),
}


class Adapter(ToolAdapter):
    actions = PROFILES

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        return [ctx.executable, "-d", p.domain, "-b", ",".join(p.sources), "-l", str(p.limit), "-f", str(ctx.path("harvester"))]

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        f = ctx.path("harvester.json")
        if not f.is_file():
            raise RuntimeError("theHarvester no generó harvester.json (revisa el log: fuente desconocida o sin resultados).")
        return parse_harvester_json(f.read_text(encoding="utf-8", errors="replace"), getattr(params, "domain"))


def parse_harvester_json(text: str, domain: str) -> dict[str, Any]:
    d = json.loads(text)
    hosts = []
    for h in d.get("hosts") or []:
        name, _, ip = str(h).partition(":")
        hosts.append({"host": name.lower(), "ip": ip or None})
    people = d.get("people") or d.get("linkedin_people") or []
    return {"tool": "theharvester", "domain": domain,
            "emails": sorted({str(e).lower() for e in d.get("emails") or []}),
            "hosts": [{"host": h, "ip": ip} for h, ip in sorted({(h["host"], h["ip"]) for h in hosts}, key=lambda x: (x[0], x[1] or ""))],
            "ips": sorted(set(map(str, d.get("ips") or []))),
            "urls": sorted(set(map(str, (d.get("urls") or d.get("interesting_urls") or []))))[:2000],
            "asns": sorted(set(map(str, d.get("asns") or []))),
            "people": [p if isinstance(p, str) else json.dumps(p, ensure_ascii=False) for p in people][:500],
            "cmd": d.get("cmd")}
