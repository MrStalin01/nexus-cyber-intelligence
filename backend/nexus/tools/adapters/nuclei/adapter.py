"""Adaptador de Nuclei (ProjectDiscovery). Acción ACTIVA: exige alcance del proyecto.

Siempre se excluyen las plantillas intrusivas: etiquetas dos, intrusive, fuzz, brute-force y default-login, y los tipos
code, headless, javascript y file. Nunca se activan -dast, -code, -headless ni interactsh (-ni: sin OAST hacia terceros).
Salida -jsonl -o (una línea JSON por hallazgo, -or sin petición/respuesta). Progreso con -stats -sj (campo "percent").
Probado con Nuclei v3.11.1 compilado desde el código oficial. Sin límite RLIMIT_AS: el runtime de Go reserva
espacio de direcciones y Nuclei aborta con «out of memory» aunque use ~100 MB (comprobado).
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.tools.base import ActionSpec, JobContext, NoParams, ToolAdapter

EXCLUDE_TAGS = "dos,intrusive,fuzz,fuzzing,brute-force,bruteforce,default-login"
EXCLUDE_TYPES = "code,headless,javascript,file"
PROFILE_TAGS = {
    "safe": None,                                   # todas las plantillas no intrusivas
    "misconfig": "misconfig,exposure,headers,ssl,tech",
    "cves": "cve",
    "tech": "tech",
}
SEVERITIES = ("info", "low", "medium", "high", "critical")


class NucleiParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., max_length=2000)
    profile: str = Field("misconfig", pattern="^(safe|misconfig|cves|tech)$")
    severity: list[str] = Field(default_factory=lambda: list(SEVERITIES), min_length=1)
    rate_limit: int = Field(30, ge=1, le=150, description="Peticiones por segundo")
    concurrency: int = Field(10, ge=1, le=25)
    timeout: int = Field(8, ge=2, le=30)

    @field_validator("url")
    @classmethod
    def _u(cls, v: str) -> str:
        v = v.strip()
        u = urlparse(v)
        if u.scheme not in ("http", "https") or not u.hostname or any(c in v for c in " \t\n\"'<>`$;|&,"):
            raise ValueError("Indica una URL http(s) completa, p. ej. https://app.ejemplo.com/")
        return v

    @field_validator("severity")
    @classmethod
    def _s(cls, v: list[str]) -> list[str]:
        bad = set(v) - set(SEVERITIES)
        if bad:
            raise ValueError(f"Gravedad no válida: {', '.join(sorted(bad))}")
        return [s for s in SEVERITIES if s in v]


PROFILES = {
    "scan": ActionSpec(id="scan", name="Escanear con plantillas", description="Plantillas no intrusivas de Nuclei.",
                       params_model=NucleiParams, active=True, target_field="url", timeout_s=4 * 3600, memory_limit=False),
    "update_templates": ActionSpec(id="update_templates", name="Actualizar plantillas",
                                   description="Descarga o actualiza nuclei-templates (no contacta con ningún objetivo).",
                                   params_model=NoParams, active=False, target_field=None, timeout_s=900, memory_limit=False),
}


class Adapter(ToolAdapter):
    actions = PROFILES

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        if action.id == "update_templates":
            return [ctx.executable, "-ut", "-nc"]
        p: Any = params
        cmd = [ctx.executable, "-u", p.url, "-jsonl", "-o", str(ctx.path("nuclei.jsonl")), "-nc", "-or", "-duc", "-ni",
               "-etags", EXCLUDE_TAGS, "-ept", EXCLUDE_TYPES, "-severity", ",".join(p.severity),
               "-rl", str(p.rate_limit), "-c", str(p.concurrency), "-timeout", str(p.timeout), "-stats", "-sj", "-si", "5"]
        if PROFILE_TAGS[p.profile]:
            cmd += ["-tags", PROFILE_TAGS[p.profile]]
        return cmd

    def parse_progress(self, line: str) -> int | None:
        if line.startswith("{") and '"percent"' in line:
            try:
                return min(int(json.loads(line).get("percent", 0)), 99)
            except (ValueError, TypeError):
                return None
        return None

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        if action.id == "update_templates":
            return {"tool": "nuclei", "templates_updated": exit_code == 0}
        f = ctx.path("nuclei.jsonl")
        text = f.read_text(encoding="utf-8", errors="replace") if f.is_file() else ""
        r = parse_nuclei_jsonl(text)
        r["profile"] = getattr(params, "profile")
        r["excluded"] = {"tags": EXCLUDE_TAGS.split(","), "types": EXCLUDE_TYPES.split(",")}
        return r


def parse_nuclei_jsonl(text: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if "template-id" not in d:
            continue
        info = d.get("info") or {}
        cls = info.get("classification") or {}
        findings.append({
            "template": d.get("template-id"), "name": info.get("name"), "severity": (info.get("severity") or "unknown").lower(),
            "matcher": d.get("matcher-name"), "type": d.get("type"), "host": d.get("host"), "matched_at": d.get("matched-at") or d.get("url"),
            "extracted": d.get("extracted-results") or [], "tags": info.get("tags") or [], "description": (info.get("description") or "").strip()[:600],
            "reference": info.get("reference") or [], "cve": cls.get("cve-id") or [], "cwe": cls.get("cwe-id") or [],
            "cvss": cls.get("cvss-score"), "remediation": info.get("remediation"), "timestamp": d.get("timestamp"),
        })
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    findings.sort(key=lambda x: (order.get(x["severity"], 9), x["template"] or ""))
    by_sev = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    return {"tool": "nuclei", "findings": findings, "total": len(findings), "by_severity": by_sev}
