"""Shannon (Keygraph): pentester autónomo con IA, ejecutado SIN MODIFICAR según su documentación oficial:
`npx @keygraph/shannon@latest start -u <url> -r <repo> -c <config.yaml> -w <workspace> -o <salida> -f`.

Requisitos originales: Node.js 22+ (npx), Docker en marcha y credenciales de un proveedor de IA configuradas con
`npx @keygraph/shannon setup` (~/.shannon/config.toml) o variables de entorno. NEXUS no guarda esa clave.

Modos (ambos son acciones ACTIVAS con alcance obligatorio y nunca contra objetivos marcados como producción, como pide
la propia documentación de Shannon):
- analysis (por defecto): configuración con `exploit: "false"` — Shannon omite la fase de explotación.
- exploit: la ejecución completa de Shannon (explota para confirmar). Doble confirmación: casilla de autorización y
  escribir «EXPLOTAR <host>».
Al cancelar, NEXUS ejecuta `shannon stop <workspace> --yes` para parar su contenedor.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.tools.base import ActionSpec, JobContext, ToolAdapter, ToolStatus, current_platform, docker_daemon_version

PKG = "@keygraph/shannon@latest"
PROVIDER_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", "XAI_API_KEY",
                "AWS_BEARER_TOKEN_BEDROCK", "SHANNON_AI_API_KEY")
BLOCKED_ROOTS = ("/", "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/run")
DEFAULT_RULES = ("- Entorno de pruebas autorizado; no es producción.\n"
                 "- Sin fuerza bruta de contraseñas; máximo 5 intentos de inicio de sesión por cuenta.\n"
                 "- Limitar a menos de 5 peticiones por segundo por endpoint; esperar 60 s ante un 429.\n"
                 "- No borrar datos ni cuentas existentes; usar marcadores en los informes, no datos reales.")


class ShannonParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., max_length=2000)
    repo: str = Field(..., max_length=1000, description="Ruta absoluta al código fuente de la aplicación")
    description: str = Field("", max_length=1000)
    rules_of_engagement: str = Field(DEFAULT_RULES, max_length=4000)
    confirm_authorization: bool = False
    confirm_text: str = Field("", max_length=300)

    @field_validator("url")
    @classmethod
    def _u(cls, v: str) -> str:
        v = v.strip()
        u = urlparse(v)
        if u.scheme not in ("http", "https") or not u.hostname or any(c in v for c in " \t\n\"'<>`$;|&"):
            raise ValueError("Indica una URL http(s) completa, p. ej. http://staging.local:3000/")
        return v

    @field_validator("repo")
    @classmethod
    def _r(cls, v: str) -> str:
        p = Path(v.strip())
        if not p.is_absolute():
            raise ValueError("La ruta del repositorio debe ser absoluta.")
        real = p.resolve()
        if str(real) in BLOCKED_ROOTS or not real.is_dir():
            raise ValueError("La ruta del repositorio no existe, no es una carpeta o es una carpeta del sistema.")
        return str(real)


PROFILES = {
    "analysis": ActionSpec(id="analysis", name="Análisis (sin explotación)", params_model=ShannonParams, active=True, target_field="url",
                           description="Reconocimiento y análisis del código y la aplicación; omite la fase de explotación (exploit: false).",
                           timeout_s=4 * 3600, memory_limit=False),
    "exploit": ActionSpec(id="exploit", name="Pentest completo (con explotación)", params_model=ShannonParams, active=True, target_field="url",
                          description="Shannon ejecuta exploits reales para confirmar vulnerabilidades. Sólo entornos de pruebas desechables.",
                          timeout_s=6 * 3600, memory_limit=False),
}


def workspace_name(job_id: str) -> str:
    return f"nexus-{job_id[:12]}"


def shannon_credentials_present(home: Path | None = None) -> bool:
    home = home or Path.home()
    return (home / ".shannon" / "config.toml").is_file() or any(os.environ.get(k) for k in PROVIDER_ENV)


class Adapter(ToolAdapter):
    actions = PROFILES

    async def status(self, custom_path: str | None = None) -> ToolStatus:
        m = self.manifest
        if current_platform() not in m.platforms:
            return ToolStatus(id=m.id, installed=False, state="unsupported_platform",
                              message="En Windows Shannon sólo funciona dentro de WSL2.")
        npx = self.find_executable(custom_path)
        missing = []
        if npx is None:
            missing.append("Node.js 22+ (npx)")
        version, reason = await docker_daemon_version()
        if version is None:
            missing.append(reason.rstrip("."))
        if missing:
            return ToolStatus(id=m.id, installed=False, path=npx, state="needs_config",
                              message="Faltan requisitos: " + ", ".join(missing) + ".")
        if not shannon_credentials_present():
            return ToolStatus(id=m.id, installed=True, path=npx, state="needs_config",
                              message="Falta configurar el proveedor de IA de Shannon: ejecuta «npx @keygraph/shannon setup» "
                                      "en una terminal con el mismo usuario que NEXUS.")
        return ToolStatus(id=m.id, installed=True, path=npx, state="available",
                          message="Requisitos presentes. Shannon se descarga con npx en la primera ejecución.")

    def authorize(self, action: ActionSpec, params: BaseModel, decision: Any) -> str | None:
        p: Any = params
        if getattr(decision, "is_production", False):
            return "Shannon no debe ejecutarse contra producción (su documentación lo prohíbe): el objetivo está marcado como producción."
        if not p.confirm_authorization:
            return "Confirma que tienes autorización por escrito para probar esta aplicación."
        if action.id == "exploit":
            host = urlparse(p.url).hostname or ""
            if p.confirm_text.strip() != f"EXPLOTAR {host}":
                return f"Para el modo con explotación escribe exactamente «EXPLOTAR {host}»."
        return None

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        ctx.job_dir.mkdir(parents=True, exist_ok=True)
        lines = [f"description: {json.dumps(p.description or 'Aplicación de pruebas autorizada (lanzado desde NEXUS).', ensure_ascii=False)}"]
        if action.id == "analysis":
            lines.append('exploit: "false"')
        lines.append(f"rules_of_engagement: {json.dumps(p.rules_of_engagement, ensure_ascii=False)}")
        cfg = ctx.path("shannon-config.yaml")
        cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return [ctx.executable, "--yes", PKG, "start", "-u", p.url, "-r", p.repo, "-c", str(cfg),
                "-w", workspace_name(ctx.job_id), "-o", str(ctx.path("shannon-out")), "-f"]

    def cleanup_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str] | None:
        return [ctx.executable, "--yes", PKG, "stop", workspace_name(ctx.job_id), "--yes"]

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        out = ctx.path("shannon-out")
        if not out.is_dir():
            raise RuntimeError("Shannon no copió resultados a la carpeta del trabajo (revisa la salida).")
        return parse_shannon_output(out, action.id, workspace_name(ctx.job_id))


def parse_shannon_output(out: Path, mode: str, workspace: str) -> dict[str, Any]:
    files = sorted(str(f.relative_to(out)) for f in out.rglob("*") if f.is_file())
    findings: list[dict[str, Any]] = []
    for sarif in out.rglob("*.sarif"):
        try:
            d = json.loads(sarif.read_text(encoding="utf-8"))
        except ValueError:
            continue
        for run in d.get("runs") or []:
            for r in run.get("results") or []:
                loc = ((r.get("locations") or [{}])[0].get("physicalLocation") or {})
                findings.append({"rule": r.get("ruleId"), "level": r.get("level"), "title": (r.get("message") or {}).get("text", "")[:300],
                                 "detail": (r.get("message") or {}).get("markdown", "")[:4000],
                                 "file": (loc.get("artifactLocation") or {}).get("uri"), "line": (loc.get("region") or {}).get("startLine"),
                                 "request": r.get("webRequest"), "status": (r.get("properties") or {}).get("status")})
    report = next(iter(sorted(out.rglob("Security-Assessment-Report.md"))), None)
    return {"tool": "shannon", "mode": mode, "workspace": workspace, "files": files[:200], "findings": findings,
            "total": len(findings), "report_md": report.read_text(encoding="utf-8", errors="replace")[:200_000] if report else None,
            "note": "Informe generado por IA: Shannon exige revisión humana de cada hallazgo."}
