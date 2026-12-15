"""Base común de los adaptadores de herramientas.

Cada herramienta se describe con un `manifest.yaml` (metadatos, plataformas, instalación, detección) y,
opcionalmente, un `adapter.py` con una subclase de `ToolAdapter` que declara las acciones permitidas.

Principios de seguridad:
- El frontend nunca envía comandos: sólo `tool_id`, `action_id` y parámetros tipados.
- Cada acción valida sus parámetros con un modelo Pydantic y construye una lista de argumentos (argv).
  No se usa nunca un shell ni se concatenan cadenas.
- Las acciones activas (que envían tráfico a un objetivo) exigen que el objetivo esté autorizado (Scope Guard).
"""

from __future__ import annotations

import asyncio
import os
import platform
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field

from nexus.config import Settings

Platform = Literal["linux", "windows", "macos"]


def current_platform() -> Platform:
    system = platform.system().lower()
    if system.startswith("win"):
        return "windows"
    if system == "darwin":
        return "macos"
    return "linux"


def linux_distro() -> str | None:
    """Devuelve 'kali', 'debian', 'ubuntu'… a partir de /etc/os-release."""
    try:
        data = Path("/etc/os-release").read_text(encoding="utf-8")
    except OSError:
        return None
    m = re.search(r'^ID="?([a-z0-9_.-]+)"?', data, re.M)
    return m.group(1) if m else None


# ---------------------------------------------------------------- manifiesto


class VersionSpec(BaseModel):
    args: list[str] = Field(default_factory=lambda: ["--version"])
    regex: str = r"(\d+\.\d+(?:\.\d+)?)"


class EntryPoint(BaseModel):
    """Cómo se lanza una herramienta instalada en un venv gestionado: un script del repo o un comando del venv."""

    script: str | None = None  # ruta relativa dentro de src/ (p. ej. "photon.py")
    console: str | None = None  # ejecutable dentro de venv/bin (p. ej. "theHarvester")


class InstallStep(BaseModel):
    method: Literal["apt", "go-release", "venv-git", "venv-pip", "git", "docker", "npm-git", "manual", "winget"]
    packages: list[str] = Field(default_factory=list)
    repo: str | None = None
    image: str | None = None
    notes: str | None = None
    requires_root: bool = False
    entrypoint: EntryPoint | None = None
    # venv-git/venv-pip: versión máxima de Python admitida por las dependencias fijadas de la herramienta (p. ej. "3.12").
    python_max: str | None = Field(None, pattern=r"^3\.\d{1,2}$")


class IntegrationSpec(BaseModel):
    mode: Literal["cli", "service", "launcher", "api", "library", "data"]
    status: Literal["implemented", "detection", "planned", "unavailable"] = "detection"
    notes: str | None = None


class ServiceSpec(BaseModel):
    health_url: str | None = None
    open_url: str | None = None
    default_port: int | None = None
    # Orden de arranque. Marcadores admitidos: {exe} ejecutable detectado, {src} checkout gestionado, {python} intérprete de NEXUS,
    # {zap_key} clave API local de ZAP. Nunca se añade nada procedente del usuario.
    start: list[str] = Field(default_factory=list)
    cwd: Literal["src", "data"] | None = None
    env: dict[str, str] = Field(default_factory=dict)
    needs_node: bool = False
    # Rango de versiones de Node exigido por la herramienta (copiado de su package.json "engines"), p. ej. ">=24.14.0 <25 || >=26 <27".
    node_engines: str | None = None
    # Variables de entorno que se rellenan con claves guardadas (cifradas) en Ajustes: {VARIABLE: id_proveedor}.
    secret_env: dict[str, str] = Field(default_factory=dict)


class ToolManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    description: str
    category: Literal["network", "osint", "websec", "cti", "geo", "dns", "forensics", "service"]
    license: str
    homepage: str
    docs: str | None = None
    platforms: list[Platform]
    integration: IntegrationSpec
    executables: list[str] = Field(default_factory=list)
    version: VersionSpec | None = None
    install: dict[str, list[InstallStep]] = Field(default_factory=dict)  # clave: kali|debian|ubuntu|windows|docker
    dependencies: list[str] = Field(default_factory=list)
    requirements: list[str] = Field(default_factory=list)
    api_keys: list[str] = Field(default_factory=list)
    requires_privileges: bool = False
    max_concurrency: int = 1
    service: ServiceSpec | None = None
    notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------- acciones


class NoParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


@dataclass
class JobContext:
    job_id: str
    job_dir: Path
    executable: str
    settings: Settings
    privileged: bool = False

    def path(self, name: str) -> Path:
        return self.job_dir / name


@dataclass
class ActionSpec:
    id: str
    name: str
    description: str
    params_model: type[BaseModel] = NoParams
    active: bool = True  # envía tráfico a un objetivo → exige alcance autorizado
    target_field: str | None = "target"
    timeout_s: int = 3600
    requires_privileges: bool = False
    extra: dict[str, Any] = field(default_factory=dict)
    # Límite de memoria virtual (RLIMIT_AS) del proceso. Node.js y la JVM reservan mucho espacio de direcciones y no
    # arrancan con él: esas acciones lo desactivan (siguen teniendo tiempo máximo y cancelación).
    memory_limit: bool = True


class ToolStatus(BaseModel):
    id: str
    installed: bool
    path: str | None = None
    version: str | None = None
    state: Literal["available", "not_installed", "needs_config", "unsupported_platform", "error", "running", "stopped"]
    message: str | None = None
    privileged: bool = False


# ---------------------------------------------------------------- adaptador base


class ToolAdapter:
    """Implementación por defecto basada sólo en el manifiesto (detección y versión)."""

    actions: ClassVar[dict[str, ActionSpec]] = {}

    def __init__(self, manifest: ToolManifest, settings: Settings):
        self.manifest = manifest
        self.settings = settings

    # -- detección ----------------------------------------------------------
    @property
    def managed_dir(self) -> Path:
        return self.settings.tools_dir / self.manifest.id

    def find_executable(self, custom_path: str | None = None) -> str | None:
        if custom_path:
            p = Path(custom_path)
            return str(p) if p.is_file() and os.access(p, os.X_OK) else None
        for exe in self.manifest.executables:
            managed = self.managed_dir / "bin" / exe
            if managed.is_file() and os.access(managed, os.X_OK):
                return str(managed)
            found = shutil.which(exe)
            if found:
                return found
        return None

    async def get_version(self, executable: str) -> str | None:
        spec = self.manifest.version
        if spec is None:
            return None
        out = await run_capture([executable, *spec.args], timeout=15)
        if out is None:
            return None
        m = re.search(spec.regex, out)
        return m.group(1) if m else None

    async def is_privileged(self, executable: str) -> bool:
        """Root, o binario con capacidades de red (setcap cap_net_raw)."""
        if os.name == "posix" and os.geteuid() == 0:
            return True
        getcap = shutil.which("getcap")
        if getcap and executable:
            out = await run_capture([getcap, os.path.realpath(executable)], timeout=5)
            return bool(out and "cap_net_raw" in out)
        return False

    async def status(self, custom_path: str | None = None) -> ToolStatus:
        m = self.manifest
        if current_platform() not in m.platforms:
            return ToolStatus(id=m.id, installed=False, state="unsupported_platform",
                              message=f"No compatible con {current_platform()}.")
        if m.integration.mode == "data":
            src = self.managed_dir / "src"
            if src.is_dir():
                return ToolStatus(id=m.id, installed=True, path=str(src), state="available")
            return ToolStatus(id=m.id, installed=False, state="not_installed", message="Datos no descargados.")
        exe = self.find_executable(custom_path)
        if exe is None:
            msg = "Ruta configurada no válida." if custom_path else "No instalado o no encontrado en el PATH."
            return ToolStatus(id=m.id, installed=False, state="not_installed", message=msg)
        version = await self.get_version(exe)
        privileged = await self.is_privileged(exe) if m.requires_privileges else False
        return ToolStatus(id=m.id, installed=True, path=exe, version=version, state="available", privileged=privileged)

    # -- ejecución ------------------------------------------------------------
    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        raise NotImplementedError(f"{self.manifest.id}: acción {action.id} no implementada")

    def parse_progress(self, line: str) -> int | None:
        return None

    def authorize(self, action: "ActionSpec", params: BaseModel, decision: Any) -> str | None:
        """Comprobación adicional tras el Scope Guard (p. ej. negar pruebas intrusivas contra objetivos de producción).
        Devuelve el motivo de denegación o None."""
        return None

    def cleanup_command(self, action: "ActionSpec", params: BaseModel, ctx: "JobContext") -> list[str] | None:
        """Orden que se ejecuta si el trabajo se cancela o agota el tiempo (p. ej. detener contenedores que la
        herramienta lanzó por su cuenta). None si no hace falta."""
        return None

    def implicit_targets(self, action: ActionSpec, params: BaseModel) -> list[tuple[str, str]]:
        """Hosts que la herramienta contacta por su cuenta además del objetivo pedido: (host, motivo).
        Cada uno debe estar también dentro del alcance autorizado."""
        return []

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        return {}

    def install_plan(self) -> dict[str, Any]:
        """Lo que se instalaría en esta plataforma (sólo informativo; la ejecución se confirma aparte)."""
        plat = current_platform()
        keys = [linux_distro() or "", "debian"] if plat == "linux" else [plat]
        for k in keys:
            if k and k in self.manifest.install:
                return {"platform": k, "steps": [s.model_dump() for s in self.manifest.install[k]]}
        if "docker" in self.manifest.install:
            return {"platform": "docker", "steps": [s.model_dump() for s in self.manifest.install["docker"]]}
        return {"platform": plat, "steps": []}


async def run_capture(argv: list[str], timeout: float = 15) -> str | None:
    """Ejecuta un comando corto (sin shell) y devuelve stdout+stderr, o None si falla."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, stdin=asyncio.subprocess.DEVNULL
        )
    except (OSError, ValueError):
        return None
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return None
    return out.decode("utf-8", errors="replace")


async def docker_daemon_version() -> tuple[str | None, str]:
    """Versión del demonio Docker si responde a este usuario; si no, (None, motivo)."""
    exe = shutil.which("docker")
    if exe is None:
        return None, "Docker no está instalado."
    out = await run_capture([exe, "version", "--format", "{{.Server.Version}}"], timeout=8)
    text = (out or "").strip()
    if re.fullmatch(r"\d+\.\d+[\w.+-]*", text):
        return text, ""
    if "permission denied" in text.lower():
        return None, "El usuario no tiene permiso para usar Docker (añádelo al grupo docker)."
    return None, "El demonio Docker no está en marcha o no responde."
