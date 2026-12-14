"""Adaptador base para herramientas que funcionan como servicio independiente
(God's Eye View, CTI 360, ZAP, SpiderFoot…). Instalada = existe su instalación gestionada o un
ejecutable; en marcha = su URL de salud responde."""

from __future__ import annotations

import re
import shutil
import subprocess

import httpx

from nexus.tools.base import ToolAdapter, ToolStatus, current_platform


def _ver(text: str) -> tuple[int, int, int]:
    nums = [int(x) for x in re.findall(r"\d+", text)[:3]]
    return tuple(nums + [0] * (3 - len(nums)))  # type: ignore[return-value]


def node_satisfies(version: str, engines: str) -> bool:
    """Comprueba una versión de Node contra un rango estilo npm sencillo: comparadores (>=, >, <=, <, =) separados por
    espacios y alternativas con ||. Es el formato que usan los "engines" de los manifiestos."""
    v = _ver(version)
    for alt in engines.split("||"):
        ok = True
        for comp in alt.split():
            m = re.fullmatch(r"(>=|<=|>|<|=)?v?([\d.]+)", comp)
            if not m:
                return False
            op, ref = m.group(1) or "=", _ver(m.group(2))
            ok = ok and {">=": v >= ref, "<=": v <= ref, ">": v > ref, "<": v < ref, "=": v == ref}[op]
        if ok:
            return True
    return False


def node_version() -> str | None:
    node = shutil.which("node")
    if not node:
        return None
    try:
        out = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return out or None


def node_problem(engines: str | None) -> str | None:
    """None si Node cumple; si no, un mensaje explicando qué falta."""
    if not engines:
        return None
    ver = node_version()
    if ver is None:
        return f"Falta Node.js en el PATH (se necesita {engines})."
    if not node_satisfies(ver, engines):
        return f"Node {ver} no es compatible: la herramienta exige {engines}."
    return None


class ServiceAdapter(ToolAdapter):
    marker: str = "package.json"  # fichero que indica que el checkout gestionado existe

    def installed_location(self, custom_path: str | None) -> str | None:
        if custom_path:
            return custom_path
        checkout = self.managed_dir / "src"
        if (checkout / self.marker).is_file():
            return str(checkout)
        return self.find_executable(None)

    async def is_running(self) -> bool:
        svc = self.manifest.service
        if not svc or not svc.health_url:
            return False
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                r = await client.get(svc.health_url)
            return r.status_code < 500
        except httpx.HTTPError:
            return False

    async def status(self, custom_path: str | None = None) -> ToolStatus:
        m = self.manifest
        if current_platform() not in m.platforms:
            return ToolStatus(id=m.id, installed=False, state="unsupported_platform",
                              message=f"No compatible con {current_platform()}.")
        running = await self.is_running()
        location = self.installed_location(custom_path)
        if running:
            return ToolStatus(id=m.id, installed=True, path=location, state="running",
                              message=f"Respondiendo en {m.service.health_url}" if m.service else None)
        if location is None:
            return ToolStatus(id=m.id, installed=False, state="not_installed", message="No instalado.")
        version = await self.get_version(location) if m.version and m.executables else None
        problem = node_problem(m.service.node_engines) if m.service and m.service.needs_node else None
        return ToolStatus(id=m.id, installed=True, path=location, version=version, state="stopped",
                          message=f"Instalado, servicio detenido. {problem}" if problem else "Instalado, servicio detenido.")
