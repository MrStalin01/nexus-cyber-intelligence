"""Adaptador base para herramientas que funcionan como servicio independiente
(God's Eye View, CTI 360, ZAP, SpiderFoot…). Instalada = existe su instalación gestionada o un
ejecutable; en marcha = su URL de salud responde."""

from __future__ import annotations

import httpx

from nexus.tools.base import ToolAdapter, ToolStatus, current_platform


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
        return ToolStatus(id=m.id, installed=True, path=location, version=version, state="stopped",
                          message="Instalado, servicio detenido.")
