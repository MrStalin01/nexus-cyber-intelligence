"""Shannon: sólo detección de requisitos en la Fase 2 (la integración llega en la Fase 4).

Shannon no se instala como binario: se ejecuta con `npx @keygraph/shannon` y necesita Docker en marcha
(worker y Temporal). Por eso "disponible" significa que Node/npx y el demonio Docker están presentes.
"""

from __future__ import annotations

from nexus.tools.base import ToolAdapter, ToolStatus, current_platform, docker_daemon_version


class Adapter(ToolAdapter):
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
        return ToolStatus(id=m.id, installed=True, path=npx, state="available",
                          message="Requisitos presentes. Shannon se descarga con npx en la primera ejecución.")
