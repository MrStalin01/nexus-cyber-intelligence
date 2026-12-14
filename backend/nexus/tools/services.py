"""Gestor de servicios locales (God's Eye View, SpiderFoot, ZAP…).

Arranca el proceso declarado en el manifiesto (`service.start`), siempre ligado a 127.0.0.1, guarda su salida en
`data/services/<id>.log` y lo detiene matando su grupo de procesos. Los servicios arrancados por NEXUS se detienen
al apagar el backend.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import shutil
import sys
import signal
from pathlib import Path

from nexus.config import Settings
from nexus.jobs.manager import _tail
from nexus.tools.base import ToolAdapter
from nexus.tools.service import node_problem

log = logging.getLogger("nexus.services")


class ServiceError(RuntimeError):
    pass


class ServiceManager:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._procs: dict[str, asyncio.subprocess.Process] = {}
        self._logs_dir = settings.data_dir / "services"

    def log_path(self, tool_id: str) -> Path:
        return self._logs_dir / f"{tool_id}.log"

    def is_managed_running(self, tool_id: str) -> bool:
        p = self._procs.get(tool_id)
        return p is not None and p.returncode is None

    def pid(self, tool_id: str) -> int | None:
        return self._procs[tool_id].pid if self.is_managed_running(tool_id) else None

    def zap_key(self) -> str:
        path = self.settings.data_dir / "zap.key"
        if path.exists():
            return path.read_text().strip()
        key = secrets.token_hex(24)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(key)
        return key

    def build_argv(self, adapter: ToolAdapter, executable: str | None) -> tuple[list[str], str | None, dict[str, str]]:
        svc = adapter.manifest.service
        if not svc or not svc.start:
            raise ServiceError("Esta herramienta no declara cómo arrancarse como servicio.")
        src = adapter.managed_dir / "src"
        subs = {"{exe}": executable or "", "{src}": str(src), "{python}": sys.executable}
        argv: list[str] = []
        for part in svc.start:
            if "{zap_key}" in part:
                part = part.replace("{zap_key}", self.zap_key())
            for k, v in subs.items():
                part = part.replace(k, v)
            argv.append(part)
        if not argv[0]:
            raise ServiceError("No se encontró el ejecutable de la herramienta.")
        if getattr(svc, "needs_node", False) and (problem := node_problem(getattr(svc, "node_engines", None))):
            raise ServiceError(problem)
        if argv[0] in ("npm", "node"):
            found = shutil.which(argv[0])
            if not found:
                raise ServiceError(f"Falta {argv[0]} en el PATH.")
            argv[0] = found
        cwd = str(src) if svc.cwd == "src" else (str(self.settings.data_dir) if svc.cwd == "data" else None)
        if cwd and not Path(cwd).is_dir():
            raise ServiceError(f"No existe {cwd}: instala primero la herramienta.")
        return argv, cwd, dict(svc.env)

    async def start(self, adapter: ToolAdapter, executable: str | None, secrets_env: dict[str, str] | None = None) -> int:
        """secrets_env: claves de Ajustes ya descifradas para las variables de `service.secret_env`. No se escriben en el log."""
        tid = adapter.manifest.id
        if self.is_managed_running(tid):
            raise ServiceError("El servicio ya está en marcha.")
        argv, cwd, extra_env = self.build_argv(adapter, executable)
        self._logs_dir.mkdir(parents=True, exist_ok=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_")}
        env.update(extra_env)
        allowed = set(getattr(adapter.manifest.service, "secret_env", None) or {})
        env.update({k: v for k, v in (secrets_env or {}).items() if k in allowed and v})
        logf = open(self.log_path(tid), "ab")  # noqa: SIM115 - lo hereda el proceso hijo
        logf.write(f"\n===== Inicio: {' '.join(a if 'api.key' not in a else 'api.key=***' for a in argv)}\n".encode())
        logf.flush()
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, cwd=cwd, env=env, stdin=asyncio.subprocess.DEVNULL, stdout=logf, stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
            )
        finally:
            logf.close()
        self._procs[tid] = proc
        log.info("Servicio %s iniciado (pid %s)", tid, proc.pid)
        return proc.pid

    async def stop(self, tool_id: str) -> bool:
        proc = self._procs.get(tool_id)
        if proc is None or proc.returncode is not None:
            self._procs.pop(tool_id, None)
            return False
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), timeout=10)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
            await proc.wait()
        self._procs.pop(tool_id, None)
        log.info("Servicio %s detenido", tool_id)
        return True

    async def stop_all(self) -> None:
        for tid in list(self._procs):
            await self.stop(tid)

    def logs(self, tool_id: str, max_bytes: int = 100_000) -> str:
        return _tail(self.log_path(tool_id), max_bytes)
