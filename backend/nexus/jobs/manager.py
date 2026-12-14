"""Cola de trabajos persistente y supervisor de procesos.

- Los trabajos se guardan en la tabla `jobs`; si el backend se reinicia, los que estaban en curso
  se marcan como `interrupted` (nunca se dan por terminados).
- Cada trabajo se ejecuta con `asyncio.create_subprocess_exec` (sin shell), en su propio grupo de procesos,
  con límite de memoria, tiempo máximo y tamaño máximo de salida.
- La salida se guarda en `data/jobs/<id>/output.log` y se emite en vivo por WebSocket.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
from collections import defaultdict
from typing import Any

from sqlalchemy import select, update

from nexus.config import Settings
from nexus.db.models import Job, ToolConfig, utcnow
from nexus.db.session import sessionmaker
from nexus.jobs.hub import EventHub
from nexus.tools.base import JobContext
from nexus.tools.registry import ToolRegistry

log = logging.getLogger("nexus.jobs")

TERMINAL = {"done", "error", "cancelled", "interrupted"}
INSTALL_OPS = {"install", "update", "uninstall"}


def _limits(memory_mb: int):  # pragma: no cover - se ejecuta en el proceso hijo
    def _apply() -> None:
        import resource

        limit = memory_mb * 1024 * 1024
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return _apply


class JobManager:
    def __init__(self, settings: Settings, registry: ToolRegistry, hub: EventHub):
        self.settings = settings
        self.registry = registry
        self.hub = hub
        self._queue: asyncio.Queue[str] = asyncio.Queue()
        self._workers: list[asyncio.Task] = []
        self._procs: dict[str, asyncio.subprocess.Process] = {}
        self._cancelled: set[str] = set()
        self._tool_sems: dict[str, asyncio.Semaphore] = defaultdict(lambda: asyncio.Semaphore(1))

    # -- ciclo de vida --------------------------------------------------------
    async def start(self) -> None:
        async with sessionmaker()() as db:
            await db.execute(
                update(Job).where(Job.status == "running").values(
                    status="interrupted", finished_at=utcnow(), error="El backend se reinició durante la ejecución.")
            )
            await db.commit()
            queued = (await db.execute(select(Job.id).where(Job.status == "queued").order_by(Job.created_at))).scalars().all()
        for tool in self.registry.all():
            self._tool_sems[tool.manifest.id] = asyncio.Semaphore(max(1, tool.manifest.max_concurrency))
        for job_id in queued:
            self._queue.put_nowait(job_id)
        self._workers = [asyncio.create_task(self._worker(i), name=f"job-worker-{i}") for i in range(self.settings.job_workers)]
        log.info("JobManager iniciado con %d workers (%d trabajos en cola)", len(self._workers), len(queued))

    async def stop(self) -> None:
        for job_id in list(self._procs):
            await self.cancel(job_id, reason="Backend detenido.")
        for w in self._workers:
            w.cancel()
        for w in self._workers:
            with contextlib.suppress(asyncio.CancelledError):
                await w
        self._workers.clear()

    def submit(self, job_id: str) -> None:
        self._queue.put_nowait(job_id)

    async def cancel(self, job_id: str, reason: str = "Cancelado por el usuario.") -> bool:
        self._cancelled.add(job_id)
        proc = self._procs.get(job_id)
        if proc is not None and proc.returncode is None:
            self._kill(proc, signal.SIGTERM)
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except TimeoutError:
                self._kill(proc, signal.SIGKILL)
            return True
        async with sessionmaker()() as db:
            job = await db.get(Job, job_id)
            if job and job.status == "queued":
                job.status, job.finished_at, job.error = "cancelled", utcnow(), reason
                await db.commit()
                self._emit_status(job)
                return True
        return False

    @staticmethod
    def _kill(proc: asyncio.subprocess.Process, sig: int) -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            if os.name == "posix":
                os.killpg(proc.pid, sig)
            else:  # pragma: no cover
                proc.kill()

    # -- ejecución ------------------------------------------------------------
    async def _worker(self, idx: int) -> None:
        while True:
            job_id = await self._queue.get()
            try:
                await self._run(job_id)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - un fallo no debe matar al worker
                log.exception("Error inesperado ejecutando el trabajo %s", job_id)
                await self._finish(job_id, "error", error="Error interno del supervisor (ver logs).")
            finally:
                self._queue.task_done()

    async def _run(self, job_id: str) -> None:
        async with sessionmaker()() as db:
            job = await db.get(Job, job_id)
            if job is None or job.status != "queued" or job_id in self._cancelled:
                return
            tool_id, action_id, params, command = job.tool_id, job.action_id, job.params, list(job.command)
            privileged = job.privileged

        adapter = self.registry.get(tool_id)
        if adapter is not None and action_id in INSTALL_OPS:
            async with self._tool_sems[tool_id]:
                await self._run_install(job_id, adapter, action_id, params)
            return
        action = adapter.actions.get(action_id) if adapter else None
        if adapter is None or action is None or not command:
            await self._finish(job_id, "error", error="Herramienta o acción ya no disponible.")
            return

        async with self._tool_sems[tool_id]:
            if job_id in self._cancelled:
                await self._finish(job_id, "cancelled", error="Cancelado por el usuario.")
                return
            job_dir = self.settings.jobs_dir / job_id
            job_dir.mkdir(parents=True, exist_ok=True)
            async with sessionmaker()() as db:
                job = await db.get(Job, job_id)
                job.status, job.started_at = "running", utcnow()
                await db.commit()
                self._emit_status(job)

            params_obj = action.params_model.model_validate(params)
            ctx = JobContext(job_id=job_id, job_dir=job_dir, executable=command[0], settings=self.settings,
                             privileged=privileged)
            exit_code, timed_out, truncated = await self._exec(job_id, command, job_dir, adapter, action.timeout_s,
                                                               memory_limit=action.memory_limit)
            if job_id in self._cancelled or timed_out:
                await self._cleanup(job_id, adapter, action, params_obj, ctx, job_dir)

            if job_id in self._cancelled:
                await self._finish(job_id, "cancelled", exit_code=exit_code, error="Cancelado por el usuario.")
                return
            if timed_out:
                await self._finish(job_id, "error", exit_code=exit_code, error=f"Tiempo máximo superado ({action.timeout_s}s).")
                return
            try:
                result = adapter.parse_result(action, params_obj, ctx, exit_code)
            except Exception as exc:  # noqa: BLE001
                tail = _tail(job_dir / "output.log")
                await self._finish(job_id, "error", exit_code=exit_code,
                                   error=f"{exc}\n--- salida ---\n{tail}" if tail else str(exc))
                return
            if truncated:
                result["warning"] = "La salida en vivo superó el límite y se truncó; el resultado procede del fichero de la herramienta."
            status = "done" if exit_code == 0 else "error"
            err = None if exit_code == 0 else f"La herramienta terminó con código {exit_code}.\n{_tail(job_dir / 'output.log')}"
            await self._finish(job_id, status, exit_code=exit_code, result=result, error=err)

    async def _cleanup(self, job_id: str, adapter, action, params_obj, ctx, job_dir) -> None:
        try:
            argv = adapter.cleanup_command(action, params_obj, ctx)
        except Exception:  # noqa: BLE001
            log.exception("cleanup_command falló para %s", job_id)
            return
        if not argv:
            return
        with open(job_dir / "output.log", "ab") as fh:
            fh.write(f"\n[NEXUS] Limpieza tras cancelar: {' '.join(argv)}\n".encode())
        await self._exec(f"cleanup:{job_id}", argv, job_dir, adapter, 120, memory_limit=action.memory_limit)

    async def _exec(self, job_id: str, argv: list[str], job_dir, adapter, timeout_s: int, *,
                    cwd: str | None = None, memory_limit: bool = True) -> tuple[int, bool, bool]:
        kwargs: dict[str, Any] = {}
        if os.name == "posix":
            kwargs["start_new_session"] = True
            if memory_limit:
                kwargs["preexec_fn"] = _limits(self.settings.job_memory_limit_mb)
        env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUS_")}  # no filtrar secretos al hijo
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            stdin=asyncio.subprocess.DEVNULL, cwd=cwd or str(job_dir), env=env, **kwargs,
        )
        self._procs[job_id] = proc
        written, truncated, timed_out = 0, False, False
        last_progress = -1

        async def _pump() -> None:
            nonlocal written, truncated, last_progress
            assert proc.stdout is not None
            with open(job_dir / "output.log", "ab") as fh:
                async for raw in proc.stdout:
                    if written < self.settings.job_max_output_bytes:
                        fh.write(raw)
                        written += len(raw)
                    else:
                        truncated = True
                    line = raw.decode("utf-8", errors="replace").rstrip()
                    self.hub.publish(f"job:{job_id}", {"type": "log", "line": line[:2000]})
                    pct = adapter.parse_progress(line)
                    if pct is not None and pct != last_progress:
                        last_progress = pct
                        await self._set_progress(job_id, pct)

        try:
            await asyncio.wait_for(asyncio.gather(_pump(), proc.wait()), timeout=timeout_s)
        except TimeoutError:
            timed_out = True
            self._kill(proc, signal.SIGKILL)
            await proc.wait()
        finally:
            self._procs.pop(job_id, None)
        return proc.returncode if proc.returncode is not None else -1, timed_out, truncated

    async def _run_install(self, job_id: str, adapter, op: str, params: dict[str, Any]) -> None:
        """Ejecuta un plan de instalación ya confirmado. El plan se recalcula y debe coincidir con el aprobado."""
        from nexus.db.models import ManagedInstall
        from nexus.tools import installer

        job_dir = self.settings.jobs_dir / job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        async with sessionmaker()() as db:
            job = await db.get(Job, job_id)
            job.status, job.started_at = "running", utcnow()
            created_by = job.created_by
            managed_row = await db.get(ManagedInstall, adapter.manifest.id)
            managed = ({"method": managed_row.method, "packages": managed_row.packages} if managed_row else None)
            await db.commit()
            self._emit_status(job)

        plan = installer.build_plan(adapter, op, managed, self.settings)
        if not plan.supported or plan.plan_id != params.get("plan_id"):
            await self._finish(job_id, "error", error="El plan cambió desde que se confirmó o ya no es aplicable. Revísalo de nuevo.")
            return
        log_path = job_dir / "output.log"
        total = len(plan.steps)
        for i, step in enumerate(plan.steps, 1):
            if job_id in self._cancelled:
                await self._finish(job_id, "cancelled", error="Cancelado por el usuario.")
                return
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(f"\n### Paso {i}/{total}: {step.description}\n")
            self.hub.publish(f"job:{job_id}", {"type": "log", "line": f"### Paso {i}/{total}: {step.description}"})
            try:
                if step.internal == "write_launcher":
                    path = installer.write_launcher(**step.internal_args, tools_root=self.settings.tools_dir)
                    msg = f"Lanzador creado: {path}"
                    with open(log_path, "a", encoding="utf-8") as fh:
                        fh.write(msg + "\n")
                    self.hub.publish(f"job:{job_id}", {"type": "log", "line": msg})
                    continue
                if step.internal == "remove_dir":
                    installer.remove_dir(step.internal_args["path"], self.settings.tools_dir)
                    continue
                argv = (installer.pip_install_argv(**step.internal_args) if step.internal == "pip_install_src" else step.argv)
                if not argv:
                    raise RuntimeError("Paso manual: no se puede ejecutar automáticamente.")
                code, timed_out, _ = await self._exec(job_id, argv, job_dir, adapter, 3600, cwd=step.cwd, memory_limit=False)
            except (OSError, ValueError, RuntimeError) as exc:
                await self._finish(job_id, "error", error=f"Paso {i} ({step.description}): {exc}")
                return
            if job_id in self._cancelled:
                await self._finish(job_id, "cancelled", exit_code=code, error="Cancelado por el usuario.")
                return
            if timed_out or code != 0:
                await self._finish(job_id, "error", exit_code=code,
                                   error=f"Falló el paso {i} ({step.description}) con código {code}.\n{_tail(log_path)}")
                return
            await self._set_progress(job_id, int(i * 100 / total) - (1 if i < total else 0))

        async with sessionmaker()() as db:
            row = await db.get(ManagedInstall, adapter.manifest.id)
            if op == "uninstall":
                if row is not None:
                    await db.delete(row)
            elif row is None:
                db.add(ManagedInstall(tool_id=adapter.manifest.id, method=plan.method or "?", packages=plan.packages,
                                      location=plan.location, installed_by=created_by))
            else:
                row.updated_at = utcnow()
            await db.commit()
        status = await adapter.status()
        await self._finish(job_id, "done", exit_code=0,
                           result={"op": op, "method": plan.method, "steps": len(plan.steps),
                                   "status_after": status.model_dump()})

    async def _set_progress(self, job_id: str, pct: int) -> None:
        async with sessionmaker()() as db:
            await db.execute(update(Job).where(Job.id == job_id).values(progress=pct))
            await db.commit()
        self.hub.publish(f"job:{job_id}", {"type": "progress", "progress": pct})
        self.hub.publish("jobs", {"type": "progress", "job_id": job_id, "progress": pct})

    async def _finish(self, job_id: str, status: str, *, exit_code: int | None = None,
                      result: dict[str, Any] | None = None, error: str | None = None) -> None:
        async with sessionmaker()() as db:
            job = await db.get(Job, job_id)
            if job is None:
                return
            job.status, job.finished_at, job.exit_code = status, utcnow(), exit_code
            if status == "done":
                job.progress = 100
            if result is not None:
                job.result = result
            if error:
                job.error = error[:8000]
            await db.commit()
            self._emit_status(job)
        self._cancelled.discard(job_id)
        log.info("Trabajo %s (%s/%s) → %s", job_id, job.tool_id, job.action_id, status)

    def _emit_status(self, job: Job) -> None:
        event = {"type": "status", "job_id": job.id, "status": job.status, "progress": job.progress,
                 "tool_id": job.tool_id, "action_id": job.action_id}
        self.hub.publish("jobs", event)
        self.hub.publish(f"job:{job.id}", event)


def _tail(path, max_bytes: int = 4000) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


async def custom_path_for(tool_id: str) -> str | None:
    async with sessionmaker()() as db:
        cfg = await db.get(ToolConfig, tool_id)
        return cfg.custom_path if cfg else None
