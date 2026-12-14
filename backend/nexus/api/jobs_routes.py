"""Creación y seguimiento de trabajos. Aquí se aplican las comprobaciones de seguridad antes de ejecutar:
herramienta disponible, acción permitida, parámetros válidos, alcance autorizado y privilegios."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.core.audit import audit
from nexus.core.auth import CurrentUser, client_ip, get_current_user, require_role
from nexus.core.scope import check_scope
from nexus.db.models import Job, Project, ToolConfig
from nexus.db.session import get_db
from nexus.jobs.manager import _tail
from nexus.tools.base import JobContext

router = APIRouter(prefix="/api/jobs", tags=["jobs"])


class JobIn(BaseModel):
    tool_id: str = Field(..., max_length=64)
    action_id: str = Field(..., max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    project_id: int | None = None


def job_out(j: Job, full: bool = False) -> dict:
    d = {"id": j.id, "tool_id": j.tool_id, "action_id": j.action_id, "params": j.params, "project_id": j.project_id,
         "status": j.status, "progress": j.progress, "created_by": j.created_by, "created_at": j.created_at,
         "started_at": j.started_at, "finished_at": j.finished_at, "exit_code": j.exit_code,
         "tool_version": j.tool_version, "privileged": j.privileged, "command": j.command}
    if full:
        d["result"] = j.result
        d["error"] = j.error
    else:
        d["has_error"] = bool(j.error)
    return d


@router.post("", status_code=201)
async def create_job(body: JobIn, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                     db: AsyncSession = Depends(get_db)) -> dict:
    app = request.app
    ip = client_ip(request)
    adapter = app.state.registry.get(body.tool_id)
    if adapter is None:
        raise HTTPException(404, "Herramienta desconocida.")
    action = adapter.actions.get(body.action_id)
    if action is None:
        raise HTTPException(404, "Acción no disponible para esta herramienta.")

    async def deny(reason: str, code: int = 403):
        await audit(db, "jobs.create", username=user.username, target=str(body.params.get(action.target_field or "", ""))[:500],
                    outcome="denied", ip=ip, details={"tool": body.tool_id, "action": body.action_id, "reason": reason})
        raise HTTPException(code, reason)

    try:
        params = action.params_model.model_validate(body.params)
    except ValidationError as exc:
        raise HTTPException(422, [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]) from None

    cfg = await db.get(ToolConfig, body.tool_id)
    if cfg is not None and not cfg.enabled:
        await deny("La herramienta está desactivada en el Tool Manager.", 409)
    status = await adapter.status(cfg.custom_path if cfg else None)
    if status.state != "available" or not status.path:
        await deny(f"{adapter.manifest.name} no está disponible: {status.message or status.state}.", 409)

    project = None
    if body.project_id is not None:
        project = await db.get(Project, body.project_id)
        if project is None:
            raise HTTPException(404, "Proyecto no encontrado.")

    if action.active:
        if project is None:
            await deny("Los análisis activos requieren un proyecto con objetivos autorizados.", 400)
        target = getattr(params, action.target_field or "target", None)
        decision = check_scope(str(target), project.targets)
        if not decision.allowed:
            await deny(f"Objetivo no autorizado: {decision.reason}")

    if action.requires_privileges and not status.privileged:
        await deny("Esta acción necesita privilegios de red (root o setcap cap_net_raw sobre el binario). "
                   "Consulte docs/TROUBLESHOOTING.md.", 409)

    job = Job(tool_id=body.tool_id, action_id=body.action_id, params=params.model_dump(), project_id=body.project_id,
              created_by=user.username, tool_version=status.version, privileged=status.privileged)
    db.add(job)
    await db.flush()
    ctx = JobContext(job_id=job.id, job_dir=app.state.settings.jobs_dir / job.id, executable=status.path,
                     settings=app.state.settings, privileged=status.privileged)
    try:
        job.command = adapter.build_command(action, params, ctx)
    except ValueError as exc:
        await db.rollback()
        raise HTTPException(422, str(exc)) from None
    await db.commit()
    await audit(db, "jobs.create", username=user.username, target=str(getattr(params, action.target_field or "", ""))[:500],
                ip=ip, details={"job_id": job.id, "tool": job.tool_id, "action": job.action_id,
                                "project_id": job.project_id, "command": job.command})
    app.state.jobs.submit(job.id)
    return job_out(job, full=True)


@router.get("")
async def list_jobs(_: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db),
                    status: str | None = None, tool_id: str | None = None, project_id: int | None = None,
                    limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> list[dict]:
    q = select(Job).order_by(Job.created_at.desc()).limit(limit).offset(offset)
    if status:
        q = q.where(Job.status == status)
    if tool_id:
        q = q.where(Job.tool_id == tool_id)
    if project_id is not None:
        q = q.where(Job.project_id == project_id)
    return [job_out(j) for j in (await db.execute(q)).scalars().all()]


@router.get("/{job_id}")
async def get_job(job_id: str, _: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> dict:
    j = await db.get(Job, job_id)
    if j is None:
        raise HTTPException(404, "Trabajo no encontrado.")
    return job_out(j, full=True)


@router.get("/{job_id}/log")
async def get_job_log(job_id: str, request: Request, _: CurrentUser = Depends(get_current_user),
                      db: AsyncSession = Depends(get_db)) -> dict:
    j = await db.get(Job, job_id)
    if j is None:
        raise HTTPException(404, "Trabajo no encontrado.")
    path = request.app.state.settings.jobs_dir / j.id / "output.log"
    return {"job_id": j.id, "log": _tail(path, 200_000)}


@router.post("/{job_id}/cancel")
async def cancel_job(job_id: str, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                     db: AsyncSession = Depends(get_db)) -> dict:
    j = await db.get(Job, job_id)
    if j is None:
        raise HTTPException(404, "Trabajo no encontrado.")
    ok = await request.app.state.jobs.cancel(job_id)
    await audit(db, "jobs.cancel", username=user.username, target=job_id, ip=client_ip(request),
                outcome="ok" if ok else "error")
    return {"cancelled": ok}
