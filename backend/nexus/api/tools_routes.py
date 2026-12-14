"""Rutas del Tool Manager: estado real de cada herramienta, configuración de rutas y plan de instalación."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.api.settings_routes import get_secret
from nexus.core.audit import audit
from nexus.core.auth import CurrentUser, client_ip, get_current_user, require_role
from nexus.db.models import Job, ManagedInstall, ToolConfig, utcnow
from nexus.db.session import get_db
from nexus.tools import installer
from nexus.tools.base import ToolAdapter, current_platform
from nexus.tools.services import ServiceError

router = APIRouter(prefix="/api/tools", tags=["tools"])


def _registry(request: Request):
    return request.app.state.registry


def _action_info(adapter: ToolAdapter) -> list[dict]:
    out = []
    for a in adapter.actions.values():
        out.append({"id": a.id, "name": a.name, "description": a.description, "active": a.active,
                    "requires_privileges": a.requires_privileges, "timeout_s": a.timeout_s,
                    "params_schema": a.params_model.model_json_schema()})
    return out


async def tool_payload(adapter: ToolAdapter, cfg: ToolConfig | None, request: Request | None = None,
                       managed: ManagedInstall | None = None) -> dict:
    st = await adapter.status(cfg.custom_path if cfg else None)
    services = request.app.state.services if request is not None else None
    runtime = None
    if adapter.manifest.service and adapter.manifest.service.start:
        runtime = {"managed_running": bool(services and services.is_managed_running(adapter.manifest.id)),
                   "pid": services.pid(adapter.manifest.id) if services else None,
                   "open_url": adapter.manifest.service.open_url}
    m = adapter.manifest
    missing_keys = [k for k in m.api_keys]
    return {
        **m.model_dump(exclude={"install"}),
        "status": st.model_dump(),
        "custom_path": cfg.custom_path if cfg else None,
        "enabled": cfg.enabled if cfg else True,
        "actions": _action_info(adapter),
        "install_plan": adapter.install_plan(),
        "optional_api_keys": missing_keys,
        "current_platform": current_platform(),
        "service_runtime": runtime,
        "managed_install": ({"method": managed.method, "packages": managed.packages, "location": managed.location,
                             "installed_by": managed.installed_by, "installed_at": managed.installed_at,
                             "updated_at": managed.updated_at} if managed else None),
    }


@router.get("")
async def list_tools(request: Request, _: CurrentUser = Depends(get_current_user),
                     db: AsyncSession = Depends(get_db)) -> list[dict]:
    cfgs = {c.tool_id: c for c in (await db.execute(select(ToolConfig))).scalars().all()}
    managed = {m.tool_id: m for m in (await db.execute(select(ManagedInstall))).scalars().all()}
    adapters = _registry(request).all()
    return list(await asyncio.gather(*(tool_payload(a, cfgs.get(a.manifest.id), request, managed.get(a.manifest.id))
                                       for a in adapters)))


@router.get("/{tool_id}")
async def get_tool(tool_id: str, request: Request, _: CurrentUser = Depends(get_current_user),
                   db: AsyncSession = Depends(get_db)) -> dict:
    adapter = _registry(request).get(tool_id)
    if adapter is None:
        raise HTTPException(404, "Herramienta desconocida.")
    return await tool_payload(adapter, await db.get(ToolConfig, tool_id), request, await db.get(ManagedInstall, tool_id))


class ToolConfigIn(BaseModel):
    custom_path: str | None = Field(None, max_length=1024)
    enabled: bool = True


@router.put("/{tool_id}/config")
async def set_tool_config(tool_id: str, body: ToolConfigIn, request: Request,
                          admin: CurrentUser = Depends(require_role("admin")),
                          db: AsyncSession = Depends(get_db)) -> dict:
    adapter = _registry(request).get(tool_id)
    if adapter is None:
        raise HTTPException(404, "Herramienta desconocida.")
    path = body.custom_path.strip() if body.custom_path else None
    if path:
        p = Path(path)
        if not p.is_absolute():
            raise HTTPException(422, "La ruta debe ser absoluta.")
        if not p.is_file() or not os.access(p, os.X_OK):
            raise HTTPException(422, "La ruta no existe o no es un ejecutable.")
        allowed = {e.lower() for e in adapter.manifest.executables}
        if allowed and p.name.lower() not in allowed and p.stem.lower() not in allowed:
            raise HTTPException(422, f"El ejecutable debe llamarse {', '.join(sorted(allowed))}.")
    cfg = await db.get(ToolConfig, tool_id) or ToolConfig(tool_id=tool_id)
    cfg.custom_path, cfg.enabled, cfg.updated_at = path, body.enabled, utcnow()
    db.add(cfg)
    await db.commit()
    await audit(db, "tools.config", username=admin.username, target=tool_id, ip=client_ip(request),
                details={"custom_path": path, "enabled": body.enabled})
    return await tool_payload(adapter, cfg, request, await db.get(ManagedInstall, tool_id))


# ------------------------------------------------------------ instalación gestionada


def _get_adapter(request: Request, tool_id: str) -> ToolAdapter:
    adapter = _registry(request).get(tool_id)
    if adapter is None:
        raise HTTPException(404, "Herramienta desconocida.")
    return adapter


async def _plan(request: Request, db: AsyncSession, adapter: ToolAdapter, op: str) -> installer.InstallPlan:
    if op not in installer.OPS:
        raise HTTPException(422, "Operación inválida (install, update o uninstall).")
    row = await db.get(ManagedInstall, adapter.manifest.id)
    managed = {"method": row.method, "packages": row.packages} if row else None
    plan = installer.build_plan(adapter, op, managed, request.app.state.settings)  # type: ignore[arg-type]
    if op == "install" and plan.supported:
        cfg = await db.get(ToolConfig, adapter.manifest.id)
        st = await adapter.status(cfg.custom_path if cfg else None)
        if st.installed:
            plan.supported, plan.reason = False, "La herramienta ya está instalada en este equipo."
    return plan


@router.get("/{tool_id}/plan")
async def get_plan(tool_id: str, op: str, request: Request, _: CurrentUser = Depends(require_role("admin")),
                   db: AsyncSession = Depends(get_db)) -> dict:
    """Devuelve lo que se ejecutaría, sin ejecutar nada."""
    return (await _plan(request, db, _get_adapter(request, tool_id), op)).to_dict()


class ManageIn(BaseModel):
    op: str
    plan_id: str = Field(..., min_length=8, max_length=64)
    confirm: bool


@router.post("/{tool_id}/manage", status_code=201)
async def manage_tool(tool_id: str, body: ManageIn, request: Request, admin: CurrentUser = Depends(require_role("admin")),
                      db: AsyncSession = Depends(get_db)) -> dict:
    adapter = _get_adapter(request, tool_id)
    if not body.confirm:
        raise HTTPException(400, "Se requiere confirmación explícita.")
    plan = await _plan(request, db, adapter, body.op)
    if not plan.supported:
        raise HTTPException(409, plan.reason or "Operación no disponible.")
    if plan.plan_id != body.plan_id:
        raise HTTPException(409, "El plan ha cambiado desde que lo revisaste. Vuelve a revisarlo.")
    running = (await db.execute(select(Job).where(Job.tool_id == tool_id, Job.action_id.in_(installer.OPS),
                                                  Job.status.in_(("queued", "running"))))).scalars().first()
    if running:
        raise HTTPException(409, "Ya hay una operación de instalación en curso para esta herramienta.")
    job = Job(tool_id=tool_id, action_id=body.op, params={"plan_id": plan.plan_id}, created_by=admin.username,
              command=[s.argv or [f"[{s.internal or 'manual'}] {s.description}"] for s in plan.steps])
    db.add(job)
    await db.commit()
    await audit(db, f"tools.{body.op}", username=admin.username, target=tool_id, ip=client_ip(request),
                details={"job_id": job.id, "method": plan.method, "steps": [s.description for s in plan.steps]})
    request.app.state.jobs.submit(job.id)
    return {"job_id": job.id, "plan": plan.to_dict()}


# ------------------------------------------------------------ servicios


@router.post("/{tool_id}/service/{verb}")
async def service_control(tool_id: str, verb: str, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                          db: AsyncSession = Depends(get_db)) -> dict:
    adapter = _get_adapter(request, tool_id)
    services = request.app.state.services
    if verb not in ("start", "stop"):
        raise HTTPException(404, "Acción desconocida.")
    try:
        if verb == "start":
            cfg = await db.get(ToolConfig, tool_id)
            st = await adapter.status(cfg.custom_path if cfg else None)
            if st.state == "running":
                raise HTTPException(409, "El servicio ya responde (quizá se inició fuera de NEXUS).")
            if not st.installed:
                raise HTTPException(409, "Instala primero la herramienta.")
            exe = adapter.find_executable(cfg.custom_path if cfg else None)
            secret_env: dict[str, str] = {}
            for var, provider in (adapter.manifest.service.secret_env if adapter.manifest.service else {}).items():
                if (value := await get_secret(request, db, provider)):
                    secret_env[var] = value
            pid = await services.start(adapter, exe, secret_env)
            result = {"started": True, "pid": pid, "keys_from_settings": sorted(secret_env)}
        else:
            stopped = await services.stop(tool_id)
            if not stopped:
                raise HTTPException(409, "Este servicio no lo inició NEXUS o ya estaba detenido.")
            result = {"stopped": True}
    except ServiceError as exc:
        await audit(db, f"services.{verb}", username=user.username, target=tool_id, outcome="error", ip=client_ip(request),
                    details={"error": str(exc)})
        raise HTTPException(409, str(exc)) from None
    await audit(db, f"services.{verb}", username=user.username, target=tool_id, ip=client_ip(request), details=result)
    return result


@router.get("/{tool_id}/service/logs")
async def service_logs(tool_id: str, request: Request, _: CurrentUser = Depends(get_current_user)) -> dict:
    _get_adapter(request, tool_id)
    return {"tool_id": tool_id, "log": request.app.state.services.logs(tool_id)}
