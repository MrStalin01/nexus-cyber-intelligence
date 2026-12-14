"""Rutas del Tool Manager: estado real de cada herramienta, configuración de rutas y plan de instalación."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.core.audit import audit
from nexus.core.auth import CurrentUser, client_ip, get_current_user, require_role
from nexus.db.models import ToolConfig, utcnow
from nexus.db.session import get_db
from nexus.tools.base import ToolAdapter, current_platform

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


async def tool_payload(adapter: ToolAdapter, cfg: ToolConfig | None) -> dict:
    st = await adapter.status(cfg.custom_path if cfg else None)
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
    }


@router.get("")
async def list_tools(request: Request, _: CurrentUser = Depends(get_current_user),
                     db: AsyncSession = Depends(get_db)) -> list[dict]:
    cfgs = {c.tool_id: c for c in (await db.execute(select(ToolConfig))).scalars().all()}
    adapters = _registry(request).all()
    return list(await asyncio.gather(*(tool_payload(a, cfgs.get(a.manifest.id)) for a in adapters)))


@router.get("/{tool_id}")
async def get_tool(tool_id: str, request: Request, _: CurrentUser = Depends(get_current_user),
                   db: AsyncSession = Depends(get_db)) -> dict:
    adapter = _registry(request).get(tool_id)
    if adapter is None:
        raise HTTPException(404, "Herramienta desconocida.")
    return await tool_payload(adapter, await db.get(ToolConfig, tool_id))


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
    return await tool_payload(adapter, cfg)
