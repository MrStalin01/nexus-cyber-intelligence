"""Proyectos de investigación y sus objetivos autorizados (alcance)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.core.audit import audit
from nexus.core.auth import CurrentUser, client_ip, get_current_user, require_role
from nexus.core.scope import ScopeError, parse_target
from nexus.db.models import AuthorizedTarget, Project
from nexus.db.session import get_db

router = APIRouter(prefix="/api/projects", tags=["projects"])


class ProjectIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    description: str = Field("", max_length=5000)


class TargetIn(BaseModel):
    value: str = Field(..., min_length=1, max_length=512)
    include_subdomains: bool = False
    is_production: bool = False
    attestation: str = Field(..., min_length=15, max_length=2000,
                             description="Declaración de autorización: quién la concede y en qué términos.")


def target_out(t: AuthorizedTarget) -> dict:
    return {"id": t.id, "kind": t.kind, "value": t.value, "include_subdomains": t.include_subdomains,
            "is_production": t.is_production, "attestation": t.attestation, "authorized_by": t.authorized_by,
            "created_at": t.created_at}


def project_out(p: Project) -> dict:
    return {"id": p.id, "name": p.name, "description": p.description, "created_by": p.created_by,
            "created_at": p.created_at, "archived": p.archived, "targets": [target_out(t) for t in p.targets]}


async def _get(db: AsyncSession, project_id: int) -> Project:
    p = await db.get(Project, project_id)
    if p is None:
        raise HTTPException(404, "Proyecto no encontrado.")
    return p


@router.get("")
async def list_projects(_: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> list[dict]:
    rows = (await db.execute(select(Project).order_by(Project.created_at.desc()))).scalars().all()
    return [project_out(p) for p in rows]


@router.post("", status_code=201)
async def create_project(body: ProjectIn, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                         db: AsyncSession = Depends(get_db)) -> dict:
    p = Project(name=body.name.strip(), description=body.description, created_by=user.username)
    db.add(p)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(409, "Ya existe un proyecto con ese nombre.") from None
    await db.refresh(p, ["targets"])
    await audit(db, "projects.create", username=user.username, target=p.name, ip=client_ip(request))
    return project_out(p)


@router.get("/{project_id}")
async def get_project(project_id: int, _: CurrentUser = Depends(get_current_user),
                      db: AsyncSession = Depends(get_db)) -> dict:
    return project_out(await _get(db, project_id))


@router.patch("/{project_id}")
async def update_project(project_id: int, body: ProjectIn, request: Request,
                         user: CurrentUser = Depends(require_role("analyst")), db: AsyncSession = Depends(get_db)) -> dict:
    p = await _get(db, project_id)
    p.name, p.description = body.name.strip(), body.description
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(409, "Ya existe un proyecto con ese nombre.") from None
    await audit(db, "projects.update", username=user.username, target=p.name, ip=client_ip(request))
    return project_out(p)


@router.delete("/{project_id}")
async def delete_project(project_id: int, request: Request, user: CurrentUser = Depends(require_role("admin")),
                         db: AsyncSession = Depends(get_db)) -> dict:
    p = await _get(db, project_id)
    name = p.name
    await db.delete(p)
    await db.commit()
    await audit(db, "projects.delete", username=user.username, target=name, ip=client_ip(request))
    return {"ok": True}


@router.post("/{project_id}/targets", status_code=201)
async def add_target(project_id: int, body: TargetIn, request: Request,
                     user: CurrentUser = Depends(require_role("analyst")), db: AsyncSession = Depends(get_db)) -> dict:
    p = await _get(db, project_id)
    try:
        parsed = parse_target(body.value)
    except ScopeError as exc:
        await audit(db, "scope.add_target", username=user.username, target=body.value, outcome="denied",
                    ip=client_ip(request), details={"reason": str(exc), "project": p.name})
        raise HTTPException(422, str(exc)) from None
    t = AuthorizedTarget(project_id=p.id, kind=parsed.kind, value=parsed.value,
                         include_subdomains=body.include_subdomains and parsed.kind in ("domain", "url"),
                         is_production=body.is_production, attestation=body.attestation.strip(),
                         authorized_by=user.username)
    db.add(t)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(409, "Ese objetivo ya está autorizado en el proyecto.") from None
    await audit(db, "scope.add_target", username=user.username, target=parsed.value, ip=client_ip(request),
                details={"project": p.name, "kind": parsed.kind, "attestation": body.attestation[:300],
                         "is_production": body.is_production})
    return target_out(t)


@router.delete("/{project_id}/targets/{target_id}")
async def remove_target(project_id: int, target_id: int, request: Request,
                        user: CurrentUser = Depends(require_role("analyst")), db: AsyncSession = Depends(get_db)) -> dict:
    t = await db.get(AuthorizedTarget, target_id)
    if t is None or t.project_id != project_id:
        raise HTTPException(404, "Objetivo no encontrado.")
    value = t.value
    await db.delete(t)
    await db.commit()
    await audit(db, "scope.remove_target", username=user.username, target=value, ip=client_ip(request),
                details={"project_id": project_id})
    return {"ok": True}
