"""File Forensics: subida de un fichero para análisis estático. El fichero se escribe en una carpeta de cuarentena
(data/forensics/tmp, permisos 600, sin bit de ejecución), se analiza sin ejecutarlo y se borra al terminar.
Sólo se guarda el resultado del análisis."""

from __future__ import annotations

import contextlib
import os
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, UploadFile
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.core.audit import audit
from nexus.core.auth import CurrentUser, client_ip, get_current_user, require_role
from nexus.db.models import ForensicAnalysis, ToolConfig
from nexus.db.session import get_db
from nexus.intel import forensics

router = APIRouter(prefix="/api/forensics", tags=["forensics"])


def _safe_name(name: str | None) -> str:
    base = os.path.basename((name or "").replace("\\", "/")).strip()
    base = re.sub(r"[\x00-\x1f\x7f]", "", base)[:255]
    return base or "sin-nombre"


def _summary(a: ForensicAnalysis) -> dict:
    return {"id": a.id, "filename": a.filename, "size": a.size, "sha256": a.sha256, "md5": a.md5, "sha1": a.sha1,
            "file_type": a.file_type, "indicators": a.indicators, "created_by": a.created_by, "created_at": a.created_at,
            "levels": {lvl: sum(1 for i in a.result.get("indicators", []) if i["level"] == lvl) for lvl in ("bad", "warn", "info")}}


@router.post("/analyze", status_code=201)
async def analyze(file: UploadFile, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                  db: AsyncSession = Depends(get_db)) -> dict:
    settings = request.app.state.settings
    limit = settings.forensics_max_mb << 20
    qdir = settings.data_dir / "forensics" / "tmp"
    qdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = qdir / f"{uuid.uuid4().hex}.bin"  # nombre neutro: nunca la extensión original
    filename = _safe_name(file.filename)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        size = 0
        with os.fdopen(fd, "wb") as out:
            while chunk := await file.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"El fichero supera el máximo de {settings.forensics_max_mb} MB (NEXUS_FORENSICS_MAX_MB).")
                out.write(chunk)
        if size == 0:
            raise HTTPException(422, "El fichero está vacío.")
        reg = request.app.state.registry
        exif = reg.get("exiftool")
        cfg = await db.get(ToolConfig, "exiftool")
        exe = exif.find_executable(cfg.custom_path if cfg else None) if exif else None
        result = await forensics.analyze(path, filename, exe)
    finally:
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        await file.close()
    sig = result["type"]["signature"]
    row = ForensicAnalysis(filename=filename, size=result["size"], sha256=result["hashes"]["sha256"], md5=result["hashes"]["md5"],
                           sha1=result["hashes"]["sha1"], file_type=(sig or {}).get("description") or result["type"]["libmagic"],
                           indicators=len(result["indicators"]), result=result, created_by=user.username)
    db.add(row)
    await db.commit()
    await audit(db, "forensics.analyze", username=user.username, target=filename, ip=client_ip(request),
                details={"id": row.id, "sha256": row.sha256, "size": row.size})
    return {**_summary(row), "result": result}


@router.get("")
async def history(_: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db),
                  limit: int = Query(100, ge=1, le=1000), sha256: str | None = Query(None, pattern="^[0-9a-fA-F]{64}$")) -> list[dict]:
    q = select(ForensicAnalysis).order_by(ForensicAnalysis.created_at.desc()).limit(limit)
    if sha256:
        q = q.where(ForensicAnalysis.sha256 == sha256.lower())
    return [_summary(a) for a in (await db.execute(q)).scalars()]


@router.get("/{aid}")
async def get_analysis(aid: str, _: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> dict:
    a = await db.get(ForensicAnalysis, aid)
    if a is None:
        raise HTTPException(404, "Análisis no encontrado.")
    return {**_summary(a), "result": a.result}


@router.delete("/{aid}", status_code=204)
async def delete_analysis(aid: str, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                          db: AsyncSession = Depends(get_db)) -> None:
    a = await db.get(ForensicAnalysis, aid)
    if a is None:
        raise HTTPException(404, "Análisis no encontrado.")
    await db.delete(a)
    await db.commit()
    await audit(db, "forensics.delete", username=user.username, target=a.filename, ip=client_ip(request), details={"id": aid})
