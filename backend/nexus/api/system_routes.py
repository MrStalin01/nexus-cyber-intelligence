"""Estado del sistema, Docker, auditoría y WebSockets."""

from __future__ import annotations

import asyncio
import json
import platform
import shutil
import time
from datetime import timedelta
from urllib.parse import urlsplit

import psutil
from fastapi import APIRouter, Depends, Query, Request, WebSocket, WebSocketDisconnect
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from nexus import __version__
from nexus.core.auth import CurrentUser, get_current_user, get_ws_user, require_role
from nexus.db.models import AuditLog, Job, Project, ToolConfig, utcnow
from nexus.db.session import get_db, sessionmaker
from nexus.tools.base import current_platform, docker_daemon_version, linux_distro, run_capture

router = APIRouter(prefix="/api", tags=["system"])
_STARTED = time.time()


@router.get("/health")
async def health() -> dict:
    return {"status": "ok", "version": __version__}


async def docker_status() -> dict:
    exe = shutil.which("docker")
    version, reason = await docker_daemon_version()
    if version is None:
        return {"installed": exe is not None, "running": False, "message": reason, "containers": []}
    ps = await run_capture([exe, "ps", "-a", "--format", "{{json .}}"], timeout=8) or ""
    containers = []
    for line in ps.splitlines():
        try:
            c = json.loads(line)
        except json.JSONDecodeError:
            continue
        containers.append({"name": c.get("Names"), "image": c.get("Image"), "state": c.get("State"),
                           "status": c.get("Status"), "ports": c.get("Ports")})
    return {"installed": True, "running": True, "version": version, "containers": containers}


@router.get("/system/status")
async def system_status(request: Request, _: CurrentUser = Depends(get_current_user),
                        db: AsyncSession = Depends(get_db)) -> dict:
    from nexus.api.tools_routes import tool_payload

    cfgs = {c.tool_id: c for c in (await db.execute(select(ToolConfig))).scalars().all()}
    adapters = request.app.state.registry.all()
    tools, docker = await asyncio.gather(
        asyncio.gather(*(tool_payload(a, cfgs.get(a.manifest.id), request) for a in adapters)), docker_status())
    counts: dict[str, int] = {}
    for t in tools:
        counts[t["status"]["state"]] = counts.get(t["status"]["state"], 0) + 1
    since = utcnow() - timedelta(days=7)
    job_counts = dict((await db.execute(select(Job.status, func.count()).group_by(Job.status))).all())
    jobs_7d = (await db.execute(select(func.count(Job.id)).where(Job.created_at >= since))).scalar_one()
    recent = (await db.execute(select(Job).order_by(Job.created_at.desc()).limit(10))).scalars().all()
    denied = (await db.execute(select(func.count(AuditLog.id)).where(AuditLog.outcome == "denied",
                                                                    AuditLog.ts >= since))).scalar_one()
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage(str(request.app.state.settings.data_dir))
    return {
        "version": __version__,
        "platform": current_platform(), "distro": linux_distro(), "python": platform.python_version(),
        "uptime_s": int(time.time() - _STARTED),
        "host": {"cpu_percent": psutil.cpu_percent(interval=None), "cpu_count": psutil.cpu_count(),
                 "mem_total": vm.total, "mem_used_percent": vm.percent,
                 "disk_total": disk.total, "disk_used_percent": disk.percent},
        "tools": {"total": len(tools), "by_state": counts,
                  "needs_config": [t["id"] for t in tools if t["status"]["state"] == "needs_config"],
                  "implemented": [t["id"] for t in tools if t["integration"]["status"] == "implemented"]},
        "docker": docker,
        "jobs": {"by_status": job_counts, "last_7d": jobs_7d,
                 "recent": [{"id": j.id, "tool_id": j.tool_id, "action_id": j.action_id, "status": j.status,
                             "target": (j.params or {}).get("target"), "created_at": j.created_at,
                             "created_by": j.created_by} for j in recent]},
        "projects": (await db.execute(select(func.count(Project.id)))).scalar_one(),
        "security": {"denied_actions_7d": denied},
    }


@router.get("/audit")
async def audit_log(_: CurrentUser = Depends(require_role("admin")), db: AsyncSession = Depends(get_db),
                    limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                    action: str | None = None, outcome: str | None = None) -> list[dict]:
    q = select(AuditLog).order_by(AuditLog.ts.desc()).limit(limit).offset(offset)
    if action:
        q = q.where(AuditLog.action.startswith(action))
    if outcome:
        q = q.where(AuditLog.outcome == outcome)
    rows = (await db.execute(q)).scalars().all()
    return [{"id": r.id, "ts": r.ts, "username": r.username, "action": r.action, "target": r.target,
             "outcome": r.outcome, "ip": r.ip, "details": r.details} for r in rows]


# ------------------------------------------------------------------ WebSockets


def _origin_allowed(ws: WebSocket) -> bool:
    """Protección contra Cross-Site WebSocket Hijacking: el Origin debe ser el propio host o uno permitido."""
    origin = ws.headers.get("origin")
    if origin is None:
        return True  # clientes no navegador (la cookie sigue siendo obligatoria)
    allowed = set(ws.app.state.settings.cors_origins)
    host = ws.headers.get("host", "")
    return origin in allowed or urlsplit(origin).netloc == host


async def _stream(ws: WebSocket, channel: str) -> None:
    if not _origin_allowed(ws):
        await ws.close(code=4403)
        return
    async with sessionmaker()() as db:
        user = await get_ws_user(ws, db)
    if user is None:
        await ws.close(code=4401)
        return
    await ws.accept()
    hub = ws.app.state.hub
    q = hub.subscribe(channel)
    try:
        while True:
            get = asyncio.create_task(q.get())
            recv = asyncio.create_task(ws.receive_text())
            done, pending = await asyncio.wait({get, recv}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            if recv in done:
                recv.result()  # lanza WebSocketDisconnect si el cliente cerró
                continue
            await ws.send_json(get.result())
    except WebSocketDisconnect:
        pass
    finally:
        hub.unsubscribe(channel, q)


@router.websocket("/ws/jobs")
async def ws_jobs(ws: WebSocket) -> None:
    await _stream(ws, "jobs")


@router.websocket("/ws/jobs/{job_id}")
async def ws_job(ws: WebSocket, job_id: str) -> None:
    await _stream(ws, f"job:{job_id}")


@router.get("/system/activity")
async def activity(user: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db),
                   days: int = Query(14, ge=1, le=90)) -> dict:
    """Series para los gráficos del dashboard. Sólo datos registrados por NEXUS (nada estimado)."""
    since = utcnow() - timedelta(days=days - 1)
    start_day = since.date()
    rows = (await db.execute(select(Job.created_at, Job.status, Job.tool_id).where(Job.created_at >= since.replace(
        hour=0, minute=0, second=0, microsecond=0)))).all()
    day_keys = [(start_day + timedelta(days=i)).isoformat() for i in range(days)]
    per_day = {d: {"done": 0, "error": 0, "cancelled": 0, "running": 0} for d in day_keys}
    by_tool: dict[str, int] = {}
    for created, status, tool in rows:
        d = created.date().isoformat()
        if d in per_day:
            bucket = {"interrupted": "cancelled", "queued": "running"}.get(status, status)
            per_day[d][bucket] = per_day[d].get(bucket, 0) + 1
        by_tool[tool] = by_tool.get(tool, 0) + 1
    events: list[dict] = []
    if user.has_role("admin"):
        audit_rows = (await db.execute(select(AuditLog).order_by(AuditLog.ts.desc()).limit(15))).scalars().all()
        events = [{"ts": a.ts, "username": a.username, "action": a.action, "target": a.target, "outcome": a.outcome}
                  for a in audit_rows]
    return {"days": [{"date": d, **per_day[d]} for d in day_keys],
            "by_tool": sorted(({"tool_id": k, "count": v} for k, v in by_tool.items()), key=lambda x: -x["count"]),
            "events": events}


@router.get("/system/logs")
async def app_logs(request: Request, _: CurrentUser = Depends(require_role("admin"))) -> dict:
    from nexus.jobs.manager import _tail

    return {"log": _tail(request.app.state.settings.logs_dir / "nexus.log", 100_000)}
