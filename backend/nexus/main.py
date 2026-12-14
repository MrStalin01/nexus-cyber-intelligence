"""Aplicación FastAPI de NEXUS."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from nexus import __version__
from nexus.api import auth_routes, jobs_routes, projects_routes, settings_routes, system_routes, tools_routes
from nexus.config import REPO_ROOT, Settings, get_settings
from nexus.core.secrets_store import SecretCipher, load_or_create_master_key
from nexus.db.session import get_engine, init_engine, run_migrations
from nexus.jobs.hub import EventHub
from nexus.jobs.manager import JobManager
from nexus.logging_setup import setup_logging
from nexus.tools.registry import ToolRegistry

log = logging.getLogger("nexus")

CSP = ("default-src 'self'; img-src 'self' data: blob: https:; style-src 'self' 'unsafe-inline'; "
       "script-src 'self'; connect-src 'self' ws: wss: https:; worker-src 'self' blob:; "
       "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        setup_logging(settings)
        init_engine(settings)
        await run_migrations(settings)
        app.state.settings = settings
        app.state.cipher = SecretCipher(load_or_create_master_key(settings))
        registry = ToolRegistry(settings)
        registry.load()
        app.state.registry = registry
        app.state.hub = EventHub()
        app.state.jobs = JobManager(settings, registry, app.state.hub)
        await app.state.jobs.start()
        log.info("NEXUS %s listo en http://%s:%d", __version__, settings.host, settings.port)
        try:
            yield
        finally:
            await app.state.jobs.stop()
            await get_engine().dispose()

    app = FastAPI(title="NEXUS Cyber Intelligence API", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")

    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Content-Type", "X-CSRF-Token"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if not request.url.path.startswith("/api/docs"):
            response.headers.setdefault("Content-Security-Policy", CSP)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):  # pragma: no cover
        log.exception("Error no controlado en %s %s", request.method, request.url.path)
        return JSONResponse({"detail": "Error interno del servidor. Consulte data/logs/nexus.log."}, status_code=500)

    for r in (system_routes.router, auth_routes.router, auth_routes.users_router, tools_routes.router,
              projects_routes.router, jobs_routes.router, settings_routes.router):
        app.include_router(r)

    _mount_frontend(app, REPO_ROOT / "frontend" / "dist")
    return app


def _mount_frontend(app: FastAPI, dist: Path) -> None:
    """Sirve la SPA compilada (frontend/dist) si existe; en desarrollo se usa el servidor de Vite."""
    if not (dist / "index.html").is_file():
        return
    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str):
        if path.startswith("api/"):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        candidate = (dist / path).resolve()
        if path and candidate.is_file() and dist.resolve() in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(dist / "index.html")
