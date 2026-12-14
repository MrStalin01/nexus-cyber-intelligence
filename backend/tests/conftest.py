from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from nexus.config import Settings
from nexus.main import create_app

ADMIN = {"username": "admin", "password": "Sup3r-Secreta-2026"}


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(data_dir=tmp_path / "data", tools_dir=tmp_path / "tools", job_workers=2,
                    cors_origins=["http://testserver"])


@pytest.fixture
async def app(settings):
    application = create_app(settings)
    async with application.router.lifespan_context(application):
        yield application


@pytest.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as c:
        yield c


@pytest.fixture
async def admin_client(client):
    r = await client.post("/api/auth/setup", json=ADMIN)
    assert r.status_code == 201, r.text
    client.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return client
