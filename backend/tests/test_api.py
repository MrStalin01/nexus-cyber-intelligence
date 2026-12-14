import asyncio
import shutil

import pytest
from sqlalchemy import select

from nexus.db.models import ApiSecret, AuditLog
from nexus.db.session import sessionmaker

from .conftest import ADMIN


async def test_health_and_headers(client):
    r = await client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


async def test_setup_flow_and_auth_required(client):
    assert (await client.get("/api/auth/status")).json()["setup_required"] is True
    assert (await client.get("/api/tools")).status_code == 401
    r = await client.post("/api/auth/setup", json={"username": "admin", "password": "debil"})
    assert r.status_code == 422
    r = await client.post("/api/auth/setup", json=ADMIN)
    assert r.status_code == 201
    assert "httponly" in r.headers.get("set-cookie", "").lower()
    # No se puede repetir la configuración inicial
    assert (await client.post("/api/auth/setup", json=ADMIN)).status_code == 409


async def test_csrf_required_for_writes(admin_client):
    token = admin_client.headers.pop("X-CSRF-Token")
    r = await admin_client.post("/api/projects", json={"name": "Lab"})
    assert r.status_code == 403
    admin_client.headers["X-CSRF-Token"] = "falso"
    assert (await admin_client.post("/api/projects", json={"name": "Lab"})).status_code == 403
    admin_client.headers["X-CSRF-Token"] = token
    assert (await admin_client.post("/api/projects", json={"name": "Lab"})).status_code == 201


async def test_login_lockout(admin_client, settings):
    await admin_client.post("/api/auth/logout")
    admin_client.cookies.clear()
    for _ in range(settings.max_failed_logins):
        r = await admin_client.post("/api/auth/login", json={"username": "admin", "password": "mal"})
        assert r.status_code == 401
    r = await admin_client.post("/api/auth/login", json=ADMIN)
    assert r.status_code == 423


async def test_tools_list_reports_real_state(admin_client):
    tools = {t["id"]: t for t in (await admin_client.get("/api/tools")).json()}
    assert tools["cti360"]["integration"]["status"] == "unavailable"
    nmap = tools["nmap"]
    expected = "available" if shutil.which("nmap") else "not_installed"
    assert nmap["status"]["state"] == expected
    assert {a["id"] for a in nmap["actions"]} == {"discovery", "ports", "services", "os"}


async def test_tool_custom_path_validation(admin_client):
    r = await admin_client.put("/api/tools/nmap/config", json={"custom_path": "/bin/sh"})
    assert r.status_code == 422
    r = await admin_client.put("/api/tools/nmap/config", json={"custom_path": "relativo/nmap"})
    assert r.status_code == 422


async def test_scope_targets_and_job_denials(admin_client):
    p = (await admin_client.post("/api/projects", json={"name": "Red de casa"})).json()
    r = await admin_client.post(f"/api/projects/{p['id']}/targets",
                                json={"value": "10.0.0.0/8", "attestation": "Mi red doméstica, soy el titular."})
    assert r.status_code == 422  # rango demasiado grande
    r = await admin_client.post(f"/api/projects/{p['id']}/targets",
                                json={"value": "192.168.50.0/24", "attestation": "Mi red doméstica, soy el titular."})
    assert r.status_code == 201
    if not shutil.which("nmap"):
        pytest.skip("nmap no instalado")
    # Sin proyecto
    r = await admin_client.post("/api/jobs", json={"tool_id": "nmap", "action_id": "discovery",
                                                   "params": {"target": "192.168.50.0/24"}})
    assert r.status_code == 400
    # Fuera de alcance
    r = await admin_client.post("/api/jobs", json={"tool_id": "nmap", "action_id": "discovery", "project_id": p["id"],
                                                   "params": {"target": "192.168.51.1"}})
    assert r.status_code == 403
    # Intento de inyección de argumentos
    r = await admin_client.post("/api/jobs", json={"tool_id": "nmap", "action_id": "discovery", "project_id": p["id"],
                                                   "params": {"target": "192.168.50.1", "extra": "--script=x"}})
    assert r.status_code == 422
    async with sessionmaker()() as db:
        denied = (await db.execute(select(AuditLog).where(AuditLog.outcome == "denied"))).scalars().all()
    assert len(denied) >= 2


@pytest.mark.skipif(not shutil.which("nmap"), reason="nmap no instalado")
async def test_real_nmap_job_against_localhost(admin_client):
    p = (await admin_client.post("/api/projects", json={"name": "Localhost"})).json()
    await admin_client.post(f"/api/projects/{p['id']}/targets",
                            json={"value": "127.0.0.1", "attestation": "Equipo propio de pruebas (loopback)."})
    r = await admin_client.post("/api/jobs", json={"tool_id": "nmap", "action_id": "ports", "project_id": p["id"],
                                                   "params": {"target": "127.0.0.1", "ports": "custom",
                                                              "custom_ports": "1-1024", "timing": 4}})
    assert r.status_code == 201, r.text
    job = r.json()
    assert job["command"][-2:] == ["--", "127.0.0.1"]
    for _ in range(120):
        job = (await admin_client.get(f"/api/jobs/{job['id']}")).json()
        if job["status"] in ("done", "error", "cancelled", "interrupted"):
            break
        await asyncio.sleep(0.5)
    assert job["status"] == "done", job.get("error")
    assert job["result"]["scanner"] == "nmap"
    assert job["result"]["hosts"][0]["ip"] == "127.0.0.1"
    log = (await admin_client.get(f"/api/jobs/{job['id']}/log")).json()["log"]
    assert "Nmap" in log


async def test_secrets_are_encrypted_and_masked(admin_client):
    r = await admin_client.put("/api/settings/providers/hunter", json={"api_key": "clave-super-secreta-9876"})
    assert r.status_code == 200
    body = r.json()
    assert body["configured"] and body["hint"] == "9876"
    assert body["last_test_ok"] is None  # sin prueba automática: no se da por válida
    assert "clave-super-secreta" not in r.text
    async with sessionmaker()() as db:
        s = (await db.execute(select(ApiSecret).where(ApiSecret.provider == "hunter"))).scalar_one()
    assert "clave-super-secreta" not in s.ciphertext
    listing = (await admin_client.get("/api/settings/providers")).text
    assert "clave-super-secreta" not in listing


async def test_viewer_cannot_create_jobs(admin_client):
    r = await admin_client.post("/api/users", json={"username": "lector", "password": "Visor-Seguro-2026!", "role": "viewer"})
    assert r.status_code == 201
    await admin_client.post("/api/auth/logout")
    admin_client.cookies.clear()
    r = await admin_client.post("/api/auth/login", json={"username": "lector", "password": "Visor-Seguro-2026!"})
    admin_client.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    r = await admin_client.post("/api/jobs", json={"tool_id": "nmap", "action_id": "discovery", "params": {"target": "127.0.0.1"}})
    assert r.status_code == 403


async def test_system_status(admin_client):
    r = await admin_client.get("/api/system/status")
    assert r.status_code == 200
    d = r.json()
    assert d["tools"]["total"] >= 19 and "docker" in d and "host" in d


async def test_root_without_frontend_explains(client, monkeypatch):
    from nexus import main as m

    r = await client.get("/")
    # En el repositorio de pruebas puede existir frontend/dist; si no, debe verse la página de aviso.
    if not (m.REPO_ROOT / "frontend" / "dist" / "index.html").is_file():
        assert r.status_code == 503 and "npm" in r.text
    assert (await client.get("/api/no-existe")).status_code == 404


async def test_activity_counts_only_real_jobs(admin_client):
    from nexus.db.models import Job

    r = await admin_client.get("/api/system/activity?days=7")
    assert r.status_code == 200
    data = r.json()
    assert len(data["days"]) == 7
    assert all(d["done"] == d["error"] == d["cancelled"] == d["running"] == 0 for d in data["days"])
    assert data["by_tool"] == []
    assert any(e["action"] == "auth.setup" or e["action"].startswith("auth.") for e in data["events"])
    async with sessionmaker()() as db:
        db.add_all([Job(tool_id="nmap", action_id="ports", params={}, created_by="admin", status="done"),
                    Job(tool_id="nmap", action_id="ports", params={}, created_by="admin", status="interrupted")])
        await db.commit()
    data = (await admin_client.get("/api/system/activity?days=7")).json()
    today = data["days"][-1]
    assert today["done"] == 1 and today["cancelled"] == 1
    assert data["by_tool"] == [{"tool_id": "nmap", "count": 2}]
    assert (await admin_client.get("/api/system/activity?days=0")).status_code == 422
