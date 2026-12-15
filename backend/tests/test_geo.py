"""Geo Intelligence: capa propia a partir de datos ya guardados, y gestión de God's Eye View como servicio.
Las respuestas HTTP están simuladas con el formato documentado de cada API; no son datos reales."""

import json
from pathlib import Path

import httpx
import pytest

from nexus.tools.service import node_problem, node_satisfies

GEV_ENGINES = ">=24.14.0 <25 || >=26 <27"


def _handler(request: httpx.Request) -> httpx.Response:
    host, path = request.url.host, request.url.path
    if host == "ipinfo.io":
        ip = path.split("/")[1]
        loc = {"81.2.69.160": ("ES", "40.4165,-3.7026", "Madrid"), "8.8.4.4": ("US", "37.7510,-97.8220", None)}[ip]
        d = {"ip": ip, "country": loc[0], "loc": loc[1], "org": "AS64500 Ejemplo"}
        if loc[2]:
            d["city"] = loc[2]
        return httpx.Response(200, json=d)
    if host == "otx.alienvault.com":
        if "81.2.69.160" in path:
            return httpx.Response(200, json={"pulse_info": {"count": 2, "pulses": []}})
        return httpx.Response(200, json={"pulse_info": {"count": 0, "pulses": []}})
    if host == "threatfox-api.abuse.ch":
        body = json.loads(request.content)
        if body.get("search_term") == "45.9.148.99":
            return httpx.Response(200, json={"query_status": "ok", "data": [
                {"ioc": "45.9.148.99:443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "QakBot",
                 "confidence_level": 90, "first_seen": "2026-11-01 10:00:00 UTC", "tags": []}]})
        return httpx.Response(200, json={"query_status": "no_result", "data": "x"})
    return httpx.Response(404)


@pytest.fixture
def mock_intel(app):
    app.state.intel_transport = httpx.MockTransport(_handler)
    yield
    app.state.intel_transport = None


async def test_geo_layer_from_cache(app, admin_client, mock_intel):
    c = admin_client
    empty = (await c.get("/api/intel/geo")).json()
    assert empty["points"] == [] and empty["countries"] == {} and "No es la posición física" in empty["accuracy"]

    for pid, key in (("otx", "k-otx"), ("abusech", "k-abuse")):
        assert (await c.put(f"/api/settings/providers/{pid}", json={"api_key": key, "test": False})).status_code == 200
    for ip in ("81.2.69.160", "8.8.4.4"):
        r = await c.post("/api/intel/ip", json={"ip": ip, "sources": ["ipinfo"]})
        assert r.status_code == 200, r.text
    for ioc in ("81.2.69.160", "45.9.148.99"):
        r = await c.post("/api/intel/threat", json={"indicator": ioc, "sources": ["otx", "threatfox"]})
        assert r.status_code == 200, r.text

    g = (await c.get("/api/intel/geo")).json()
    pts = {p["ip"]: p for p in g["points"]}
    assert set(pts) == {"81.2.69.160", "8.8.4.4"}
    mad = pts["81.2.69.160"]
    assert mad["lat"] == 40.4165 and mad["country"] == "ES" and mad["source"] == "ipinfo" and mad["fetched_at"]
    assert mad["ioc"]["verdict"] == "suspicious" and mad["ioc"]["checked_at"]
    assert pts["8.8.4.4"]["ioc"] is None
    assert g["countries"]["ES"] == {"ips": 1, "iocs": 1, "malicious": 0, "suspicious": 1}
    assert g["countries"]["US"] == {"ips": 1, "iocs": 0, "malicious": 0, "suspicious": 0}
    # IOC sin geolocalización guardada: no se inventa ubicación, se lista aparte
    assert g["unlocated_iocs"][0]["ip"] == "45.9.148.99" and g["unlocated_iocs"][0]["verdict"] == "malicious"
    assert g["source"]["id"] == "ipinfo" and g["source"]["newest"]


def test_node_engines():
    assert node_satisfies("v24.24.0", GEV_ENGINES)
    assert node_satisfies("26.1.0", GEV_ENGINES)
    assert not node_satisfies("v22.23.5", GEV_ENGINES)
    assert not node_satisfies("v25.0.0", GEV_ENGINES)
    assert not node_satisfies("v24.13.9", GEV_ENGINES)
    assert node_problem(None) is None


def _fake_node(tmp_path: Path, version: str) -> Path:
    d = tmp_path / f"node-{version}"
    d.mkdir()
    (d / "node").write_text(f"#!/bin/sh\necho {version}\n")
    (d / "node").chmod(0o755)
    (d / "npm").write_text("#!/bin/sh\nexit 0\n")
    (d / "npm").chmod(0o755)
    return d


async def test_gods_eye_view_node_and_keys(app, admin_client, tmp_path, monkeypatch):
    c = admin_client
    reg = app.state.registry
    adapter = reg.get("gods-eye-view")
    m = adapter.manifest
    assert m.integration.status == "implemented" and m.service.secret_env == {"AISSTREAM_API_KEY": "aisstream", "CESIUM_ION_TOKEN": "cesium_ion"}
    assert m.service.env["HOST"] == "127.0.0.1"

    # Node antiguo: el plan de instalación lo rechaza explicando la versión exigida
    monkeypatch.setenv("PATH", f"{_fake_node(tmp_path, 'v22.1.0')}:/usr/bin:/bin")
    r = await c.get("/api/tools/gods-eye-view/plan", params={"op": "install"})
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["supported"] is False and "v22.1.0" in plan["reason"] and ">=24.14.0" in plan["reason"]

    # Node compatible: el plan es el del README (git clone + npm ci)
    monkeypatch.setenv("PATH", f"{_fake_node(tmp_path, 'v24.24.0')}:/usr/bin:/bin")
    plan = (await c.get("/api/tools/gods-eye-view/plan", params={"op": "install"})).json()
    assert plan["supported"] is True and [s["description"] for s in plan["steps"]][-1] == "Instalar dependencias (npm ci)"

    # Arranque: claves de Ajustes -> variables de entorno (sin escribirlas en el log)
    src = adapter.managed_dir / "src"
    src.mkdir(parents=True)
    (src / "package.json").write_text("{}")
    assert (await c.put("/api/settings/providers/aisstream", json={"api_key": "clave-ais-secreta", "test": False})).status_code == 200
    captured = {}

    async def fake_exec(*argv, **kw):
        captured["argv"], captured["env"], captured["cwd"] = argv, kw["env"], kw["cwd"]

        class P:
            pid, returncode = 4242, 0
        return P()

    monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
    r = await c.post("/api/tools/gods-eye-view/service/start")
    assert r.status_code == 200, r.text
    assert r.json()["keys_from_settings"] == ["AISSTREAM_API_KEY"]
    assert captured["argv"][1:] == ("run", "dev") and captured["cwd"] == str(src)
    env = captured["env"]
    assert env["AISSTREAM_API_KEY"] == "clave-ais-secreta" and env["HOST"] == "127.0.0.1" and env["PORT"] == "4173"
    assert "CESIUM_ION_TOKEN" not in env and not any(k.startswith("NEXUS_") for k in env)
    assert "clave-ais-secreta" not in app.state.services.logs("gods-eye-view")
