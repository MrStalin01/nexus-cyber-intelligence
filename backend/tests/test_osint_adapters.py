"""Fase 4.3 — adaptadores OSINT: Sherlock, theHarvester, Photon y el servicio OSINT Framework."""

import asyncio
import json
import os
import shutil
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from nexus.tools.adapters.photon.adapter import PhotonParams, parse_photon_json
from nexus.tools.adapters.sherlock.adapter import SherlockParams, parse_sherlock_csv
from nexus.tools.adapters.theharvester.adapter import DEFAULT_SOURCES, HarvesterParams, parse_harvester_json

# Cabecera exacta que escribe Sherlock 0.16.x (sherlock_project/sherlock.py)
SHERLOCK_CSV = """username,name,url_main,url_user,exists,http_status,response_time_s
alice,GitHub,https://www.github.com/,https://www.github.com/alice,Claimed,200,0.4123
alice,Reddit,https://www.reddit.com/,https://www.reddit.com/user/alice,Available,404,0.3
alice,Example,https://example.com/,https://example.com/u/alice,Unknown,,
alice,GitLab,https://gitlab.com/,https://gitlab.com/alice,Claimed,200,1.0
"""


def _ctx(tmp_path, exe="/usr/bin/tool"):
    return SimpleNamespace(executable=exe, path=lambda name: tmp_path / name)


def test_sherlock_parse_and_command(app, tmp_path):
    r = parse_sherlock_csv(SHERLOCK_CSV, "alice")
    assert [f["site"] for f in r["found"]] == ["GitHub", "GitLab"]
    assert r["checked"] == 4 and r["by_status"] == {"Claimed": 2, "Available": 1, "Unknown": 1}
    assert r["found"][0]["url"] == "https://www.github.com/alice" and r["found"][0]["response_time_s"] == 0.41
    assert "no confirma" in r["note"]

    for bad in ("-h", "a b", "--output=/etc/x", "x;rm", ""):
        with pytest.raises(ValidationError):
            SherlockParams(username=bad)
    ad = app.state.registry.get("sherlock")
    act = ad.actions["username"]
    assert act.active is False
    cmd = ad.build_command(act, SherlockParams(username="alice"), _ctx(tmp_path))
    assert cmd[-2:] == ["--", "alice"] and "--csv" in cmd and "--print-all" in cmd


def test_harvester_parse_old_and_new_keys(app, tmp_path):
    new = {"emails": ["Admin@Example.com", "admin@example.com"], "hosts": ["www.example.com:93.184.216.34", "mail.example.com"],
           "ips": ["93.184.216.34"], "interesting_urls": ["https://example.com/login"], "asns": ["AS15133"],
           "linkedin_people": ["Ana"], "cmd": "-d example.com -b crtsh"}
    r = parse_harvester_json(json.dumps(new), "example.com")
    assert r["emails"] == ["admin@example.com"]
    assert r["hosts"] == [{"host": "mail.example.com", "ip": None}, {"host": "www.example.com", "ip": "93.184.216.34"}]
    assert r["urls"] == ["https://example.com/login"] and r["people"] == ["Ana"] and r["asns"] == ["AS15133"]
    old = {"emails": [], "hosts": [], "urls": ["https://example.com/a"], "people": [{"name": "B"}]}
    r = parse_harvester_json(json.dumps(old), "example.com")
    assert r["urls"] == ["https://example.com/a"] and r["people"] == ['{"name": "B"}']

    with pytest.raises(ValidationError):
        HarvesterParams(domain="example.com", sources=["crtsh;id"])
    p = HarvesterParams(domain="Example.COM")
    assert p.domain == "example.com" and p.sources == sorted(DEFAULT_SOURCES)
    ad = app.state.registry.get("theharvester")
    cmd = ad.build_command(ad.actions["passive"], p, _ctx(tmp_path))
    # Nunca opciones activas (fuerza bruta DNS, takeover, capturas, resolución, Shodan)
    for flag in ("-c", "-t", "--screenshot", "-r", "-s", "-n"):
        assert flag not in cmd
    assert ad.actions["passive"].active is False


def test_photon_parse_and_params(app, tmp_path):
    raw = {"internal": ["http://a.test/", "http://a.test/x?id=1", "http://a.test/"], "external": ["https://b.test/"],
           "files": ["/doc.pdf"], "fuzzable": ["http://a.test/x?id=1"], "intel": ["admin@a.test"], "keys": []}
    r = parse_photon_json(json.dumps(raw), "http://a.test/")
    assert r["internal"] == ["http://a.test/", "http://a.test/x?id=1"] and r["internal_total"] == 2
    assert r["intel"] == ["admin@a.test"] and r["keys_total"] == 0 and r["scripts"] == []
    for bad in ("ftp://a.test/", "a.test", "http://a.test/;id", "javascript:alert(1)"):
        with pytest.raises(ValidationError):
            PhotonParams(url=bad)
    ad = app.state.registry.get("photon")
    act = ad.actions["crawl"]
    assert act.active is True and act.target_field == "url"
    cmd = ad.build_command(act, PhotonParams(url="https://a.test/"), _ctx(tmp_path))
    for flag in ("--dns", "--wayback", "--clone", "--keys", "--update"):
        assert flag not in cmd


async def test_photon_requires_scope(app, admin_client, monkeypatch):
    from nexus.tools.base import ToolStatus

    ad = app.state.registry.get("photon")

    async def fake_status(custom_path=None):
        return ToolStatus(id="photon", installed=True, path="/bin/true", version=None, state="available")

    monkeypatch.setattr(ad, "status", fake_status)
    p = (await admin_client.post("/api/projects", json={"name": "Web"})).json()
    await admin_client.post(f"/api/projects/{p['id']}/targets", json={"value": "app.mio.test", "attestation": "Mi aplicación de pruebas."})
    r = await admin_client.post("/api/jobs", json={"tool_id": "photon", "action_id": "crawl", "project_id": p["id"],
                                                  "params": {"url": "https://otro.test/"}})
    assert r.status_code == 403
    r = await admin_client.post("/api/jobs", json={"tool_id": "photon", "action_id": "crawl",
                                                  "params": {"url": "https://app.mio.test/"}})
    assert r.status_code in (400, 422)  # acción activa sin proyecto


@pytest.mark.skipif(not shutil.which("photon"), reason="Photon no instalado")
async def test_photon_real_crawl_through_api(admin_client, tmp_path):
    """Rastreo real con Photon de un sitio local servido en 127.0.0.1 (sólo si está instalado)."""
    (tmp_path / "sub").mkdir()
    (tmp_path / "index.html").write_text('<html><body>\n<a href="/sub/page.html">p</a>\n<a href="/doc.pdf">d</a>\n'
                                         '<a href="https://external.example/x">e</a>\n</body></html>')
    (tmp_path / "sub" / "page.html").write_text('<a href="/index.html?id=3">volver</a>')
    (tmp_path / "doc.pdf").write_text("x")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=str(tmp_path)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        p = (await admin_client.post("/api/projects", json={"name": "Lab web"})).json()
        await admin_client.post(f"/api/projects/{p['id']}/targets", json={"value": "127.0.0.1", "attestation": "Servidor local de pruebas."})
        r = await admin_client.post("/api/jobs", json={"tool_id": "photon", "action_id": "crawl", "project_id": p["id"],
                                                      "params": {"url": f"http://127.0.0.1:{port}/", "delay": 0}})
        assert r.status_code == 201, r.text
        jid = r.json()["id"]
        for _ in range(120):
            j = (await admin_client.get(f"/api/jobs/{jid}")).json()
            if j["status"] in ("done", "error"):
                break
            await asyncio.sleep(0.5)
        assert j["status"] == "done", j
        assert f"http://127.0.0.1:{port}/sub/page.html" in j["result"]["internal"]
        assert j["result"]["external"] == ["https://external.example/x"] and "/doc.pdf" in j["result"]["files"]
    finally:
        srv.shutdown()


def test_osint_framework_is_local_service(app):
    ad = app.state.registry.get("osint-framework")
    m = ad.manifest
    assert m.integration.mode == "service" and m.service.start[0] == "{python}"
    assert "127.0.0.1" in m.service.start and m.service.open_url.startswith("http://127.0.0.1:4181")
