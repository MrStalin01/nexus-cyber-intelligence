"""Utilidades de servidor: cabeceras HTTP (servidor HTTP real local), certificado TLS y alcance para destinos internos."""

import asyncio
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.test_intel_domain import _self_signed


class _H(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/viejo":
            self.send_response(301)
            self.send_header("Location", "/nuevo")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Powered-By", "PHP/5.6.40")
        self.send_header("Set-Cookie", "sesion=abc; Path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(b"<html>hola</html>")

    def log_message(self, *a):
        pass


@pytest.fixture
def http_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1]
    srv.shutdown()


async def _project(c, value):
    p = (await c.post("/api/projects", json={"name": f"Lab {value}"})).json()
    r = await c.post(f"/api/projects/{p['id']}/targets", json={"value": value, "attestation": "Equipo de laboratorio propio."})
    assert r.status_code == 201, r.text
    return p["id"]


async def test_http_headers_requires_scope_for_internal(admin_client, http_server):
    c = admin_client
    url = f"http://127.0.0.1:{http_server}/viejo"
    r = await c.post("/api/utils/http", json={"url": url})
    assert r.status_code == 403 and "interna" in r.json()["detail"]
    other = await _project(c, "192.168.77.0/24")
    assert (await c.post("/api/utils/http", json={"url": url, "project_id": other})).status_code == 403
    pid = await _project(c, "127.0.0.1")
    r = await c.post("/api/utils/http", json={"url": url, "project_id": pid})
    assert r.status_code == 200, r.text
    d = r.json()
    assert [h["status"] for h in d["hops"]] == [301, 200] and d["final"]["url"].endswith("/nuevo")
    a = d["final"]["analysis"]
    assert a["present"]["x-frame-options"] == "DENY" and a["disclosure"]["x-powered-by"] == "PHP/5.6.40"
    assert {m["header"] for m in a["missing"]} >= {"content-security-policy", "x-content-type-options"}
    assert "strict-transport-security" not in {m["header"] for m in a["missing"]}  # HSTS sólo aplica a HTTPS
    assert a["cookies"] == [{"name": "sesion", "secure": False, "httponly": True, "samesite": None}]
    for bad in ("ftp://x.example/", "http://user:pw@example.com/", "javascript:alert(1)"):
        assert (await c.post("/api/utils/http", json={"url": bad})).status_code == 422


async def test_tls_cert_local(admin_client, tmp_path):
    c = admin_client
    cert, key = _self_signed(tmp_path)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(cert, key)

    async def handle(r, w):
        w.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
    port = server.sockets[0].getsockname()[1]
    try:
        assert (await c.post("/api/utils/tls", json={"host": "localhost", "port": port})).status_code == 403
        pid = await _project(c, "localhost")
        r = await c.post("/api/utils/tls", json={"host": "localhost", "port": port, "project_id": pid})
    finally:
        server.close()
    assert r.status_code == 200, r.text
    assert r.json()["subject"] == "localhost" and r.json()["valid"] is False


async def test_dns_validation(admin_client):
    assert (await admin_client.post("/api/utils/dns", json={"name": "example.com", "rtype": "ANY"})).status_code == 422
