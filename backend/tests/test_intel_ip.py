"""IP Intelligence con un transporte HTTP simulado (el entorno de pruebas no tiene salida a estas APIs).
Las respuestas reproducen el formato documentado de cada proveedor; no se usan como datos reales."""

import json

import httpx
import pytest

from nexus.intel.ip import classify, parse_rdap

CALLS: list[str] = []


def _handler(request: httpx.Request) -> httpx.Response:
    CALLS.append(request.url.host)
    host, path = request.url.host, request.url.path
    if host == "rdap.org":
        return httpx.Response(200, json={
            "handle": "NET-8-8-8-0-2", "startAddress": "8.8.8.0", "endAddress": "8.8.8.255", "name": "GOGL", "country": "US",
            "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
            "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Google LLC"]]],
                          "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"], ["email", {}, "text", "network-abuse@google.com"]]]}]}],
            "events": [{"eventAction": "registration", "eventDate": "2014-03-14T15:52:05-04:00"}]})
    if host == "ipinfo.io":
        assert "Authorization" not in request.headers  # sin token configurado
        return httpx.Response(200, json={"ip": "8.8.8.8", "hostname": "dns.google", "city": "Mountain View", "region": "California",
                                         "country": "US", "loc": "37.4056,-122.0775", "org": "AS15169 Google LLC", "anycast": True})
    if host == "internetdb.shodan.io":
        return httpx.Response(200, json={"cpes": [], "hostnames": ["dns.google"], "ip": "8.8.8.8", "ports": [53, 443], "tags": [], "vulns": []})
    if host == "check.torproject.org":
        return httpx.Response(200, text="185.220.101.1\n185.220.101.2\n")
    if host == "api.abuseipdb.com":
        assert request.headers["Key"] == "clave-abuse"
        return httpx.Response(200, json={"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0, "totalReports": 12,
                                                  "numDistinctUsers": 5, "isTor": False, "usageType": "Content Delivery Network"}})
    return httpx.Response(500)


@pytest.fixture
def mock_intel(app):
    CALLS.clear()
    app.state.intel_transport = httpx.MockTransport(_handler)
    yield
    app.state.intel_transport = None


def test_classify():
    assert classify("192.168.1.10")["kind"] == "private"
    assert classify("127.0.0.1")["kind"] == "loopback"
    assert classify("8.8.8.8") == {"ip": "8.8.8.8", "version": 4, "kind": "public", "is_public": True}
    assert classify("2001:db8::1")["is_public"] is False


def test_parse_rdap_nested_abuse():
    d = parse_rdap({"name": "X", "entities": [{"roles": ["technical"], "entities": [
        {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@x.test"]]]}]}]})
    assert d == {"name": "X", "abuse_email": "abuse@x.test"}


async def test_ip_lookup_sources_cache_and_privacy(app, admin_client, mock_intel):
    assert (await admin_client.put("/api/settings/providers/abuseipdb", json={"api_key": "clave-abuse", "test": False})).status_code == 200
    r = await admin_client.post("/api/intel/ip", json={"ip": "8.8.8.8"})
    assert r.status_code == 200, r.text
    d = r.json()
    st = {s["id"]: s["status"] for s in d["sources"]}
    assert st["rdap"] == st["ipinfo"] == st["internetdb"] == st["tor"] == st["abuseipdb"] == "ok"
    assert st["virustotal"] == st["otx"] == "not_configured"  # sin clave: no se consulta ni se inventa
    geo = d["summary"]["geo"]
    assert geo["source"] == "ipinfo" and "Aproximada" in geo["accuracy"] and geo["lat"] == 37.4056
    assert d["summary"]["network"]["abuse_email"] == "network-abuse@google.com"
    assert all(s["fetched_at"] for s in d["sources"] if s["status"] == "ok")
    n = len(CALLS)
    # Segunda consulta: sale de la caché, sin llamadas nuevas
    d2 = (await admin_client.post("/api/intel/ip", json={"ip": "8.8.8.8"})).json()
    assert len(CALLS) == n and all(s["cached"] for s in d2["sources"] if s["status"] == "ok")
    # IP privada: nunca se envía a terceros
    CALLS.clear()
    d3 = (await admin_client.post("/api/intel/ip", json={"ip": "192.168.1.5"})).json()
    assert CALLS == [] and {s["status"] for s in d3["sources"]} == {"skipped"}
    assert (await admin_client.post("/api/intel/ip", json={"ip": "8.8.8.0/24"})).status_code == 422
    hist = (await admin_client.get("/api/intel/ip/history")).json()
    assert hist[0]["ip"] == "8.8.8.8" and hist[0]["country"] == "US"
    assert (await admin_client.get("/api/intel/ip/8.8.8.8")).status_code == 200


async def test_failed_refresh_keeps_previous_data(app, admin_client, mock_intel):
    await admin_client.post("/api/intel/ip", json={"ip": "8.8.8.8", "sources": ["internetdb"]})
    app.state.intel_transport = httpx.MockTransport(lambda req: httpx.Response(503))
    d = (await admin_client.post("/api/intel/ip", json={"ip": "8.8.8.8", "sources": ["internetdb"], "refresh": True})).json()
    s = d["sources"][0]
    assert s["status"] == "ok" and s["data"]["ports"] == [53, 443] and "Actualización fallida" in s["error"]


async def test_errors_are_not_cached(app, admin_client):
    CALLS.clear()
    app.state.intel_transport = httpx.MockTransport(lambda req: (CALLS.append(req.url.host), httpx.Response(503))[1])
    try:
        await admin_client.post("/api/intel/ip", json={"ip": "1.1.1.1", "sources": ["internetdb"]})
        await admin_client.post("/api/intel/ip", json={"ip": "1.1.1.1", "sources": ["internetdb"]})
        assert CALLS.count("internetdb.shodan.io") == 2
    finally:
        app.state.intel_transport = None


async def test_connect_failure_retries_over_ipv4(monkeypatch):
    """Si la primera conexión falla (p. ej. IPv6 sin salida), se reintenta forzando IPv4."""
    from nexus.intel import ip as ipintel

    calls = []

    def fail(req):
        calls.append("default")
        raise httpx.ConnectTimeout("timeout", request=req)

    def ok(req):
        calls.append("ipv4")
        return httpx.Response(200, json={"ports": [53], "hostnames": [], "tags": [], "vulns": [], "cpes": []})

    real_client = httpx.AsyncClient

    def fake_client(*a, transport=None, **kw):
        return real_client(*a, transport=transport or httpx.MockTransport(fail), **kw)

    monkeypatch.setattr(ipintel.httpx, "AsyncClient", fake_client)
    monkeypatch.setattr(ipintel, "_ipv4_transport", lambda: httpx.MockTransport(ok))
    status, data, err = await ipintel.run_source(ipintel.SOURCES["internetdb"], "8.8.8.8", None)
    assert calls == ["default", "ipv4"] and status == "ok" and data["ports"] == [53]
