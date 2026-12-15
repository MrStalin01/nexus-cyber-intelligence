"""Threat Intelligence con un transporte HTTP simulado (sin salida a estas APIs en el entorno de pruebas).
Las respuestas reproducen el formato documentado de cada API; no son datos reales."""

import base64
import json

import httpx
import pytest

from nexus.intel.threat import (classify_indicator, parse_misp, parse_opencti, parse_otx, parse_threatfox, parse_urlhaus,
                                parse_virustotal, summarize_threat)

SHA = "a" * 64
CALLS: list[tuple[str, str]] = []


def _handler(request: httpx.Request) -> httpx.Response:
    host, path = request.url.host, request.url.path
    CALLS.append((host, path))
    if host == "threatfox-api.abuse.ch":
        assert request.headers["Auth-Key"] == "clave-abusech"
        body = json.loads(request.content)
        if body.get("hash") == SHA:
            return httpx.Response(200, json={"query_status": "ok", "data": [
                {"ioc": "1.2.3.4:443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "Cobalt Strike",
                 "confidence_level": 100, "first_seen": "2026-11-01 10:00:00 UTC", "tags": ["c2"]}]})
        return httpx.Response(200, json={"query_status": "no_result", "data": "Your search did not yield any results"})
    if host == "mb-api.abuse.ch":
        return httpx.Response(200, json={"query_status": "ok", "data": [
            {"sha256_hash": SHA, "md5_hash": "b" * 32, "file_name": "factura.exe", "file_type": "exe", "signature": "AgentTesla",
             "first_seen": "2026-11-02 08:00:00", "tags": ["exe", "AgentTesla"]}]})
    if host == "urlhaus-api.abuse.ch":
        return httpx.Response(200, json={"query_status": "no_results"})
    if host == "otx.alienvault.com":
        assert "/indicators/file/" in path or "/indicators/IPv4/" in path or "/indicators/url/" in path
        return httpx.Response(200, json={"pulse_info": {"count": 1, "pulses": [
            {"name": "Campaña X", "id": "p1", "created": "2026-10-01", "tags": ["phishing"],
             "attack_ids": [{"id": "T1566.001", "display_name": "T1566.001 - Spearphishing Attachment"}, {"id": "no-valido"}],
             "malware_families": [{"display_name": "AgentTesla"}]}]}})
    if host == "www.virustotal.com":
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 40, "suspicious": 1, "undetected": 20},
                                                                 "popular_threat_classification": {"suggested_threat_label": "trojan.agenttesla"},
                                                                 "last_analysis_date": 1765000000, "tags": ["peexe"]}}})
    if host == "misp.lab.test":
        assert request.headers["Authorization"] == "clave-misp"
        return httpx.Response(200, json={"response": {"Attribute": [
            {"event_id": "42", "category": "Payload delivery", "type": "sha256", "value": SHA, "to_ids": True, "timestamp": "1765000000",
             "Event": {"info": "Phishing a RR. HH.", "Tag": [{"name": 'misp-galaxy:mitre-attack-pattern="Phishing - T1566"'}]}}]}})
    return httpx.Response(500)


@pytest.fixture
def mock_intel(app):
    CALLS.clear()
    app.state.intel_transport = httpx.MockTransport(_handler)
    yield
    app.state.intel_transport = None


def test_classify_indicator():
    assert classify_indicator(" 8.8.8.8 ") == ("ip", "8.8.8.8")
    assert classify_indicator("A" * 64) == ("sha256", "a" * 64)
    assert classify_indicator("d41d8cd98f00b204e9800998ecf8427e")[0] == "md5"
    assert classify_indicator("Ejemplo.COM") == ("domain", "ejemplo.com")
    assert classify_indicator("https://x.test/a?b=1") == ("url", "https://x.test/a?b=1")
    for bad in ("", "no es nada", "ftp://x", "a" * 63 + "z"):
        with pytest.raises(ValueError):
            classify_indicator(bad)


def test_parsers():
    with pytest.raises(Exception):
        parse_threatfox({"data": []})
    u = parse_urlhaus({"url_count": "3", "urls": [{"url": "http://x/1", "url_status": "online"}, {"url": "http://x/2", "url_status": "offline"}]}, "domain")
    assert u["url_count"] == 3 and u["online"] == 1
    o = parse_otx({"pulse_info": {"count": 0, "pulses": []}})
    assert o == {"pulse_count": 0, "pulses": [], "attack": [], "malware_families": []}
    v = parse_virustotal({"data": {"attributes": {"last_analysis_stats": {"malicious": 0}, "last_analysis_date": 0}}})
    assert v["last_analysis_date"] == "1970-01-01T00:00:00Z"
    m = parse_misp({"response": {"Attribute": [{"event_id": "1", "value": "x", "Tag": [{"name": "tlp:amber"}]}]}}, "https://misp")
    assert m["attributes"][0]["link"] == "https://misp/events/view/1" and m["events"] == 1
    oc = parse_opencti({"data": {"stixCyberObservables": {"edges": [{"node": {"id": "o1", "observable_value": "x", "x_opencti_score": 80}}]},
                                 "indicators": {"edges": []}}}, "https://octi")
    assert oc["max_score"] == 80 and oc["observables"][0]["link"].endswith("/observables/o1")
    with pytest.raises(RuntimeError):
        parse_opencti({"errors": [{"message": "Bad token"}]}, "https://octi")
    s = summarize_threat("ip", [{"id": "otx", "status": "no_data", "data": None}])
    assert s["verdict"] == "clean"
    assert summarize_threat("ip", [{"id": "otx", "status": "error", "data": None}])["verdict"] == "unknown"


async def _keys(c):
    for pid, key in (("abusech", "clave-abusech"), ("otx", "clave-otx"), ("virustotal", "clave-vt")):
        r = await c.put(f"/api/settings/providers/{pid}", json={"api_key": key, "test": False})
        assert r.status_code == 200, r.text
    r = await c.put("/api/settings/providers/misp", json={"api_key": "clave-misp", "test": False, "url": "ftp://x"})
    assert r.status_code == 422
    r = await c.put("/api/settings/providers/misp", json={"api_key": "clave-misp", "test": False, "url": "https://misp.lab.test/"})
    assert r.status_code == 200 and r.json()["hint"].startswith("https://misp.lab.test") and "clave-misp" not in r.text
    assert r.json()["fields"] == ["url", "api_key"]


async def test_threat_lookup_hash(app, admin_client, mock_intel):
    await _keys(admin_client)
    r = await admin_client.post("/api/intel/threat", json={"indicator": SHA.upper()})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["type"] == "sha256" and d["indicator"] == SHA
    st = {s["id"]: s["status"] for s in d["sources"]}
    assert st == {"threatfox": "ok", "malwarebazaar": "ok", "otx": "ok", "virustotal": "ok", "misp": "ok", "opencti": "not_configured"}
    s = d["summary"]
    assert s["verdict"] == "malicious"
    assert "AgentTesla" in s["malware"] and "Cobalt Strike" in s["malware"]
    assert {"id": "T1566.001", "name": "T1566.001 - Spearphishing Attachment"} in s["attack"]
    assert any(a["id"] == "T1566" for a in s["attack"])  # de la etiqueta de galaxia de MISP
    link = {x["id"]: x["link"] for x in d["sources"]}
    assert link["malwarebazaar"] == f"https://bazaar.abuse.ch/sample/{SHA}/" and link["misp"] is None

    # Caché: la segunda consulta no sale a Internet
    n = len(CALLS)
    r = await admin_client.post("/api/intel/threat", json={"indicator": SHA})
    assert len(CALLS) == n and all(x["cached"] for x in r.json()["sources"] if x["status"] == "ok")
    h = (await admin_client.get("/api/intel/threat/history")).json()
    assert h[0]["indicator"] == SHA and h[0]["verdict"] == "malicious"
    c = await admin_client.get("/api/intel/threat/lookup", params={"indicator": SHA})
    assert c.status_code == 200 and c.json()["summary"]["verdict"] == "malicious"


async def test_threat_private_ip_only_own_instances(app, admin_client, mock_intel):
    await _keys(admin_client)
    r = await admin_client.post("/api/intel/threat", json={"indicator": "10.0.0.5"})
    d = r.json()
    st = {s["id"]: s["status"] for s in d["sources"]}
    assert st["misp"] == "ok" and st["threatfox"] == "skipped" and st["otx"] == "skipped" and st["virustotal"] == "skipped"
    assert {h for h, _ in CALLS} == {"misp.lab.test"}


async def test_threat_url_virustotal_id(app, admin_client, mock_intel):
    await _keys(admin_client)
    url = "http://malo.example.net/payload.exe"
    r = await admin_client.post("/api/intel/threat", json={"indicator": url, "sources": ["virustotal", "urlhaus"]})
    assert r.status_code == 200
    vt_path = next(p for h, p in CALLS if h == "www.virustotal.com")
    assert vt_path == "/api/v3/urls/" + base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    st = {s["id"]: s["status"] for s in r.json()["sources"]}
    assert st == {"urlhaus": "no_data", "virustotal": "ok"}
    r = await admin_client.post("/api/intel/threat", json={"indicator": url, "sources": ["malwarebazaar"]})
    assert r.status_code == 422  # MalwareBazaar no aplica a URL
    r = await admin_client.post("/api/intel/threat", json={"indicator": "esto no vale"})
    assert r.status_code == 422


# ------------------------------------------------------------------ ATT&CK ----
def _bundle():
    ref = lambda tid, url="https://attack.mitre.org/x": [{"source_name": "mitre-attack", "external_id": tid, "url": url}]  # noqa: E731
    objs = [
        {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "name": "Enterprise ATT&CK", "x_mitre_version": "99.0", "modified": "2026-01-01T00:00:00Z"},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--ia", "name": "Initial Access", "x_mitre_shortname": "initial-access", "external_references": ref("TA0001")},
        {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1", "name": "Enterprise ATT&CK", "tactic_refs": ["x-mitre-tactic--ia"]},
        {"type": "attack-pattern", "id": "attack-pattern--p", "name": "Phishing", "external_references": ref("T1566"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}], "description": "Texto (Citation: X) con [enlace](https://x)."},
        {"type": "attack-pattern", "id": "attack-pattern--s", "name": "Spearphishing Attachment", "x_mitre_is_subtechnique": True, "external_references": ref("T1566.001"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]},
        {"type": "attack-pattern", "id": "attack-pattern--old", "name": "Revocada", "revoked": True, "external_references": ref("T9999")},
        {"type": "intrusion-set", "id": "intrusion-set--g", "name": "APT-Demo", "aliases": ["APT-Demo", "Demo Bear"], "external_references": ref("G9001")},
        {"type": "course-of-action", "id": "course-of-action--m", "name": "User Training", "external_references": ref("M1017")},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "uses", "source_ref": "intrusion-set--g", "target_ref": "attack-pattern--s"},
        {"type": "relationship", "id": "relationship--2", "relationship_type": "mitigates", "source_ref": "course-of-action--m", "target_ref": "attack-pattern--s"},
    ]
    return {"type": "bundle", "id": "bundle--1", "objects": objs}


def test_attack_index():
    from nexus.intel import attack

    idx = attack.build_index(_bundle())
    assert idx["version"] == "99.0" and set(idx["techniques"]) == {"T1566", "T1566.001"}
    assert idx["techniques"]["T1566"]["description"] == "Texto  con enlace."
    t = attack.technique(idx, "t1566.001")
    assert t["groups"][0]["name"] == "APT-Demo" and t["mitigations"][0]["id"] == "M1017" and t["parent_name"] == "Phishing"
    m = attack.matrix(idx)
    assert m[0]["name"] == "Initial Access" and m[0]["techniques"] == [{"id": "T1566", "name": "Phishing", "subs": 1}]
    assert attack.groups(idx, "bear")[0]["id"] == "G9001"
    assert attack.search(idx, "spear")[0]["id"] == "T1566.001"
    with pytest.raises(ValueError):
        attack.build_index({"type": "otra cosa"})


async def test_attack_download_requires_confirmation(app, admin_client):
    raw = json.dumps(_bundle()).encode()
    app.state.attack_transport = httpx.MockTransport(lambda req: httpx.Response(200, content=raw) if req.url.host == "raw.githubusercontent.com" else httpx.Response(404))
    try:
        assert (await admin_client.get("/api/intel/attack/matrix")).status_code == 409
        r = await admin_client.post("/api/intel/attack/download", json={})
        assert r.json()["confirm_required"] is True and r.json()["installed"] is False and "MITRE" in r.json()["license"]
        r = await admin_client.post("/api/intel/attack/download", json={"confirm": True})
        assert r.status_code == 200 and r.json()["installed"] and r.json()["counts"]["techniques"] == 2
        assert (await admin_client.get("/api/intel/attack/matrix")).json()["tactics"][0]["techniques"][0]["id"] == "T1566"
        assert (await admin_client.get("/api/intel/attack/techniques/T1566.001")).json()["groups"][0]["id"] == "G9001"
        assert (await admin_client.get("/api/intel/attack/groups/G9001")).json()["techniques"][0]["id"] == "T1566.001"
        assert (await admin_client.get("/api/intel/attack/techniques/T0000")).status_code == 404
    finally:
        app.state.attack_transport = None


@pytest.mark.skipif(not __import__("os").path.isfile("/tmp/attack/ea.json"), reason="Bundle real de ATT&CK no descargado")
def test_attack_real_bundle():
    from nexus.intel import attack

    idx = attack.build_index(json.load(open("/tmp/attack/ea.json")))
    assert len(idx["tactics"]) >= 14 and len(idx["techniques"]) > 500
    assert attack.technique(idx, "T1566.001")["parent_name"] == "Phishing"
