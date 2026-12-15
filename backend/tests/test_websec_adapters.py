"""Fase 4.6 — Web Security: Nikto, Nuclei, ZAP (cliente de su API) y Shannon."""

import asyncio
import json
import shutil
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from pydantic import ValidationError

from nexus.core.scope import ScopeDecision
from nexus.tools.adapters.nikto.adapter import NiktoParams, parse_nikto_json
from nexus.tools.adapters.nuclei.adapter import NucleiParams, parse_nuclei_jsonl
from nexus.tools.adapters.shannon.adapter import ShannonParams, parse_shannon_output
from nexus.tools.zap_runner import Zap, parse_alerts, run


def _ctx(tmp_path, exe="/usr/bin/tool", job_id="abcdef1234567890"):
    return SimpleNamespace(executable=exe, path=lambda n: tmp_path / n, job_dir=tmp_path, job_id=job_id,
                           settings=SimpleNamespace(data_dir=tmp_path))


@pytest.fixture
def site(tmp_path):
    (tmp_path / "www").mkdir()
    (tmp_path / "www" / "index.html").write_text("<html><body>\n<a href='/a.html'>a</a>\n</body></html>")
    (tmp_path / "www" / "a.html").write_text("hola")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=str(tmp_path / "www")))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


async def _project(c, value="127.0.0.1", production=False):
    p = (await c.post("/api/projects", json={"name": f"Web {value} {production}"})).json()
    r = await c.post(f"/api/projects/{p['id']}/targets", json={"value": value, "attestation": "Laboratorio propio de pruebas.", "is_production": production})
    assert r.status_code in (200, 201), r.text
    return p["id"]


async def _wait(c, jid, n=240):
    for _ in range(n):
        j = (await c.get(f"/api/jobs/{jid}")).json()
        if j["status"] in ("done", "error", "cancelled"):
            return j
        await asyncio.sleep(0.5)
    return j


# ------------------------------------------------------------------- Nikto ----
def test_nikto_parse_and_command(app, tmp_path):
    v26 = [{"host": "127.0.0.1", "ip": "127.0.0.1", "port": 8080, "server_banner": None, "vulnerabilities": [
        {"id": "013587", "method": "GET", "msg": "Suggested security header missing: referrer-policy.", "references": "https://x", "url": "/"}]}]
    v25 = {"host": "h", "ip": "1.2.3.4", "port": "80", "banner": "Apache", "vulnerabilities": [{"id": "999", "OSVDB": "0", "method": "GET", "url": "/x", "msg": "m"}]}
    a, b = parse_nikto_json(json.dumps(v26)), parse_nikto_json(json.dumps(v25))
    assert a["total"] == 1 and a["findings"][0]["references"] == "https://x"
    assert b["hosts"][0]["banner"] == "Apache" and b["findings"][0]["url"] == "/x"
    ad = app.state.registry.get("nikto")
    act = ad.actions["scan"]
    assert act.active and act.target_field == "url"
    cmd = ad.build_command(act, NiktoParams(url="https://a.test/"), _ctx(tmp_path))
    assert cmd[cmd.index("-Tuning") + 1] == "123be" and "-nointeractive" in cmd and cmd[cmd.index("-ask") + 1] == "no"
    for flag in ("-evasion", "-mutate", "-Save", "-useproxy"):
        assert flag not in cmd
    full = ad.build_command(act, NiktoParams(url="https://a.test/", profile="full"), _ctx(tmp_path))
    assert full[full.index("-Tuning") + 1] == "x60"  # nunca DoS (6) ni subida de ficheros (0)
    assert ad.parse_progress("- STATUS: Completed 2500 requests (~68% complete, ~1 seconds left)") == 68
    with pytest.raises(ValidationError):
        NiktoParams(url="https://a.test/;id")


@pytest.mark.skipif(not shutil.which("nikto"), reason="Nikto no instalado")
async def test_nikto_real_scan(admin_client, site):
    pid = await _project(admin_client)
    r = await admin_client.post("/api/jobs", json={"tool_id": "nikto", "action_id": "scan", "project_id": pid,
                                                  "params": {"url": site, "maxtime_min": 3}})
    assert r.status_code == 201, r.text
    j = await _wait(admin_client, r.json()["id"])
    assert j["status"] == "done", j
    msgs = " ".join(f["msg"] for f in j["result"]["findings"])
    assert "x-content-type-options" in msgs.lower()


# ------------------------------------------------------------------ Nuclei ----
LINE = json.dumps({"template-id": "http-missing-security-headers", "info": {"name": "HTTP Missing Security Headers", "severity": "info",
                   "tags": ["misconfig"], "classification": {"cwe-id": ["cwe-693"]}}, "matcher-name": "x-frame-options", "type": "http",
                   "host": "127.0.0.1", "matched-at": "http://127.0.0.1/", "timestamp": "2026-01-01T00:00:00Z"})
HIGH = json.dumps({"template-id": "CVE-2099-0001", "info": {"name": "Demo", "severity": "high", "classification": {"cve-id": ["CVE-2099-0001"], "cvss-score": 8.1}},
                   "matched-at": "http://127.0.0.1/x"})


def test_nuclei_parse_and_command(app, tmp_path):
    r = parse_nuclei_jsonl("\n".join([LINE, '{"percent":"50"}', "basura", HIGH]))
    assert r["total"] == 2 and r["findings"][0]["severity"] == "high" and r["findings"][0]["cve"] == ["CVE-2099-0001"]
    assert r["by_severity"]["info"] == 1 and r["by_severity"]["high"] == 1
    ad = app.state.registry.get("nuclei")
    for profile in ("safe", "misconfig", "cves", "tech"):
        cmd = ad.build_command(ad.actions["scan"], NucleiParams(url="https://a.test/", profile=profile), _ctx(tmp_path))
        etags = cmd[cmd.index("-etags") + 1].split(",")
        assert {"dos", "intrusive", "fuzz", "brute-force", "default-login"} <= set(etags)
        assert set(cmd[cmd.index("-ept") + 1].split(",")) == {"code", "headless", "javascript", "file"}
        assert "-ni" in cmd and "-dast" not in cmd and "-code" not in cmd and "-headless" not in cmd
    assert ad.actions["update_templates"].active is False
    assert ad.parse_progress('{"percent":"42","requests":"3"}') == 42
    with pytest.raises(ValidationError):
        NucleiParams(url="https://a.test/", severity=["urgent"])


@pytest.mark.skipif(not shutil.which("nuclei") or not (Path.home() / "nuclei-templates").is_dir(), reason="Nuclei o sus plantillas no instalados")
async def test_nuclei_real_scan(admin_client, site):
    pid = await _project(admin_client)
    r = await admin_client.post("/api/jobs", json={"tool_id": "nuclei", "action_id": "scan", "project_id": pid,
                                                  "params": {"url": site, "profile": "tech", "rate_limit": 50}})
    assert r.status_code == 201, r.text
    j = await _wait(admin_client, r.json()["id"], n=600)
    assert j["status"] == "done", (j.get("error") or "")[-3000:]
    assert any(f["template"] == "tech-detect" for f in j["result"]["findings"]), j["result"]


# --------------------------------------------------------------------- ZAP ----
class FakeZap:
    """Servidor ZAP simulado para probar el cliente (formato de la API JSON documentada de ZAP)."""

    def __init__(self):
        self.calls, self.spider_polls, self.ascan_polls = [], 0, 0

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path
        self.calls.append(path)
        assert req.url.params["apikey"] == "k"
        if path.endswith("core/view/version/"):
            return httpx.Response(200, json={"version": "2.16.1"})
        if path.endswith("spider/action/scan/"):
            assert req.url.params["subtreeOnly"] == "true"
            return httpx.Response(200, json={"scan": "1"})
        if path.endswith("spider/view/status/"):
            self.spider_polls += 1
            return httpx.Response(200, json={"status": "100" if self.spider_polls > 1 else "50"})
        if path.endswith("spider/view/results/"):
            return httpx.Response(200, json={"results": ["http://t/", "http://t/a"]})
        if path.endswith("pscan/view/recordsToScan/"):
            return httpx.Response(200, json={"recordsToScan": "0"})
        if path.endswith("ascan/action/scan/"):
            return httpx.Response(200, json={"scan": "2"})
        if path.endswith("ascan/view/status/"):
            return httpx.Response(200, json={"status": "100"})
        if path.endswith("core/view/alerts/"):
            a = {"pluginId": "10021", "alert": "X-Content-Type-Options Header Missing", "risk": "Low", "confidence": "Medium", "cweid": "693"}
            return httpx.Response(200, json={"alerts": [{**a, "url": "http://t/"}, {**a, "url": "http://t/a"},
                                                        {"pluginId": "40012", "alert": "Cross Site Scripting (Reflected)", "risk": "High", "url": "http://t/?q=", "param": "q"}]})
        return httpx.Response(200, json={"Result": "OK"})


def test_zap_runner_spider_and_active(tmp_path):
    fz = FakeZap()
    zap = Zap("http://127.0.0.1:8090", "k", client=httpx.Client(transport=httpx.MockTransport(fz)))
    r = run(zap, "http://t/", "spider", 5, 3, tmp_path / "zap.json", sleep=0)
    assert r["urls_found"] == 2 and r["complete"] and not any("ascan/action" in c for c in fz.calls)
    assert [a["name"] for a in r["alerts"]] == ["Cross Site Scripting (Reflected)", "X-Content-Type-Options Header Missing"]
    assert r["alerts"][1]["count"] == 2 and r["by_risk"] == {"High": 1, "Medium": 0, "Low": 1, "Informational": 0}
    assert json.loads((tmp_path / "zap.json").read_text())["total"] == 2
    r = run(zap, "http://t/", "active", 5, 3, tmp_path / "zap2.json", sleep=0)
    assert any("ascan/action/scan" in c for c in fz.calls)
    assert parse_alerts([{"alert": "a", "risk": "Informational"}, "basura"])[0]["count"] == 1


async def test_zap_active_requires_confirmation_and_not_production(app, admin_client, monkeypatch, tmp_path):
    from nexus.tools.base import ToolStatus

    ad = app.state.registry.get("zap")

    async def running(custom_path=None):
        return ToolStatus(id="zap", installed=True, path=None, state="running")

    monkeypatch.setattr(ad, "status", running)
    dev = await _project(admin_client, "dev.lab.test")
    prod = await _project(admin_client, "prod.lab.test", production=True)
    base = {"tool_id": "zap", "action_id": "active"}
    r = await admin_client.post("/api/jobs", json={**base, "project_id": dev, "params": {"url": "https://dev.lab.test/"}})
    assert r.status_code == 403 and "confirma" in r.text
    r = await admin_client.post("/api/jobs", json={**base, "project_id": prod, "params": {"url": "https://prod.lab.test/", "confirm_active": True}})
    assert r.status_code == 403 and "producción" in r.text
    r = await admin_client.post("/api/jobs", json={"tool_id": "zap", "action_id": "spider", "project_id": prod, "params": {"url": "https://prod.lab.test/"}})
    assert r.status_code == 201, r.text  # el pasivo sí se permite en producción
    cmd = r.json()["command"]
    assert "nexus.tools.zap_runner" in cmd and "--key-file" in cmd and not any("apikey" in str(x) for x in cmd)
    await app.state.jobs.cancel(r.json()["id"])


# ----------------------------------------------------------------- Shannon ----
def test_shannon_params_authorize_and_command(app, tmp_path):
    ad = app.state.registry.get("shannon")
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(ValidationError):
        ShannonParams(url="http://lab.test/", repo="/etc")
    with pytest.raises(ValidationError):
        ShannonParams(url="http://lab.test/", repo="relativa")
    ok = ScopeDecision(True, "ok", 1, False)
    p = ShannonParams(url="http://lab.test:3000/", repo=str(repo))
    assert "autorización" in ad.authorize(ad.actions["analysis"], p, ok)
    p = ShannonParams(url="http://lab.test:3000/", repo=str(repo), confirm_authorization=True)
    assert ad.authorize(ad.actions["analysis"], p, ok) is None
    assert "EXPLOTAR lab.test" in ad.authorize(ad.actions["exploit"], p, ok)
    p2 = ShannonParams(url="http://lab.test:3000/", repo=str(repo), confirm_authorization=True, confirm_text="EXPLOTAR lab.test")
    assert ad.authorize(ad.actions["exploit"], p2, ok) is None
    assert "producción" in ad.authorize(ad.actions["analysis"], p2, ScopeDecision(True, "ok", 1, True))

    ctx = _ctx(tmp_path / "job", exe="/usr/bin/npx")
    cmd = ad.build_command(ad.actions["analysis"], p, ctx)
    assert cmd[:4] == ["/usr/bin/npx", "--yes", "@keygraph/shannon@latest", "start"] and "-f" in cmd
    assert cmd[cmd.index("-w") + 1] == "nexus-abcdef123456"
    cfg = (tmp_path / "job" / "shannon-config.yaml").read_text()
    assert 'exploit: "false"' in cfg and "rules_of_engagement" in cfg
    ad.build_command(ad.actions["exploit"], p2, ctx)
    assert "exploit:" not in (tmp_path / "job" / "shannon-config.yaml").read_text()
    assert ad.cleanup_command(ad.actions["analysis"], p, ctx)[-3:] == ["stop", "nexus-abcdef123456", "--yes"]
    assert ad.actions["analysis"].memory_limit is False


def test_shannon_parse_output(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "Security-Assessment-Report.md").write_text("# Informe\n")
    (out / "report.sarif").write_text(json.dumps({"runs": [{"results": [{
        "ruleId": "shannon/injection", "level": "error", "message": {"text": "SQL Injection en /api", "markdown": "**SQLi**"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/db.go"}, "region": {"startLine": 42}}}],
        "webRequest": {"method": "GET", "target": "/api"}, "properties": {"status": "exploited"}}]}]}))
    r = parse_shannon_output(out, "exploit", "nexus-x")
    assert r["total"] == 1 and r["findings"][0]["file"] == "src/db.go" and r["findings"][0]["line"] == 42
    assert r["report_md"].startswith("# Informe") and "report.sarif" in r["files"]
