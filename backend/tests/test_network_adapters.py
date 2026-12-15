import json
import os
import shutil
from pathlib import Path

import pytest

from nexus.tools.adapters.l0p4map.adapter import parse_l0p4map_json
from nexus.tools.adapters.rustscan.adapter import Adapter as RustAdapter, RustScanParams, parse_greppable
from nexus.tools.base import JobContext

FIX = Path(__file__).parent / "fixtures"


def test_rustscan_greppable_parse():
    out = "Some banner\n127.0.0.1 -> [22,80]\n10.0.0.5 -> [443]\n127.0.0.1 -> [80,8080]\n[!] File limit is lower than default batch size.\n"
    r = parse_greppable(out)
    assert r["scanner"] == "rustscan" and r["hosts_up"] == 2
    h = {x["ip"]: [p["port"] for p in x["ports"]] for x in r["hosts"]}
    assert h == {"127.0.0.1": [22, 80, 8080], "10.0.0.5": [443]}
    assert r["warnings"] and "File limit" in r["warnings"][0]
    assert parse_greppable("")["hosts"] == []


def test_rustscan_command_is_safe(tmp_path, settings):
    ad = RustAdapter.__new__(RustAdapter)
    ctx = JobContext(job_id="x", job_dir=tmp_path, executable="/usr/bin/rustscan", settings=settings)
    argv = ad.build_command(ad.actions["ports"], RustScanParams(target="192.168.1.0/24", ports="custom", custom_ports="22,80-90"), ctx)
    assert argv[1] == "--addresses=192.168.1.0/24" and "-n" in argv and "-g" in argv
    assert argv[argv.index("-r") + 1] == "22-22,80-90"
    argv = ad.build_command(ad.actions["ports"], RustScanParams(target="10.0.0.1"), ctx)
    assert "--top" in argv and "--" not in argv
    with pytest.raises(Exception):
        RustScanParams(target="10.0.0.1", batch_size=5000)


def test_l0p4map_json_parse():
    data = [{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff", "hostname": "router", "vendor": "TP-Link", "role": "router",
             "os_hint": "Linux/Unix", "open_ports": [80, 53, 80], "ttl": 64}, {"ip": "192.168.1.20", "open_ports": []}, {"x": 1}]
    r = parse_l0p4map_json(json.dumps(data))
    assert r["hosts_up"] == 2
    gw = r["hosts"][0]
    assert gw["mac"] == "aa:bb:cc:dd:ee:ff" and gw["role"] == "router" and [p["port"] for p in gw["ports"]] == [53, 80]
    with pytest.raises(ValueError):
        parse_l0p4map_json('{"no": "lista"}')


@pytest.mark.skipif(not (shutil.which("rustscan") or os.environ.get("NEXUS_TEST_RUSTSCAN")), reason="RustScan no instalado")
async def test_rustscan_real_scan_through_api(admin_client, settings):
    """Escaneo RustScan real contra 127.0.0.1 a través de la API (sólo si está instalado)."""
    import asyncio
    import socket

    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(); port = srv.getsockname()[1]
    try:
        p = (await admin_client.post("/api/projects", json={"name": "Lab RS"})).json()
        await admin_client.post(f"/api/projects/{p['id']}/targets", json={"value": "127.0.0.1", "attestation": "Equipo propio de pruebas."})
        r = await admin_client.post("/api/jobs", json={"tool_id": "rustscan", "action_id": "ports", "project_id": p["id"],
                                                      "params": {"target": "127.0.0.1", "ports": "custom", "custom_ports": str(port)}})
        assert r.status_code == 201, r.text
        jid = r.json()["id"]
        for _ in range(60):
            j = (await admin_client.get(f"/api/jobs/{jid}")).json()
            if j["status"] in ("done", "error"):
                break
            await asyncio.sleep(0.5)
        assert j["status"] == "done", j
        assert j["result"]["hosts"][0]["ports"][0]["port"] == port
    finally:
        srv.close()


async def test_import_results(admin_client):
    p = (await admin_client.post("/api/projects", json={"name": "Importados"})).json()
    xml = next(FIX.glob("*.xml")).read_text()
    r = await admin_client.post("/api/jobs/import", json={"tool_id": "nmap", "project_id": p["id"], "filename": "scan.xml", "content": xml})
    assert r.status_code == 201, r.text
    j = r.json()
    assert j["action_id"] == "import" and j["status"] == "done" and j["result"]["imported"] is True
    r = await admin_client.post("/api/jobs/import", json={"tool_id": "l0p4map", "project_id": p["id"], "content": "<xml/>"})
    assert r.status_code == 422
    r = await admin_client.post("/api/jobs/import", json={"tool_id": "rustscan", "project_id": p["id"], "content": "nada útil"})
    assert r.status_code == 422
    r = await admin_client.post("/api/jobs/import", json={"tool_id": "nmap", "project_id": p["id"],
                                                         "content": '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun>&a;</nmaprun>'})
    assert r.status_code == 422  # defusedxml rechaza entidades


def test_default_gateway_from_route_file(tmp_path):
    from nexus.tools.adapters.l0p4map.adapter import default_gateway_ipv4

    f = tmp_path / "route"
    f.write_text("Iface\tDestination\tGateway\tFlags\n eth0\t000200C0\t00000000\t0001\neth0\t00000000\t0101A8C0\t0003\n")
    assert default_gateway_ipv4(str(f)) == "192.168.1.1"
    assert default_gateway_ipv4(str(tmp_path / "no")) is None


async def test_l0p4map_gateway_must_be_in_scope(app, admin_client, monkeypatch):
    """L0p4Map sondea la puerta de enlace por su cuenta: si no está autorizada, NEXUS no lanza el trabajo."""
    from nexus.tools.base import ToolStatus

    ad = app.state.registry.get("l0p4map")

    async def fake_status(custom_path=None):
        return ToolStatus(id="l0p4map", installed=True, path="/bin/true", version="1.0.0", state="available", privileged=True)

    monkeypatch.setattr(ad, "status", fake_status)
    monkeypatch.setattr(ad, "implicit_targets", lambda action, params: [("10.9.9.1", "puerta de enlace")])
    p = (await admin_client.post("/api/projects", json={"name": "Casa"})).json()
    await admin_client.post(f"/api/projects/{p['id']}/targets", json={"value": "10.9.9.128/25", "attestation": "Mi red doméstica propia."})
    body = {"tool_id": "l0p4map", "action_id": "scan", "project_id": p["id"], "params": {"target": "10.9.9.128/25"}}
    r = await admin_client.post("/api/jobs", json=body)
    assert r.status_code == 403 and "10.9.9.1" in r.json()["detail"]
    await admin_client.post(f"/api/projects/{p['id']}/targets", json={"value": "10.9.9.1", "attestation": "Mi router doméstico propio."})
    r = await admin_client.post("/api/jobs", json=body)
    assert r.status_code == 201, r.text
