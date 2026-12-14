"""El parser se prueba con salidas XML reales de Nmap 7.94 grabadas contra 127.0.0.1."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from nexus.tools.adapters.nmap.adapter import PROFILES, Adapter, NmapParams, parse_nmap_xml
from nexus.tools.base import JobContext

FIX = Path(__file__).parent / "fixtures"


def test_parse_service_scan():
    r = parse_nmap_xml((FIX / "nmap_localhost_sV.xml").read_text())
    assert r["scanner"] == "nmap" and r["version"].startswith("7.")
    assert r["hosts_up"] == 1 and len(r["hosts"]) == 1
    h = r["hosts"][0]
    assert h["ip"] == "127.0.0.1"
    ports = {p["port"]: p for p in h["ports"]}
    assert ports[18080]["state"] == "open"
    assert ports[18080]["service"]["name"] == "http"
    assert "SimpleHTTPServer" in ports[18080]["service"]["product"]
    assert ports[18081]["state"] == "closed"


def test_parse_discovery():
    r = parse_nmap_xml((FIX / "nmap_localhost_sn.xml").read_text())
    assert r["hosts_up"] == 1 and r["hosts"][0]["ports"] == []


def test_rejects_non_nmap_and_xxe():
    with pytest.raises(Exception):
        parse_nmap_xml("<foo/>")
    with pytest.raises(Exception):
        parse_nmap_xml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><nmaprun>&e;</nmaprun>')


def test_build_command_is_argv_and_ends_with_target(tmp_path):
    ad = Adapter.__new__(Adapter)
    ctx = JobContext("j", tmp_path, "/usr/bin/nmap", SimpleNamespace(), privileged=False)
    argv = ad.build_command(PROFILES["services"], NmapParams(target="192.168.1.0/24", ports="custom", custom_ports="22,80"), ctx)
    assert argv[0] == "/usr/bin/nmap" and argv[-2:] == ["--", "192.168.1.0/24"]
    assert "-sT" in argv and "--unprivileged" in argv and "-sV" in argv and ["-p", "22,80"] == argv[argv.index("-p"):argv.index("-p") + 2]


@pytest.mark.parametrize("ports", ["22;id", "1-99999", "80 443", "--script=x", "90-10"])
def test_custom_ports_validation(ports):
    with pytest.raises(Exception):
        NmapParams(target="10.0.0.1", ports="custom", custom_ports=ports)


def test_progress():
    ad = Adapter.__new__(Adapter)
    assert ad.parse_progress("SYN Stealth Scan Timing: About 45.67% done; ETC: 13:00") == 45
    assert ad.parse_progress("otra cosa") is None
