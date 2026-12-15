import asyncio
import os
import shutil
import sys
from types import SimpleNamespace

import pytest

from nexus.config import Settings
from nexus.tools import installer
from nexus.tools.registry import ToolRegistry
from nexus.tools.services import ServiceError, ServiceManager

NET = os.environ.get("NEXUS_TEST_NO_NET") != "1"


@pytest.fixture
def reg(tmp_path):
    r = ToolRegistry(Settings(data_dir=tmp_path / "d", tools_dir=tmp_path / "t"))
    r.load()
    return r


def test_plan_venv_git_is_deterministic_and_inside_tools(reg, tmp_path):
    s = reg.settings
    p1 = installer.build_plan(reg.get("photon"), "install", None, s)
    p2 = installer.build_plan(reg.get("photon"), "install", None, s)
    assert p1.supported and p1.plan_id == p2.plan_id
    assert p1.steps[0].argv[:3] == [shutil.which("git"), "clone", "--depth"]
    assert all(str(tmp_path / "t") in (s.argv or [""])[-1] or s.internal for s in p1.steps[:2])


def test_uninstall_requires_managed(reg):
    p = installer.build_plan(reg.get("photon"), "uninstall", None, reg.settings)
    assert not p.supported and "instaló NEXUS" in p.reason


def test_apt_without_helper_gives_manual_command(reg, monkeypatch):
    monkeypatch.setattr(installer, "helper_available", lambda: False)
    monkeypatch.setattr(installer, "linux_distro", lambda: "kali")
    p = installer.build_plan(reg.get("nikto"), "install", None, reg.settings)
    assert not p.supported and "sudo apt-get install nikto" in p.reason


def test_apt_with_helper_uses_sudo_n(reg, monkeypatch):
    monkeypatch.setattr(installer, "helper_available", lambda: True)
    monkeypatch.setattr(installer, "linux_distro", lambda: "kali")
    p = installer.build_plan(reg.get("nikto"), "install", None, reg.settings)
    assert p.supported and p.steps[0].argv == ["sudo", "-n", installer.HELPER_PATH, "install", "nikto"]


def test_remove_dir_refuses_outside(tmp_path):
    with pytest.raises(ValueError):
        installer.remove_dir(str(tmp_path / "otro"), tmp_path / "tools")
    with pytest.raises(ValueError):
        installer.remove_dir(str(tmp_path / "tools"), tmp_path / "tools")


def test_launcher(tmp_path):
    root = tmp_path / "tools"
    path = installer.write_launcher(str(root / "x" / "bin"), "x", str(root / "x" / "venv"), str(root / "x" / "src"),
                                    "main.py", None, root)
    body = open(path).read()
    assert os.access(path, os.X_OK) and "main.py" in body and body.startswith("#!/bin/sh")
    with pytest.raises(ValueError):
        installer.write_launcher(str(root / "x" / "bin"), "x", "v", "s", "../evil.py", None, root)


def test_pkg_allowlist_only_manifest_packages(reg):
    pkgs = installer.apt_packages_from_manifests(reg.all())
    assert "nmap" in pkgs and "zaproxy" in pkgs and all(" " not in p for p in pkgs)


async def test_service_manager_start_stop(tmp_path):
    s = Settings(data_dir=tmp_path / "d", tools_dir=tmp_path / "t")
    s.ensure_dirs()
    svc = SimpleNamespace(start=["{exe}", "-m", "http.server", "18765", "--bind", "127.0.0.1"], cwd=None, env={},
                          health_url="http://127.0.0.1:18765/")
    adapter = SimpleNamespace(manifest=SimpleNamespace(id="fake", service=svc), managed_dir=tmp_path / "t" / "fake")
    sm = ServiceManager(s)
    pid = await sm.start(adapter, sys.executable)
    assert pid and sm.is_managed_running("fake")
    with pytest.raises(ServiceError):
        await sm.start(adapter, sys.executable)
    await asyncio.sleep(1.0)
    assert await sm.stop("fake")
    assert not sm.is_managed_running("fake")
    assert "Inicio" in sm.logs("fake")


async def test_manage_endpoints(app, admin_client, monkeypatch):
    # El plan de instalación depende de que la herramienta NO esté ya en el PATH de la máquina de pruebas.
    monkeypatch.setattr(app.state.registry.get("photon"), "find_executable", lambda custom_path=None: None)
    r = await admin_client.get("/api/tools/photon/plan?op=install")
    assert r.status_code == 200
    plan = r.json()
    assert plan["supported"] and plan["plan_id"]
    r = await admin_client.post("/api/tools/photon/manage", json={"op": "install", "plan_id": "x" * 24, "confirm": True})
    assert r.status_code == 409
    r = await admin_client.post("/api/tools/photon/manage", json={"op": "install", "plan_id": plan["plan_id"], "confirm": False})
    assert r.status_code == 400
    r = await admin_client.get("/api/tools/photon/plan?op=uninstall")
    assert r.json()["supported"] is False


@pytest.mark.skipif(not NET or shutil.which("git") is None, reason="requiere red y git")
async def test_real_install_and_uninstall_photon(admin_client, settings):
    plan = (await admin_client.get("/api/tools/photon/plan?op=install")).json()
    r = await admin_client.post("/api/tools/photon/manage", json={"op": "install", "plan_id": plan["plan_id"], "confirm": True})
    assert r.status_code == 201, r.text
    job_id = r.json()["job_id"]
    for _ in range(600):
        job = (await admin_client.get(f"/api/jobs/{job_id}")).json()
        if job["status"] not in ("queued", "running"):
            break
        await asyncio.sleep(0.5)
    assert job["status"] == "done", job.get("error")
    tool = (await admin_client.get("/api/tools/photon")).json()
    assert tool["status"]["state"] == "available"
    assert tool["status"]["path"] == str(settings.tools_dir / "photon" / "bin" / "photon")
    assert tool["managed_install"]["method"] == "venv-git"
    plan = (await admin_client.get("/api/tools/photon/plan?op=uninstall")).json()
    assert plan["supported"]
    r = await admin_client.post("/api/tools/photon/manage", json={"op": "uninstall", "plan_id": plan["plan_id"], "confirm": True})
    job_id = r.json()["job_id"]
    for _ in range(60):
        job = (await admin_client.get(f"/api/jobs/{job_id}")).json()
        if job["status"] not in ("queued", "running"):
            break
        await asyncio.sleep(0.3)
    assert job["status"] == "done", job.get("error")
    assert not (settings.tools_dir / "photon").exists()


def test_python_max_picks_older_interpreter(reg, monkeypatch):
    """SpiderFoot (debian, venv-git) fija lxml<5: el venv se crea con python3.12/3.11, nunca con uno más nuevo."""
    monkeypatch.setattr(installer, "linux_distro", lambda: "debian")
    monkeypatch.setattr(installer.sys, "version_info", SimpleNamespace(major=3, minor=13))
    monkeypatch.setattr(installer.shutil, "which", lambda n: {"python3.11": "/usr/bin/python3.11", "git": "/usr/bin/git"}.get(n))
    p = installer.build_plan(reg.get("spiderfoot"), "install", None, reg.settings)
    assert p.supported, p.reason
    venv_step = next(s for s in p.steps if s.argv and "venv" in s.argv)
    assert venv_step.argv[0] == "/usr/bin/python3.11"
    monkeypatch.setattr(installer.shutil, "which", lambda n: {"git": "/usr/bin/git"}.get(n))
    p = installer.build_plan(reg.get("spiderfoot"), "install", None, reg.settings)
    assert not p.supported and "3.12" in p.reason
