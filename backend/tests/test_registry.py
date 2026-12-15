from nexus.config import Settings
from nexus.tools.registry import ToolRegistry


LIBRARY_USERS = {"exiftool": "nexus/intel/forensics.py"}


def test_all_manifests_load(tmp_path):
    reg = ToolRegistry(Settings(data_dir=tmp_path, tools_dir=tmp_path / "t"))
    reg.load()
    ids = {a.manifest.id for a in reg.all()}
    for expected in ("nmap", "l0p4map", "shannon", "gods-eye-view", "cti360", "zap", "nuclei", "amass"):
        assert expected in ids
    # Sólo se declara "implemented" lo que tiene acciones reales, un servicio local que se arranca de verdad
    # o lo usa directamente un módulo (modo library: ExifTool en File Forensics).
    for a in reg.all():
        if a.manifest.integration.status == "implemented":
            assert (a.actions or (a.manifest.integration.mode == "service" and a.manifest.service)
                    or a.manifest.id in LIBRARY_USERS), a.manifest.id
    assert reg.get("cti360").manifest.integration.status == "unavailable"
