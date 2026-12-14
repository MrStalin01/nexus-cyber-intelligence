from nexus.config import Settings
from nexus.tools.registry import ToolRegistry


def test_all_manifests_load(tmp_path):
    reg = ToolRegistry(Settings(data_dir=tmp_path, tools_dir=tmp_path / "t"))
    reg.load()
    ids = {a.manifest.id for a in reg.all()}
    for expected in ("nmap", "l0p4map", "shannon", "gods-eye-view", "cti360", "zap", "nuclei", "amass"):
        assert expected in ids
    # Sólo se declara "implemented" lo que tiene acciones reales.
    for a in reg.all():
        if a.manifest.integration.status == "implemented":
            assert a.actions, a.manifest.id
    assert reg.get("cti360").manifest.integration.status == "unavailable"
