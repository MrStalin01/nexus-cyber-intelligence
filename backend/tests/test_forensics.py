"""File Forensics con ficheros reales generados en la prueba (o presentes en el sistema). Nunca se ejecutan."""

import io
import shutil
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

from nexus.intel import forensics as fx


def _png_with_author() -> bytes:
    def chunk(t: bytes, d: bytes) -> bytes:
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"tEXt", b"Author\x00Analista NEXUS") + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _docm() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document/>")
        z.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0" + b"\x00" * 60)
        z.writestr("word/_rels/settings.xml.rels",
                   '<Relationships><Relationship Id="r1" Target="http://plantillas.example/t.dotm" TargetMode="External"/></Relationships>')
    return buf.getvalue()


PDF = (b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JavaScript /JS (app.alert('x')) >> endobj\n"
       b"3 0 obj << /URI (https://descargas.example/x.exe) >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n")


def _pe_sample() -> Path | None:
    """Lanzadores PE reales que distribuyen pip (distlib) o setuptools."""
    import importlib.util
    for mod, name in (("pip._vendor.distlib", "t32.exe"), ("setuptools", "cli-32.exe")):
        spec = importlib.util.find_spec(mod.split(".")[0])
        if spec and spec.origin:
            p = Path(spec.origin).parent.joinpath(*mod.split(".")[1:], name)
            if p.is_file():
                return p
    return None


def test_detect_and_indicators(tmp_path):
    assert fx.detect_type(b"%PDF-1.4")["mime"] == "application/pdf"
    assert fx.detect_type(b"RIFF\x00\x00\x00\x00WEBPVP8 ")["mime"] == "image/webp"
    assert fx.detect_type(b"hola mundo\n")["mime"] == "text/plain"
    assert fx.detect_type(b"\x00\x01\x02\x03") is None
    ind = fx.indicators("factura.pdf.exe", fx.detect_type(b"MZ"), 7.9, None, None, None, None, {"urls": [], "ips": []})
    assert {i["label"] for i in ind} == {"Doble extensión", "Entropía muy alta"}
    ind = fx.indicators("foto.jpg", fx.detect_type(b"MZ"), 5.0, None, None, None, None, {"urls": [], "ips": []})
    assert [(i["label"], i["level"]) for i in ind] == [("La extensión no coincide con el contenido", "bad")]
    s, n, _ = fx.extract_strings(_write(tmp_path / "s.bin", b"\x00\x01http://c2.example:8080/gate.php\x00\x01\x02" + "8.8.8.8 y 10.0.0.1".encode("utf-16-le")
                                         + b"\x00HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"))
    assert s["urls"] == ["http://c2.example:8080/gate.php"] and s["ips"] == ["8.8.8.8"] and s["registry"] and n >= 3


def _write(p: Path, data: bytes) -> Path:
    p.write_bytes(data)
    return p


async def _upload(c, name: str, data: bytes):
    return await c.post("/api/forensics/analyze", files={"file": (name, data, "application/octet-stream")})


async def test_analyze_api(app, admin_client):
    c = admin_client
    # ELF real del sistema, con extensión engañosa
    elf = Path(shutil.which("true") or "/bin/true").read_bytes()
    r = await _upload(c, "foto.jpg", elf)
    assert r.status_code == 201, r.text
    d = r.json()
    res = d["result"]
    assert res["elf"]["format"] == "ELF" and res["elf"]["machine"] and res["type"]["signature"]["mime"] == "application/x-elf"
    import hashlib
    assert d["sha256"] == hashlib.sha256(elf).hexdigest() and d["md5"] == hashlib.md5(elf).hexdigest()
    assert any(i["label"] == "La extensión no coincide con el contenido" and i["level"] == "bad" for i in res["indicators"])
    # El fichero no se conserva y nunca tuvo permiso de ejecución
    assert list((app.state.settings.data_dir / "forensics" / "tmp").iterdir()) == []

    r = await _upload(c, "informe.docm", _docm())
    office = r.json()["result"]
    assert office["office"]["macros"] == ["word/vbaProject.bin"] and office["office"]["external_targets"] == ["http://plantillas.example/t.dotm"]
    assert any(i["label"] == "Documento con macros VBA" for i in office["indicators"])

    r = await _upload(c, "doc.pdf", PDF)
    pdf = r.json()["result"]
    assert pdf["pdf"]["/OpenAction"] == 1 and pdf["pdf"]["/JS"] == 1 and pdf["pdf"]["/JavaScript"] == 1
    assert any(i["label"].startswith("PDF con acciones") and i["level"] == "bad" for i in pdf["indicators"])
    assert "https://descargas.example/x.exe" in pdf["strings"]["urls"]

    if shutil.which("exiftool"):
        r = await _upload(c, "imagen.png", _png_with_author())
        meta = r.json()["result"]["metadata"]
        assert meta["status"] == "ok" and meta["groups"]["PNG"]["Author"] == "Analista NEXUS"
        assert "System" not in meta["groups"]  # nada del fichero temporal

    hist = (await c.get("/api/forensics")).json()
    assert len(hist) >= 3 and hist[0]["filename"] in ("imagen.png", "doc.pdf")
    one = (await c.get(f"/api/forensics/{hist[0]['id']}")).json()
    assert one["result"]["hashes"]["sha256"] == hist[0]["sha256"]
    assert (await c.delete(f"/api/forensics/{hist[0]['id']}")).status_code == 204
    assert (await c.get(f"/api/forensics/{hist[0]['id']}")).status_code == 404


async def test_pe_and_limits(app, admin_client):
    c = admin_client
    pe = _pe_sample()
    assert pe is not None, "pip trae lanzadores PE reales (distlib)"
    if pe:
        r = await _upload(c, "factura.pdf.exe", pe.read_bytes())
        res = r.json()["result"]["pe"]
        assert res["format"] == "PE" and res["machine"].startswith("IMAGE_FILE_MACHINE") and res["sections"] and res["imports"]
        assert any(i["label"] == "Doble extensión" for i in r.json()["result"]["indicators"])
    # Nombre con ruta: sólo se guarda el nombre base
    r = await _upload(c, "../../etc/passwd", b"root:x:0:0\n")
    assert r.json()["filename"] == "passwd"
    assert (await _upload(c, "vacio.bin", b"")).status_code == 422
    app.state.settings.forensics_max_mb = 1
    assert (await _upload(c, "grande.bin", b"\x00" * ((1 << 20) + 10))).status_code == 413
    assert list((app.state.settings.data_dir / "forensics" / "tmp").iterdir()) == []


async def test_viewer_cannot_upload(app, admin_client):
    c = admin_client
    r = await c.post("/api/users", json={"username": "lector", "password": "Visor-Seguro-2026!", "role": "viewer"})
    assert r.status_code == 201, r.text
    await c.post("/api/auth/logout")
    c.cookies.clear()
    r = await c.post("/api/auth/login", json={"username": "lector", "password": "Visor-Seguro-2026!"})
    c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    assert (await _upload(c, "x.txt", b"hola")).status_code == 403
