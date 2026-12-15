"""File Forensics: análisis ESTÁTICO de un fichero. Nunca se ejecuta, ni se abre con la aplicación asociada.

- Tipo real por firma (magic bytes) con una tabla propia y, si está, libmagic (`file`), comparado con la extensión.
- MD5, SHA-1, SHA-256 y entropía.
- Metadatos con ExifTool (proceso aparte, sin shell, con límite de tiempo y memoria).
- PE (pefile) y ELF (pyelftools): cabeceras, secciones con entropía, importaciones, firmas y marcadores típicos de packers.
- Cadenas e indicadores: URL, dominios, IP, correos, rutas, claves de registro; APIs sospechosas; macros en Office;
  acciones automáticas en PDF; doble extensión.
Todo indicador es una pista para el analista, no un veredicto.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import re
import resource
import shutil
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

CHUNK = 1 << 20
MAX_STRINGS = 400

# (desplazamiento, firma, tipo, mime, extensiones habituales)
SIGNATURES: list[tuple[int, bytes, str, str, tuple[str, ...]]] = [
    (0, b"MZ", "Ejecutable de Windows (PE/MZ)", "application/vnd.microsoft.portable-executable", ("exe", "dll", "sys", "scr", "cpl", "ocx", "com", "efi")),
    (0, b"\x7fELF", "Ejecutable ELF (Linux/Unix)", "application/x-elf", ("", "so", "elf", "bin", "o", "ko")),
    (0, b"\xca\xfe\xba\xbe", "Mach-O universal / clase Java", "application/x-mach-binary", ("", "class", "dylib")),
    (0, b"\xcf\xfa\xed\xfe", "Ejecutable Mach-O 64 bits", "application/x-mach-binary", ("", "dylib")),
    (0, b"%PDF-", "Documento PDF", "application/pdf", ("pdf",)),
    (0, b"PK\x03\x04", "Archivo ZIP (o formato basado en ZIP)", "application/zip", ("zip", "jar", "apk", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "epub", "xpi", "whl")),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Documento OLE2 (Office 97-2003, MSI)", "application/x-ole-storage", ("doc", "xls", "ppt", "msi", "msg", "pub")),
    (0, b"Rar!\x1a\x07", "Archivo RAR", "application/vnd.rar", ("rar",)),
    (0, b"7z\xbc\xaf\x27\x1c", "Archivo 7-Zip", "application/x-7z-compressed", ("7z",)),
    (0, b"\x1f\x8b", "Comprimido gzip", "application/gzip", ("gz", "tgz")),
    (0, b"BZh", "Comprimido bzip2", "application/x-bzip2", ("bz2", "tbz2")),
    (0, b"\xfd7zXZ\x00", "Comprimido XZ", "application/x-xz", ("xz", "txz")),
    (257, b"ustar", "Archivo tar", "application/x-tar", ("tar",)),
    (0, b"\x89PNG\r\n\x1a\n", "Imagen PNG", "image/png", ("png",)),
    (0, b"\xff\xd8\xff", "Imagen JPEG", "image/jpeg", ("jpg", "jpeg", "jfif")),
    (0, b"GIF87a", "Imagen GIF", "image/gif", ("gif",)),
    (0, b"GIF89a", "Imagen GIF", "image/gif", ("gif",)),
    (0, b"II*\x00", "Imagen TIFF", "image/tiff", ("tif", "tiff", "dng", "nef", "cr2")),
    (0, b"MM\x00*", "Imagen TIFF", "image/tiff", ("tif", "tiff")),
    (0, b"BM", "Imagen BMP", "image/bmp", ("bmp", "dib")),
    (0, b"\x00\x00\x01\x00", "Icono de Windows", "image/x-icon", ("ico",)),
    (0, b"{\\rtf", "Documento RTF", "application/rtf", ("rtf", "doc")),
    (0, b"ID3", "Audio MP3", "audio/mpeg", ("mp3",)),
    (0, b"OggS", "Contenedor Ogg", "audio/ogg", ("ogg", "oga", "ogv", "opus")),
    (0, b"fLaC", "Audio FLAC", "audio/flac", ("flac",)),
    (0, b"\x1aE\xdf\xa3", "Contenedor Matroska/WebM", "video/x-matroska", ("mkv", "webm")),
    (0, b"SQLite format 3\x00", "Base de datos SQLite", "application/vnd.sqlite3", ("db", "sqlite", "sqlite3")),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "Acceso directo de Windows (LNK)", "application/x-ms-shortcut", ("lnk",)),
    (0, b"MSCF", "Archivo CAB de Microsoft", "application/vnd.ms-cab-compressed", ("cab",)),
    (0, b"#!", "Script con intérprete (shebang)", "text/x-script", ("sh", "py", "pl", "rb", "")),
    (0, b"\x00asm", "Módulo WebAssembly", "application/wasm", ("wasm",)),
    (0, b"dex\n", "Bytecode Dalvik (Android)", "application/x-dex", ("dex",)),
]
_RIFF = {b"WAVE": ("Audio WAV", "audio/wav", ("wav",)), b"AVI ": ("Vídeo AVI", "video/x-msvideo", ("avi",)), b"WEBP": ("Imagen WebP", "image/webp", ("webp",))}
_EXEC_EXT = {"exe", "dll", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "msi", "lnk", "jar", "cpl", "sh", "elf", "apk"}

SUSPICIOUS_APIS = {
    "inyección de código": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext",
                            "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "RtlCreateUserThread"],
    "carga dinámica / evasión": ["LoadLibraryA", "LoadLibraryW", "GetProcAddress", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                                 "NtQueryInformationProcess", "VirtualProtect"],
    "persistencia / registro": ["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW", "CreateServiceA", "CreateServiceW"],
    "red / descarga": ["URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenW", "InternetReadFile", "WinHttpOpen",
                       "WSAStartup", "connect", "HttpSendRequestA", "HttpSendRequestW"],
    "teclado / captura": ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState", "BitBlt"],
    "cifrado": ["CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW", "BCryptEncrypt"],
    "ejecución de procesos": ["CreateProcessA", "CreateProcessW", "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW"],
}
PACKER_SECTIONS = {"UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".petite": "Petite", ".themida": "Themida",
                   ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".MPRESS1": "MPRESS", ".MPRESS2": "MPRESS", "nsp0": "NsPack", ".enigma1": "Enigma"}
PDF_KEYS = ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/RichMedia", "/XFA", "/SubmitForm", "/URI", "/ObjStm", "/AcroForm"]

_RE_URL = re.compile(rb"\b(?:https?|ftp)://[\w.-]{1,253}(?::\d{1,5})?(?:/[\w./%?&=+#~:@!$,;-]*)?", re.I)
_RE_EMAIL = re.compile(rb"\b[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b")
_RE_IPV4 = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_RE_REG = re.compile(rb"\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[\w\\ .-]{3,200}", re.I)
_RE_WINPATH = re.compile(rb"\b[A-Z]:\\(?:[\w .-]+\\)*[\w .-]+\.\w{1,5}\b", re.I)
_RE_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_RE_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def file_hashes(path: Path) -> tuple[dict[str, str], float, bytes]:
    """Hashes, entropía de Shannon (bits/byte) y los primeros 4 KiB."""
    md5, sha1, sha256 = hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256()
    counts = [0] * 256
    total = 0
    head = b""
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            if not head:
                head = chunk[:4096]
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            for b, n in Counter(chunk).items():
                counts[b] += n
            total += len(chunk)
    ent = -sum((n / total) * math.log2(n / total) for n in counts if n) if total else 0.0
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}, round(ent, 3), head


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in Counter(data).values()), 3)


def detect_type(head: bytes) -> dict[str, Any] | None:
    if head[:4] == b"RIFF" and head[8:12] in _RIFF:
        name, mime, exts = _RIFF[head[8:12]]
        return {"description": name, "mime": mime, "extensions": list(exts)}
    if head[4:8] == b"ftyp":
        return {"description": "Contenedor ISO (MP4/MOV/HEIC)", "mime": "video/mp4", "extensions": ["mp4", "m4a", "m4v", "mov", "heic", "3gp"]}
    for off, sig, name, mime, exts in SIGNATURES:
        if head[off:off + len(sig)] == sig:
            return {"description": name, "mime": mime, "extensions": list(exts)}
    sample = head[:2048]
    if sample and all(32 <= b < 127 or b in (9, 10, 13) for b in sample):
        return {"description": "Texto (ASCII)", "mime": "text/plain", "extensions": []}
    return None


async def libmagic(path: Path) -> str | None:
    """Descripción de libmagic vía `file` (sólo lee cabeceras; no ejecuta el fichero)."""
    exe = shutil.which("file")
    if not exe:
        return None
    try:
        proc = await asyncio.create_subprocess_exec(exe, "--brief", "--", str(path), stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.DEVNULL, preexec_fn=_limits)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
    except (OSError, TimeoutError):
        return None
    return out.decode(errors="replace").strip()[:300] or None


def _limits() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (1024 << 20, 1024 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))


async def exiftool_metadata(exe: str | None, path: Path, timeout: float = 60) -> dict[str, Any]:
    if not exe:
        return {"status": "not_installed", "error": "ExifTool no está instalado (Tool Manager)."}
    try:
        proc = await asyncio.create_subprocess_exec(exe, "-json", "-G1", "-a", "-s", "-api", "LargeFileSupport=1", "--", str(path),
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, preexec_fn=_limits)
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        return {"status": "error", "error": f"ExifTool superó {int(timeout)} s."}
    except OSError as exc:
        return {"status": "error", "error": str(exc)}
    try:
        data = json.loads(out or b"[]")[0]
    except (ValueError, IndexError):
        return {"status": "error", "error": (err.decode(errors="replace").strip() or "Salida de ExifTool ilegible.")[:500]}
    groups: dict[str, dict[str, Any]] = {}
    for k, v in data.items():
        if k == "SourceFile":
            continue
        g, _, tag = k.partition(":") if ":" in k else ("General", "", k)
        if g in ("System", "ExifTool"):  # rutas, permisos y fechas del fichero temporal: no son del original
            continue
        if isinstance(v, str) and v.startswith("(Binary data"):
            v = "(datos binarios)"
        groups.setdefault(g, {})[tag] = v if isinstance(v, (str, int, float, bool)) or v is None else json.dumps(v)[:500]
    return {"status": "ok", "groups": groups, "count": sum(len(x) for x in groups.values())}


def analyze_pe(path: Path) -> dict[str, Any]:
    import pefile

    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[x] for x in (
            "IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_EXPORT", "IMAGE_DIRECTORY_ENTRY_SECURITY", "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR")])
    except pefile.PEFormatError as exc:
        return {"format": "PE", "error": f"Cabecera PE no válida: {exc}"}
    try:
        fh = pe.FILE_HEADER
        oh = pe.OPTIONAL_HEADER
        machine = pefile.MACHINE_TYPE.get(fh.Machine, hex(fh.Machine))
        sections = []
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode(errors="replace")
            ch = s.Characteristics
            sections.append({"name": name, "virtual_size": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData, "entropy": round(s.get_entropy(), 3),
                             "exec": bool(ch & 0x20000000), "write": bool(ch & 0x80000000)})
        imports: dict[str, list[str]] = {}
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode(errors="replace")
            imports[dll] = [(i.name.decode(errors="replace") if i.name else f"ordinal {i.ordinal}") for i in entry.imports][:300]
        exports = [e.name.decode(errors="replace") for e in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) if e.name][:200]
        sec_dir = oh.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        try:
            imphash = pe.get_imphash() or None
        except Exception:  # noqa: BLE001 - imphash es opcional
            imphash = None
        flat = {f for fs in imports.values() for f in fs}
        apis = {cat: sorted(flat & set(names)) for cat, names in SUSPICIOUS_APIS.items()}
        return {
            "format": "PE", "machine": machine, "is_dll": pe.is_dll(), "is_driver": pe.is_driver(), "is_64": oh.Magic == 0x20B,
            "dotnet": oh.DATA_DIRECTORY[14].VirtualAddress != 0,
            "compile_time": fh.TimeDateStamp, "subsystem": pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, str(oh.Subsystem)),
            "entry_point": hex(oh.AddressOfEntryPoint), "image_base": hex(oh.ImageBase), "imphash": imphash,
            "signed": sec_dir.VirtualAddress != 0 and sec_dir.Size > 0,
            "sections": sections, "imports": imports, "import_count": len(flat), "exports": exports,
            "suspicious_apis": {k: v for k, v in apis.items() if v},
            "packers": sorted({PACKER_SECTIONS[s["name"]] for s in sections if s["name"] in PACKER_SECTIONS}),
            "overlay": max(0, path.stat().st_size - (pe.get_overlay_data_start_offset() or path.stat().st_size)),
        }
    finally:
        pe.close()


def analyze_elf(path: Path) -> dict[str, Any]:
    from elftools.common.exceptions import ELFError
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    try:
        with path.open("rb") as fh:
            elf = ELFFile(fh)
            sections = []
            for s in elf.iter_sections():
                if not s.name:
                    continue
                flags = s["sh_flags"]
                data = s.data() if s["sh_type"] != "SHT_NOBITS" and s["sh_size"] < 64 << 20 else b""
                sections.append({"name": s.name, "size": s["sh_size"], "entropy": entropy(data), "exec": bool(flags & 0x4), "write": bool(flags & 0x1)})
            needed: list[str] = []
            for s in elf.iter_sections():
                if isinstance(s, DynamicSection):
                    needed += [t.needed for t in s.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            imported: list[str] = []
            for name in (".dynsym",):
                s = elf.get_section_by_name(name)
                if isinstance(s, SymbolTableSection):
                    imported = sorted({sym.name for sym in s.iter_symbols() if sym.name and sym["st_shndx"] == "SHN_UNDEF"})[:400]
            interp = next((seg.get_interp_name() for seg in elf.iter_segments() if seg["p_type"] == "PT_INTERP"), None)
            has_symtab = elf.get_section_by_name(".symtab") is not None
            nx = not any(seg["p_type"] == "PT_GNU_STACK" and seg["p_flags"] & 0x1 for seg in elf.iter_segments())
            return {
                "format": "ELF", "machine": elf.get_machine_arch(), "class": elf.elfclass, "type": elf["e_type"],
                "entry_point": hex(elf["e_entry"]), "interpreter": interp, "static": interp is None and not needed,
                "stripped": not has_symtab, "pie": elf["e_type"] == "ET_DYN", "nx_stack": nx,
                "sections": sections, "needed": needed, "imported_symbols": imported,
                "packers": ["UPX"] if any(s["name"].startswith("UPX") for s in sections) else [],
            }
    except ELFError as exc:
        return {"format": "ELF", "error": f"Cabecera ELF no válida: {exc}"}


def _is_global_ip(s: str) -> bool:
    try:
        return ipaddress.ip_address(s).is_global
    except ValueError:
        return False


def extract_strings(path: Path, max_bytes: int = 32 << 20) -> tuple[dict[str, list[str]], int, bytes]:
    """IOC en cadenas ASCII y UTF-16LE (sólo los primeros `max_bytes`). Devuelve también los bytes leídos para otras búsquedas."""
    with path.open("rb") as fh:
        raw = fh.read(max_bytes)
    chunks = [m.group() for m in _RE_ASCII.finditer(raw)] + [m.group().replace(b"\x00", b"") for m in _RE_UTF16.finditer(raw)]
    text = b"\n".join(chunks)
    def uniq(it, limit=100) -> list[str]:
        out: list[str] = []
        for x in it:
            s = x.decode(errors="replace").strip().rstrip(".,;)")
            if s and s not in out:
                out.append(s)
            if len(out) >= limit:
                break
        return out
    urls = uniq(m.group() for m in _RE_URL.finditer(text))
    ips = [ip for ip in uniq(m.group() for m in _RE_IPV4.finditer(text)) if _is_global_ip(ip)]
    return {"urls": urls, "ips": ips, "emails": uniq(m.group() for m in _RE_EMAIL.finditer(text)),
            "registry": uniq((m.group() for m in _RE_REG.finditer(text)), 50),
            "paths": uniq((m.group() for m in _RE_WINPATH.finditer(text)), 50)}, len(chunks), raw


def office_info(path: Path) -> dict[str, Any] | None:
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
    except (zipfile.BadZipFile, OSError):
        return None
    ooxml = any(n.startswith(("word/", "xl/", "ppt/")) for n in names) or "[Content_Types].xml" in names
    macros = [n for n in names if n.lower().endswith("vbaproject.bin")]
    ext_rels = []
    if ooxml:
        try:
            with zipfile.ZipFile(path) as z:
                for n in names:
                    if n.endswith(".rels") and z.getinfo(n).file_size < 2 << 20:
                        body = z.read(n)
                        ext_rels += [m.decode(errors="replace") for m in re.findall(rb'Target="(https?://[^"]{1,300})"[^>]*TargetMode="External"', body)]
        except (zipfile.BadZipFile, OSError, KeyError):
            pass
    return {"entries": len(names), "ooxml": ooxml, "macros": macros, "external_targets": ext_rels[:30],
            "executables_inside": [n for n in names if n.rsplit(".", 1)[-1].lower() in _EXEC_EXT][:30]}


def pdf_info(raw: bytes) -> dict[str, int]:
    return {k: c for k in PDF_KEYS if (c := len(re.findall(re.escape(k.encode()) + rb"(?![A-Za-z])", raw)))}


def indicators(filename: str, ftype: dict[str, Any] | None, ent: float, pe: dict | None, elf: dict | None, office: dict | None,
               pdf: dict | None, strings: dict[str, list[str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    add = lambda level, label, detail="": out.append({"level": level, "label": label, "detail": detail})  # noqa: E731
    parts = filename.lower().rsplit(".", 2)
    ext = parts[-1] if len(parts) > 1 else ""
    if len(parts) == 3 and parts[-1] in _EXEC_EXT and len(parts[-2]) <= 4:
        add("bad", "Doble extensión", f"«{filename}» termina en .{parts[-1]} tras .{parts[-2]}")
    if ftype and ftype["extensions"] and ext and ext not in ftype["extensions"]:
        lvl = "bad" if ftype["mime"] in ("application/vnd.microsoft.portable-executable", "application/x-elf") else "warn"
        add(lvl, "La extensión no coincide con el contenido", f".{ext} pero el contenido es {ftype['description']}")
    if ent >= 7.2:
        add("warn", "Entropía muy alta", f"{ent} bits/byte: cifrado, comprimido o empaquetado")
    for info in (pe, elf):
        if not info:
            continue
        if info.get("packers"):
            add("warn", "Empaquetador detectado", ", ".join(info["packers"]))
        hot = [s["name"] for s in info.get("sections", []) if s.get("exec") and s.get("write")]
        if hot:
            add("warn", "Sección ejecutable y escribible", ", ".join(hot))
        high = [s["name"] for s in info.get("sections", []) if s.get("exec") and s.get("entropy", 0) >= 7.0]
        if high:
            add("warn", "Código con entropía alta", ", ".join(high))
    if pe and not pe.get("error"):
        for cat, apis in pe.get("suspicious_apis", {}).items():
            add("bad" if cat == "inyección de código" else "info", f"APIs de {cat}", ", ".join(apis[:8]))
        if pe.get("import_count", 1) <= 5 and not pe.get("dotnet"):
            add("warn", "Muy pocas importaciones", f"{pe.get('import_count')} funciones: típico de código empaquetado")
        if not pe.get("signed"):
            add("info", "Sin firma Authenticode", "No hay directorio de certificados")
        if pe.get("overlay", 0) > 0:
            add("info", "Datos añadidos al final (overlay)", f"{pe['overlay']} bytes")
    if elf and not elf.get("error") and elf.get("stripped"):
        add("info", "Binario sin símbolos (stripped)")
    if office:
        if office["macros"]:
            add("bad", "Documento con macros VBA", ", ".join(office["macros"]))
        if office["external_targets"]:
            add("warn", "Plantillas o vínculos externos", ", ".join(office["external_targets"][:3]))
        if office["executables_inside"]:
            add("warn", "Ejecutables o scripts dentro del archivo", ", ".join(office["executables_inside"][:5]))
    if pdf:
        auto = [k for k in ("/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch") if k in pdf]
        if auto:
            add("bad" if "/Launch" in auto or ("/OpenAction" in auto and ("/JS" in auto or "/JavaScript" in auto)) else "warn",
                "PDF con acciones automáticas o JavaScript", ", ".join(f"{k}×{pdf[k]}" for k in auto))
        if "/EmbeddedFile" in pdf:
            add("warn", "PDF con ficheros incrustados", f"/EmbeddedFile×{pdf['/EmbeddedFile']}")
    if strings["urls"]:
        add("info", "URL en las cadenas", f"{len(strings['urls'])} encontradas")
    if strings["ips"]:
        add("info", "IP públicas en las cadenas", ", ".join(strings["ips"][:5]))
    return out


async def analyze(path: Path, filename: str, exiftool: str | None) -> dict[str, Any]:
    """Análisis completo. `path` es una copia en cuarentena (sin permiso de ejecución)."""
    loop = asyncio.get_running_loop()
    hashes, ent, head = await loop.run_in_executor(None, file_hashes, path)
    ftype = detect_type(head)
    magic_desc = await libmagic(path)
    pe = await loop.run_in_executor(None, analyze_pe, path) if head[:2] == b"MZ" else None
    elf = await loop.run_in_executor(None, analyze_elf, path) if head[:4] == b"\x7fELF" else None
    office = await loop.run_in_executor(None, office_info, path) if head[:4] == b"PK\x03\x04" else None
    strings, n_strings, raw = await loop.run_in_executor(None, extract_strings, path)
    pdf = pdf_info(raw) if head[:5] == b"%PDF-" else None
    meta = await exiftool_metadata(exiftool, path)
    return {
        "filename": filename, "size": path.stat().st_size, "hashes": hashes, "entropy": ent,
        "type": {"signature": ftype, "libmagic": magic_desc, "extension": filename.rsplit(".", 1)[-1].lower() if "." in filename else ""},
        "pe": pe, "elf": elf, "office": office, "pdf": pdf, "strings": {**strings, "total": n_strings},
        "metadata": meta, "indicators": indicators(filename, ftype, ent, pe, elf, office, pdf, strings),
    }
