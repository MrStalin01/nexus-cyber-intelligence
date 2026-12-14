"""Instalación, actualización y desinstalación gestionadas de herramientas.

Flujo:
1. `build_plan()` calcula, sin ejecutar nada, los pasos exactos (argv) para esta plataforma.
2. La interfaz muestra el plan; el usuario confirma enviando el `plan_id` (hash del plan mostrado).
3. Se crea un trabajo y el supervisor ejecuta los pasos en orden con salida en vivo.

Métodos:
- apt:       a través de `nexus-pkg-helper` (script root con lista blanca de paquetes, vía `sudo -n`).
             Si el helper no está configurado, el plan lo indica y da el comando para ejecutarlo a mano.
- venv-git:  git clone en tools/<id>/src + venv propio en tools/<id>/venv + lanzador en tools/<id>/bin.
- venv-pip:  venv propio + pip install de paquetes fijados en el manifiesto.
- git:       sólo clonado (datos).
- npm-git:   git clone + npm ci (servicios Node como God's Eye View).
- docker:    docker pull / docker rmi de la imagen declarada.
- go-release/manual/winget: no automatizados; el plan explica cómo hacerlo.

Nada de lo que se ejecuta procede del usuario: repos, paquetes e imágenes vienen del manifiesto versionado.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from nexus.tools.service import node_problem
from nexus.tools.base import InstallStep, ToolAdapter, current_platform, linux_distro

Op = Literal["install", "update", "uninstall"]
OPS: tuple[Op, ...] = ("install", "update", "uninstall")

HELPER_PATH = "/usr/local/lib/nexus/nexus-pkg-helper"
_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,99}$")
_REPO_RE = re.compile(r"^https://(github\.com|gitlab\.com)/[\w.-]+/[\w.-]+?(\.git)?$")
_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[\w.-]+)?$")


@dataclass
class PlanStep:
    description: str
    argv: list[str] | None = None  # None = paso interno (Python) o manual
    cwd: str | None = None
    internal: str | None = None  # "write_launcher" | "remove_dir"
    internal_args: dict[str, Any] = field(default_factory=dict)
    manual: bool = False


@dataclass
class InstallPlan:
    tool_id: str
    op: Op
    method: str | None
    supported: bool
    reason: str | None
    requires_root: bool
    steps: list[PlanStep]
    packages: list[str] = field(default_factory=list)
    location: str | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def plan_id(self) -> str:
        payload = json.dumps([self.tool_id, self.op, self.method, [asdict(s) for s in self.steps]], sort_keys=True)
        return hashlib.sha256(payload.encode()).hexdigest()[:24]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["plan_id"] = self.plan_id
        return d


def helper_available() -> bool:
    return os.path.isfile(HELPER_PATH) and shutil.which("sudo") is not None


def _select_step(adapter: ToolAdapter) -> tuple[str | None, InstallStep | None]:
    install = adapter.manifest.install
    plat = current_platform()
    keys = [linux_distro() or "", "debian"] if plat == "linux" else [plat]
    for k in keys:
        if k and install.get(k):
            # El primer paso define el método principal.
            return k, install[k][0]
    if install.get("docker"):
        return "docker", install["docker"][0]
    return None, None


def build_plan(adapter: ToolAdapter, op: Op, managed: dict[str, Any] | None, settings) -> InstallPlan:
    m = adapter.manifest
    tid = m.id
    base = settings.tools_dir / tid
    src, venv, bindir = base / "src", base / "venv", base / "bin"
    py = sys.executable

    def unsupported(reason: str, method: str | None = None, steps: list[PlanStep] | None = None) -> InstallPlan:
        return InstallPlan(tid, op, method, False, reason, False, steps or [])

    if op == "uninstall":
        if not managed:
            return unsupported("Sólo se pueden desinstalar desde NEXUS las herramientas que instaló NEXUS.")
        method = managed["method"]
        if method == "apt":
            pkgs = managed["packages"]
            if not helper_available():
                return unsupported("El helper de paquetes no está configurado.", method,
                                   [PlanStep(f"Ejecuta manualmente: sudo apt-get remove {' '.join(pkgs)}", manual=True)])
            return InstallPlan(tid, op, method, True, None, True,
                               [PlanStep(f"Desinstalar con apt: {' '.join(pkgs)}", ["sudo", "-n", HELPER_PATH, "remove", *pkgs])], pkgs)
        if method == "docker":
            image = managed["packages"][0]
            return InstallPlan(tid, op, method, True, None, False,
                               [PlanStep(f"Eliminar la imagen {image}", ["docker", "rmi", image])], [image])
        return InstallPlan(tid, op, method, True, None, False,
                           [PlanStep(f"Eliminar la carpeta gestionada {base}", internal="remove_dir", internal_args={"path": str(base)})],
                           location=str(base))

    key, step = _select_step(adapter)
    if step is None:
        return unsupported(f"No hay método de instalación definido para {current_platform()}.")
    if op == "update" and not managed and step.method not in ("apt",):
        return unsupported("Esta herramienta no la instaló NEXUS: actualízala con el mismo método con el que se instaló.", step.method)

    notes = [step.notes] if step.notes else []
    method = step.method
    if step.python_max and method in ("venv-git", "venv-pip"):
        py = pick_python(step.python_max)
        if py is None:
            return unsupported(f"Sus dependencias necesitan Python ≤ {step.python_max} y no se encontró ninguno "
                               f"(p. ej. sudo apt install python{step.python_max}-venv).", method)
        if py != sys.executable:
            notes.append(f"Se usa {py} porque sus dependencias fijadas no admiten versiones de Python más nuevas.")

    if method == "apt":
        pkgs = step.packages
        if not pkgs or not all(_PKG_RE.match(p) for p in pkgs):
            return unsupported("Lista de paquetes inválida en el manifiesto.", method)
        verb = "install" if op == "install" else "upgrade"
        human = f"sudo apt-get install {'--only-upgrade ' if op == 'update' else ''}{' '.join(pkgs)}"
        if not helper_available():
            return unsupported(
                "La instalación con apt desde NEXUS necesita el helper de paquetes (ver docs/TOOLS.md). "
                f"También puedes ejecutar en una terminal: {human}", method,
                [PlanStep(f"Manual: {human}", manual=True)])
        return InstallPlan(tid, op, method, True, None, True,
                           [PlanStep(f"{'Instalar' if op == 'install' else 'Actualizar'} con apt: {' '.join(pkgs)}",
                                     ["sudo", "-n", HELPER_PATH, verb, *pkgs])], pkgs, notes=notes)

    if method in ("venv-git", "git", "npm-git"):
        if not step.repo or not _REPO_RE.match(step.repo):
            return unsupported("Repositorio inválido en el manifiesto.", method)
        git = shutil.which("git")
        if git is None:
            return unsupported("Falta git (sudo apt install git).", method)
        steps: list[PlanStep] = []
        if op == "install":
            if src.exists():
                return unsupported(f"Ya existe {src}. Usa «Actualizar» o desinstala primero.", method)
            steps.append(PlanStep(f"Clonar {step.repo}", [git, "clone", "--depth", "1", step.repo, str(src)]))
        else:
            steps.append(PlanStep("Actualizar el código (git pull)", [git, "-C", str(src), "pull", "--ff-only"]))
        if method == "venv-git":
            if op == "install":
                steps.append(PlanStep("Crear entorno virtual propio", [py, "-m", "venv", str(venv)]))
            steps.append(PlanStep("Instalar dependencias en el venv (requirements.txt o el propio paquete)",
                                  internal="pip_install_src", internal_args={"venv": str(venv), "src": str(src)}))
            if not step.entrypoint or not (step.entrypoint.script or step.entrypoint.console):
                return unsupported("El manifiesto no indica cómo lanzar la herramienta.", method)
            steps.append(PlanStep(f"Crear lanzador {bindir / m.executables[0]}", internal="write_launcher",
                                  internal_args={"bindir": str(bindir), "name": m.executables[0], "venv": str(venv),
                                                 "src": str(src), **step.entrypoint.model_dump()}))
        if method == "npm-git":
            npm = shutil.which("npm")
            if npm is None:
                return unsupported("Falta npm (sudo apt install npm). God's Eye View necesita Node 24.14+ con npm.", method)
            engines = m.service.node_engines if m.service else None
            if engines and (problem := node_problem(engines)):
                return unsupported(f"{problem} Instala Node desde nodejs.org o con nvm y vuelve a intentarlo.", method)
            steps.append(PlanStep("Instalar dependencias (npm ci)", [npm, "ci", "--no-audit", "--no-fund"], cwd=str(src)))
        return InstallPlan(tid, op, method, True, None, False, steps, location=str(base), notes=notes)

    if method == "venv-pip":
        pkgs = step.packages
        if not pkgs or not all(_PKG_RE.match(p) for p in pkgs) or not step.entrypoint or not step.entrypoint.console:
            return unsupported("Manifiesto venv-pip incompleto.", method)
        steps = []
        if op == "install":
            if base.exists():
                return unsupported(f"Ya existe {base}. Usa «Actualizar» o desinstala primero.", method)
            steps.append(PlanStep("Crear entorno virtual propio", [py, "-m", "venv", str(venv)]))
        steps.append(PlanStep(f"pip install {' '.join(pkgs)}",
                              [str(venv / "bin" / "pip"), "install", *(["--upgrade"] if op == "update" else []), *pkgs]))
        steps.append(PlanStep(f"Crear lanzador {bindir / m.executables[0]}", internal="write_launcher",
                              internal_args={"bindir": str(bindir), "name": m.executables[0], "venv": str(venv),
                                             "src": str(src), **step.entrypoint.model_dump()}))
        return InstallPlan(tid, op, method, True, None, False, steps, pkgs, location=str(base), notes=notes)

    if method == "docker" and step.image:
        if not _IMAGE_RE.match(step.image):
            return unsupported("Imagen inválida en el manifiesto.", method)
        if shutil.which("docker") is None:
            return unsupported("Docker no está instalado.", method)
        return InstallPlan(tid, op, method, True, None, False,
                           [PlanStep(f"Descargar la imagen {step.image}", ["docker", "pull", step.image])], [step.image], notes=notes)

    return unsupported(
        {"go-release": "Instalación desde releases de GitHub aún no automatizada: usa el paquete de tu distribución (en Kali, apt).",
         "manual": step.notes or "Instalación manual.",
         "winget": "winget sólo aplica a Windows."}.get(method, "Método no automatizado."), method,
        [PlanStep(step.notes or "Instalación manual", manual=True)])


# --------------------------------------------------------------------- pasos internos


def pick_python(maximum: str) -> str | None:
    """El intérprete python3.X más reciente del PATH que no supere `maximum` (y no anterior a 3.9)."""
    top = int(maximum.split(".")[1])
    cur = sys.version_info
    if cur.major == 3 and cur.minor <= top:
        return sys.executable
    for minor in range(top, 8, -1):
        found = shutil.which(f"python3.{minor}")
        if found:
            return found
    return None


def write_launcher(bindir: str, name: str, venv: str, src: str, script: str | None, console: str | None,
                   tools_root: Path) -> str:
    bdir = Path(bindir)
    _assert_inside(bdir, tools_root)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError("Nombre de lanzador inválido.")
    bdir.mkdir(parents=True, exist_ok=True)
    target = bdir / name
    if console:
        exe = Path(venv) / "bin" / console
        body = f'#!/bin/sh\nexec "{exe}" "$@"\n'
    else:
        if not script or ".." in Path(script).parts:
            raise ValueError("Script de entrada inválido.")
        body = f'#!/bin/sh\ncd "{src}" && exec "{Path(venv) / "bin" / "python"}" "{Path(src) / script}" "$@"\n'
    target.write_text(body, encoding="utf-8")
    target.chmod(0o755)
    return str(target)


def pip_install_argv(venv: str, src: str) -> list[str]:
    pip = str(Path(venv) / "bin" / "pip")
    req = Path(src) / "requirements.txt"
    if req.is_file():
        return [pip, "install", "-r", str(req)]
    return [pip, "install", src]


def remove_dir(path: str, tools_root: Path) -> None:
    p = Path(path)
    _assert_inside(p, tools_root)
    if p.exists():
        shutil.rmtree(p)


def _assert_inside(path: Path, root: Path) -> None:
    rp, rr = path.resolve(), root.resolve()
    if rp == rr or rr not in rp.parents:
        raise ValueError(f"Ruta fuera de la carpeta de herramientas: {path}")


def apt_packages_from_manifests(adapters: list[ToolAdapter]) -> list[str]:
    """Lista blanca para el helper: todos los paquetes apt declarados en los manifiestos."""
    pkgs: set[str] = set()
    for a in adapters:
        for steps in a.manifest.install.values():
            for s in steps:
                if s.method == "apt":
                    pkgs.update(p for p in s.packages if _PKG_RE.match(p))
    return sorted(pkgs)
