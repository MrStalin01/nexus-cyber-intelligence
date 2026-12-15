"""MITRE ATT&CK (Enterprise) como base de conocimiento local.

- Origen: el bundle STIX 2.1 oficial de MITRE (github.com/mitre-attack/attack-stix-data). Licencia: ATT&CK Terms of Use
  (uso libre con atribución: "© The MITRE Corporation. This work is reproduced and distributed with the permission of
  The MITRE Corporation."). Se descarga sólo cuando un administrador lo confirma (~55 MB).
- Se guarda en data/attack/ y se genera un índice compacto (tácticas, técnicas, grupos y software) que es lo que usa la API.
- No se inventa nada: si el dataset no está descargado, la API lo dice.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

import httpx

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
ATTACK_SOURCE = "https://github.com/mitre-attack/attack-stix-data"
ATTACK_LICENSE = "ATT&CK® Terms of Use — © The MITRE Corporation. Reproducido y distribuido con permiso de The MITRE Corporation."
MAX_BYTES = 200 * 1024 * 1024
APPROX_SIZE = "≈55 MB"
TECH_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _ext_id(o: dict[str, Any]) -> tuple[str | None, str | None]:
    for ref in o.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url")
    return None, None


def _alive(o: dict[str, Any]) -> bool:
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def _short(text: str | None, n: int = 600) -> str:
    t = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    t = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", t).strip()
    return t if len(t) <= n else t[: n - 1].rsplit(" ", 1)[0] + "…"


def build_index(bundle: dict[str, Any]) -> dict[str, Any]:
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("El fichero no es un bundle STIX de ATT&CK.")
    objs = bundle["objects"]
    by_stix = {o["id"]: o for o in objs if isinstance(o, dict) and "id" in o}
    col = next((o for o in objs if o.get("type") == "x-mitre-collection"), {})
    matrix = next((o for o in objs if o.get("type") == "x-mitre-matrix" and _alive(o)), None)
    if matrix is None:
        raise ValueError("El bundle no contiene la matriz de ATT&CK.")

    tactics = []
    for ref in matrix.get("tactic_refs") or []:
        t = by_stix.get(ref)
        if t and _alive(t):
            tid, url = _ext_id(t)
            tactics.append({"id": tid, "shortname": t.get("x_mitre_shortname"), "name": t.get("name"), "url": url,
                            "description": _short(t.get("description"), 300)})

    techniques: dict[str, dict[str, Any]] = {}
    stix_to_tech: dict[str, str] = {}
    for o in objs:
        if o.get("type") != "attack-pattern" or not _alive(o):
            continue
        tid, url = _ext_id(o)
        if not tid or not TECH_ID.match(tid):
            continue
        techniques[tid] = {
            "id": tid, "name": o.get("name"), "url": url, "is_sub": bool(o.get("x_mitre_is_subtechnique")),
            "parent": tid.split(".")[0] if "." in tid else None,
            "tactics": [k["phase_name"] for k in o.get("kill_chain_phases") or [] if k.get("kill_chain_name") == "mitre-attack"],
            "platforms": o.get("x_mitre_platforms") or [], "description": _short(o.get("description")),
            "modified": o.get("modified"), "groups": [], "software": [], "mitigations": [],
        }
        stix_to_tech[o["id"]] = tid

    groups: dict[str, dict[str, Any]] = {}
    software: dict[str, dict[str, Any]] = {}
    mitigations: dict[str, dict[str, Any]] = {}
    stix_named: dict[str, tuple[str, str]] = {}
    for o in objs:
        typ = o.get("type")
        if typ not in ("intrusion-set", "malware", "tool", "course-of-action") or not _alive(o):
            continue
        xid, url = _ext_id(o)
        if not xid:
            continue
        base = {"id": xid, "name": o.get("name"), "url": url, "techniques": []}
        if typ == "intrusion-set":
            groups[xid] = {**base, "aliases": [a for a in o.get("aliases") or [] if a != o.get("name")], "description": _short(o.get("description"), 400)}
        elif typ == "course-of-action":
            mitigations[xid] = base
        else:
            software[xid] = {**base, "type": typ}
        stix_named[o["id"]] = (typ, xid)

    for r in objs:
        if r.get("type") != "relationship" or not _alive(r):
            continue
        rt, src, tgt = r.get("relationship_type"), r.get("source_ref"), r.get("target_ref")
        tech = stix_to_tech.get(tgt)
        if not tech or src not in stix_named:
            continue
        typ, xid = stix_named[src]
        if rt == "uses" and typ == "intrusion-set":
            groups[xid]["techniques"].append(tech)
            techniques[tech]["groups"].append(xid)
        elif rt == "uses" and typ in ("malware", "tool"):
            software[xid]["techniques"].append(tech)
            techniques[tech]["software"].append(xid)
        elif rt == "mitigates" and typ == "course-of-action":
            mitigations[xid]["techniques"].append(tech)
            techniques[tech]["mitigations"].append(xid)

    for coll in (groups, software, mitigations):
        for v in coll.values():
            v["techniques"] = sorted(set(v["techniques"]))
    for t in techniques.values():
        for k in ("groups", "software", "mitigations"):
            t[k] = sorted(set(t[k]))
    return {"name": col.get("name") or matrix.get("name"), "version": col.get("x_mitre_version"), "modified": col.get("modified"),
            "tactics": tactics, "techniques": techniques, "groups": groups, "software": software, "mitigations": mitigations}


class AttackStore:
    """Índice ATT&CK en data/attack/index.json, cargado en memoria y recargado si cambia."""

    def __init__(self, data_dir: Path):
        self.dir = data_dir / "attack"
        self.index_path = self.dir / "index.json"
        self._cache: tuple[float, dict[str, Any]] | None = None

    def load(self) -> dict[str, Any] | None:
        try:
            mtime = self.index_path.stat().st_mtime
        except FileNotFoundError:
            return None
        if self._cache is None or self._cache[0] != mtime:
            self._cache = (mtime, json.loads(self.index_path.read_text(encoding="utf-8")))
        return self._cache[1]

    def status(self) -> dict[str, Any]:
        idx = self.load()
        base = {"source": ATTACK_SOURCE, "url": ATTACK_URL, "license": ATTACK_LICENSE, "size": APPROX_SIZE, "location": str(self.dir)}
        if idx is None:
            return {**base, "installed": False}
        return {**base, "installed": True, "name": idx.get("name"), "version": idx.get("version"), "modified": idx.get("modified"),
                "downloaded_at": idx.get("downloaded_at"), "counts": {k: len(idx[k]) for k in ("tactics", "techniques", "groups", "software", "mitigations")}}

    def install_from_bytes(self, raw: bytes, downloaded_at: str) -> dict[str, Any]:
        idx = build_index(json.loads(raw))
        idx["downloaded_at"] = downloaded_at
        self.dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(idx, f, ensure_ascii=False)
        os.replace(tmp, self.index_path)
        self._cache = None
        return self.status()

    async def download(self, downloaded_at: str, transport: httpx.AsyncBaseTransport | None = None) -> dict[str, Any]:
        chunks, size = [], 0
        async with httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=10.0), follow_redirects=True, transport=transport,
                                     headers={"User-Agent": "NEXUS-Cyber-Intelligence/0.4"}) as c:
            async with c.stream("GET", ATTACK_URL) as r:
                if r.status_code != 200:
                    raise RuntimeError(f"GitHub respondió HTTP {r.status_code} al descargar ATT&CK.")
                async for chunk in r.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise RuntimeError("El fichero de ATT&CK supera el tamaño máximo esperado (200 MB).")
                    chunks.append(chunk)
        return self.install_from_bytes(b"".join(chunks), downloaded_at)


def search(idx: dict[str, Any], q: str = "", tactic: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    ql = q.strip().lower()
    out = []
    for t in idx["techniques"].values():
        if tactic and tactic not in t["tactics"]:
            continue
        if ql and ql not in t["id"].lower() and ql not in (t["name"] or "").lower() and ql not in t["description"].lower():
            continue
        out.append({k: t[k] for k in ("id", "name", "is_sub", "parent", "tactics", "platforms")} | {"groups": len(t["groups"])})
    def rank(x: dict[str, Any]) -> tuple[int, str]:
        if not ql:
            return 0, x["id"]
        return (0 if x["id"].lower().startswith(ql) else 1 if ql in (x["name"] or "").lower() else 2), x["id"]

    out.sort(key=rank)
    return out[:limit]


def matrix(idx: dict[str, Any]) -> list[dict[str, Any]]:
    cols = []
    for ta in idx["tactics"]:
        techs = [t for t in idx["techniques"].values() if ta["shortname"] in t["tactics"] and not t["is_sub"]]
        subs: dict[str, int] = {}
        for t in idx["techniques"].values():
            if t["is_sub"] and ta["shortname"] in t["tactics"]:
                subs[t["parent"]] = subs.get(t["parent"], 0) + 1
        cols.append({**{k: ta[k] for k in ("id", "shortname", "name")},
                     "techniques": sorted(({"id": t["id"], "name": t["name"], "subs": subs.get(t["id"], 0)} for t in techs), key=lambda x: x["name"] or "")})
    return cols


def technique(idx: dict[str, Any], tid: str) -> dict[str, Any] | None:
    t = idx["techniques"].get(tid.upper())
    if t is None:
        return None
    name = lambda coll, i: {"id": i, "name": idx[coll][i]["name"], "url": idx[coll][i]["url"]}  # noqa: E731
    subs = sorted(({"id": s["id"], "name": s["name"]} for s in idx["techniques"].values() if s["parent"] == t["id"]), key=lambda x: x["id"])
    return {**t, "groups": [name("groups", g) for g in t["groups"] if g in idx["groups"]],
            "software": [name("software", s) for s in t["software"] if s in idx["software"]],
            "mitigations": [name("mitigations", m) for m in t["mitigations"] if m in idx["mitigations"]],
            "subtechniques": subs, "parent_name": idx["techniques"].get(t["parent"] or "", {}).get("name")}


def groups(idx: dict[str, Any], q: str = "") -> list[dict[str, Any]]:
    ql = q.strip().lower()
    out = [{"id": g["id"], "name": g["name"], "aliases": g["aliases"], "techniques": len(g["techniques"]), "url": g["url"]}
           for g in idx["groups"].values()
           if not ql or ql in g["name"].lower() or ql in g["id"].lower() or any(ql in a.lower() for a in g["aliases"])]
    return sorted(out, key=lambda x: x["name"])


def group(idx: dict[str, Any], gid: str) -> dict[str, Any] | None:
    g = idx["groups"].get(gid.upper())
    if g is None:
        return None
    return {**g, "techniques": [{"id": t, "name": idx["techniques"][t]["name"], "tactics": idx["techniques"][t]["tactics"]}
                                for t in g["techniques"] if t in idx["techniques"]]}
