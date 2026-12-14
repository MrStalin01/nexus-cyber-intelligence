"""Cliente de la API local de OWASP ZAP que NEXUS ejecuta como trabajo (`python -m nexus.tools.zap_runner`).

- Sólo habla con ZAP en 127.0.0.1 (el daemon que arranca NEXUS) usando la clave de data/zap.key (nunca en argv).
- spider: rastreo (spider tradicional limitado al subárbol de la URL) + escaneo pasivo; no envía ataques.
- active: además, escaneo activo con la política por defecto de ZAP (inyecta cargas de prueba). Sólo se llega aquí
  desde un trabajo que pasó el Scope Guard, con confirmación explícita y contra objetivos no marcados como producción.
Escribe el resultado en zap.json y una línea «PROGRESS n» para la barra de progreso.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import httpx

RISK_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}


class Zap:
    def __init__(self, base: str, key: str, client: httpx.Client | None = None):
        self.base = base.rstrip("/")
        self.key = key
        self.c = client or httpx.Client(timeout=60.0, trust_env=False)  # nunca a través de un proxy

    def get(self, path: str, **params: Any) -> dict[str, Any]:
        r = self.c.get(f"{self.base}/JSON/{path}/", params={**params, "apikey": self.key})
        if r.status_code == 403 or (r.status_code >= 400 and "api_key" in r.text.lower()):
            raise RuntimeError("ZAP rechazó la clave API (¿lo arrancó NEXUS?).")
        if r.status_code >= 400:
            raise RuntimeError(f"ZAP respondió HTTP {r.status_code} en {path}: {r.text[:200]}")
        return r.json()


def progress(pct: int, msg: str) -> None:
    print(f"PROGRESS {pct} {msg}", flush=True)


def wait(zap: Zap, view: str, scan_id: str, lo: int, hi: int, label: str, deadline: float, sleep: float) -> bool:
    """Espera a que termine un escaneo. Devuelve False si se agotó el tiempo (el escaneo se detiene y se sigue)."""
    while True:
        st = int(zap.get(view, scanId=scan_id).get("status", "0"))
        progress(lo + (hi - lo) * st // 100, f"{label} {st}%")
        if st >= 100:
            return True
        if time.time() > deadline:
            zap.get(view.replace("/view/status", "/action/stop"), scanId=scan_id)
            print(f"{label}: tiempo máximo alcanzado; se detiene y se recogen las alertas obtenidas.", flush=True)
            return False
        time.sleep(sleep)


def run(zap: Zap, url: str, mode: str, max_minutes: int, max_depth: int, out: Path, sleep: float = 2.0) -> dict[str, Any]:
    deadline = time.time() + max_minutes * 60
    version = zap.get("core/view/version").get("version")
    print(f"ZAP {version} · objetivo {url} · modo {mode}", flush=True)
    zap.get("core/action/accessUrl", url=url, followRedirects="true")
    zap.get("spider/action/setOptionMaxDepth", Integer=str(max_depth))
    zap.get("spider/action/setOptionMaxDuration", Integer=str(max(1, max_minutes // (2 if mode == "active" else 1))))
    sid = str(zap.get("spider/action/scan", url=url, recurse="true", subtreeOnly="true").get("scan"))
    complete = wait(zap, "spider/view/status", sid, 0, 40 if mode == "active" else 70, "Spider", deadline, sleep)
    urls = zap.get("spider/view/results", scanId=sid).get("results", [])
    print(f"Spider: {len(urls)} URL encontradas", flush=True)
    while int(zap.get("pscan/view/recordsToScan").get("recordsToScan", "0")) > 0 and time.time() < deadline:
        progress(75 if mode != "active" else 45, "Escaneo pasivo…")
        time.sleep(sleep)
    if mode == "active":
        aid = str(zap.get("ascan/action/scan", url=url, recurse="true", inScopeOnly="false").get("scan"))
        complete = wait(zap, "ascan/view/status", aid, 50, 95, "Escaneo activo", deadline, sleep) and complete
    raw = zap.get("core/view/alerts", baseurl=url, start="0", count="5000").get("alerts", [])
    alerts = parse_alerts(raw)
    result = {"tool": "zap", "url": url, "mode": mode, "zap_version": version, "urls_found": len(urls), "urls": urls[:500], "complete": complete,
              "alerts": alerts, "total": len(alerts), "by_risk": {k: sum(1 for a in alerts if a["risk"] == k) for k in RISK_ORDER}}
    out.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    progress(100, "Terminado")
    return result


def parse_alerts(raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrupa las alertas de ZAP por regla y riesgo (una regla suele dispararse en muchas URL)."""
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for a in raw:
        if not isinstance(a, dict):
            continue
        key = (str(a.get("pluginId") or a.get("alertRef") or a.get("alert")), str(a.get("risk")))
        g = groups.setdefault(key, {"plugin_id": a.get("pluginId"), "name": a.get("alert") or a.get("name"), "risk": a.get("risk"),
                                    "confidence": a.get("confidence"), "cwe": a.get("cweid"), "wasc": a.get("wascid"),
                                    "description": (a.get("description") or "").strip()[:800], "solution": (a.get("solution") or "").strip()[:800],
                                    "reference": (a.get("reference") or "").strip()[:600], "instances": []})
        if len(g["instances"]) < 50:
            g["instances"].append({k: a.get(k) for k in ("url", "method", "param", "evidence") if a.get(k)})
        g["count"] = g.get("count", 0) + 1
    return sorted(groups.values(), key=lambda g: (RISK_ORDER.get(g["risk"], 9), g["name"] or ""))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="zap_runner")
    ap.add_argument("--zap", default="http://127.0.0.1:8090")
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--mode", choices=["spider", "active"], default="spider")
    ap.add_argument("--max-minutes", type=int, default=20)
    ap.add_argument("--max-depth", type=int, default=5)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if not a.zap.startswith(("http://127.0.0.1:", "http://localhost:")):
        print("Sólo se admite el ZAP local de NEXUS.", file=sys.stderr)
        return 2
    try:
        key = Path(a.key_file).read_text().strip()
        run(Zap(a.zap, key), a.url, a.mode, a.max_minutes, a.max_depth, Path(a.out))
    except (httpx.HTTPError, RuntimeError, TimeoutError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
