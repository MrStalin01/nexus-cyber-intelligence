"""Geo Intelligence: capa geográfica propia construida SÓLO con datos ya obtenidos por NEXUS.

- Puntos: IP públicas investigadas cuya consulta a IPinfo devolvió coordenadas. La geolocalización IP es aproximada
  (nivel ciudad o peor; a veces es la sede del proveedor), nunca una ubicación física exacta.
- Países: recuento de IP investigadas e IOC de tipo IP por país, según el campo `country` de IPinfo.
- IOC: veredicto calculado con las fuentes CTI guardadas para esa IP (si se consultó en Threat Intelligence).
No hace consultas externas: cada dato lleva su fuente y su fecha de obtención.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any

from nexus.intel import threat

GEO_SOURCE = "ipinfo"
ACCURACY = ("Ubicación aproximada derivada de la IP (nivel ciudad o peor, a veces la sede del proveedor o del ASN). "
            "No es la posición física del equipo ni de su usuario.")


def build_geo(ip_rows: list[Any], ioc_rows: list[Any]) -> dict[str, Any]:
    """ip_rows: filas IntelCache kind='ip' (sólo se usan las de IPinfo con status ok).
    ioc_rows: filas IntelCache kind='ioc' (se usan las de indicadores IP para el veredicto)."""
    geo: dict[str, dict[str, Any]] = {}
    for r in ip_rows:
        if r.source != GEO_SOURCE or r.status != "ok" or not r.data:
            continue
        geo[r.value] = {"data": r.data, "fetched_at": r.fetched_at}

    by_ioc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    ioc_last: dict[str, datetime] = {}
    for r in ioc_rows:
        try:
            kind, _ = threat.classify_indicator(r.value)
        except ValueError:
            continue
        if kind != "ip":
            continue
        by_ioc[r.value].append({"id": r.source, "status": r.status, "data": r.data})
        if r.fetched_at and (r.value not in ioc_last or r.fetched_at > ioc_last[r.value]):
            ioc_last[r.value] = r.fetched_at
    verdicts = {ip: threat.summarize_threat("ip", res) for ip, res in by_ioc.items()}

    points: list[dict[str, Any]] = []
    countries: dict[str, dict[str, int]] = defaultdict(lambda: {"ips": 0, "iocs": 0, "malicious": 0, "suspicious": 0})
    for ip, g in geo.items():
        d = g["data"]
        v = verdicts.get(ip)
        cc = d.get("country") if isinstance(d.get("country"), str) and len(d["country"]) == 2 else None
        if cc:
            c = countries[cc.upper()]
            c["ips"] += 1
            if v:
                c["iocs"] += 1
                if v["verdict"] in ("malicious", "suspicious"):
                    c[v["verdict"]] += 1
        if isinstance(d.get("lat"), (int, float)) and isinstance(d.get("lon"), (int, float)):
            points.append({
                "ip": ip, "lat": d["lat"], "lon": d["lon"], "city": d.get("city"), "region": d.get("region"), "country": cc,
                "org": d.get("org"), "source": GEO_SOURCE, "fetched_at": g["fetched_at"],
                "ioc": {"verdict": v["verdict"], "malware": v["malware"][:3], "checked_at": ioc_last.get(ip)} if v else None,
            })
    points.sort(key=lambda p: p["fetched_at"], reverse=True)
    # IOC de tipo IP que aún no tienen geolocalización guardada: se listan para poder localizarlos a petición.
    unlocated = [{"ip": ip, "verdict": v["verdict"], "checked_at": ioc_last.get(ip)} for ip, v in verdicts.items() if ip not in geo]
    unlocated.sort(key=lambda x: x["checked_at"] or datetime.min, reverse=True)
    dates = [g["fetched_at"] for g in geo.values()]
    return {
        "points": points,
        "countries": dict(sorted(countries.items(), key=lambda kv: (-kv[1]["ips"], kv[0]))),
        "unlocated_iocs": unlocated,
        "source": {"id": GEO_SOURCE, "name": "IPinfo", "link": "https://ipinfo.io",
                   "oldest": min(dates) if dates else None, "newest": max(dates) if dates else None},
        "accuracy": ACCURACY,
    }
