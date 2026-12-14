"""IP Intelligence (consultas pasivas). Ver nexus/intel/ip.py para las reglas de cada fuente."""

from __future__ import annotations

import asyncio
import ipaddress
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.api.settings_routes import get_secret
from nexus.core.audit import audit
from nexus.core.auth import CurrentUser, client_ip, get_current_user, require_role
from nexus.db.models import IntelCache, utcnow
from nexus.db.session import get_db
from nexus.intel import ip as ipintel

router = APIRouter(prefix="/api/intel", tags=["intel"])
CACHE_TTL = timedelta(hours=24)


class IpQuery(BaseModel):
    ip: str = Field(..., max_length=64)
    refresh: bool = False
    sources: list[str] | None = None


def _norm_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise HTTPException(422, "Introduce una dirección IPv4 o IPv6 válida (sin rangos ni puertos).") from None


def _entry(src: ipintel.Source, ip: str, status: str, row: IntelCache | None = None, cached: bool = False,
           error: str | None = None) -> dict[str, Any]:
    return {"id": src.id, "name": src.name, "what": src.what, "provider": src.provider, "key_required": src.key_required,
            "link": src.link.format(ip=ip), "status": row.status if row else status, "data": row.data if row else None,
            "error": (row.error if row else None) or error, "fetched_at": row.fetched_at if row else None, "cached": cached}


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Resumen con la fuente de cada dato. Sólo copia valores presentes en las respuestas."""
    by = {r["id"]: r for r in results if r["status"] == "ok" and r["data"]}
    s: dict[str, Any] = {}
    if "ipinfo" in by:
        d = by["ipinfo"]["data"]
        if "lat" in d:
            s["geo"] = {"lat": d["lat"], "lon": d["lon"], "city": d.get("city"), "region": d.get("region"), "country": d.get("country"),
                        "source": "ipinfo", "fetched_at": by["ipinfo"]["fetched_at"],
                        "accuracy": "Aproximada (nivel ciudad o peor). IPinfo no publica radio de precisión; no es una ubicación física."}
        if d.get("asn"):
            s["asn"] = {"asn": d["asn"], "name": d.get("as_name"), "source": "ipinfo"}
        if d.get("hostname"):
            s["hostname"] = {"value": d["hostname"], "source": "ipinfo"}
    if "asn" not in s and "virustotal" in by and by["virustotal"]["data"].get("asn"):
        d = by["virustotal"]["data"]
        s["asn"] = {"asn": f"AS{d['asn']}", "name": d.get("as_owner"), "source": "virustotal"}
    if "rdap" in by:
        d = by["rdap"]["data"]
        s["network"] = {"name": d.get("name"), "cidr": d.get("cidr"), "organization": d.get("organization"),
                        "country": d.get("country"), "abuse_email": d.get("abuse_email"), "source": "rdap"}
    signals = []
    if "abuseipdb" in by:
        d = by["abuseipdb"]["data"]
        signals.append({"source": "abuseipdb", "label": "Confianza de abuso", "value": f"{d.get('abuseConfidenceScore', 0)} %",
                        "level": "bad" if d.get("abuseConfidenceScore", 0) >= 50 else "warn" if d.get("abuseConfidenceScore", 0) > 0 else "ok",
                        "detail": f"{d.get('totalReports', 0)} denuncias de {d.get('numDistinctUsers', 0)} usuarios (90 días)"})
    if "virustotal" in by:
        st = by["virustotal"]["data"].get("last_analysis_stats") or {}
        mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
        total = sum(v for v in st.values() if isinstance(v, int))
        signals.append({"source": "virustotal", "label": "Motores que la marcan", "value": f"{mal + sus} / {total}",
                        "level": "bad" if mal >= 3 else "warn" if mal + sus > 0 else "ok", "detail": f"{mal} maliciosa, {sus} sospechosa"})
    if "otx" in by:
        n = by["otx"]["data"].get("pulse_count", 0)
        signals.append({"source": "otx", "label": "Pulsos OTX", "value": str(n), "level": "warn" if n else "ok",
                        "detail": "Informes de amenazas que mencionan la IP"})
    if "tor" in by:
        ex = by["tor"]["data"].get("is_exit_node")
        signals.append({"source": "tor", "label": "Nodo de salida Tor", "value": "Sí" if ex else "No", "level": "warn" if ex else "ok", "detail": ""})
    if "internetdb" in by:
        d = by["internetdb"]["data"]
        signals.append({"source": "internetdb", "label": "Puertos / CVE vistos por Shodan", "value": f"{len(d['ports'])} / {len(d['vulns'])}",
                        "level": "warn" if d["vulns"] else "ok", "detail": ", ".join(map(str, d["ports"][:12]))})
    s["signals"] = signals
    return s


async def _lookup(request: Request, db: AsyncSession, user: CurrentUser, ip: str, refresh: bool,
                  wanted: list[str] | None, transport=None) -> dict[str, Any]:
    info = ipintel.classify(ip)
    rdns = await ipintel.reverse_dns(ip)
    rows = {r.source: r for r in (await db.execute(select(IntelCache).where(IntelCache.kind == "ip", IntelCache.value == ip))).scalars()}
    now = utcnow()
    todo: list[tuple[ipintel.Source, str | None]] = []
    results: dict[str, dict[str, Any]] = {}
    for src in ipintel.SOURCES.values():
        if wanted and src.id not in wanted:
            continue
        if not info["is_public"]:
            results[src.id] = _entry(src, ip, "skipped", error="IP no pública: no se envía a servicios externos.")
            continue
        key = await get_secret(request, db, src.provider) if src.provider else None
        if src.key_required and not key:
            results[src.id] = _entry(src, ip, "not_configured", error="Falta la clave API (Settings → Claves API).")
            continue
        row = rows.get(src.id)
        if row and not refresh and row.status != "error" and now - row.fetched_at < CACHE_TTL:  # los errores se reintentan
            results[src.id] = _entry(src, ip, row.status, row, cached=True)
            continue
        todo.append((src, key))

    outs = await asyncio.gather(*(ipintel.run_source(s, ip, k, transport=transport) for s, k in todo))
    for (src, _), (status, data, err) in zip(todo, outs):
        row = rows.get(src.id) or IntelCache(kind="ip", value=ip, source=src.id, requested_by=user.username, status=status)
        if status == "error" and rows.get(src.id) and rows[src.id].status == "ok":
            # No se pisa un dato bueno con un fallo puntual: se muestra el anterior con su fecha y el error actual.
            results[src.id] = _entry(src, ip, "ok", rows[src.id], cached=True, error=f"Actualización fallida: {err}")
            continue
        row.status, row.data, row.error, row.fetched_at, row.requested_by = status, data, err, now, user.username
        db.add(row)
        results[src.id] = _entry(src, ip, status, row)
    await db.commit()
    ordered = [results[s] for s in ipintel.SOURCES if s in results]
    return {"ip": ip, "classification": info, "reverse_dns": rdns, "sources": ordered, "summary": summarize(ordered),
            "queried_at": now}


@router.get("/sources")
async def sources(request: Request, _: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> list[dict]:
    out = []
    for s in ipintel.SOURCES.values():
        configured = bool(await get_secret(request, db, s.provider)) if s.provider else None
        out.append({"id": s.id, "name": s.name, "what": s.what, "provider": s.provider, "key_required": s.key_required, "configured": configured})
    return out


@router.post("/ip")
async def lookup_ip(body: IpQuery, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                    db: AsyncSession = Depends(get_db)) -> dict:
    ip = _norm_ip(body.ip)
    if body.sources:
        unknown = set(body.sources) - set(ipintel.SOURCES)
        if unknown:
            raise HTTPException(422, f"Fuentes desconocidas: {', '.join(sorted(unknown))}")
    res = await _lookup(request, db, user, ip, body.refresh, body.sources, getattr(request.app.state, "intel_transport", None))
    await audit(db, "intel.ip", username=user.username, target=ip, ip=client_ip(request),
                details={"refresh": body.refresh, "queried": [s["id"] for s in res["sources"] if s["status"] in ("ok", "no_data", "error") and not s["cached"]]})
    return res


@router.get("/ip/history")
async def ip_history(_: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db),
                     limit: int = Query(50, ge=1, le=500)) -> list[dict]:
    q = (select(IntelCache.value, func.max(IntelCache.fetched_at).label("last"), func.count().label("n"))
         .where(IntelCache.kind == "ip").group_by(IntelCache.value).order_by(func.max(IntelCache.fetched_at).desc()).limit(limit))
    rows = (await db.execute(q)).all()
    out = []
    for value, last, n in rows:
        cached = {r.source: r for r in (await db.execute(select(IntelCache).where(IntelCache.kind == "ip", IntelCache.value == value))).scalars()}
        ipi = cached.get("ipinfo")
        abuse = cached.get("abuseipdb")
        out.append({"ip": value, "last": last, "sources": n,
                    "country": (ipi.data or {}).get("country") if ipi and ipi.status == "ok" else None,
                    "org": (ipi.data or {}).get("org") if ipi and ipi.status == "ok" else None,
                    "abuse_score": (abuse.data or {}).get("abuseConfidenceScore") if abuse and abuse.status == "ok" else None})
    return out


@router.get("/ip/{ip}")
async def cached_ip(ip: str, request: Request, user: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> dict:
    """Sólo lo que ya está guardado (no consulta fuentes externas): útil para el rol lector."""
    ip = _norm_ip(ip)
    rows = {r.source: r for r in (await db.execute(select(IntelCache).where(IntelCache.kind == "ip", IntelCache.value == ip))).scalars()}
    if not rows:
        raise HTTPException(404, "Esta IP no se ha consultado todavía.")
    ordered = [_entry(s, ip, rows[s.id].status, rows[s.id], cached=True) if s.id in rows
               else _entry(s, ip, "skipped", error="Sin datos guardados (no se consultó: faltaba la clave o no estaba seleccionada).")
               for s in ipintel.SOURCES.values()]
    return {"ip": ip, "classification": ipintel.classify(ip), "reverse_dns": None, "sources": ordered,
            "summary": summarize(ordered), "queried_at": max(r.fetched_at for r in rows.values())}
