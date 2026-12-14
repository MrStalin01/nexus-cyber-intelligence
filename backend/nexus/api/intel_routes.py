"""IP Intelligence (consultas pasivas). Ver nexus/intel/ip.py para las reglas de cada fuente."""

from __future__ import annotations

import asyncio
import ipaddress
from datetime import timedelta
from typing import Any

import httpx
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


async def _run_lookup(request: Request, db: AsyncSession, user: CurrentUser, kind: str, value: str, refresh: bool,
                      wanted: list[str] | None, sources: dict[str, ipintel.Source], skip_reason) -> list[dict[str, Any]]:
    """Consulta genérica con caché por fuente (IP, dominio…). `skip_reason(src)` devuelve un motivo para no consultar."""
    transport = getattr(request.app.state, "intel_transport", None)
    rows = {r.source: r for r in (await db.execute(select(IntelCache).where(IntelCache.kind == kind, IntelCache.value == value))).scalars()}
    now = utcnow()
    todo: list[tuple[ipintel.Source, str | None]] = []
    results: dict[str, dict[str, Any]] = {}
    for src in sources.values():
        if wanted and src.id not in wanted:
            continue
        why = skip_reason(src)
        if why:
            results[src.id] = _entry(src, value, "skipped", error=why)
            continue
        key = await get_secret(request, db, src.provider) if src.provider else None
        if src.key_required and not key:
            results[src.id] = _entry(src, value, "not_configured", error="Falta la clave API (Settings → Claves API).")
            continue
        row = rows.get(src.id)
        if row and not refresh and row.status != "error" and now - row.fetched_at < CACHE_TTL:  # los errores se reintentan
            results[src.id] = _entry(src, value, row.status, row, cached=True)
            continue
        todo.append((src, key))

    outs = await asyncio.gather(*(ipintel.run_source(s, value, k, transport=transport) for s, k in todo))
    for (src, _), (status, data, err) in zip(todo, outs):
        row = rows.get(src.id) or IntelCache(kind=kind, value=value, source=src.id, requested_by=user.username, status=status)
        if status == "error" and rows.get(src.id) and rows[src.id].status == "ok":
            # No se pisa un dato bueno con un fallo puntual: se muestra el anterior con su fecha y el error actual.
            results[src.id] = _entry(src, value, "ok", rows[src.id], cached=True, error=f"Actualización fallida: {err}")
            continue
        row.status, row.data, row.error, row.fetched_at, row.requested_by = status, data, err, now, user.username
        db.add(row)
        results[src.id] = _entry(src, value, status, row)
    await db.commit()
    return [results[s] for s in sources if s in results]


async def _lookup(request: Request, db: AsyncSession, user: CurrentUser, ip: str, refresh: bool,
                  wanted: list[str] | None) -> dict[str, Any]:
    info = ipintel.classify(ip)
    rdns = await ipintel.reverse_dns(ip)
    ordered = await _run_lookup(request, db, user, "ip", ip, refresh, wanted, ipintel.SOURCES,
                                lambda src: None if info["is_public"] else "IP no pública: no se envía a servicios externos.")
    return {"ip": ip, "classification": info, "reverse_dns": rdns, "sources": ordered, "summary": summarize(ordered),
            "queried_at": utcnow()}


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
    res = await _lookup(request, db, user, ip, body.refresh, body.sources)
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


# ------------------------------------------------------------------ dominios ----
from nexus.intel import domain as dom  # noqa: E402

_LOCAL_TLDS = {"local", "localhost", "internal", "lan", "home", "arpa", "test", "invalid", "example", "corp", "intranet"}


class DomainQuery(BaseModel):
    domain: str = Field(..., max_length=300)
    refresh: bool = False
    sources: list[str] | None = None


def _norm_domain(v: str) -> str:
    try:
        return dom.normalize_domain(v)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


def summarize_domain(results: list[dict[str, Any]]) -> dict[str, Any]:
    by = {r["id"]: r["data"] for r in results if r["status"] == "ok" and r["data"]}
    s: dict[str, Any] = {}
    if "dns" in by:
        rec = by["dns"]["records"]
        s["resolves_to"] = (rec.get("A") or []) + (rec.get("AAAA") or [])
        s["mail"] = rec.get("MX") or []
        s["email"] = by["dns"]["email"]
        s["dnssec"] = by["dns"]["dnssec"]
    if "rdap" in by:
        s["registration"] = {k: by["rdap"].get(k) for k in ("registrar", "registered", "expires") if by["rdap"].get(k)}
    if "tls" in by:
        t = by["tls"]
        s["tls"] = {"valid": t["valid"], "days_left": t["days_left"], "issuer": t["issuer"], "protocol": t["protocol"], "verify_error": t.get("verify_error")}
    if "crtsh" in by:
        s["subdomains"] = by["crtsh"]["names_total"]
    return s


@router.post("/domain")
async def lookup_domain(body: DomainQuery, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                        db: AsyncSession = Depends(get_db)) -> dict:
    d = _norm_domain(body.domain)
    if body.sources and set(body.sources) - set(dom.DOMAIN_SOURCES):
        raise HTTPException(422, "Fuentes desconocidas.")
    local = d.rsplit(".", 1)[-1] in _LOCAL_TLDS
    ordered = await _run_lookup(request, db, user, "domain", d, body.refresh, body.sources, dom.DOMAIN_SOURCES,
                                lambda src: "Dominio interno: no se envía a servicios externos." if local and src.id in ("rdap", "crtsh") else None)
    await audit(db, "intel.domain", username=user.username, target=d, ip=client_ip(request),
                details={"refresh": body.refresh, "queried": [x["id"] for x in ordered if not x["cached"] and x["status"] != "skipped"]})
    return {"domain": d, "sources": ordered, "summary": summarize_domain(ordered), "queried_at": utcnow()}


@router.get("/domain/history")
async def domain_history(_: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db),
                         limit: int = Query(50, ge=1, le=500)) -> list[dict]:
    q = (select(IntelCache.value, func.max(IntelCache.fetched_at)).where(IntelCache.kind == "domain")
         .group_by(IntelCache.value).order_by(func.max(IntelCache.fetched_at).desc()).limit(limit))
    out = []
    for value, last in (await db.execute(q)).all():
        rows = {r.source: r for r in (await db.execute(select(IntelCache).where(IntelCache.kind == "domain", IntelCache.value == value))).scalars()}
        rd = rows.get("rdap")
        tls = rows.get("tls")
        out.append({"domain": value, "last": last,
                    "registrar": (rd.data or {}).get("registrar") if rd and rd.status == "ok" else None,
                    "expires": (rd.data or {}).get("expires") if rd and rd.status == "ok" else None,
                    "tls_days_left": (tls.data or {}).get("days_left") if tls and tls.status == "ok" else None})
    return out


@router.get("/domain/{domain}")
async def cached_domain(domain: str, _: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> dict:
    d = _norm_domain(domain)
    rows = {r.source: r for r in (await db.execute(select(IntelCache).where(IntelCache.kind == "domain", IntelCache.value == d))).scalars()}
    if not rows:
        raise HTTPException(404, "Este dominio no se ha consultado todavía.")
    ordered = [_entry(s, d, rows[s.id].status, rows[s.id], cached=True) if s.id in rows
               else _entry(s, d, "skipped", error="Sin datos guardados.") for s in dom.DOMAIN_SOURCES.values()]
    return {"domain": d, "sources": ordered, "summary": summarize_domain(ordered), "queried_at": max(r.fetched_at for r in rows.values())}


# ------------------------------------------------------------- threat intel ----
from urllib.parse import quote, urlparse  # noqa: E402

from nexus.intel import threat  # noqa: E402


class IocQuery(BaseModel):
    indicator: str = Field(..., max_length=2048)
    refresh: bool = False
    sources: list[str] | None = None


def _classify_ioc(v: str) -> tuple[str, str]:
    try:
        return threat.classify_indicator(v)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


def _threat_view(kind: str, value: str, ordered: list[dict[str, Any]], srcs: dict[str, ipintel.Source]) -> dict[str, Any]:
    for r in ordered:
        tpl = srcs[r["id"]].link
        r["link"] = tpl.format(ip=quote(value, safe="")) if tpl else None
    info: dict[str, Any] = {"type": kind}
    if kind == "ip":
        info.update(ipintel.classify(value))
    return {"indicator": value, "type": kind, "info": info, "sources": ordered, "summary": threat.summarize_threat(kind, ordered)}


@router.get("/threat/sources")
async def threat_sources(request: Request, _: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> list[dict]:
    out = []
    for s in threat.CATALOG:
        out.append({**s, "configured": bool(await get_secret(request, db, s["provider"])) if s["provider"] else None})
    return out


@router.post("/threat")
async def lookup_threat(body: IocQuery, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                        db: AsyncSession = Depends(get_db)) -> dict:
    kind, value = _classify_ioc(body.indicator)
    srcs, private_ok = threat.sources_for(kind)
    if body.sources and set(body.sources) - set(srcs):
        raise HTTPException(422, "Fuentes desconocidas o no aplicables a este tipo de indicador.")
    internal = False
    if kind == "ip":
        internal = not ipintel.classify(value)["is_public"]
    elif kind in ("domain", "url"):
        host = value if kind == "domain" else (urlparse(value).hostname or "")
        internal = host.rsplit(".", 1)[-1] in _LOCAL_TLDS or _is_private_host(host)
    ordered = await _run_lookup(request, db, user, "ioc", value, body.refresh, body.sources, srcs,
                                lambda src: "Indicador interno: sólo se consulta en tus instancias propias (MISP/OpenCTI)."
                                if internal and not private_ok[src.id] else None)
    await audit(db, "intel.threat", username=user.username, target=value[:200], ip=client_ip(request),
                details={"type": kind, "refresh": body.refresh, "queried": [x["id"] for x in ordered if not x["cached"] and x["status"] != "skipped"]})
    return {**_threat_view(kind, value, ordered, srcs), "queried_at": utcnow()}


def _is_private_host(host: str) -> bool:
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return False


@router.get("/threat/history")
async def threat_history(_: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db),
                         limit: int = Query(50, ge=1, le=500)) -> list[dict]:
    q = (select(IntelCache.value, func.max(IntelCache.fetched_at)).where(IntelCache.kind == "ioc")
         .group_by(IntelCache.value).order_by(func.max(IntelCache.fetched_at).desc()).limit(limit))
    out = []
    for value, last in (await db.execute(q)).all():
        rows = (await db.execute(select(IntelCache).where(IntelCache.kind == "ioc", IntelCache.value == value))).scalars().all()
        try:
            kind, _ = threat.classify_indicator(value)
        except ValueError:
            continue
        res = [{"id": r.source, "status": r.status, "data": r.data} for r in rows]
        s = threat.summarize_threat(kind, res)
        out.append({"indicator": value, "type": kind, "last": last, "verdict": s["verdict"], "malware": s["malware"][:3]})
    return out


@router.get("/threat/lookup")
async def cached_threat(indicator: str = Query(..., max_length=2048), _: CurrentUser = Depends(get_current_user),
                        db: AsyncSession = Depends(get_db)) -> dict:
    """Sólo lo guardado en caché (no consulta fuentes externas)."""
    kind, value = _classify_ioc(indicator)
    srcs, _p = threat.sources_for(kind)
    rows = {r.source: r for r in (await db.execute(select(IntelCache).where(IntelCache.kind == "ioc", IntelCache.value == value))).scalars()}
    if not rows:
        raise HTTPException(404, "Este indicador no se ha consultado todavía.")
    ordered = [_entry(s, value, rows[s.id].status, rows[s.id], cached=True) if s.id in rows
               else _entry(s, value, "skipped", error="Sin datos guardados.") for s in srcs.values()]
    return {**_threat_view(kind, value, ordered, srcs), "queried_at": max(r.fetched_at for r in rows.values())}


# ---------------------------------------------------------------- MITRE ATT&CK ----
from nexus.intel import attack as attk  # noqa: E402


class AttackDownload(BaseModel):
    confirm: bool = False


def _attack_idx(request: Request) -> dict[str, Any]:
    idx = request.app.state.attack.load()
    if idx is None:
        raise HTTPException(409, "ATT&CK no está descargado. Un administrador puede descargarlo desde Threat Intelligence → ATT&CK.")
    return idx


@router.get("/attack")
async def attack_status(request: Request, _: CurrentUser = Depends(get_current_user)) -> dict:
    return request.app.state.attack.status()


@router.post("/attack/download")
async def attack_download(body: AttackDownload, request: Request, admin: CurrentUser = Depends(require_role("admin")),
                          db: AsyncSession = Depends(get_db)) -> dict:
    store = request.app.state.attack
    if not body.confirm:
        # Plan: qué se descarga, de dónde, cuánto ocupa y dónde se guarda. Requiere confirmación explícita.
        return {"confirm_required": True, **store.status()}
    try:
        st = await store.download(utcnow().isoformat(), transport=getattr(request.app.state, "attack_transport", None))
    except (httpx.HTTPError, RuntimeError, ValueError) as exc:
        await audit(db, "intel.attack.download", username=admin.username, ip=client_ip(request), outcome="error", details={"error": str(exc)[:300]})
        raise HTTPException(502, f"No se pudo descargar ATT&CK: {exc}") from None
    await audit(db, "intel.attack.download", username=admin.username, ip=client_ip(request), details={"version": st.get("version")})
    return st


@router.get("/attack/matrix")
async def attack_matrix(request: Request, _: CurrentUser = Depends(get_current_user)) -> dict:
    idx = _attack_idx(request)
    return {"version": idx.get("version"), "modified": idx.get("modified"), "tactics": attk.matrix(idx)}


@router.get("/attack/techniques")
async def attack_techniques(request: Request, q: str = Query("", max_length=100), tactic: str | None = Query(None, max_length=60),
                            _: CurrentUser = Depends(get_current_user)) -> list[dict]:
    return attk.search(_attack_idx(request), q, tactic)


@router.get("/attack/techniques/{tid}")
async def attack_technique(tid: str, request: Request, _: CurrentUser = Depends(get_current_user)) -> dict:
    t = attk.technique(_attack_idx(request), tid)
    if t is None:
        raise HTTPException(404, "Técnica no encontrada en la versión descargada de ATT&CK.")
    return t


@router.get("/attack/groups")
async def attack_groups(request: Request, q: str = Query("", max_length=100), _: CurrentUser = Depends(get_current_user)) -> list[dict]:
    return attk.groups(_attack_idx(request), q)


@router.get("/attack/groups/{gid}")
async def attack_group(gid: str, request: Request, _: CurrentUser = Depends(get_current_user)) -> dict:
    g = attk.group(_attack_idx(request), gid)
    if g is None:
        raise HTTPException(404, "Grupo no encontrado.")
    return g


# ------------------------------------------------------------ Geo Intelligence

from nexus.intel import geo as geointel  # noqa: E402


@router.get("/geo")
async def geo_layer(_: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db),
                    limit: int = Query(2000, ge=1, le=10000)) -> dict:
    """Capa geográfica con lo ya guardado (IP investigadas + IOC de tipo IP). No consulta fuentes externas."""
    ip_rows = (await db.execute(select(IntelCache).where(IntelCache.kind == "ip", IntelCache.source == geointel.GEO_SOURCE)
                                .order_by(IntelCache.fetched_at.desc()).limit(limit))).scalars().all()
    ioc_rows = (await db.execute(select(IntelCache).where(IntelCache.kind == "ioc").order_by(IntelCache.fetched_at.desc())
                                 .limit(limit * 10))).scalars().all()
    return geointel.build_geo(list(ip_rows), list(ioc_rows))
