"""IP Intelligence: clasificación local + consultas pasivas a fuentes públicas o con clave.

Reglas:
- Nunca se inventan datos: cada fuente devuelve `ok` con lo que respondió, `no_data`, `not_configured` (falta clave),
  `skipped` (IP privada/reservada: no se envía a terceros) o `error` con el motivo.
- Cada resultado lleva la fuente y la fecha de obtención. La geolocalización IP es aproximada (nivel ciudad o peor).
- Consultar una IP envía esa IP al proveedor: se indica en la interfaz.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx

UA = {"User-Agent": "NEXUS-Cyber-Intelligence/0.4"}


class NoData(Exception):
    """La fuente respondió, pero no tiene información sobre esta IP."""


def classify(ip: str) -> dict[str, Any]:
    a = ipaddress.ip_address(ip)
    kind = ("loopback" if a.is_loopback else "private" if a.is_private else "link_local" if a.is_link_local
            else "multicast" if a.is_multicast else "reserved" if (a.is_reserved or a.is_unspecified) else "public" if a.is_global else "special")
    out: dict[str, Any] = {"ip": str(a), "version": a.version, "kind": kind, "is_public": a.is_global}
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        out["ipv4_mapped"] = str(a.ipv4_mapped)
    return out


async def reverse_dns(ip: str, timeout: float = 3.0) -> str | None:
    loop = asyncio.get_running_loop()
    try:
        name, _, _ = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), timeout)
        return name
    except (OSError, asyncio.TimeoutError):
        return None


# ---------------------------------------------------------------- fuentes ----
Fetch = Callable[[httpx.AsyncClient, str, str | None], Awaitable[dict[str, Any]]]


@dataclass(frozen=True)
class Source:
    id: str
    name: str
    provider: str | None  # id del proveedor en Settings → Claves API (None = sin clave)
    key_required: bool
    fetch: Fetch
    what: str
    link: str  # página pública con el detalle de la IP ({ip})


def _check(r: httpx.Response) -> None:
    if r.status_code == 404:
        raise NoData()
    if r.status_code in (401, 403):
        raise RuntimeError(f"Clave rechazada (HTTP {r.status_code}).")
    if r.status_code == 429:
        raise RuntimeError("Límite de peticiones alcanzado (HTTP 429).")
    if r.status_code >= 400:
        raise RuntimeError(f"HTTP {r.status_code}.")


async def _rdap(c: httpx.AsyncClient, ip: str, key: str | None) -> dict[str, Any]:
    r = await c.get(f"https://rdap.org/ip/{ip}", follow_redirects=True, headers={"Accept": "application/rdap+json"})
    _check(r)
    return parse_rdap(r.json())


def _vcard(entity: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    va = entity.get("vcardArray")
    if isinstance(va, list) and len(va) == 2 and isinstance(va[1], list):
        for item in va[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "email", "org") and isinstance(item[3], str):
                out.setdefault(item[0], item[3])
    return out


def parse_rdap(d: dict[str, Any]) -> dict[str, Any]:
    cidrs = [f"{x.get('v4prefix') or x.get('v6prefix')}/{x.get('length')}" for x in d.get("cidr0_cidrs", []) if x.get("length") is not None]
    org = abuse = None
    stack = list(d.get("entities", []))
    while stack:
        e = stack.pop(0)
        roles = e.get("roles", [])
        vc = _vcard(e)
        if "abuse" in roles and not abuse and vc.get("email"):
            abuse = vc["email"]
        if ("registrant" in roles or "administrative" in roles) and not org and (vc.get("fn") or vc.get("org")):
            org = vc.get("org") or vc.get("fn")
        stack.extend(e.get("entities", []))
    events = {ev.get("eventAction"): ev.get("eventDate") for ev in d.get("events", []) if isinstance(ev, dict)}
    return {k: v for k, v in {
        "handle": d.get("handle"), "name": d.get("name"), "range": f"{d.get('startAddress')} – {d.get('endAddress')}" if d.get("startAddress") else None,
        "cidr": cidrs or None, "country": d.get("country"), "type": d.get("type"), "organization": org, "abuse_email": abuse,
        "registered": events.get("registration"), "last_changed": events.get("last changed"),
        "rir": (d.get("port43") or None),
    }.items() if v}


async def _ipinfo(c: httpx.AsyncClient, ip: str, key: str | None) -> dict[str, Any]:
    r = await c.get(f"https://ipinfo.io/{ip}/json", headers={"Authorization": f"Bearer {key}"} if key else {})
    _check(r)
    d = r.json()
    if d.get("bogon"):
        raise NoData()
    out = {k: d.get(k) for k in ("hostname", "city", "region", "country", "postal", "timezone", "org", "anycast") if d.get(k) not in (None, "")}
    if isinstance(d.get("loc"), str) and "," in d["loc"]:
        lat, lon = d["loc"].split(",", 1)
        out["lat"], out["lon"] = float(lat), float(lon)
    if isinstance(d.get("org"), str) and d["org"].startswith("AS"):
        asn, _, name = d["org"].partition(" ")
        out["asn"], out["as_name"] = asn, name
    if isinstance(d.get("privacy"), dict):  # sólo en planes de pago
        out["privacy"] = {k: v for k, v in d["privacy"].items() if isinstance(v, bool)}
    return out


async def _internetdb(c: httpx.AsyncClient, ip: str, key: str | None) -> dict[str, Any]:
    r = await c.get(f"https://internetdb.shodan.io/{ip}")
    _check(r)
    d = r.json()
    return {k: d.get(k) or [] for k in ("ports", "hostnames", "tags", "vulns", "cpes")}


async def _abuseipdb(c: httpx.AsyncClient, ip: str, key: str | None) -> dict[str, Any]:
    r = await c.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": key or "", "Accept": "application/json"})
    _check(r)
    d = r.json().get("data", {})
    return {k: d.get(k) for k in ("abuseConfidenceScore", "totalReports", "numDistinctUsers", "lastReportedAt", "isTor",
                                  "isWhitelisted", "usageType", "isp", "domain", "countryCode", "hostnames") if k in d}


async def _virustotal(c: httpx.AsyncClient, ip: str, key: str | None) -> dict[str, Any]:
    r = await c.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers={"x-apikey": key or ""})
    _check(r)
    a = r.json().get("data", {}).get("attributes", {})
    out = {k: a.get(k) for k in ("last_analysis_stats", "reputation", "as_owner", "asn", "country", "network", "last_analysis_date") if k in a}
    if isinstance(out.get("last_analysis_date"), int):
        out["last_analysis_date"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(out["last_analysis_date"]))
    return out


async def _otx(c: httpx.AsyncClient, ip: str, key: str | None) -> dict[str, Any]:
    kind = "IPv6" if ":" in ip else "IPv4"
    r = await c.get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{ip}/general", headers={"X-OTX-API-KEY": key or ""})
    _check(r)
    d = r.json()
    pi = d.get("pulse_info") or {}
    pulses = [{"name": p.get("name"), "id": p.get("id"), "created": p.get("created"), "tags": (p.get("tags") or [])[:8]}
              for p in (pi.get("pulses") or [])[:10] if isinstance(p, dict)]
    return {"pulse_count": pi.get("count", 0), "pulses": pulses, "reputation": d.get("reputation"),
            "country": d.get("country_name"), "asn": d.get("asn")}


_TOR: dict[str, Any] = {"at": 0.0, "ips": frozenset()}


async def _tor(c: httpx.AsyncClient, ip: str, key: str | None) -> dict[str, Any]:
    if time.time() - _TOR["at"] > 3600:
        r = await c.get("https://check.torproject.org/torbulkexitlist")
        _check(r)
        _TOR["ips"] = frozenset(x.strip() for x in r.text.splitlines() if x.strip() and not x.startswith("#"))
        _TOR["at"] = time.time()
    return {"is_exit_node": ip in _TOR["ips"], "list_size": len(_TOR["ips"])}


SOURCES: dict[str, Source] = {s.id: s for s in [
    Source("rdap", "RDAP (registros regionales)", None, False, _rdap, "Red, rango, organización, país de registro y contacto de abuso", "https://rdap.org/ip/{ip}"),
    Source("ipinfo", "IPinfo", "ipinfo", False, _ipinfo, "Geolocalización aproximada, ASN, organización, DNS inverso", "https://ipinfo.io/{ip}"),
    Source("internetdb", "Shodan InternetDB", None, False, _internetdb, "Puertos y vulnerabilidades vistos por Shodan (sin clave)", "https://internetdb.shodan.io/{ip}"),
    Source("tor", "Tor Project (lista de nodos de salida)", None, False, _tor, "Si la IP es un nodo de salida de Tor", "https://metrics.torproject.org/rs.html#search/{ip}"),
    Source("abuseipdb", "AbuseIPDB", "abuseipdb", True, _abuseipdb, "Reputación y denuncias de abuso (90 días)", "https://www.abuseipdb.com/check/{ip}"),
    Source("virustotal", "VirusTotal", "virustotal", True, _virustotal, "Detecciones de motores y reputación", "https://www.virustotal.com/gui/ip-address/{ip}"),
    Source("otx", "AlienVault OTX", "otx", True, _otx, "Pulsos de amenazas que mencionan la IP", "https://otx.alienvault.com/indicator/ip/{ip}"),
]}


def _ipv4_transport() -> httpx.AsyncBaseTransport:
    # local_address="0.0.0.0" obliga a usar IPv4. httpx no implementa «Happy Eyeballs»: si el equipo tiene IPv6
    # configurado pero sin salida real, la conexión por IPv6 se queda colgada hasta el timeout.
    return httpx.AsyncHTTPTransport(local_address="0.0.0.0")


async def run_source(src: Source, ip: str, key: str | None, timeout: float = 15.0,
                     transport: httpx.AsyncBaseTransport | None = None) -> tuple[str, dict[str, Any] | None, str | None]:
    """Devuelve (status, data, error). Si la conexión falla, reintenta una vez forzando IPv4."""
    attempts = [transport] if transport is not None else [None, "ipv4"]
    last_exc: Exception | None = None
    for i, t in enumerate(attempts):
        try:
            tr = _ipv4_transport() if t == "ipv4" else t
            async with httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=7.0), headers=UA, transport=tr) as c:
                data = await src.fetch(c, ip, key)
            return ("ok", data, None) if data else ("no_data", None, None)
        except NoData:
            return "no_data", None, None
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            last_exc = exc
            continue
        except httpx.HTTPError as exc:
            return "error", None, f"No se pudo contactar con {src.name}: {exc.__class__.__name__}."
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            return "error", None, str(exc)[:300]
    tried = "también por IPv4" if len(attempts) > 1 else ""
    return "error", None, (f"No se pudo conectar con {src.name} ({last_exc.__class__.__name__}{', ' + tried if tried else ''}). "
                           "Revisa la salida a Internet, el proxy (HTTPS_PROXY) o el cortafuegos.")
