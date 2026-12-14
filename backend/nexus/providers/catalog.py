"""Catálogo de proveedores con clave API y pruebas reales de funcionamiento.

Cada prueba hace la llamada más barata posible al proveedor y devuelve (ok, mensaje). Si un proveedor no
tiene prueba implementada todavía, se indica así; nunca se da por buena una clave sin comprobarla.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import httpx

TestFn = Callable[[httpx.AsyncClient, str], Awaitable[tuple[bool, str]]]


@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    category: str
    used_by: list[str]
    docs: str
    signup: str
    free_tier: bool
    test: TestFn | None = None
    notes: str = ""
    fields: list[str] = field(default_factory=lambda: ["api_key"])


def _status_msg(r: httpx.Response) -> str:
    if r.status_code in (401, 403):
        return f"Clave rechazada por el proveedor (HTTP {r.status_code})."
    if r.status_code == 429:
        return "Límite de peticiones alcanzado (HTTP 429). La clave parece válida; reintente más tarde."
    return f"Respuesta inesperada (HTTP {r.status_code})."


async def _abuseipdb(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    r = await c.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": "127.0.0.1"},
                    headers={"Key": key, "Accept": "application/json"})
    return (True, "Clave válida (consulta de prueba a 127.0.0.1 correcta).") if r.status_code == 200 else (False, _status_msg(r))


async def _virustotal(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    r = await c.get("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", headers={"x-apikey": key})
    return (True, "Clave válida (consume 1 petición de la cuota).") if r.status_code == 200 else (False, _status_msg(r))


async def _shodan(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    r = await c.get("https://api.shodan.io/api-info", params={"key": key})
    if r.status_code == 200:
        d = r.json()
        return True, f"Clave válida. Plan: {d.get('plan', '?')}, créditos de consulta: {d.get('query_credits', '?')}."
    return False, _status_msg(r)


async def _ipinfo(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    r = await c.get("https://ipinfo.io/8.8.8.8/json", headers={"Authorization": f"Bearer {key}"})
    return (True, "Token válido.") if r.status_code == 200 else (False, _status_msg(r))


async def _abusech(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    r = await c.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "get_iocs", "days": 1},
                     headers={"Auth-Key": key})
    if r.status_code == 200:
        status = r.json().get("query_status")
        if status in ("ok", "no_result"):
            return True, "Auth-Key válida (ThreatFox respondió correctamente)."
        return False, f"ThreatFox respondió: {status}."
    return False, _status_msg(r)


async def _otx(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    r = await c.get("https://otx.alienvault.com/api/v1/user/me", headers={"X-OTX-API-KEY": key})
    if r.status_code == 200:
        return True, f"Clave válida (usuario {r.json().get('username', '?')})."
    return False, _status_msg(r)


async def _nvd(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    r = await c.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"resultsPerPage": 1},
                    headers={"apiKey": key})
    return (True, "Clave válida.") if r.status_code == 200 else (False, _status_msg(r))


async def _github(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    r = await c.get("https://api.github.com/rate_limit", headers={"Authorization": f"Bearer {key}",
                                                              "Accept": "application/vnd.github+json"})
    if r.status_code == 200:
        return True, f"Token válido. Límite: {r.json().get('rate', {}).get('limit', '?')} peticiones/hora."
    return False, _status_msg(r)


def _instance(key: str) -> tuple[dict, httpx.AsyncClient | None]:
    from nexus.intel.threat import parse_instance_key

    cred = parse_instance_key(key)
    if cred is None:
        raise ValueError("Faltan la URL o la clave de la instancia.")
    return cred, (None if cred["verify_tls"] else httpx.AsyncClient(timeout=15.0, verify=False))


async def _misp(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    cred, own = _instance(key)
    try:
        r = await (own or c).get(f"{cred['url']}/servers/getVersion", headers={"Authorization": cred["api_key"], "Accept": "application/json"})
    finally:
        if own:
            await own.aclose()
    if r.status_code == 200 and isinstance(r.json(), dict) and r.json().get("version"):
        return True, f"Conectado a MISP {r.json()['version']}."
    return False, _status_msg(r)


async def _opencti(c: httpx.AsyncClient, key: str) -> tuple[bool, str]:
    cred, own = _instance(key)
    try:
        r = await (own or c).post(f"{cred['url']}/graphql", json={"query": "query { about { version } }"},
                                  headers={"Authorization": f"Bearer {cred['api_key']}", "Content-Type": "application/json"})
    finally:
        if own:
            await own.aclose()
    if r.status_code == 200:
        d = r.json()
        if d.get("errors"):
            return False, f"OpenCTI: {d['errors'][0].get('message', 'error')}"
        return True, f"Conectado a OpenCTI {((d.get('data') or {}).get('about') or {}).get('version', '?')}."
    return False, _status_msg(r)


PROVIDERS: dict[str, Provider] = {p.id: p for p in [
    Provider("ipinfo", "IPinfo", "ip", ["IP Intelligence"], "https://ipinfo.io/developers", "https://ipinfo.io/signup", True, _ipinfo),
    Provider("abuseipdb", "AbuseIPDB", "ip", ["IP Intelligence", "Threat Intelligence"], "https://docs.abuseipdb.com", "https://www.abuseipdb.com/register", True, _abuseipdb),
    Provider("virustotal", "VirusTotal", "ip", ["IP Intelligence", "Threat Intelligence", "File Forensics"], "https://docs.virustotal.com/reference/overview", "https://www.virustotal.com/gui/join-us", True, _virustotal, "Plan gratuito: 4 peticiones/minuto."),
    Provider("shodan", "Shodan", "ip", ["IP Intelligence", "OSINT"], "https://developer.shodan.io/api", "https://account.shodan.io/register", True, _shodan),
    Provider("censys", "Censys", "ip", ["IP Intelligence"], "https://docs.censys.com", "https://accounts.censys.io/register", True, None, "Prueba pendiente de implementar en la Fase 4 (API de la plataforma Censys)."),
    Provider("abusech", "abuse.ch (ThreatFox, URLhaus, MalwareBazaar)", "cti", ["Threat Intelligence", "CTI 360"], "https://abuse.ch/", "https://auth.abuse.ch/", True, _abusech),
    Provider("otx", "AlienVault OTX", "cti", ["Threat Intelligence", "CTI 360"], "https://otx.alienvault.com/api", "https://otx.alienvault.com/", True, _otx),
    Provider("misp", "MISP (instancia propia)", "cti", ["Threat Intelligence"], "https://www.misp-project.org/openapi/", "https://www.misp-project.org/download/", True, _misp,
             "URL de tu MISP y clave de autenticación (Event Actions → Automation).", ["url", "api_key"]),
    Provider("opencti", "OpenCTI (instancia propia)", "cti", ["Threat Intelligence"], "https://docs.opencti.io/latest/reference/api/", "https://docs.opencti.io/latest/deployment/installation/", True, _opencti,
             "URL de tu OpenCTI y token de API (perfil → API access).", ["url", "api_key"]),
    Provider("nvd", "NVD (NIST)", "cti", ["Threat Intelligence", "CTI 360"], "https://nvd.nist.gov/developers", "https://nvd.nist.gov/developers/request-an-api-key", True, _nvd),
    Provider("github", "GitHub token", "general", ["Tool Manager (actualizaciones)", "CTI 360"], "https://docs.github.com/rest", "https://github.com/settings/tokens", True, _github),
    Provider("securitytrails", "SecurityTrails", "osint", ["Amass", "Subfinder", "theHarvester"], "https://docs.securitytrails.com", "https://securitytrails.com/app/signup", True, None, "Se pasa a las herramientas que la usan (Fase 4)."),
    Provider("hunter", "Hunter.io", "osint", ["theHarvester", "SpiderFoot"], "https://hunter.io/api-documentation", "https://hunter.io/users/sign_up", True, None, "Se pasa a las herramientas que la usan (Fase 4)."),
    Provider("llm_provider", "Proveedor LLM para Shannon", "websec", ["Shannon"], "https://github.com/KeygraphHQ/shannon/blob/main/docs/ai-providers.md", "https://console.anthropic.com/", False, None, "Shannon gestiona su propia configuración (`shannon setup`); se integrará en la Fase 4."),
    Provider("anthropic", "Anthropic (IA opcional de CTI 360)", "cti", ["CTI 360"], "https://docs.anthropic.com", "https://console.anthropic.com/", False, None),
    Provider("aisstream", "AISStream (barcos en God's Eye View)", "geo", ["God's Eye View"], "https://aisstream.io/documentation", "https://aisstream.io/", True, None),
    Provider("cesium_ion", "Cesium ion", "geo", ["God's Eye View"], "https://cesium.com/learn/ion/", "https://ion.cesium.com/signup", True, None),
]}


async def test_provider(provider_id: str, key: str, timeout: float = 15.0) -> tuple[bool | None, str]:
    """Devuelve (True|False, mensaje) o (None, mensaje) si no hay prueba implementada."""
    prov = PROVIDERS[provider_id]
    if prov.test is None:
        return None, "Este proveedor aún no tiene prueba automática; la clave se ha guardado sin verificar."
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False,
                                     headers={"User-Agent": "NEXUS-Cyber-Intelligence/0.2"}) as client:
            return await prov.test(client, key)
    except httpx.HTTPError as exc:
        return False, f"No se pudo contactar con el proveedor: {exc.__class__.__name__}."
    except ValueError as exc:
        return False, str(exc)
