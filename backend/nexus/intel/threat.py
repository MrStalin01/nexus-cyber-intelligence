"""Threat Intelligence: búsqueda de indicadores (IP, dominio, URL o hash) en fuentes CTI.

Mismas reglas que IP Intelligence (ver ip.py): nada se inventa, cada fuente devuelve su estado y la fecha, y consultar
un indicador lo envía al proveedor. Fuentes:
- abuse.ch (Auth-Key gratuita): ThreatFox (IOC), URLhaus (URL y hosts) y MalwareBazaar (hashes).
- AlienVault OTX y VirusTotal (clave gratuita).
- AbuseIPDB para IP (clave gratuita).
- MISP y OpenCTI: instancias PROPIAS del usuario (URL + clave en Settings). Son las únicas fuentes que se consultan
  también con IP privadas, porque son plataformas internas configuradas por el usuario.
Formatos comprobados en la documentación oficial de cada API (ver docs/API.md).
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import time
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from nexus.intel.domain import normalize_domain
from nexus.intel.ip import NoData, Source, _abuseipdb, _check

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX = re.compile(r"^[0-9a-fA-F]+$")
ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def classify_indicator(raw: str) -> tuple[str, str]:
    """Devuelve (tipo, valor normalizado): ip, domain, url, md5, sha1 o sha256. ValueError si no se reconoce."""
    v = raw.strip()
    if not v or len(v) > 2048 or any(c in v for c in "\r\n\t "):
        raise ValueError("Indicador vacío, demasiado largo o con espacios.")
    try:
        return "ip", str(ipaddress.ip_address(v))
    except ValueError:
        pass
    if _HEX.match(v) and len(v) in HASH_TYPES:
        return HASH_TYPES[len(v)], v.lower()
    low = v.lower()
    if low.startswith(("http://", "https://")):
        u = urlparse(v)
        if not u.hostname:
            raise ValueError("URL sin host.")
        return "url", v
    try:
        return "domain", normalize_domain(v)
    except ValueError:
        raise ValueError("No se reconoce el indicador: usa una IP, un dominio, una URL http(s) o un hash MD5/SHA-1/SHA-256.") from None


def is_hash(kind: str) -> bool:
    return kind in ("md5", "sha1", "sha256")


def _ts(v: Any) -> Any:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(v)) if isinstance(v, int) else v


# ------------------------------------------------------------------ abuse.ch ----
def _abusech_status(d: dict[str, Any], not_found: tuple[str, ...]) -> None:
    st = d.get("query_status")
    if st in not_found:
        raise NoData()
    if st != "ok":
        raise RuntimeError(f"abuse.ch respondió: {st}.")


async def _threatfox(c: httpx.AsyncClient, kind: str, value: str, key: str | None) -> dict[str, Any]:
    body = {"query": "search_hash", "hash": value} if is_hash(kind) else {"query": "search_ioc", "search_term": value}
    r = await c.post("https://threatfox-api.abuse.ch/api/v1/", json=body, headers={"Auth-Key": key or ""})
    _check(r)
    d = r.json()
    _abusech_status(d, ("no_result", "hash_not_found", "illegal_search_term"))
    return parse_threatfox(d)


def parse_threatfox(d: dict[str, Any]) -> dict[str, Any]:
    items = [x for x in (d.get("data") or []) if isinstance(x, dict)]
    iocs = [{k: x.get(k) for k in ("ioc", "ioc_type", "threat_type", "threat_type_desc", "malware_printable", "malware_malpedia",
                                   "confidence_level", "first_seen", "last_seen", "reference", "tags")} for x in items[:50]]
    if not iocs:
        raise NoData()
    return {"count": len(items), "iocs": iocs, "malware": sorted({x["malware_printable"] for x in iocs if x.get("malware_printable")}),
            "max_confidence": max((x.get("confidence_level") or 0) for x in iocs)}


async def _urlhaus(c: httpx.AsyncClient, kind: str, value: str, key: str | None) -> dict[str, Any]:
    if kind == "url":
        r = await c.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": value}, headers={"Auth-Key": key or ""})
    else:
        r = await c.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": value}, headers={"Auth-Key": key or ""})
    _check(r)
    d = r.json()
    _abusech_status(d, ("no_results", "invalid_host", "invalid_url"))
    return parse_urlhaus(d, kind)


def parse_urlhaus(d: dict[str, Any], kind: str) -> dict[str, Any]:
    if kind == "url":
        return {k: v for k, v in {
            "url_status": d.get("url_status"), "threat": d.get("threat"), "date_added": d.get("date_added"),
            "last_online": d.get("last_online"), "tags": d.get("tags") or [], "reference": d.get("urlhaus_reference"),
            "blacklists": d.get("blacklists"),
            "payloads": [{k2: p.get(k2) for k2 in ("filename", "file_type", "response_sha256", "signature", "firstseen")}
                         for p in (d.get("payloads") or [])[:10] if isinstance(p, dict)],
        }.items() if v not in (None, [], {})}
    urls = [{k: u.get(k) for k in ("url", "url_status", "threat", "date_added", "tags")} for u in (d.get("urls") or [])[:50] if isinstance(u, dict)]
    return {"url_count": int(d.get("url_count") or len(urls)), "urls": urls, "firstseen": d.get("firstseen"),
            "blacklists": d.get("blacklists"), "reference": d.get("urlhaus_reference"),
            "online": sum(1 for u in urls if u.get("url_status") == "online")}


async def _malwarebazaar(c: httpx.AsyncClient, kind: str, value: str, key: str | None) -> dict[str, Any]:
    r = await c.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": value}, headers={"Auth-Key": key or ""})
    _check(r)
    d = r.json()
    _abusech_status(d, ("hash_not_found", "no_results"))
    return parse_malwarebazaar(d)


def parse_malwarebazaar(d: dict[str, Any]) -> dict[str, Any]:
    items = d.get("data") or []
    if not items or not isinstance(items[0], dict):
        raise NoData()
    x = items[0]
    return {k: v for k, v in {
        "sha256": x.get("sha256_hash"), "md5": x.get("md5_hash"), "sha1": x.get("sha1_hash"), "file_name": x.get("file_name"),
        "file_type": x.get("file_type"), "file_size": x.get("file_size"), "signature": x.get("signature"),
        "first_seen": x.get("first_seen"), "last_seen": x.get("last_seen"), "tags": x.get("tags") or [],
        "delivery_method": x.get("delivery_method"), "reporter": x.get("reporter"),
    }.items() if v not in (None, [], "")}


# ------------------------------------------------------------- OTX / VirusTotal ----
_OTX_KIND = {"domain": "domain", "url": "url", "md5": "file", "sha1": "file", "sha256": "file"}


async def _otx(c: httpx.AsyncClient, kind: str, value: str, key: str | None) -> dict[str, Any]:
    section = ("IPv6" if ":" in value else "IPv4") if kind == "ip" else _OTX_KIND[kind]
    r = await c.get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value, safe='')}/general",
                    headers={"X-OTX-API-KEY": key or ""})
    _check(r)
    return parse_otx(r.json())


def parse_otx(d: dict[str, Any]) -> dict[str, Any]:
    pi = d.get("pulse_info") or {}
    pulses, attack, families = [], {}, set()
    for p in (pi.get("pulses") or [])[:25]:
        if not isinstance(p, dict):
            continue
        for a in p.get("attack_ids") or []:
            if isinstance(a, dict) and ATTACK_ID.match(str(a.get("id", ""))):
                attack.setdefault(a["id"], a.get("display_name") or a.get("name") or a["id"])
        for m in p.get("malware_families") or []:
            name = m.get("display_name") if isinstance(m, dict) else m
            if name:
                families.add(str(name))
        pulses.append({"name": p.get("name"), "id": p.get("id"), "created": p.get("created"), "author": p.get("author_name"),
                       "tags": (p.get("tags") or [])[:8], "tlp": p.get("TLP") or p.get("tlp")})
    return {"pulse_count": pi.get("count", len(pulses)), "pulses": pulses, "attack": [{"id": k, "name": v} for k, v in sorted(attack.items())],
            "malware_families": sorted(families)}


def _vt_path(kind: str, value: str) -> str:
    if kind == "ip":
        return f"ip_addresses/{value}"
    if kind == "domain":
        return f"domains/{value}"
    if kind == "url":
        return "urls/" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    return f"files/{value}"


async def _virustotal(c: httpx.AsyncClient, kind: str, value: str, key: str | None) -> dict[str, Any]:
    r = await c.get(f"https://www.virustotal.com/api/v3/{_vt_path(kind, value)}", headers={"x-apikey": key or ""})
    _check(r)
    return parse_virustotal(r.json())


def parse_virustotal(d: dict[str, Any]) -> dict[str, Any]:
    a = (d.get("data") or {}).get("attributes") or {}
    out = {k: a.get(k) for k in ("last_analysis_stats", "reputation", "tags", "last_analysis_date", "meaningful_name", "type_description",
                                 "size", "first_submission_date", "categories", "title", "last_final_url") if a.get(k) not in (None, [], {})}
    ptc = a.get("popular_threat_classification") or {}
    if ptc.get("suggested_threat_label"):
        out["threat_label"] = ptc["suggested_threat_label"]
    for k in ("last_analysis_date", "first_submission_date"):
        if k in out:
            out[k] = _ts(out[k])
    return out


async def _abuseipdb_ioc(c: httpx.AsyncClient, kind: str, value: str, key: str | None) -> dict[str, Any]:
    return await _abuseipdb(c, value, key)


# ---------------------------------------------------------------- MISP / OpenCTI ----
def parse_instance_key(raw: str | None) -> dict[str, Any] | None:
    """Las credenciales de MISP/OpenCTI se guardan cifradas como JSON {url, api_key, verify_tls}."""
    if not raw:
        return None
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(d, dict) or not d.get("url") or not d.get("api_key"):
        return None
    return {"url": str(d["url"]).rstrip("/"), "api_key": str(d["api_key"]), "verify_tls": bool(d.get("verify_tls", True))}


def _client_for(c: httpx.AsyncClient, cred: dict[str, Any]) -> httpx.AsyncClient | None:
    # Instancias propias con certificado autofirmado: sólo si el usuario desactivó la verificación en Settings.
    return None if cred["verify_tls"] else httpx.AsyncClient(timeout=httpx.Timeout(15.0, connect=7.0), verify=False)


async def _misp(c: httpx.AsyncClient, kind: str, value: str, key: str | None) -> dict[str, Any]:
    cred = parse_instance_key(key)
    if cred is None:
        raise RuntimeError("Credenciales de MISP incompletas (URL y clave en Settings → Claves API).")
    own = _client_for(c, cred)
    try:
        r = await (own or c).post(f"{cred['url']}/attributes/restSearch",
                                  json={"returnFormat": "json", "value": value, "limit": 50, "includeEventTags": True},
                                  headers={"Authorization": cred["api_key"], "Accept": "application/json", "Content-Type": "application/json"})
    finally:
        if own:
            await own.aclose()
    _check(r)
    return parse_misp(r.json(), cred["url"])


def parse_misp(d: dict[str, Any], base: str) -> dict[str, Any]:
    attrs = ((d.get("response") or {}).get("Attribute")) or []
    out = []
    for a in attrs[:50]:
        if not isinstance(a, dict):
            continue
        ev = a.get("Event") or {}
        tags = [t.get("name") for t in (a.get("Tag") or []) + (ev.get("Tag") or []) if isinstance(t, dict) and t.get("name")]
        out.append({"event_id": a.get("event_id"), "event_info": ev.get("info"), "category": a.get("category"), "type": a.get("type"),
                    "value": a.get("value"), "to_ids": a.get("to_ids"), "timestamp": _ts(int(a["timestamp"])) if str(a.get("timestamp", "")).isdigit() else None,
                    "tags": sorted(set(tags))[:15], "link": f"{base}/events/view/{a.get('event_id')}"})
    if not out:
        raise NoData()
    attack = sorted({t.split('"')[1] for x in out for t in x["tags"] if "mitre-attack-pattern" in t and '"' in t})
    return {"count": len(attrs), "attributes": out, "events": len({x["event_id"] for x in out}), "attack_tags": attack}


OPENCTI_QUERY = """query NexusSearch($search: String) {
  stixCyberObservables(search: $search, first: 20) { edges { node { id entity_type observable_value created_at x_opencti_score } } }
  indicators(search: $search, first: 20) { edges { node { id name pattern valid_from x_opencti_score } } }
}"""


async def _opencti(c: httpx.AsyncClient, kind: str, value: str, key: str | None) -> dict[str, Any]:
    cred = parse_instance_key(key)
    if cred is None:
        raise RuntimeError("Credenciales de OpenCTI incompletas (URL y token en Settings → Claves API).")
    own = _client_for(c, cred)
    try:
        r = await (own or c).post(f"{cred['url']}/graphql", json={"query": OPENCTI_QUERY, "variables": {"search": value}},
                                  headers={"Authorization": f"Bearer {cred['api_key']}", "Content-Type": "application/json"})
    finally:
        if own:
            await own.aclose()
    _check(r)
    return parse_opencti(r.json(), cred["url"])


def parse_opencti(d: dict[str, Any], base: str) -> dict[str, Any]:
    if d.get("errors"):
        raise RuntimeError("OpenCTI: " + "; ".join(str(e.get("message")) for e in d["errors"][:3] if isinstance(e, dict)))
    data = d.get("data") or {}
    obs = [e["node"] for e in ((data.get("stixCyberObservables") or {}).get("edges") or []) if isinstance(e, dict) and e.get("node")]
    ind = [e["node"] for e in ((data.get("indicators") or {}).get("edges") or []) if isinstance(e, dict) and e.get("node")]
    if not obs and not ind:
        raise NoData()
    for o in obs:
        o["link"] = f"{base}/dashboard/observations/observables/{o['id']}"
    for i in ind:
        i["link"] = f"{base}/dashboard/observations/indicators/{i['id']}"
    scores = [x.get("x_opencti_score") for x in obs + ind if isinstance(x.get("x_opencti_score"), int)]
    return {"observables": obs, "indicators": ind, "max_score": max(scores) if scores else None}


# ------------------------------------------------------------------- catálogo ----
def _src(id_: str, name: str, provider: str | None, required: bool, fetch, what: str, link: str, kinds: set[str], private_ok: bool = False):
    s = Source(id_, name, provider, required, fetch, what, link)  # type: ignore[arg-type]
    return s, kinds, private_ok


ALL = {"ip", "domain", "url", "md5", "sha1", "sha256"}
HASHES = {"md5", "sha1", "sha256"}
_DEFS = [
    _src("threatfox", "abuse.ch ThreatFox", "abusech", True, _threatfox, "IOC asociados a malware y botnets", "https://threatfox.abuse.ch/browse.php?search=ioc%3A{ip}", ALL),
    _src("urlhaus", "abuse.ch URLhaus", "abusech", True, _urlhaus, "URL de distribución de malware (por URL o host)", "https://urlhaus.abuse.ch/browse.php?search={ip}", {"ip", "domain", "url"}),
    _src("malwarebazaar", "abuse.ch MalwareBazaar", "abusech", True, _malwarebazaar, "Muestras de malware por hash", "https://bazaar.abuse.ch/sample/{ip}/", HASHES),
    _src("otx", "AlienVault OTX", "otx", True, _otx, "Pulsos de amenazas, familias de malware y técnicas ATT&CK", "https://otx.alienvault.com/browse/global/pulses?q={ip}", ALL),
    _src("virustotal", "VirusTotal", "virustotal", True, _virustotal, "Detecciones de motores, reputación y etiquetas", "https://www.virustotal.com/gui/search/{ip}", ALL),
    _src("abuseipdb", "AbuseIPDB", "abuseipdb", True, _abuseipdb_ioc, "Reputación y denuncias de abuso (90 días)", "https://www.abuseipdb.com/check/{ip}", {"ip"}),
    _src("misp", "MISP (instancia propia)", "misp", True, _misp, "Atributos y eventos de tu MISP", "", ALL, private_ok=True),
    _src("opencti", "OpenCTI (instancia propia)", "opencti", True, _opencti, "Observables e indicadores de tu OpenCTI", "", ALL, private_ok=True),
]


def sources_for(kind: str) -> tuple[dict[str, Source], dict[str, bool]]:
    """Fuentes aplicables al tipo de indicador, con el fetch adaptado a la firma de run_source (c, value, key)."""
    out: dict[str, Source] = {}
    private: dict[str, bool] = {}
    for s, kinds, private_ok in _DEFS:
        if kind not in kinds:
            continue

        async def fetch(c, value, key, _f=s.fetch, _k=kind):
            return await _f(c, _k, value, key)

        out[s.id] = Source(s.id, s.name, s.provider, s.key_required, fetch, s.what, s.link)
        private[s.id] = private_ok
    return out, private


CATALOG = [{"id": s.id, "name": s.name, "provider": s.provider, "what": s.what, "kinds": sorted(k)} for s, k, _ in _DEFS]


def summarize_threat(kind: str, results: list[dict[str, Any]]) -> dict[str, Any]:
    """Veredicto prudente a partir de lo que respondieron las fuentes. Sólo usa datos presentes."""
    by = {r["id"]: r["data"] for r in results if r["status"] == "ok" and r["data"]}
    signals: list[dict[str, Any]] = []
    tags: set[str] = set()
    malware: set[str] = set()
    attack: dict[str, str] = {}
    if "threatfox" in by:
        d = by["threatfox"]
        malware.update(d.get("malware") or [])
        for x in d.get("iocs") or []:
            tags.update(x.get("tags") or [])
        signals.append({"source": "threatfox", "label": "IOC en ThreatFox", "value": str(d["count"]), "level": "bad",
                        "detail": f"Confianza máx. {d.get('max_confidence', '?')} % · {', '.join(d.get('malware') or [])[:120]}"})
    if "urlhaus" in by:
        d = by["urlhaus"]
        if kind == "url":
            lvl = "bad" if d.get("url_status") == "online" else "warn"
            signals.append({"source": "urlhaus", "label": "URL en URLhaus", "value": d.get("url_status") or "?", "level": lvl, "detail": d.get("threat") or ""})
            tags.update(d.get("tags") or [])
        else:
            lvl = "bad" if d.get("online") else "warn" if d.get("url_count") else "ok"
            signals.append({"source": "urlhaus", "label": "URL maliciosas en el host", "value": f"{d.get('online', 0)} activas / {d.get('url_count', 0)}",
                            "level": lvl, "detail": ""})
    if "malwarebazaar" in by:
        d = by["malwarebazaar"]
        if d.get("signature"):
            malware.add(d["signature"])
        tags.update(d.get("tags") or [])
        signals.append({"source": "malwarebazaar", "label": "Muestra en MalwareBazaar", "value": d.get("signature") or "sí", "level": "bad",
                        "detail": f"{d.get('file_type', '')} · visto {d.get('first_seen', '?')}"})
    if "otx" in by:
        d = by["otx"]
        malware.update(d.get("malware_families") or [])
        for a in d.get("attack") or []:
            attack.setdefault(a["id"], a["name"])
        n = d.get("pulse_count", 0)
        signals.append({"source": "otx", "label": "Pulsos OTX", "value": str(n), "level": "warn" if n else "ok", "detail": "Informes que mencionan el indicador"})
    if "virustotal" in by:
        d = by["virustotal"]
        st = d.get("last_analysis_stats") or {}
        mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
        total = sum(v for v in st.values() if isinstance(v, int))
        if d.get("threat_label"):
            malware.add(d["threat_label"])
        tags.update(d.get("tags") or [])
        signals.append({"source": "virustotal", "label": "Motores que lo marcan", "value": f"{mal + sus} / {total}",
                        "level": "bad" if mal >= 3 else "warn" if mal + sus > 0 else "ok", "detail": f"{mal} malicioso, {sus} sospechoso"})
    if "abuseipdb" in by:
        sc = by["abuseipdb"].get("abuseConfidenceScore", 0)
        signals.append({"source": "abuseipdb", "label": "Confianza de abuso", "value": f"{sc} %", "level": "bad" if sc >= 50 else "warn" if sc else "ok",
                        "detail": f"{by['abuseipdb'].get('totalReports', 0)} denuncias (90 días)"})
    if "misp" in by:
        d = by["misp"]
        for t in d.get("attack_tags") or []:
            tid = t.split(" - ")[-1] if " - " in t else t
            if ATTACK_ID.match(tid):
                attack.setdefault(tid, t)
        signals.append({"source": "misp", "label": "Coincidencias en MISP", "value": f"{d['count']} en {d['events']} eventos", "level": "warn", "detail": ""})
    if "opencti" in by:
        d = by["opencti"]
        signals.append({"source": "opencti", "label": "Coincidencias en OpenCTI", "value": f"{len(d['observables'])} obs. / {len(d['indicators'])} ind.",
                        "level": "warn" if (d.get("max_score") or 0) < 70 else "bad", "detail": f"Puntuación máx. {d.get('max_score')}" if d.get("max_score") is not None else ""})
    levels = [s["level"] for s in signals]
    answered = [r for r in results if r["status"] in ("ok", "no_data")]
    verdict = ("malicious" if "bad" in levels else "suspicious" if "warn" in levels else
               "clean" if answered else "unknown")
    return {"verdict": verdict, "signals": signals, "tags": sorted(t for t in tags if t)[:40], "malware": sorted(malware)[:30],
            "attack": [{"id": k, "name": v} for k, v in sorted(attack.items())],
            "answered": len(answered), "note": "El veredicto resume lo que dicen las fuentes consultadas; «sin indicios» no garantiza que sea inofensivo."}
