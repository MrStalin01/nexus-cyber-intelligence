"""DNS & Domains: registros DNS, seguridad de correo, RDAP, Certificate Transparency y certificado TLS.

- DNS: consulta al resolutor del sistema (dnspython). No contacta con el dominio salvo a través del DNS.
- RDAP (rdap.org) y crt.sh: servicios públicos de terceros.
- TLS: una conexión al puerto 443 del dominio, igual que un navegador (handshake y cierre; no se envía nada más).
Igual que en IP Intelligence: nada se inventa; cada fuente devuelve datos, «sin datos» o el error real.
"""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver
import httpx
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from nexus.intel.ip import NoData, Source, _check

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]


def normalize_domain(value: str) -> str:
    v = value.strip().lower().rstrip(".")
    if v.startswith(("http://", "https://")):
        v = v.split("://", 1)[1].split("/", 1)[0]
    v = v.split(":", 1)[0]
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Dominio no válido.") from None
    labels = v.split(".")
    if len(v) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels) or labels[-1].isdigit():
        raise ValueError("Dominio no válido (ejemplo: ejemplo.com).")
    return v


def _rdata_text(rtype: str, r: Any) -> str:
    if rtype == "TXT":
        return b"".join(r.strings).decode("utf-8", "replace")
    if rtype == "MX":
        return f"{r.preference} {r.exchange.to_text().rstrip('.')}"
    if rtype == "SOA":
        return f"{r.mname.to_text().rstrip('.')} {r.rname.to_text().rstrip('.')} serial={r.serial}"
    if rtype == "CAA":
        return f"{r.flags} {r.tag.decode()} \"{r.value.decode('utf-8', 'replace')}\""
    return r.to_text().rstrip(".")


async def _resolve(res: dns.asyncresolver.Resolver, name: str, rtype: str) -> dict[str, Any]:
    try:
        ans = await res.resolve(name, rtype)
        return {"type": rtype, "ttl": ans.rrset.ttl if ans.rrset else None, "values": [_rdata_text(rtype, r) for r in ans]}
    except dns.resolver.NXDOMAIN:
        return {"type": rtype, "values": [], "error": "NXDOMAIN (el dominio no existe)"}
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return {"type": rtype, "values": []}
    except dns.exception.Timeout:
        return {"type": rtype, "values": [], "error": "Tiempo de espera agotado"}
    except dns.exception.DNSException as exc:
        return {"type": rtype, "values": [], "error": exc.__class__.__name__}


def email_security(records: dict[str, list[str]], dmarc: list[str]) -> dict[str, Any]:
    spf = [t for t in records.get("TXT", []) if t.lower().startswith("v=spf1")]
    out: dict[str, Any] = {"spf": spf[0] if spf else None, "dmarc": next((d for d in dmarc if d.lower().startswith("v=dmarc1")), None)}
    notes = []
    if not spf:
        notes.append("Sin registro SPF: cualquiera puede enviar correo en nombre del dominio sin que se detecte por SPF.")
    elif len(spf) > 1:
        notes.append("Hay más de un registro SPF: los receptores lo tratan como error (permerror).")
    elif spf[0].rstrip().endswith("+all"):
        notes.append("SPF termina en +all: autoriza a cualquier servidor.")
    if not out["dmarc"]:
        notes.append("Sin DMARC: no hay política publicada para correo que falle SPF/DKIM.")
    else:
        m = re.search(r"\bp=(\w+)", out["dmarc"])
        out["dmarc_policy"] = m.group(1) if m else None
        if out["dmarc_policy"] == "none":
            notes.append("DMARC con p=none: sólo monitoriza, no rechaza ni pone en cuarentena.")
    if not records.get("CAA"):
        notes.append("Sin CAA: cualquier autoridad de certificación puede emitir certificados para el dominio.")
    out["notes"] = notes
    return out


async def dns_lookup(domain: str, resolver: dns.asyncresolver.Resolver | None = None) -> dict[str, Any]:
    res = resolver or dns.asyncresolver.Resolver()
    res.lifetime = 6.0
    results = await asyncio.gather(*(_resolve(res, domain, t) for t in RECORD_TYPES), _resolve(res, f"_dmarc.{domain}", "TXT"),
                                   _resolve(res, domain, "DNSKEY"))
    recs, dmarc, dnskey = results[:-2], results[-2], results[-1]
    if all(r.get("error", "").startswith("NXDOMAIN") for r in recs):
        ns = ", ".join(res.nameservers[:3]) if res.nameservers else "del sistema"
        raise RuntimeError(f"El resolutor ({ns}) responde que el dominio no existe (NXDOMAIN).")
    records = {r["type"]: r["values"] for r in recs}
    errors = {r["type"]: r["error"] for r in recs if r.get("error")}
    if len(errors) == len(recs):
        raise RuntimeError("El resolutor DNS no respondió: " + ", ".join(sorted(set(errors.values()))))
    return {"records": records, "ttl": {r["type"]: r.get("ttl") for r in recs if r.get("ttl")}, "errors": errors or None,
            "email": email_security(records, dmarc["values"]), "dnssec": bool(dnskey["values"]),
            "resolver": ", ".join(res.nameservers[:3]) if res.nameservers else None}


async def _dns_source(c: httpx.AsyncClient, domain: str, key: str | None) -> dict[str, Any]:
    return await dns_lookup(domain)


async def _rdap_domain(c: httpx.AsyncClient, domain: str, key: str | None) -> dict[str, Any]:
    r = await c.get(f"https://rdap.org/domain/{domain}", follow_redirects=True, headers={"Accept": "application/rdap+json"})
    _check(r)
    return parse_rdap_domain(r.json())


def parse_rdap_domain(d: dict[str, Any]) -> dict[str, Any]:
    from nexus.intel.ip import _vcard

    events = {ev.get("eventAction"): ev.get("eventDate") for ev in d.get("events", []) if isinstance(ev, dict)}
    registrar = abuse = None
    for e in d.get("entities", []):
        if "registrar" in e.get("roles", []):
            registrar = _vcard(e).get("fn") or registrar
            for sub in e.get("entities", []):
                if "abuse" in sub.get("roles", []):
                    abuse = _vcard(sub).get("email") or abuse
    ns = [n.get("ldhName", "").lower() for n in d.get("nameservers", []) if n.get("ldhName")]
    out = {"domain": (d.get("ldhName") or "").lower() or None, "registrar": registrar, "registrar_abuse": abuse,
           "registered": events.get("registration"), "expires": events.get("expiration"), "last_changed": events.get("last changed"),
           "status": d.get("status") or None, "nameservers": ns or None, "dnssec": (d.get("secureDNS") or {}).get("delegationSigned")}
    return {k: v for k, v in out.items() if v is not None}


async def _crtsh(c: httpx.AsyncClient, domain: str, key: str | None) -> dict[str, Any]:
    r = await c.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=40.0)
    _check(r)
    return parse_crtsh(r.json(), domain)


def parse_crtsh(rows: list[dict[str, Any]], domain: str) -> dict[str, Any]:
    names: set[str] = set()
    issuers: dict[str, int] = {}
    last = None
    for row in rows:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.")
            if n == domain or n.endswith("." + domain):
                names.add(n)
        iss = row.get("issuer_name") or ""
        m = re.search(r"O=([^,]+)", iss)
        if m:
            issuers[m.group(1).strip('"')] = issuers.get(m.group(1).strip('"'), 0) + 1
        nb = row.get("not_before")
        if nb and (last is None or nb > last):
            last = nb
    if not rows:
        raise NoData()
    return {"certificates": len(rows), "names": sorted(names)[:2000], "names_total": len(names),
            "issuers": dict(sorted(issuers.items(), key=lambda x: -x[1])[:8]), "latest_not_before": last}


def describe_cert(der: bytes) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der)

    def cn(name: x509.Name) -> str | None:
        a = name.get_attributes_for_oid(NameOID.COMMON_NAME) or name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return str(a[0].value) if a else name.rfc4514_string() or None

    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    now = datetime.now(timezone.utc)
    return {"subject": cn(cert.subject), "issuer": cn(cert.issuer), "san": san[:200], "not_before": nb.isoformat(), "not_after": na.isoformat(),
            "days_left": (na - now).days, "serial": format(cert.serial_number, "x"), "signature": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None}


async def tls_info(host: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    async def handshake(verify: bool):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout)
        try:
            sslobj = writer.get_extra_info("ssl_object")
            return sslobj.getpeercert(binary_form=True), sslobj.version(), sslobj.cipher()
        finally:
            writer.close()

    verify_error = None
    try:
        der, version, cipher = await handshake(True)
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
        der, version, cipher = await handshake(False)
    out = describe_cert(der)
    out.update({"protocol": version, "cipher": cipher[0] if cipher else None, "valid": verify_error is None, "verify_error": verify_error})
    return out


async def _tls_source(c: httpx.AsyncClient, domain: str, key: str | None) -> dict[str, Any]:
    try:
        return await tls_info(domain)
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
        if isinstance(exc, ConnectionRefusedError):
            raise NoData() from None
        if isinstance(exc, socket.gaierror):
            raise RuntimeError(f"No se pudo resolver {domain} para conectar por TLS.") from None
        raise RuntimeError(f"No se pudo establecer TLS en {domain}:443 ({exc.__class__.__name__}).") from None


DOMAIN_SOURCES: dict[str, Source] = {s.id: s for s in [
    Source("dns", "DNS (resolutor del sistema)", None, False, _dns_source, "A, AAAA, MX, NS, TXT, SOA, CAA, SPF, DMARC y DNSSEC", "https://dnsviz.net/d/{ip}/dnssec/"),
    Source("rdap", "RDAP (registro del dominio)", None, False, _rdap_domain, "Registrador, fechas de alta y caducidad, estado, servidores DNS", "https://rdap.org/domain/{ip}"),
    Source("crtsh", "crt.sh (Certificate Transparency)", None, False, _crtsh, "Certificados emitidos y subdominios que aparecen en ellos", "https://crt.sh/?q=%25.{ip}"),
    Source("tls", "Certificado TLS (conexión al puerto 443)", None, False, _tls_source, "Emisor, validez, SAN, protocolo y cifrado", "https://www.ssllabs.com/ssltest/analyze.html?d={ip}"),
]}
