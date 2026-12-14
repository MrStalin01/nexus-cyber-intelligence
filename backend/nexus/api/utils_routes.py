"""Utilidades que necesitan red y por eso van en el servidor: cabeceras HTTP, certificado TLS y consulta DNS.
El resto de utilidades (hashes, Base64, subredes, JWT…) se calculan en el navegador sin enviar nada.

Reglas: una sola petición GET por salto (sin cuerpo, sin credenciales, sin cookies previas), redirecciones seguidas a mano
(máx. 5) y comprobadas una a una. Los destinos internos (loopback, privados, link-local…) sólo si están en el alcance
autorizado del proyecto indicado, igual que cualquier análisis activo."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from typing import Any
from urllib.parse import urljoin, urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.core.audit import audit
from nexus.core.auth import CurrentUser, client_ip, require_role
from nexus.core.scope import check_scope
from nexus.db.models import Project
from nexus.db.session import get_db
from nexus.intel import domain as dom

router = APIRouter(prefix="/api/utils", tags=["utils"])

MAX_REDIRECTS = 5
SEC_HEADERS = {
    "strict-transport-security": "HSTS: obliga a usar HTTPS",
    "content-security-policy": "CSP: limita el origen de scripts y recursos",
    "x-frame-options": "Evita que la página se incruste (clickjacking)",
    "x-content-type-options": "Evita que el navegador adivine el tipo (nosniff)",
    "referrer-policy": "Controla qué se envía en Referer",
    "permissions-policy": "Limita APIs del navegador (cámara, micro…)",
    "cross-origin-opener-policy": "Aísla la ventana de otros orígenes",
}
DISCLOSURE = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


async def _addresses(host: str, port: int) -> list[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise HTTPException(422, f"No se pudo resolver {host}: {exc.strerror}") from None
    return sorted({i[4][0] for i in infos})


async def _guard(db: AsyncSession, project_id: int | None, host: str, port: int, target: str) -> None:
    """Destinos internos sólo con un proyecto que los autorice."""
    addrs = await _addresses(host, port)
    internal = [a for a in addrs if not ipaddress.ip_address(a.split("%")[0]).is_global]
    if not internal:
        return
    if project_id is None:
        raise HTTPException(403, f"{host} resuelve a una dirección interna ({', '.join(internal)}). "
                                 "Elige un proyecto que la tenga autorizada.")
    project = await db.get(Project, project_id)
    if project is None:
        raise HTTPException(404, "Proyecto no encontrado.")
    for t in (target, *internal):
        d = check_scope(t, project.targets)
        if d.allowed:
            return
    raise HTTPException(403, f"{target} no está dentro del alcance autorizado del proyecto «{project.name}».")


def analyze_headers(headers: httpx.Headers, https: bool) -> dict[str, Any]:
    present = {k: headers.get(k) for k in SEC_HEADERS if k in headers}
    missing = [{"header": k, "why": v} for k, v in SEC_HEADERS.items() if k not in headers and (https or k != "strict-transport-security")]
    cookies = []
    for raw in headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        low = raw.lower()
        cookies.append({"name": name, "secure": "; secure" in low, "httponly": "; httponly" in low,
                        "samesite": next((p.split("=", 1)[1].strip() for p in low.split(";") if p.strip().startswith("samesite=")), None)})
    return {"present": present, "missing": missing, "disclosure": {k: headers[k] for k in DISCLOSURE if k in headers}, "cookies": cookies}


class HttpIn(BaseModel):
    url: str = Field(..., max_length=2048)
    project_id: int | None = None


@router.post("/http")
async def http_headers(body: HttpIn, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                       db: AsyncSession = Depends(get_db)) -> dict:
    url = body.url.strip()
    hops: list[dict[str, Any]] = []
    transport = getattr(request.app.state, "utils_transport", None)
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, transport=transport,
                                 headers={"User-Agent": "NEXUS-Cyber-Intelligence/1.0 (cabeceras)"}) as client:
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise HTTPException(422, "Sólo URL http:// o https:// con nombre de host.")
            if parts.username or parts.password:
                raise HTTPException(422, "La URL no puede llevar credenciales.")
            port = parts.port or (443 if parts.scheme == "https" else 80)
            await _guard(db, body.project_id, parts.hostname, port, url)
            try:
                async with client.stream("GET", url) as r:
                    hop = {"url": url, "status": r.status_code, "reason": r.reason_phrase, "http_version": r.http_version,
                           "headers": [[k, v] for k, v in r.headers.multi_items()], "analysis": analyze_headers(r.headers, parts.scheme == "https")}
            except httpx.HTTPError as exc:
                raise HTTPException(502, f"No se pudo conectar con {parts.hostname}: {type(exc).__name__} {exc}".strip()) from None
            hops.append(hop)
            loc = r.headers.get("location")
            if r.status_code in (301, 302, 303, 307, 308) and loc:
                url = urljoin(url, loc)
                continue
            break
    await audit(db, "utils.http", username=user.username, target=body.url[:200], ip=client_ip(request),
                details={"hops": len(hops), "project_id": body.project_id})
    return {"hops": hops, "final": hops[-1], "truncated": len(hops) > MAX_REDIRECTS}


class TlsIn(BaseModel):
    host: str = Field(..., max_length=253)
    port: int = Field(443, ge=1, le=65535)
    project_id: int | None = None


@router.post("/tls")
async def tls_cert(body: TlsIn, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                   db: AsyncSession = Depends(get_db)) -> dict:
    host = body.host.strip().lower().rstrip(".")
    await _guard(db, body.project_id, host, body.port, host)
    try:
        info = await dom.tls_info(host, body.port)
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        raise HTTPException(502, f"Sin TLS en {host}:{body.port}: {exc or type(exc).__name__}") from None
    await audit(db, "utils.tls", username=user.username, target=f"{host}:{body.port}", ip=client_ip(request))
    return {"host": host, "port": body.port, **info}


class DnsIn(BaseModel):
    name: str = Field(..., max_length=253)
    rtype: str = Field("A", pattern="^(A|AAAA|CNAME|MX|NS|TXT|SOA|CAA|SRV|PTR|DS|DNSKEY)$")


@router.post("/dns")
async def dns_query(body: DnsIn, user: CurrentUser = Depends(require_role("analyst"))) -> dict:
    name = body.name.strip().rstrip(".")
    rtype = body.rtype
    try:
        ipaddress.ip_address(name)
        name, rtype = dns.reversename.from_address(name).to_text(), "PTR"
    except ValueError:
        pass
    res = dns.asyncresolver.Resolver()
    res.lifetime = 6.0
    try:
        ans = await res.resolve(name, rtype)
        records = [dom._rdata_text(rtype, r) for r in ans]
        return {"name": name, "type": rtype, "status": "ok", "ttl": ans.rrset.ttl if ans.rrset else None, "records": records,
                "resolver": res.nameservers[0] if res.nameservers else None}
    except dns.resolver.NXDOMAIN:
        return {"name": name, "type": rtype, "status": "nxdomain", "records": []}
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return {"name": name, "type": rtype, "status": "no_answer", "records": []}
    except dns.exception.Timeout:
        return {"name": name, "type": rtype, "status": "timeout", "records": []}
