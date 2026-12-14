"""Scope Guard: valida que todo análisis activo se dirija a objetivos autorizados.

Reglas:
- Un análisis activo sólo se acepta si el objetivo está dentro del alcance autorizado de un proyecto.
- Los objetivos admitidos son IP, CIDR, nombre de dominio/host y URL http(s). No se aceptan rangos con guiones,
  listas, comodines ni cualquier carácter que no forme parte de esos formatos (defensa adicional frente a inyección
  de argumentos en las herramientas).
- Se limita el tamaño de los rangos: redes privadas hasta /16, públicas hasta /24 (configurable).
- Se rechazan direcciones no enrutables peligrosas: multicast, no especificada (0.0.0.0, ::), broadcast.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal, Protocol
from urllib.parse import urlsplit

from nexus.config import Settings, get_settings

TargetKind = Literal["ip", "cidr", "domain", "url"]

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOSTNAME_RE = re.compile(rf"^(?:{_LABEL}\.)*{_LABEL}$")
_DOMAIN_RE = re.compile(rf"^(?:{_LABEL}\.)+[a-z][a-z0-9-]{{0,62}}$")


class ScopeError(ValueError):
    """Objetivo con formato inválido o fuera de los límites permitidos."""


@dataclass(frozen=True)
class ParsedTarget:
    kind: TargetKind
    value: str  # forma normalizada
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    host: str | None = None  # dominio para domain/url
    scheme: str | None = None
    port: int | None = None

    @property
    def is_private(self) -> bool:
        return bool(self.network is not None and _net_is_private(self.network))


class AuthorizedLike(Protocol):
    id: int
    kind: str
    value: str
    include_subdomains: bool
    is_production: bool


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    matched_target_id: int | None = None
    is_production: bool = False


def _net_is_private(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return net.is_private or net.is_loopback or net.is_link_local


def normalize_hostname(name: str) -> str:
    name = name.strip().rstrip(".").lower()
    if not name or len(name) > 253:
        raise ScopeError("Nombre de host vacío o demasiado largo.")
    try:
        ascii_name = name.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"Nombre de host inválido: {name!r}") from exc
    if not _HOSTNAME_RE.match(ascii_name):
        raise ScopeError(f"Nombre de host inválido: {name!r}")
    return ascii_name


def _check_network_limits(net: ipaddress.IPv4Network | ipaddress.IPv6Network, settings: Settings) -> None:
    if net.is_multicast or net.is_unspecified or (net.version == 4 and net.network_address == ipaddress.IPv4Address("255.255.255.255")):
        raise ScopeError(f"{net} no es un objetivo válido (multicast/no especificada/broadcast).")
    if net.version == 4:
        limit = settings.max_private_prefix_v4 if _net_is_private(net) else settings.max_public_prefix_v4
        if net.prefixlen < limit:
            kind = "privadas" if _net_is_private(net) else "públicas"
            raise ScopeError(f"Rango demasiado grande ({net}). En redes {kind} el máximo es /{limit}.")
    elif net.prefixlen < settings.max_prefix_v6:
        raise ScopeError(f"Rango IPv6 demasiado grande ({net}). El máximo es /{settings.max_prefix_v6}.")


def parse_target(raw: str, settings: Settings | None = None) -> ParsedTarget:
    """Valida y normaliza un objetivo. Lanza ScopeError si no es aceptable."""
    settings = settings or get_settings()
    if not isinstance(raw, str):
        raise ScopeError("El objetivo debe ser texto.")
    value = raw.strip()
    if not value or len(value) > 2048:
        raise ScopeError("Objetivo vacío o demasiado largo.")
    if value.startswith("-"):
        raise ScopeError("El objetivo no puede empezar por '-'.")
    if any(c.isspace() for c in value) or any(c in value for c in ",;|&$`<>\\\"'*"):
        raise ScopeError("El objetivo contiene caracteres no permitidos.")

    if value.lower().startswith(("http://", "https://")):
        parts = urlsplit(value)
        if parts.username or parts.password:
            raise ScopeError("La URL no puede contener credenciales.")
        if not parts.hostname:
            raise ScopeError("URL sin host.")
        try:
            port = parts.port
        except ValueError as exc:
            raise ScopeError("Puerto de la URL inválido.") from exc
        host = parts.hostname
        network = None
        try:
            ip = ipaddress.ip_address(host)
            network = ipaddress.ip_network(ip)
            _check_network_limits(network, settings)
            host_norm = str(ip)
        except ValueError:
            host_norm = normalize_hostname(host)
        scheme = parts.scheme.lower()
        netloc = f"[{host_norm}]" if ":" in host_norm else host_norm
        if port:
            netloc += f":{port}"
        norm = f"{scheme}://{netloc}{parts.path or '/'}"
        if parts.query:
            norm += f"?{parts.query}"
        return ParsedTarget("url", norm, network=network, host=host_norm, scheme=scheme, port=port)

    if "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ScopeError(f"CIDR inválido: {value!r}") from exc
        _check_network_limits(net, settings)
        if net.num_addresses == 1:
            return ParsedTarget("ip", str(net.network_address), network=net)
        return ParsedTarget("cidr", str(net), network=net)

    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        host = normalize_hostname(value)
        if not _DOMAIN_RE.match(host) and host != "localhost":
            raise ScopeError(f"{value!r} no es una IP, CIDR, dominio ni URL válidos.") from None
        return ParsedTarget("domain", host, host=host)
    net = ipaddress.ip_network(ip)
    _check_network_limits(net, settings)
    return ParsedTarget("ip", str(ip), network=net)


def _host_matches(host: str, auth_host: str, include_subdomains: bool) -> bool:
    return host == auth_host or (include_subdomains and host.endswith("." + auth_host))


def check_scope(
    requested: str | ParsedTarget,
    authorized: list[AuthorizedLike],
    settings: Settings | None = None,
) -> ScopeDecision:
    """Comprueba si `requested` está cubierto por alguno de los objetivos autorizados."""
    try:
        req = requested if isinstance(requested, ParsedTarget) else parse_target(requested, settings)
    except ScopeError as exc:
        return ScopeDecision(False, str(exc))

    if not authorized:
        return ScopeDecision(False, "El proyecto no tiene objetivos autorizados.")

    for auth in authorized:
        try:
            a = parse_target(auth.value, settings)
        except ScopeError:
            continue
        ok = False
        if req.network is not None and a.network is not None:
            ok = req.network.version == a.network.version and req.network.subnet_of(a.network)  # type: ignore[arg-type]
        elif req.host is not None and a.host is not None:
            ok = _host_matches(req.host, a.host, bool(auth.include_subdomains))
            if ok and a.kind == "url" and req.kind == "url":
                # Una URL autorizada limita también esquema, puerto y prefijo de ruta.
                req_path = urlsplit(req.value).path or "/"
                auth_path = urlsplit(a.value).path or "/"
                ok = (req.scheme == a.scheme and req.port == a.port and req_path.startswith(auth_path.rstrip("/") or "/"))
        if ok:
            return ScopeDecision(True, f"Autorizado por «{auth.value}».", auth.id, bool(auth.is_production))

    return ScopeDecision(False, f"«{req.value}» no está dentro del alcance autorizado del proyecto.")
