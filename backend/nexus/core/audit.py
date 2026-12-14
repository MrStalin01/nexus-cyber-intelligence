"""Registro de auditoría: cada acción sensible queda en la tabla audit_log y en el log de aplicación."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from nexus.db.models import AuditLog

log = logging.getLogger("nexus.audit")

_SENSITIVE_KEYS = {"password", "api_key", "secret", "token", "value"}


def _scrub(details: dict[str, Any]) -> dict[str, Any]:
    return {k: ("***" if k.lower() in _SENSITIVE_KEYS else v) for k, v in details.items()}


async def audit(
    db: AsyncSession,
    action: str,
    *,
    username: str | None,
    target: str | None = None,
    outcome: str = "ok",
    ip: str | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> None:
    clean = _scrub(details or {})
    db.add(AuditLog(username=username, action=action, target=target, outcome=outcome, ip=ip, details=clean))
    log.info("audit action=%s user=%s target=%s outcome=%s", action, username, target, outcome)
    if commit:
        await db.commit()
