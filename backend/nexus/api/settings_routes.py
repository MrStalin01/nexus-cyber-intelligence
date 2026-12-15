"""Claves API de proveedores: alta, borrado y prueba real. Las claves nunca se devuelven en claro."""

from __future__ import annotations

import json
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.core.audit import audit
from nexus.core.auth import CurrentUser, client_ip, get_current_user, require_role
from nexus.core.secrets_store import SecretStoreError, mask_hint
from nexus.db.models import ApiSecret, utcnow
from nexus.db.session import get_db
from nexus.providers.catalog import PROVIDERS, test_provider

router = APIRouter(prefix="/api/settings/providers", tags=["settings"])


class KeyIn(BaseModel):
    api_key: str = Field(..., min_length=4, max_length=4096)
    test: bool = True
    # Sólo para instancias propias (MISP, OpenCTI): URL base y si se verifica su certificado TLS.
    url: str | None = Field(None, max_length=500)
    verify_tls: bool = True


def _out(pid: str, s: ApiSecret | None) -> dict:
    p = PROVIDERS[pid]
    return {"id": p.id, "name": p.name, "category": p.category, "used_by": p.used_by, "docs": p.docs,
            "signup": p.signup, "free_tier": p.free_tier, "testable": p.test is not None, "notes": p.notes, "fields": p.fields,
            "configured": s is not None, "hint": s.hint if s else None,
            "updated_at": s.updated_at if s else None, "last_test_at": s.last_test_at if s else None,
            "last_test_ok": s.last_test_ok if s else None, "last_test_message": s.last_test_message if s else None}


async def get_secret(request: Request, db: AsyncSession, provider_id: str) -> str | None:
    """Uso interno de los módulos: devuelve la clave descifrada o None."""
    s = (await db.execute(select(ApiSecret).where(ApiSecret.provider == provider_id))).scalar_one_or_none()
    return request.app.state.cipher.decrypt(s.ciphertext) if s else None


@router.get("")
async def list_providers(_: CurrentUser = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> list[dict]:
    secrets = {s.provider: s for s in (await db.execute(select(ApiSecret))).scalars().all()}
    return [_out(pid, secrets.get(pid)) for pid in PROVIDERS]


async def _run_test(request: Request, db: AsyncSession, s: ApiSecret, key: str) -> None:
    ok, msg = await test_provider(s.provider, key)
    s.last_test_at, s.last_test_ok, s.last_test_message = utcnow(), ok, msg[:500]
    await db.commit()


@router.put("/{provider_id}")
async def set_key(provider_id: str, body: KeyIn, request: Request, admin: CurrentUser = Depends(require_role("admin")),
                  db: AsyncSession = Depends(get_db)) -> dict:
    if provider_id not in PROVIDERS:
        raise HTTPException(404, "Proveedor desconocido.")
    key = body.api_key.strip()
    hint = mask_hint(key)
    if "url" in PROVIDERS[provider_id].fields:
        url = (body.url or "").strip().rstrip("/")
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment:
            raise HTTPException(422, "Indica la URL base de la instancia, p. ej. https://misp.mi-empresa.local")
        key = json.dumps({"url": url, "api_key": key, "verify_tls": body.verify_tls})
        hint = f"{url} · {hint}" + ("" if body.verify_tls else " · TLS sin verificar")
    s = (await db.execute(select(ApiSecret).where(ApiSecret.provider == provider_id))).scalar_one_or_none()
    if s is None:
        s = ApiSecret(provider=provider_id, ciphertext="", hint="")
        db.add(s)
    s.ciphertext, s.hint, s.updated_at = request.app.state.cipher.encrypt(key), hint[:300], utcnow()
    s.last_test_at = s.last_test_ok = s.last_test_message = None
    await db.commit()
    await audit(db, "secrets.set", username=admin.username, target=provider_id, ip=client_ip(request))
    if body.test:
        await _run_test(request, db, s, key)
    return _out(provider_id, s)


@router.post("/{provider_id}/test")
async def test_key(provider_id: str, request: Request, user: CurrentUser = Depends(require_role("analyst")),
                   db: AsyncSession = Depends(get_db)) -> dict:
    s = (await db.execute(select(ApiSecret).where(ApiSecret.provider == provider_id))).scalar_one_or_none()
    if s is None:
        raise HTTPException(404, "No hay clave configurada para este proveedor.")
    try:
        key = request.app.state.cipher.decrypt(s.ciphertext)
    except SecretStoreError as exc:
        raise HTTPException(500, str(exc)) from None
    await _run_test(request, db, s, key)
    await audit(db, "secrets.test", username=user.username, target=provider_id, ip=client_ip(request),
                outcome="ok" if s.last_test_ok else "error")
    return _out(provider_id, s)


@router.delete("/{provider_id}")
async def delete_key(provider_id: str, request: Request, admin: CurrentUser = Depends(require_role("admin")),
                     db: AsyncSession = Depends(get_db)) -> dict:
    s = (await db.execute(select(ApiSecret).where(ApiSecret.provider == provider_id))).scalar_one_or_none()
    if s is not None:
        await db.delete(s)
        await db.commit()
    await audit(db, "secrets.delete", username=admin.username, target=provider_id, ip=client_ip(request))
    return _out(provider_id, None) if provider_id in PROVIDERS else {"ok": True}
