"""Autenticación local por sesión (cookie HttpOnly) con protección CSRF de doble envío."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from fastapi import Depends, HTTPException, Request, WebSocket, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.config import Settings, get_settings
from nexus.core.security import constant_time_eq, new_token, token_hash
from nexus.db.models import User, UserSession, utcnow
from nexus.db.session import get_db

SESSION_COOKIE = "nexus_session"
CSRF_COOKIE = "nexus_csrf"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

ROLE_LEVEL = {"viewer": 0, "analyst": 1, "admin": 2}


@dataclass
class CurrentUser:
    id: int
    username: str
    role: str
    session_id: int

    def has_role(self, role: str) -> bool:
        return ROLE_LEVEL.get(self.role, -1) >= ROLE_LEVEL[role]


def client_ip(request: Request | WebSocket) -> str | None:
    return request.client.host if request.client else None


async def create_session(db: AsyncSession, user: User, request: Request, settings: Settings) -> tuple[str, str]:
    token = new_token()
    csrf = new_token(24)
    db.add(
        UserSession(
            token_hash=token_hash(token),
            csrf_token=csrf,
            user_id=user.id,
            expires_at=utcnow() + timedelta(hours=settings.session_ttl_hours),
            ip=client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:255],
        )
    )
    await db.commit()
    return token, csrf


async def _load_session(db: AsyncSession, token: str | None) -> UserSession | None:
    if not token:
        return None
    sess = (await db.execute(select(UserSession).where(UserSession.token_hash == token_hash(token)))).scalar_one_or_none()
    if sess is None:
        return None
    if sess.expires_at <= utcnow() or not sess.user.is_active:
        await db.delete(sess)
        await db.commit()
        return None
    return sess


async def get_current_user(request: Request, db: AsyncSession = Depends(get_db)) -> CurrentUser:
    sess = await _load_session(db, request.cookies.get(SESSION_COOKIE))
    if sess is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "No autenticado.")
    if request.method not in SAFE_METHODS:
        header = request.headers.get(CSRF_HEADER, "")
        if not header or not constant_time_eq(header, sess.csrf_token):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Token CSRF ausente o inválido.")
    return CurrentUser(sess.user.id, sess.user.username, sess.user.role, sess.id)


async def get_ws_user(websocket: WebSocket, db: AsyncSession) -> CurrentUser | None:
    sess = await _load_session(db, websocket.cookies.get(SESSION_COOKIE))
    if sess is None:
        return None
    return CurrentUser(sess.user.id, sess.user.username, sess.user.role, sess.id)


def require_role(role: str):
    async def _dep(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if not user.has_role(role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Se requiere el rol «{role}».")
        return user

    return _dep


def settings_dep() -> Settings:
    return get_settings()
