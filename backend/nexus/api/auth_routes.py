"""Rutas de autenticación y gestión de usuarios."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.config import Settings
from nexus.core.audit import audit
from nexus.core.auth import (
    CSRF_COOKIE, SESSION_COOKIE, CurrentUser, _load_session, client_ip, create_session, get_current_user,
    require_role, settings_dep,
)
from nexus.core.security import (
    USERNAME_RE, hash_password, needs_rehash, validate_password_policy, verify_password,
)
from nexus.db.models import User, UserSession, utcnow
from nexus.db.session import get_db

router = APIRouter(prefix="/api/auth", tags=["auth"])
users_router = APIRouter(prefix="/api/users", tags=["users"])

# Limitador sencillo por IP: 10 intentos de login por minuto.
_LOGIN_WINDOW_S = 60
_LOGIN_MAX = 10
_attempts: dict[str, deque[float]] = defaultdict(deque)


def _rate_limit(ip: str | None) -> None:
    key = ip or "?"
    now = time.monotonic()
    q = _attempts[key]
    while q and now - q[0] > _LOGIN_WINDOW_S:
        q.popleft()
    if len(q) >= _LOGIN_MAX:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Demasiados intentos. Espere un minuto.")
    q.append(now)


class Credentials(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class UserOut(BaseModel):
    id: int
    username: str
    role: str
    is_active: bool = True


def _set_cookies(response: Response, token: str, csrf: str, settings: Settings) -> None:
    max_age = settings.session_ttl_hours * 3600
    response.set_cookie(SESSION_COOKIE, token, max_age=max_age, httponly=True, samesite="strict",
                        secure=settings.cookie_secure, path="/")
    # El token CSRF debe ser legible por el frontend (doble envío): no es HttpOnly.
    response.set_cookie(CSRF_COOKIE, csrf, max_age=max_age, httponly=False, samesite="strict",
                        secure=settings.cookie_secure, path="/")


@router.get("/status")
async def auth_status(request: Request, db: AsyncSession = Depends(get_db)) -> dict:
    n_users = (await db.execute(select(func.count(User.id)))).scalar_one()
    sess = await _load_session(db, request.cookies.get(SESSION_COOKIE))
    user = None
    if sess is not None:
        user = UserOut(id=sess.user.id, username=sess.user.username, role=sess.user.role).model_dump()
    return {"setup_required": n_users == 0, "authenticated": sess is not None, "user": user,
            "csrf_token": sess.csrf_token if sess else None}


@router.post("/setup", status_code=201)
async def setup_admin(body: Credentials, request: Request, response: Response,
                      db: AsyncSession = Depends(get_db), settings: Settings = Depends(settings_dep)) -> dict:
    """Crea el primer administrador. Sólo funciona mientras no exista ningún usuario."""
    if (await db.execute(select(func.count(User.id)))).scalar_one() > 0:
        raise HTTPException(status.HTTP_409_CONFLICT, "La configuración inicial ya se completó.")
    if not USERNAME_RE.match(body.username):
        raise HTTPException(422, "Usuario: 3-64 caracteres (letras, números, _ . -).")
    problems = validate_password_policy(body.password, body.username)
    if problems:
        raise HTTPException(422, " ".join(problems))
    user = User(username=body.username, password_hash=hash_password(body.password), role="admin")
    db.add(user)
    await db.commit()
    await audit(db, "auth.setup", username=user.username, ip=client_ip(request))
    token, csrf = await create_session(db, user, request, settings)
    _set_cookies(response, token, csrf, settings)
    return {"user": UserOut(id=user.id, username=user.username, role=user.role).model_dump(), "csrf_token": csrf}


@router.post("/login")
async def login(body: Credentials, request: Request, response: Response,
                db: AsyncSession = Depends(get_db), settings: Settings = Depends(settings_dep)) -> dict:
    ip = client_ip(request)
    _rate_limit(ip)
    user = (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none()
    generic = HTTPException(status.HTTP_401_UNAUTHORIZED, "Usuario o contraseña incorrectos.")
    if user is None:
        verify_password("$argon2id$v=19$m=65536,t=3,p=2$c29tZXNhbHQ$ZmFrZWhhc2hmYWtlaGFzaA", body.password)  # tiempo constante
        await audit(db, "auth.login", username=body.username, outcome="denied", ip=ip, details={"reason": "unknown_user"})
        raise generic
    now = utcnow()
    if user.locked_until and user.locked_until > now:
        await audit(db, "auth.login", username=user.username, outcome="denied", ip=ip, details={"reason": "locked"})
        raise HTTPException(status.HTTP_423_LOCKED, "Cuenta bloqueada temporalmente por intentos fallidos.")
    if not user.is_active or not verify_password(user.password_hash, body.password):
        user.failed_logins += 1
        if user.failed_logins >= settings.max_failed_logins:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_logins = 0
        await db.commit()
        await audit(db, "auth.login", username=user.username, outcome="denied", ip=ip, details={"reason": "bad_password"})
        raise generic
    user.failed_logins, user.locked_until, user.last_login_at = 0, None, now
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    await db.commit()
    token, csrf = await create_session(db, user, request, settings)
    _set_cookies(response, token, csrf, settings)
    await audit(db, "auth.login", username=user.username, ip=ip)
    return {"user": UserOut(id=user.id, username=user.username, role=user.role).model_dump(), "csrf_token": csrf}


@router.post("/logout")
async def logout(request: Request, response: Response, user: CurrentUser = Depends(get_current_user),
                 db: AsyncSession = Depends(get_db)) -> dict:
    await db.execute(delete(UserSession).where(UserSession.id == user.session_id))
    await db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    await audit(db, "auth.logout", username=user.username, ip=client_ip(request))
    return {"ok": True}


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


@router.post("/password")
async def change_password(body: PasswordChange, request: Request, user: CurrentUser = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)) -> dict:
    db_user = await db.get(User, user.id)
    if db_user is None or not verify_password(db_user.password_hash, body.current_password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "La contraseña actual no es correcta.")
    problems = validate_password_policy(body.new_password, db_user.username)
    if problems:
        raise HTTPException(422, " ".join(problems))
    db_user.password_hash = hash_password(body.new_password)
    # Cierra el resto de sesiones del usuario.
    await db.execute(delete(UserSession).where(UserSession.user_id == user.id, UserSession.id != user.session_id))
    await db.commit()
    await audit(db, "auth.password_change", username=user.username, ip=client_ip(request))
    return {"ok": True}


# ------------------------------------------------------------------ usuarios


class NewUser(Credentials):
    role: Literal["admin", "analyst", "viewer"] = "analyst"


@users_router.get("")
async def list_users(_: CurrentUser = Depends(require_role("admin")), db: AsyncSession = Depends(get_db)) -> list[dict]:
    users = (await db.execute(select(User).order_by(User.id))).scalars().all()
    return [{"id": u.id, "username": u.username, "role": u.role, "is_active": u.is_active,
             "last_login_at": u.last_login_at, "created_at": u.created_at} for u in users]


@users_router.post("", status_code=201)
async def create_user(body: NewUser, request: Request, admin: CurrentUser = Depends(require_role("admin")),
                      db: AsyncSession = Depends(get_db)) -> dict:
    if not USERNAME_RE.match(body.username):
        raise HTTPException(422, "Usuario: 3-64 caracteres (letras, números, _ . -).")
    problems = validate_password_policy(body.password, body.username)
    if problems:
        raise HTTPException(422, " ".join(problems))
    if (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none():
        raise HTTPException(409, "Ese usuario ya existe.")
    u = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    db.add(u)
    await db.commit()
    await audit(db, "users.create", username=admin.username, target=u.username, ip=client_ip(request), details={"role": u.role})
    return {"id": u.id, "username": u.username, "role": u.role}
