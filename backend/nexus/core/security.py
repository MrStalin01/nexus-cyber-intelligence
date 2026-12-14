"""Primitivas de seguridad: hash de contraseñas (Argon2id) y tokens de sesión."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Parámetros recomendados por OWASP para Argon2id (m=19 MiB es el mínimo; usamos 64 MiB).
_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,64}$")
MIN_PASSWORD_LEN = 12


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def validate_password_policy(password: str, username: str = "") -> list[str]:
    """Devuelve una lista de problemas (vacía si la contraseña es aceptable)."""
    problems: list[str] = []
    if len(password) < MIN_PASSWORD_LEN:
        problems.append(f"Debe tener al menos {MIN_PASSWORD_LEN} caracteres.")
    if len(password) > 256:
        problems.append("No puede superar 256 caracteres.")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^a-zA-Z0-9]"))
    if classes < 3:
        problems.append("Debe combinar al menos 3 de: minúsculas, mayúsculas, números y símbolos.")
    if username and username.lower() in password.lower():
        problems.append("No puede contener el nombre de usuario.")
    return problems


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def token_hash(token: str) -> str:
    """Las sesiones se guardan por hash: un volcado de la base de datos no permite secuestrarlas."""
    return hashlib.sha256(token.encode()).hexdigest()


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
