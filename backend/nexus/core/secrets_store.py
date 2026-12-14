"""Almacén de claves API cifradas con Fernet (AES-128-CBC + HMAC-SHA256).

La clave maestra vive en `data/master.key` con permisos 0600 (o en NEXUS_MASTER_KEY si se define),
nunca en la base de datos. Así una copia de `nexus.db` no expone las claves de los proveedores.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from nexus.config import Settings


class SecretStoreError(RuntimeError):
    pass


def _key_path(settings: Settings) -> Path:
    return settings.data_dir / "master.key"


def load_or_create_master_key(settings: Settings) -> bytes:
    env = os.environ.get("NEXUS_MASTER_KEY")
    if env:
        return env.encode()
    path = _key_path(settings)
    if path.exists():
        mode = stat.S_IMODE(path.stat().st_mode)
        if os.name == "posix" and mode & 0o077:
            os.chmod(path, 0o600)
        return path.read_bytes().strip()
    settings.ensure_dirs()
    key = Fernet.generate_key()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key


class SecretCipher:
    def __init__(self, key: bytes):
        self._f = Fernet(key)

    def encrypt(self, value: str) -> str:
        return self._f.encrypt(value.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._f.decrypt(token.encode()).decode()
        except InvalidToken as exc:  # clave maestra cambiada o dato corrupto
            raise SecretStoreError("No se pudo descifrar la clave (¿cambió data/master.key?)") from exc


def mask_hint(value: str) -> str:
    return value[-4:] if len(value) >= 8 else ""
