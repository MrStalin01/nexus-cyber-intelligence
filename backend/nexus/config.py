"""Configuración de NEXUS mediante variables de entorno (prefijo NEXUS_) o fichero .env."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="NEXUS_",
        env_file=(str(REPO_ROOT / ".env"), ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Red: sólo localhost por defecto. Exponer en LAN exige NEXUS_ALLOW_LAN=true explícito.
    host: str = "127.0.0.1"
    port: int = 8700
    allow_lan: bool = False
    # Orígenes permitidos para CORS (frontend en desarrollo).
    cors_origins: list[str] = Field(default_factory=lambda: ["http://127.0.0.1:5173", "http://localhost:5173"])

    data_dir: Path = REPO_ROOT / "data"
    tools_dir: Path = REPO_ROOT / "tools"
    database_url: str | None = None  # por defecto sqlite en data_dir

    # Sesiones
    session_ttl_hours: int = 12
    cookie_secure: bool = False  # true si se sirve detrás de HTTPS
    max_failed_logins: int = 5
    lockout_minutes: int = 15

    # Trabajos
    job_workers: int = 4
    job_default_timeout_s: int = 3600
    job_max_output_bytes: int = 50 * 1024 * 1024
    job_memory_limit_mb: int = 2048
    forensics_max_mb: int = 200  # tamaño máximo de fichero para File Forensics

    # Scope guard: tamaño máximo de rango por objetivo
    max_private_prefix_v4: int = 16  # /16 como mucho en redes privadas
    max_public_prefix_v4: int = 24  # /24 como mucho en redes públicas autorizadas
    max_prefix_v6: int = 112

    log_level: str = "INFO"

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str) -> str:
        if v in ("localhost",):
            return "127.0.0.1"
        ipaddress.ip_address(v)
        return v

    @property
    def db_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite+aiosqlite:///{(self.data_dir / 'nexus.db').as_posix()}"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def jobs_dir(self) -> Path:
        return self.data_dir / "jobs"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.logs_dir, self.jobs_dir, self.tools_dir):
            d.mkdir(parents=True, exist_ok=True)

    def check_bind(self) -> None:
        """Rechaza escuchar fuera de loopback salvo que se haya activado allow_lan."""
        ip = ipaddress.ip_address(self.host)
        if not ip.is_loopback and not self.allow_lan:
            raise RuntimeError(
                f"NEXUS_HOST={self.host} no es loopback. Para exponer el dashboard en la red local "
                "define NEXUS_ALLOW_LAN=true (y usa HTTPS)."
            )


@lru_cache
def get_settings() -> Settings:
    return Settings()
