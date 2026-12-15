"""Modelos de base de datos (SQLAlchemy 2)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.types import TypeDecorator
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON}


class TZDateTime(TypeDecorator):
    """DateTime que siempre devuelve datetimes con zona UTC (SQLite no guarda la zona)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC) if value is not None else None

    def process_result_value(self, value, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value


def _dt() -> Any:
    return mapped_column(TZDateTime(), default=utcnow, nullable=False)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(16), default="analyst", nullable=False)  # admin|analyst|viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    created_at: Mapped[datetime] = _dt()
    last_login_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    created_at: Mapped[datetime] = _dt()
    expires_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)

    user: Mapped[User] = relationship(lazy="joined")


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = _dt()
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target: Mapped[str | None] = mapped_column(String(512), nullable=True)
    outcome: Mapped[str] = mapped_column(String(16), default="ok", nullable=False)  # ok|denied|error
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class ApiSecret(Base):
    """Claves API cifradas (Fernet). Nunca se devuelven en claro por la API."""

    __tablename__ = "api_secrets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    hint: Mapped[str] = mapped_column(String(300), nullable=False)  # últimos 4 caracteres (y URL en instancias propias)
    updated_at: Mapped[datetime] = _dt()
    last_test_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    last_test_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_test_message: Mapped[str | None] = mapped_column(String(512), nullable=True)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = _dt()
    archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    targets: Mapped[list[AuthorizedTarget]] = relationship(
        back_populates="project", cascade="all, delete-orphan", lazy="selectin"
    )


class AuthorizedTarget(Base):
    """Objetivo autorizado dentro de un proyecto (CIDR, host, dominio o URL)."""

    __tablename__ = "authorized_targets"
    __table_args__ = (UniqueConstraint("project_id", "kind", "value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # cidr|ip|domain|url
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    include_subdomains: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_production: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    attestation: Mapped[str] = mapped_column(Text, nullable=False)
    authorized_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = _dt()

    project: Mapped[Project] = relationship(back_populates="targets")


class Job(Base):
    __tablename__ = "jobs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tool_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    action_id: Mapped[str] = mapped_column(String(64), nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="queued", nullable=False, index=True)
    # queued|running|done|error|cancelled|interrupted
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    command: Mapped[list[Any]] = mapped_column(JSON, default=list, nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = _dt()
    started_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    tool_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    privileged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class ToolConfig(Base):
    """Configuración del usuario por herramienta (ruta personalizada del ejecutable, activación)."""

    __tablename__ = "tool_config"

    tool_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    custom_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = _dt()


class ManagedInstall(Base):
    """Instalaciones realizadas por NEXUS. Sólo lo que figura aquí se puede desinstalar desde la interfaz."""

    __tablename__ = "managed_installs"

    tool_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    method: Mapped[str] = mapped_column(String(32), nullable=False)
    packages: Mapped[list[Any]] = mapped_column(JSON, default=list, nullable=False)
    location: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    installed_by: Mapped[str] = mapped_column(String(64), nullable=False)
    installed_at: Mapped[datetime] = _dt()
    updated_at: Mapped[datetime] = _dt()


class IntelCache(Base):
    """Respuestas de fuentes de inteligencia (IP, dominios, IOC) con su fecha de obtención.
    Sirve de caché (para no gastar cuota) y de historial: siempre se muestra la fuente y la fecha."""

    __tablename__ = "intel_cache"
    __table_args__ = (UniqueConstraint("kind", "value", "source", name="uq_intel_kind_value_source"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False, index=True)  # ip|domain|hash|url
    value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # ok|no_data|error
    data: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetched_at: Mapped[datetime] = _dt()
    requested_by: Mapped[str] = mapped_column(String(64), nullable=False)


class ForensicAnalysis(Base):
    """Resultado de un análisis estático de fichero. El fichero NO se guarda: se borra al terminar el análisis."""

    __tablename__ = "forensic_analyses"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    md5: Mapped[str] = mapped_column(String(32), nullable=False)
    sha1: Mapped[str] = mapped_column(String(40), nullable=False)
    file_type: Mapped[str | None] = mapped_column(String(300), nullable=True)
    indicators: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    result: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = _dt()
