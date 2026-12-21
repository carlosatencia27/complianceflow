from __future__ import annotations

import os
from datetime import date, datetime, timezone

from sqlalchemy import JSON, Date, DateTime, Float, Integer, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(d: datetime | None) -> datetime | None:
    return d.replace(tzinfo=timezone.utc) if d is not None and d.tzinfo is None else d


class Base(DeclarativeBase):
    pass


class Run(Base):
    """Una evaluación completa de un ambiente, con su reporte y la huella del paquete de evidencia."""
    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    environment: Mapped[str] = mapped_column(String(60), index=True)
    as_of: Mapped[date] = mapped_column(Date)
    totals: Mapped[dict] = mapped_column(JSON)
    pass_rate: Mapped[float] = mapped_column(Float)
    pack_sha256: Mapped[str | None] = mapped_column(String(64))
    report: Mapped[dict] = mapped_column(JSON)


class RiskException(Base):
    """Riesgo aceptado: una verificación que falla y que alguien con autoridad acepta por un tiempo limitado."""
    __tablename__ = "exceptions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment: Mapped[str] = mapped_column(String(60), index=True)
    check_id: Mapped[str] = mapped_column(String(40))
    reason: Mapped[str] = mapped_column(String(800))
    approved_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_on: Mapped[date] = mapped_column(Date)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(80))


class ManualEvidence(Base):
    """Evidencia que no se puede recolectar sola (p. ej. certificados de formación): documento, fecha y su huella."""
    __tablename__ = "manual_evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment: Mapped[str] = mapped_column(String(60), index=True)
    control_id: Mapped[str] = mapped_column(String(40))
    document: Mapped[str] = mapped_column(String(200))
    sha256: Mapped[str] = mapped_column(String(64))
    date: Mapped[date] = mapped_column(Date)
    registered_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Audit(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(40))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


def make_session_factory(url: str | None = None):
    url = url or os.environ.get("DATABASE_URL") or "sqlite:///complianceflow.db"
    engine = create_engine(url, pool_pre_ping=True)
    Base.metadata.create_all(engine)
    return sessionmaker(engine, expire_on_commit=False)
