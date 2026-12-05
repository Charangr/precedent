"""SQLAlchemy 2.0 ORM models. Schema changes go through Alembic (see migrations/)."""
from __future__ import annotations

from datetime import datetime, timezone

from datetime import date

from sqlalchemy import JSON, Date, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(300))
    url: Mapped[str | None] = mapped_column(String(1000))
    source_text: Mapped[str] = mapped_column(Text)
    summary: Mapped[str] = mapped_column(Text, default="")

    incident_type: Mapped[str] = mapped_column(String(40), index=True)
    organization: Mapped[str | None] = mapped_column(String(200), index=True)
    incident_date: Mapped[str | None] = mapped_column(String(10))
    severity: Mapped[str] = mapped_column(String(10))
    stakeholders: Mapped[list] = mapped_column(JSON, default=list)
    sector: Mapped[str] = mapped_column(String(40), index=True)
    attack_pattern: Mapped[str | None] = mapped_column(String(40))
    extractor: Mapped[str] = mapped_column(String(80))
    reasoning: Mapped[str | None] = mapped_column(Text)

    risk_score: Mapped[float] = mapped_column(Float, index=True)
    risk_band: Mapped[str] = mapped_column(String(10), index=True)
    harm: Mapped[float] = mapped_column(Float)
    stakeholder_impact: Mapped[float] = mapped_column(Float)
    accountability: Mapped[float] = mapped_column(Float)
    score_reasons: Mapped[dict] = mapped_column(JSON, default=dict)
    robustness: Mapped[float | None] = mapped_column(Float)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    rules: Mapped[list["GuardRule"]] = relationship(back_populates="incident")


class GuardRule(Base):
    __tablename__ = "guard_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    pattern: Mapped[str] = mapped_column(String(500))
    is_regex: Mapped[bool] = mapped_column(default=False)
    severity: Mapped[str] = mapped_column(String(10), default="high")
    status: Mapped[str] = mapped_column(String(12), default="proposed", index=True)  # proposed|active|disabled
    hits: Mapped[int] = mapped_column(Integer, default=0)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    incident: Mapped[Incident | None] = relationship(back_populates="rules")

    @property
    def source(self) -> str:
        return f"incident:{self.incident_id}" if self.incident_id else f"rule:{self.id}"


class ScanEvent(Base):
    """Audit log of guard decisions. Raw input is never stored: only a hash and the redacted text."""
    __tablename__ = "scan_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    mode: Mapped[str] = mapped_column(String(10))
    verdict: Mapped[str] = mapped_column(String(10), index=True)
    risk: Mapped[float] = mapped_column(Float)
    tier: Mapped[str] = mapped_column(String(12))
    latency_ms: Mapped[float] = mapped_column(Float)
    input_sha256: Mapped[str] = mapped_column(String(64))
    redacted_preview: Mapped[str] = mapped_column(String(300))
    findings: Mapped[list] = mapped_column(JSON, default=list)
    llm_rationale: Mapped[str | None] = mapped_column(Text)
    api_key_id: Mapped[int | None] = mapped_column(ForeignKey("api_keys.id", ondelete="SET NULL"), index=True)


class ApiKey(Base):
    """A public API consumer. Only the SHA-256 of the key is stored (see core/keys.py)."""
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    email: Mapped[str] = mapped_column(String(254))
    prefix: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    revoked: Mapped[bool] = mapped_column(default=False)
    monthly_quota: Mapped[int] = mapped_column(Integer)
    rate_per_minute: Mapped[int] = mapped_column(Integer)
    policy: Mapped[dict] = mapped_column(JSON, default=dict)
    webhook_url: Mapped[str | None] = mapped_column(String(500))
    webhook_secret: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UsageDaily(Base):
    __tablename__ = "usage_daily"
    __table_args__ = (UniqueConstraint("api_key_id", "day", name="uq_usage_key_day"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    api_key_id: Mapped[int] = mapped_column(ForeignKey("api_keys.id", ondelete="CASCADE"), index=True)
    day: Mapped[date] = mapped_column(Date)
    scans: Mapped[int] = mapped_column(Integer, default=0)
    blocked: Mapped[int] = mapped_column(Integer, default=0)


class Feedback(Base):
    """User reports of wrong verdicts: the raw material for improving rules."""
    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("scan_events.id", ondelete="CASCADE"), index=True)
    api_key_id: Mapped[int | None] = mapped_column(ForeignKey("api_keys.id", ondelete="SET NULL"))
    label: Mapped[str] = mapped_column(String(20))  # false_positive | false_negative | correct
    comment: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
