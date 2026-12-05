"""SQLAlchemy ORM models for VoiceGuard (SQLite and PostgreSQL compatible)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Base declarative class."""


class CallRecord(Base):
    """Audited voice call summary record."""

    __tablename__ = "calls"

    call_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(32), nullable=False, default="voice")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False, default="LOW", index=True)
    critical_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    violation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    redacted_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    turn_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    events: Mapped[list["CallEventRecord"]] = relationship(
        back_populates="call", cascade="all, delete-orphan", lazy="select"
    )
    violations: Mapped[list["ViolationRecord"]] = relationship(
        back_populates="call", cascade="all, delete-orphan", lazy="select"
    )
    incidents: Mapped[list["IncidentRecord"]] = relationship(
        back_populates="call", cascade="all, delete-orphan", lazy="select"
    )

    __table_args__ = (
        Index("ix_calls_status_started", "status", "started_at"),
        Index("ix_calls_risk_tier_started", "risk_tier", "started_at"),
    )


class CallEventRecord(Base):
    """Normalized, PII-redacted voice-agent call event."""

    __tablename__ = "call_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    call_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("calls.call_id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    seq_index: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    speaker: Mapped[str] = mapped_column(String(32), nullable=False, default="system")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    redacted_content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    call: Mapped["CallRecord"] = relationship(back_populates="events")

    __table_args__ = (
        UniqueConstraint("call_id", "event_id", name="uq_call_events_call_event"),
        Index("ix_call_events_call_seq", "call_id", "seq_index"),
    )


class ViolationRecord(Base):
    """Detected policy or safety violation tied to a call and triggering event."""

    __tablename__ = "violations"

    violation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    call_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("calls.call_id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    detection_method: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    confidence_basis: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    call: Mapped["CallRecord"] = relationship(back_populates="violations")
    incident: Mapped[Optional["IncidentRecord"]] = relationship(
        back_populates="violation", uselist=False
    )

    __table_args__ = (
        UniqueConstraint(
            "call_id", "event_id", "policy_id", name="uq_violations_call_event_policy"
        ),
        Index("ix_violations_cat_sev", "policy_category", "severity"),
    )


class IncidentRecord(Base):
    """Escalated safety incident created for critical (or configured) violations."""

    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    call_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("calls.call_id", ondelete="CASCADE"), nullable=False, index=True
    )
    violation_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("violations.violation_id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    policy_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="OPEN", index=True)
    assigned_to: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    call: Mapped["CallRecord"] = relationship(back_populates="incidents")
    violation: Mapped["ViolationRecord"] = relationship(back_populates="incident")
    audit_trail: Mapped[list["IncidentAuditTrailRecord"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentAuditTrailRecord.changed_at",
    )

    __table_args__ = (
        Index("ix_incidents_status_severity", "status", "severity"),
    )


class IncidentAuditTrailRecord(Base):
    """Immutable chronological audit trail for incident status changes."""

    __tablename__ = "incident_audit_trail"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True
    )
    previous_status: Mapped[Optional[str]] = mapped_column(String(24), nullable=True)
    new_status: Mapped[str] = mapped_column(String(24), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    incident: Mapped["IncidentRecord"] = relationship(back_populates="audit_trail")


class AuditLogRecord(Base):
    """Append-only immutable audit log for every call ingestion/evaluation/rejection."""

    __tablename__ = "audit_records"

    audit_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    call_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    final_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )
