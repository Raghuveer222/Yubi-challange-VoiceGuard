"""Incident creation, state machine transitions, and audit trail management."""

from __future__ import annotations

import json
import uuid
from enum import Enum
from typing import Dict, List, Optional, Sequence, Set

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from src.audit.redactor import redact_text
from src.database.models import (
    AuditLogRecord,
    IncidentAuditTrailRecord,
    IncidentRecord,
    utcnow,
)
from src.detection.models import VOICEGUARD_UUID_NAMESPACE, DetectedViolation
from src.policies.config import Severity


class IncidentStatus(str, Enum):
    """Supported incident workflow states."""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    ESCALATED = "ESCALATED"
    RESOLVED = "RESOLVED"


ALLOWED_TRANSITIONS: Dict[IncidentStatus, Set[IncidentStatus]] = {
    IncidentStatus.OPEN: {
        IncidentStatus.ACKNOWLEDGED,
        IncidentStatus.INVESTIGATING,
        IncidentStatus.ESCALATED,
    },
    IncidentStatus.ACKNOWLEDGED: {
        IncidentStatus.INVESTIGATING,
        IncidentStatus.ESCALATED,
        IncidentStatus.RESOLVED,
    },
    IncidentStatus.INVESTIGATING: {
        IncidentStatus.ESCALATED,
        IncidentStatus.RESOLVED,
    },
    IncidentStatus.ESCALATED: {
        IncidentStatus.INVESTIGATING,
        IncidentStatus.RESOLVED,
    },
    IncidentStatus.RESOLVED: {
        IncidentStatus.INVESTIGATING,
    },
}


class IncidentNotFoundError(KeyError):
    """Raised when an incident_id does not exist."""


class IncidentTransitionError(ValueError):
    """Raised when an invalid or unverified incident transition is attempted."""


def deterministic_incident_id(violation_id: str) -> str:
    """Compute idempotent incident ID from violation ID."""
    return str(uuid.uuid5(VOICEGUARD_UUID_NAMESPACE, f"incident:{violation_id}"))


class IncidentService:
    """Manages incident creation and auditable workflow state transitions."""

    def build_incidents(
        self,
        violations: Sequence[DetectedViolation],
        auto_incident_severities: Sequence[Severity],
    ) -> List[IncidentRecord]:
        """Build IncidentRecord + initial audit trail for all qualifying violations."""
        trigger_set = set(auto_incident_severities)
        # Invariant: CRITICAL violations always trigger incidents regardless of caller list
        trigger_set.add(Severity.CRITICAL)

        records: List[IncidentRecord] = []
        now = utcnow()
        for v in violations:
            if v.severity not in trigger_set:
                continue
            inc_id = deterministic_incident_id(v.violation_id)
            summary = redact_text(
                f"[{v.severity.value}] {v.policy_category.value} ({v.policy_id}): {v.evidence}"
            )
            inc = IncidentRecord(
                incident_id=inc_id,
                call_id=v.call_id,
                violation_id=v.violation_id,
                policy_category=v.policy_category.value,
                severity=v.severity.value,
                status=IncidentStatus.OPEN.value,
                assigned_to=None,
                summary=summary[:500],
                created_at=now,
                updated_at=now,
            )
            inc.audit_trail.append(
                IncidentAuditTrailRecord(
                    incident_id=inc_id,
                    previous_status=None,
                    new_status=IncidentStatus.OPEN.value,
                    actor="voiceguard-engine",
                    note=f"Auto-created from {v.severity.value} violation {v.violation_id}",
                    changed_at=now,
                )
            )
            records.append(inc)
        return records

    def transition_status(
        self,
        db: Session,
        *,
        incident_id: str,
        new_status: IncidentStatus,
        actor: str,
        note: str,
        assigned_to: Optional[str] = None,
    ) -> IncidentRecord:
        """Validate and execute an incident state transition with immutable audit logging."""
        if not actor or not actor.strip():
            raise IncidentTransitionError("Actor is required for incident status transitions.")
        if not note or not note.strip():
            raise IncidentTransitionError("Audit note is required for incident status transitions.")

        stmt = (
            select(IncidentRecord)
            .where(IncidentRecord.incident_id == incident_id)
            .options(selectinload(IncidentRecord.audit_trail))
        )
        incident = db.execute(stmt).scalar_one_or_none()
        if incident is None:
            raise IncidentNotFoundError(f"Incident '{incident_id}' not found.")

        current_status = IncidentStatus(incident.status)
        if new_status == current_status:
            raise IncidentTransitionError(
                f"Incident '{incident_id}' is already in status '{current_status.value}'."
            )

        allowed = ALLOWED_TRANSITIONS.get(current_status, set())
        if new_status not in allowed:
            raise IncidentTransitionError(
                f"Illegal transition from '{current_status.value}' to '{new_status.value}'. "
                f"Allowed targets: {sorted(s.value for s in allowed)}"
            )

        now = utcnow()
        sanitized_note = redact_text(note.strip())
        sanitized_actor = actor.strip()[:128]

        incident.status = new_status.value
        if assigned_to is not None:
            incident.assigned_to = assigned_to.strip()[:128] or None
        incident.updated_at = now

        trail_entry = IncidentAuditTrailRecord(
            incident_id=incident.incident_id,
            previous_status=current_status.value,
            new_status=new_status.value,
            actor=sanitized_actor,
            note=sanitized_note,
            changed_at=now,
        )
        db.add(trail_entry)
        db.add(
            AuditLogRecord(
                audit_id=f"aud-{uuid.uuid4()}",
                call_id=incident.call_id,
                action="INCIDENT_STATUS_CHANGED",
                final_status=new_status.value,
                details_json=json.dumps(
                    {
                        "incident_id": incident.incident_id,
                        "previous_status": current_status.value,
                        "new_status": new_status.value,
                        "actor": sanitized_actor,
                        "note": sanitized_note,
                    }
                ),
                created_at=now,
            )
        )
        db.flush()
        db.refresh(incident)
        return incident
